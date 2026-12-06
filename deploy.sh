#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

ENV_FILE="$SCRIPT_DIR/.env"
CADDY_IMAGE="caddy:2.8-alpine"
NON_INTERACTIVE=0
MODE="deploy"
LOGS_TAIL="60"

usage() {
  cat <<'EOF'
用法: bash deploy.sh [选项]

选项:
  -y, --yes           非交互模式（读取环境变量，适合 CI / Muse / AI 运维 Agent）
      --check-only    仅检查 Docker 环境、.env 完整性、容器健康状态与 B 站连通性
      --update-ytdlp  无缓存重建 backend 以升级 yt-dlp 至最新 PyPI wheel 并重启
      --logs [N]      脱敏查看最近 N 行容器日志（默认 60 行）
  -h, --help          显示此帮助信息

常用环境变量（配合 --yes）:
  DOMAIN                域名（如 bili.example.com，自动申请 HTTPS）或 :80（纯 IP 模式）
  HTTP_PORT             宿主机 HTTP 映射端口（默认 80；纯 IP 可设为 8080）
  HTTPS_PORT            宿主机 HTTPS 映射端口（默认 443）
  ACCESS_USER           Basic Auth 用户名（默认 admin）
  ACCESS_PASS           Basic Auth 明文密码（重部署不传则保留旧哈希；首次 --yes 不传则自动生成）
  FILE_TTL_MINUTES      文件自动过期清理分钟数（默认 120）
  MIN_FREE_MB           最低磁盘保留空间 MB（默认 2048）
  MAX_FILESIZE_MB       单任务最大文件大小 MB（默认 2048）
  COOLDOWN_412_SECONDS  412 风控冷却秒数（默认 300）
  TZ                    容器时区（默认 Asia/Shanghai）
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes)
      NON_INTERACTIVE=1
      shift
      ;;
    --check-only)
      MODE="check"
      shift
      ;;
    --update-ytdlp)
      MODE="update"
      shift
      ;;
    --logs)
      MODE="logs"
      if [[ $# -ge 2 && "$2" =~ ^[0-9]+$ ]]; then
        LOGS_TAIL="$2"
        shift 2
      else
        shift
      fi
      ;;
    --logs=*)
      MODE="logs"
      LOGS_TAIL="${1#*=}"
      if [[ ! "$LOGS_TAIL" =~ ^[0-9]+$ ]]; then
        echo "[error] --logs 需要非负整数行数: $LOGS_TAIL" >&2
        exit 2
      fi
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[error] 未知参数: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

log() { printf '[deploy] %s\n' "$*"; }
warn() { printf '[warn] %s\n' "$*" >&2; }
die() { printf '[error] %s\n' "$*" >&2; exit 1; }

check_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    cat >&2 <<'EOF'
[error] 未检测到 docker 命令。请先手动安装 Docker Engine：
  Ubuntu/Debian: https://docs.docker.com/engine/install/ubuntu/
  安装完成后重新运行 bash deploy.sh
EOF
    exit 1
  fi
  if ! docker compose version >/dev/null 2>&1; then
    cat >&2 <<'EOF'
[error] 未检测到 docker compose (v2) 插件。请安装 docker-compose-plugin 后重试。
EOF
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    die "Docker 守护进程未运行，或当前用户无权限访问 Docker socket（可尝试 sudo）。"
  fi
}

# 安全读取 .env 中的键值（不 source，避免任意代码执行与 $ 展开）
read_env_value() {
  local key="$1"
  local file="${2:-$ENV_FILE}"
  [[ -f "$file" ]] || return 0
  local line val
  line="$(grep -E "^${key}=" "$file" | tail -n 1 || true)"
  [[ -n "$line" ]] || return 0
  val="${line#*=}"
  val="${val%$'\r'}"
  if [[ "$val" == \'*\' && ${#val} -ge 2 ]]; then
    val="${val:1:${#val}-2}"
  elif [[ "$val" == \"*\" && ${#val} -ge 2 ]]; then
    val="${val:1:${#val}-2}"
  fi
  printf '%s' "$val"
}

validate_simple_value() {
  local name="$1"
  local val="$2"
  if [[ "$val" == *$'\n'* || "$val" == *$'\r'* || "$val" == *"'"* ]]; then
    die "环境变量 ${name} 包含非法字符（换行或单引号）。"
  fi
}

generate_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 18 | tr -d '\r\n'
  else
    LC_ALL=C tr -dc 'A-Za-z0-9._-' </dev/urandom | head -c 24
  fi
}

hash_password() {
  local plain="$1"
  local hashed
  hashed="$(docker run --rm "$CADDY_IMAGE" caddy hash-password --plaintext "$plain" | tr -d '\r\n')"
  if [[ ! "$hashed" =~ ^\$2[aby]\$[0-9]{2}\$ ]]; then
    die "Caddy 密码哈希生成异常，请检查镜像 ${CADDY_IMAGE}。"
  fi
  printf '%s' "$hashed"
}

prepare_dirs() {
  mkdir -p "$SCRIPT_DIR/data/downloads" "$SCRIPT_DIR/secrets"
  chmod 700 "$SCRIPT_DIR/secrets"
  if [[ -f "$SCRIPT_DIR/secrets/cookies.txt" ]]; then
    chmod 600 "$SCRIPT_DIR/secrets/cookies.txt"
  fi
  if [[ "$(id -u)" -eq 0 ]]; then
    chown -R 1000:1000 "$SCRIPT_DIR/data" "$SCRIPT_DIR/secrets"
  else
    local cur_uid
    cur_uid="$(id -u)"
    if [[ "$cur_uid" != "1000" ]]; then
      warn "当前用户 UID=${cur_uid}（非 root 且非 1000），若容器写入 ./data 或 ./secrets 报权限错误，请执行: sudo chown -R 1000:1000 ./data ./secrets"
    fi
  fi
}

wait_backend_healthy() {
  local timeout_sec=60
  local elapsed=0
  local cid status
  cid="$(docker compose ps -q backend 2>/dev/null || true)"
  [[ -n "$cid" ]] || die "未找到 backend 容器实例。"
  log "等待 backend 健康检查通过（最长 ${timeout_sec}s）..."
  while [[ $elapsed -lt $timeout_sec ]]; do
    status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || echo "unknown")"
    if [[ "$status" == "healthy" ]]; then
      log "backend 健康检查通过 (healthy)。"
      return 0
    fi
    if [[ "$status" == "exited" || "$status" == "dead" ]]; then
      warn "backend 异常退出，最近日志："
      docker compose logs --tail=25 backend >&2 || true
      return 1
    fi
    sleep 2
    elapsed=$((elapsed + 2))
  done
  warn "backend 等待超时（当前状态: ${status:-unknown}），最近日志："
  docker compose logs --tail=25 backend >&2 || true
  return 1
}

check_bilibili_reachability() {
  local code=""
  if command -v curl >/dev/null 2>&1; then
    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 6 \
      -A 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36' \
      'https://api.bilibili.com/x/web-interface/nav' 2>/dev/null || echo "000")"
  else
    code="$(docker compose exec -T backend python3 -c "
import urllib.request, urllib.error
req = urllib.request.Request('https://api.bilibili.com/x/web-interface/nav', headers={'User-Agent': 'Mozilla/5.0'})
try:
    print(urllib.request.urlopen(req, timeout=6).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print('000')
" 2>/dev/null | tr -d '\r\n' || echo "000")"
  fi
  if [[ "$code" == "200" ]]; then
    log "B 站 API 连通性正常 (HTTP 200)。"
  elif [[ "$code" == "412" ]]; then
    warn "B 站 API 返回 HTTP 412（当前 VPS IP 可能受风控）。建议在 WebUI 配置本地 Cookie 或更换网络节点。"
  else
    warn "B 站 API 探测返回 HTTP ${code:-000}（可能超时或受网络策略限制，不影响本地服务启动）。"
  fi
}

check_healthz_inside() {
  if docker compose exec -T backend python3 -c "
import sys, urllib.request
try:
    r = urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)
    if 200 <= r.status < 300:
        print('/healthz', r.status)
        sys.exit(0)
except Exception:
    pass
sys.exit(1)
" 2>/dev/null; then
    log "内部 healthz 检查通过。"
  else
    warn "内部 healthz 检查未通过。"
    return 1
  fi
}

run_check_only() {
  check_docker
  log "Docker 与 Docker Compose 版本正常。"
  local env_hash_ok=1
  if [[ -f "$ENV_FILE" ]]; then
    local perm dom_val user_val
    perm="$(stat -c '%a' "$ENV_FILE" 2>/dev/null || stat -f '%Lp' "$ENV_FILE" 2>/dev/null || echo '?')"
    dom_val="$(read_env_value DOMAIN)"
    user_val="$(read_env_value ACCESS_USER)"
    log ".env 存在（权限: ${perm}，DOMAIN=${dom_val:-:80}，ACCESS_USER=${user_val:-admin}）"
    if grep -qE "^ACCESS_PASS_HASH='\\\$2[aby]\\\$[0-9]{2}\\\$[^']+'$" "$ENV_FILE"; then
      log "ACCESS_PASS_HASH 单引号 bcrypt 格式有效（已脱敏，不输出原文）。"
    elif grep -qE '^ACCESS_PASS_HASH=' "$ENV_FILE"; then
      printf "[error] ACCESS_PASS_HASH 未使用单引号包裹或非有效 bcrypt 哈希（Docker Compose 可能展开 \$ 导致 HTTP 401）。请运行: ACCESS_PASS='...' bash deploy.sh --yes 重生成。\n" >&2
      env_hash_ok=0
    else
      printf "[error] .env 缺少 ACCESS_PASS_HASH。请运行: ACCESS_PASS='...' bash deploy.sh --yes 重生成。\n" >&2
      env_hash_ok=0
    fi
  else
    warn "未找到 .env，请先运行 bash deploy.sh 完成初始化。"
  fi
  docker compose ps || true
  if [[ -n "$(docker compose ps -q backend 2>/dev/null || true)" ]]; then
    check_healthz_inside || true
  fi
  check_bilibili_reachability
  [[ "$env_hash_ok" -eq 1 ]]
}

run_update_ytdlp() {
  check_docker
  [[ -f "$ENV_FILE" ]] || die "未找到 .env，请先运行 bash deploy.sh 完成首次部署。"
  log "正在无缓存重建 backend 镜像以升级 yt-dlp..."
  docker compose build --no-cache --pull backend
  docker compose up -d backend
  wait_backend_healthy
  local ver
  ver="$(docker compose exec -T backend yt-dlp --version 2>/dev/null | tr -d '\r\n' || echo "unknown")"
  log "yt-dlp 当前版本: ${ver}"
}

run_logs() {
  check_docker
  local n="${LOGS_TAIL:-60}"
  docker compose logs --tail="$n" | grep -Ev 'SESSDATA|Cookie:|Authorization:|ACCESS_PASS' || true
}

run_deploy() {
  check_docker

  local old_domain old_http old_https old_user old_hash old_ttl old_free old_max old_cool old_tz
  old_domain="$(read_env_value DOMAIN)"
  old_http="$(read_env_value HTTP_PORT)"
  old_https="$(read_env_value HTTPS_PORT)"
  old_user="$(read_env_value ACCESS_USER)"
  old_hash="$(read_env_value ACCESS_PASS_HASH)"
  old_ttl="$(read_env_value FILE_TTL_MINUTES)"
  old_free="$(read_env_value MIN_FREE_MB)"
  old_max="$(read_env_value MAX_FILESIZE_MB)"
  old_cool="$(read_env_value COOLDOWN_412_SECONDS)"
  old_tz="$(read_env_value TZ)"

  local domain="${DOMAIN:-${old_domain:-:80}}"
  local http_port="${HTTP_PORT:-${old_http:-80}}"
  local https_port="${HTTPS_PORT:-${old_https:-443}}"
  local access_user="${ACCESS_USER:-${old_user:-admin}}"
  local file_ttl="${FILE_TTL_MINUTES:-${old_ttl:-120}}"
  local min_free="${MIN_FREE_MB:-${old_free:-2048}}"
  local max_size="${MAX_FILESIZE_MB:-${old_max:-2048}}"
  local cooldown="${COOLDOWN_412_SECONDS:-${old_cool:-300}}"
  local tz="${TZ:-${old_tz:-Asia/Shanghai}}"
  local plain_pass="${ACCESS_PASS:-}"
  local pass_hash=""
  local generated_pass=""

  if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    local input
    read -r -p "访问域名（如 bili.example.com，纯 IP 填 :80）[当前: ${domain}]: " input
    [[ -n "$input" ]] && domain="$input"

    if [[ "$domain" == ":80" ]]; then
      read -r -p "宿主机 HTTP 端口（默认 80，纯 IP 单端口可填 8080）[当前: ${http_port}]: " input
      [[ -n "$input" ]] && http_port="$input"
    fi

    read -r -p "登录用户名 [当前: ${access_user}]: " input
    [[ -n "$input" ]] && access_user="$input"

    if [[ -z "$plain_pass" ]]; then
      if [[ -n "$old_hash" ]]; then
        read -r -s -p "登录密码（直接回车保留现有密码）: " plain_pass
        echo
      else
        read -r -s -p "登录密码（直接回车自动生成强随机密码）: " plain_pass
        echo
      fi
    fi
  fi

  if [[ -n "$plain_pass" ]]; then
    log "正在通过 Caddy 生成 bcrypt 密码哈希..."
    pass_hash="$(hash_password "$plain_pass")"
  elif [[ -n "$old_hash" ]]; then
    log "未传入新密码，保留现有 .env 中的 ACCESS_PASS_HASH（幂等重部署）。"
    pass_hash="$old_hash"
  else
    generated_pass="$(generate_password)"
    log "首次部署未指定密码，已自动生成强随机密码并计算 bcrypt 哈希..."
    pass_hash="$(hash_password "$generated_pass")"
  fi

  validate_simple_value DOMAIN "$domain"
  validate_simple_value HTTP_PORT "$http_port"
  validate_simple_value HTTPS_PORT "$https_port"
  validate_simple_value ACCESS_USER "$access_user"
  validate_simple_value FILE_TTL_MINUTES "$file_ttl"
  validate_simple_value MIN_FREE_MB "$min_free"
  validate_simple_value MAX_FILESIZE_MB "$max_size"
  validate_simple_value COOLDOWN_412_SECONDS "$cooldown"
  validate_simple_value TZ "$tz"
  validate_simple_value ACCESS_PASS_HASH "$pass_hash"

  # 使用单引号包裹 ACCESS_PASS_HASH，避免 Docker Compose v2 对 bcrypt 中的 $ 进行变量展开
  local tmp_env
  tmp_env="$(umask 077 && mktemp "${SCRIPT_DIR}/.env.tmp.XXXXXX")"
  {
    printf '# 由 deploy.sh 自动生成，请勿提交到 Git\n'
    printf "DOMAIN='%s'\n" "$domain"
    printf "HTTP_PORT='%s'\n" "$http_port"
    printf "HTTPS_PORT='%s'\n" "$https_port"
    printf "ACCESS_USER='%s'\n" "$access_user"
    printf "ACCESS_PASS_HASH='%s'\n" "$pass_hash"
    printf "FILE_TTL_MINUTES='%s'\n" "$file_ttl"
    printf "MIN_FREE_MB='%s'\n" "$min_free"
    printf "MAX_FILESIZE_MB='%s'\n" "$max_size"
    printf "COOLDOWN_412_SECONDS='%s'\n" "$cooldown"
    printf "TZ='%s'\n" "$tz"
  } >"$tmp_env"
  chmod 600 "$tmp_env"
  mv -f "$tmp_env" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  log "已写入 .env（chmod 600）。"

  prepare_dirs

  log "启动服务: docker compose up -d --build"
  docker compose up -d --build
  wait_backend_healthy
  check_healthz_inside || true
  check_bilibili_reachability

  echo
  log "部署完成！"
  if [[ "$domain" == ":80" || "$domain" == http://* ]]; then
    if [[ "$http_port" == "80" ]]; then
      log "访问地址: http://<你的VPS公网IP>/"
    else
      log "访问地址: http://<你的VPS公网IP>:${http_port}/"
    fi
    warn "纯 IP 模式为明文 HTTP，建议绑定域名启用 Caddy 自动 HTTPS，以保护密码与 Cookie 传输安全。"
  else
    log "访问地址: https://${domain}/"
    log "请确保域名 A/AAAA 记录已指向本机且防火墙已放行 ${http_port}/tcp 与 ${https_port}/tcp。"
  fi
  log "登录用户名: ${access_user}"
  if [[ -n "$generated_pass" ]]; then
    printf '\n[IMPORTANT] 自动生成的初始密码（仅显示这一次，请立即保存）: %s\n\n' "$generated_pass"
  fi
}

case "$MODE" in
  deploy) run_deploy ;;
  check)  run_check_only ;;
  update) run_update_ytdlp ;;
  logs)   run_logs ;;
esac
