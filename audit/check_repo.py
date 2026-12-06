#!/usr/bin/env python3
"""Zero-dependency static hygiene, contract, and security audit script for Bili Lite."""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MAX_INDEX_BYTES = 25600
MAX_AGENTS_BYTES = 256
MAX_README_BYTES = 512

ENV_DEFAULT_KEYS = (
    "DATA_DIR",
    "COOKIE_FILE",
    "FILE_TTL_MINUTES",
    "MIN_FREE_MB",
    "MAX_FILESIZE_MB",
    "COOLDOWN_412_SECONDS",
)
USER_ENV_DEFAULT_KEYS = (
    "FILE_TTL_MINUTES",
    "MIN_FREE_MB",
    "MAX_FILESIZE_MB",
    "COOLDOWN_412_SECONDS",
)

SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    "node_modules",
}

TEXT_EXTS = {
    ".py",
    ".html",
    ".htm",
    ".css",
    ".js",
    ".yml",
    ".yaml",
    ".sh",
    ".md",
    ".txt",
    ".json",
    ".toml",
    ".example",
    ".gitignore",
}

TEXT_NAMES = {"Caddyfile", "Dockerfile", "LICENSE", ".gitignore", ".env.example"}

FORBIDDEN_FILE_PATTERNS = (
    re.compile(r"(^|/)\.env$"),
    re.compile(r"(^|/)\.env\.(?!example$)[^/]+$"),
    re.compile(r"(^|/)secrets/cookies\.txt$"),
    re.compile(r"(^|/)android(/|$)", re.I),
    re.compile(r"(^|/)android-apk\.yml$", re.I),
    re.compile(r"\.(jks|keystore|p12|pem|key|apk|aab|jar)$", re.I),
)

# Real SESSDATA token (12+ token chars), ignoring obvious doc placeholders.
SESSDATA_SECRET_RE = re.compile(
    r"SESSDATA\s*=\s*['\"]?(?!\.\.\.|<|your|example|placeholder|xxx|change|dummy|test)[A-Za-z0-9%_*.,\-]{12,}",
    re.I,
)

# Hardcoded plaintext passwords in code/config (excluding templates/placeholders).
HARDCODED_PASS_RE = re.compile(
    r"(?:ACCESS_PASS|PASSWORD)\s*[:=]\s*['\"](?!\s*['\"]|<|your|example|placeholder|xxx|change|请替换|\$|\{)[^'\"]{6,}['\"]",
    re.I,
)

# Real bcrypt hash leaked into tracked repository files.
BCRYPT_LEAK_RE = re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")

# Remote silent install pipes in executable scripts / CI workflows.
REMOTE_PIPE_INSTALL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|\n;]*\|\s*(?:(?:sudo|env)\s+)*(?:/\S*/)?(?:ba|da|a|z|k)?sh\b",
    re.I,
)

# Dead / renamed environment variables (case-sensitive exact word boundaries).
DEAD_ENV_VAR_RE = re.compile(
    r"\b(DOWNLOAD_DIR|COOLDOWN_SECONDS|MAX_CONCURRENT_DOWNLOADS)\b"
)

# Stale Android wrapper references in docs, scripts, and CI workflows.
STALE_WRAPPER_PATTERNS = (
    (re.compile(r"android-apk\.yml", re.I), "android-apk.yml"),
    (re.compile(r"(?<![A-Za-z0-9_-])android/", re.I), "android/"),
    (re.compile(r"\bBiliLite\b"), "BiliLite"),
    (re.compile(r"\bACTION_SEND\b"), "ACTION_SEND"),
    (re.compile(r"\bgradle\b", re.I), "gradle"),
)

# Compliance redline keywords (constructed to avoid self-matching).
FORBIDDEN_TERMS_RE = re.compile(
    r"(?:"
    + "|".join(
        [
            r"drm[\s_-]*(?:bypass|crack|decrypt|strip)",
            r"widevine[\s_-]*(?:l1|l3|key|cdm|crack)",
            r"(?:watermark|logo)[\s_-]*(?:remov(?:e|al)|eras(?:e|er)|inpaint)",
            r"(?:vip|paywall)[\s_-]*(?:bypass|crack|unlock)",
            r"(?:geo|region)[\s_-]*(?:bypass|unblock|spoof)",
        ]
    )
    + r")",
    re.I,
)

NEGATION_HINT_RE = re.compile(
    r"(?:绝不包含|不包含|不含|禁止|严禁|无任何|\bno\b|\bnot\b|\bnever\b|\bwithout\b)",
    re.I,
)

EXTERNAL_CDN_PATTERNS = (
    re.compile(r"<script\b[^>]*\bsrc\s*=\s*['\"]https?://", re.I),
    re.compile(r"<link\b[^>]*\bhref\s*=\s*['\"]https?://", re.I),
    re.compile(r"@import\s+(?:url\(\s*)?['\"]?https?://", re.I),
    re.compile(r"url\(\s*['\"]?https?://", re.I),
)

DANGEROUS_DOM_PATTERNS = (
    (re.compile(r"\.inner" + r"HTML\s*="), "forbidden .innerHTML assignment"),
    (re.compile(r"\.outer" + r"HTML\s*="), "forbidden .outerHTML assignment"),
    (re.compile(r"insertAdjacent" + r"HTML\s*\("), "forbidden insertAdjacentHTML call"),
    (re.compile(r"document\." + r"write\s*\("), "forbidden document.write call"),
)

SHELL_TRUE_ATTR_NAMES = {"run", "Popen", "call", "check_call", "check_output"}


def rel(path: Path, root: Path = ROOT) -> str:
    return path.relative_to(root).as_posix()


def is_text_file(path: Path) -> bool:
    if path.name in TEXT_NAMES:
        return True
    return path.suffix.lower() in TEXT_EXTS


def git_tracked_files(root: Path = ROOT) -> list[Path] | None:
    if not (root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=root,
            capture_output=True,
            check=True,
            timeout=10,
        )
    except Exception:
        return None
    items: list[Path] = []
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        p = root / raw.decode("utf-8", errors="surrogateescape")
        if p.is_file():
            items.append(p)
    return items


def walk_repo_files(root: Path = ROOT) -> list[Path]:
    found: list[Path] = []
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file():
            found.append(p)
    return sorted(found)


def check_forbidden_files(
    files: list[Path],
    in_git: bool,
    errors: list[str],
    root: Path = ROOT,
) -> None:
    if (root / "android").exists():
        errors.append("android/:1: [FORBIDDEN-DIR] android/ directory must not exist")
    for p in files:
        rp = rel(p, root)
        for pat in FORBIDDEN_FILE_PATTERNS:
            if pat.search(rp):
                scope = "tracked in git" if in_git else "present in repo tree"
                errors.append(f"{rp}:1: [SECRET-FILE] forbidden file {scope}")
                break


def is_hardcoded_password(line: str) -> bool:
    return bool(HARDCODED_PASS_RE.search(line))


def check_remote_pipe_in_text(text: str, rp: str, errors: list[str]) -> None:
    logical_lines: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = lineno
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
        else:
            buf += raw
            logical_lines.append((start_line, buf))
            buf = ""
    if buf:
        logical_lines.append((start_line, buf))

    for lineno, line in logical_lines:
        if REMOTE_PIPE_INSTALL_RE.search(line):
            errors.append(
                f"{rp}:{lineno}: [SEC-PIPE] remote pipe-to-shell install (curl/wget | sh) is forbidden"
            )


def check_remote_pipe_install(
    files: list[Path],
    errors: list[str],
    root: Path = ROOT,
) -> None:
    for p in files:
        rp = rel(p, root)
        is_workflow = rp.startswith(".github/workflows/") and p.suffix.lower() in {".yml", ".yaml"}
        is_script = rp == "deploy.sh" or p.suffix.lower() == ".sh"
        if not (is_workflow or is_script):
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        check_remote_pipe_in_text(text, rp, errors)


def check_dead_env_vars_in_text(text: str, rp: str, errors: list[str]) -> None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = DEAD_ENV_VAR_RE.search(line)
        if m:
            errors.append(f"{rp}:{lineno}: [DEAD-ENV] deprecated env var '{m.group(1)}' is forbidden")


def check_text_secrets_and_terms(
    files: list[Path],
    errors: list[str],
    root: Path = ROOT,
) -> None:
    self_rel = "audit/check_repo.py"
    for p in files:
        if not is_text_file(p):
            continue
        rp = rel(p, root)
        try:
            content = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(content.splitlines(), start=1):
            if SESSDATA_SECRET_RE.search(line):
                errors.append(f"{rp}:{lineno}: [SECRET] possible plaintext SESSDATA token")
            if BCRYPT_LEAK_RE.search(line):
                errors.append(f"{rp}:{lineno}: [SECRET] possible leaked bcrypt hash")
            if rp not in {self_rel, "README.md", "AGENTS.md", ".env.example"}:
                if is_hardcoded_password(line):
                    errors.append(f"{rp}:{lineno}: [SECRET] possible hardcoded password")
            if rp != self_rel and FORBIDDEN_TERMS_RE.search(line) and not NEGATION_HINT_RE.search(line):
                errors.append(f"{rp}:{lineno}: [COMPLIANCE] forbidden capability phrase")
        if rp != self_rel and not rp.startswith("tests/"):
            check_dead_env_vars_in_text(content, rp, errors)


def check_stale_wrapper_refs_in_text(text: str, rp: str, errors: list[str]) -> None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pat, label in STALE_WRAPPER_PATTERNS:
            if pat.search(line):
                errors.append(f"{rp}:{lineno}: [STALE-WRAPPER] obsolete Android reference '{label}'")


def check_stale_wrapper_refs(
    files: list[Path],
    errors: list[str],
    root: Path = ROOT,
) -> None:
    target_names = {"README.md", "AGENTS.md", "deploy.sh"}
    for p in files:
        rp = rel(p, root)
        is_workflow = rp.startswith(".github/workflows/") and p.suffix.lower() in {".yml", ".yaml"}
        if rp not in target_names and not is_workflow:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        check_stale_wrapper_refs_in_text(text, rp, errors)


def _eval_static_literal(node: ast.AST) -> tuple[bool, Any]:
    try:
        return True, ast.literal_eval(node)
    except (ValueError, SyntaxError):
        pass
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"frozenset", "set", "tuple", "list"}
        and len(node.args) == 1
        and not node.keywords
    ):
        try:
            inner = ast.literal_eval(node.args[0])
        except (ValueError, SyntaxError):
            return False, None
        ctor = {"frozenset": frozenset, "set": set, "tuple": tuple, "list": list}[node.func.id]
        try:
            return True, ctor(inner)
        except TypeError:
            return False, None
    return False, None


def extract_top_level_literal(tree: ast.Module, name: str) -> tuple[bool, Any, str | None]:
    for stmt in tree.body:
        value_node: ast.AST | None = None
        if isinstance(stmt, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == name for t in stmt.targets):
                value_node = stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == name and stmt.value is not None:
                value_node = stmt.value
        if value_node is not None:
            ok, val = _eval_static_literal(value_node)
            if not ok:
                return True, None, f"top-level '{name}' is not a static literal"
            return True, val, None
    return False, None, None


def check_python_files(
    files: list[Path],
    errors: list[str],
    root: Path = ROOT,
) -> dict[str, ast.Module]:
    trees: dict[str, ast.Module] = {}
    for p in files:
        if p.suffix != ".py":
            continue
        rp = rel(p, root)
        try:
            src = p.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rp)
        except SyntaxError as exc:
            line = exc.lineno or 1
            errors.append(f"{rp}:{line}: [PY-SYNTAX] {exc.msg}")
            continue
        except UnicodeDecodeError as exc:
            errors.append(f"{rp}:1: [PY-ENCODING] {exc}")
            continue

        trees[rp] = tree
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    func_name = ""
                    if isinstance(node.func, ast.Attribute):
                        func_name = node.func.attr
                    elif isinstance(node.func, ast.Name):
                        func_name = node.func.id
                    if func_name in SHELL_TRUE_ATTR_NAMES or not func_name:
                        errors.append(f"{rp}:{node.lineno}: [PY-SEC] subprocess shell=True is forbidden")
                    else:
                        errors.append(f"{rp}:{node.lineno}: [PY-SEC] shell=True call is forbidden")
    return trees


def check_backend_app_ast(
    tree: ast.Module | None,
    errors: list[str],
    rp: str = "backend/app.py",
) -> None:
    if tree is None:
        errors.append(f"{rp}:1: [PY-AST] missing or unparseable {rp}")
        return

    funcs: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.setdefault(node.name, []).append(node)

    for fn_name in ("build_probe_command", "build_download_command"):
        matches = funcs.get(fn_name, [])
        if not matches:
            errors.append(f"{rp}:1: [PY-AST] missing function '{fn_name}'")
            continue
        has_cache_dir = any(
            isinstance(sub, ast.Constant) and sub.value == "--cache-dir"
            for fn in matches
            for sub in ast.walk(fn)
        )
        if not has_cache_dir:
            errors.append(
                f"{rp}:{matches[0].lineno}: [PY-AST] '{fn_name}' must pass '--cache-dir'"
            )

    probe_fns = funcs.get("probe", [])
    if not probe_fns:
        errors.append(f"{rp}:1: [PY-AST] missing function/method 'probe'")
    else:
        run_calls: list[ast.Call] = []
        for fn in probe_fns:
            for sub in ast.walk(fn):
                if not isinstance(sub, ast.Call):
                    continue
                is_subproc_run = (
                    isinstance(sub.func, ast.Attribute)
                    and sub.func.attr == "run"
                    and isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id == "subprocess"
                )
                if is_subproc_run:
                    run_calls.append(sub)
        if not run_calls:
            errors.append(
                f"{rp}:{probe_fns[0].lineno}: [PY-AST] 'probe()' missing subprocess.run call"
            )
        for call in run_calls:
            if not any(kw.arg == "cwd" for kw in call.keywords):
                errors.append(
                    f"{rp}:{call.lineno}: [PY-AST] 'probe()' subprocess.run must include cwd= keyword argument"
                )

    public_cfg_cls: ast.ClassDef | None = None
    backend_service_cls: ast.ClassDef | None = None
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef):
            if stmt.name == "PublicConfigResponse":
                public_cfg_cls = stmt
            elif stmt.name == "BackendService":
                backend_service_cls = stmt

    if backend_service_cls is not None:
        get_pub_fn = next(
            (
                item
                for item in backend_service_cls.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.name == "get_public_config"
            ),
            None,
        )
        if get_pub_fn is not None:
            ret = get_pub_fn.returns
            is_pub_ret = (
                (isinstance(ret, ast.Name) and ret.id == "PublicConfigResponse")
                or (isinstance(ret, ast.Constant) and ret.value == "PublicConfigResponse")
                or (isinstance(ret, ast.Attribute) and ret.attr == "PublicConfigResponse")
            )
            if not is_pub_ret:
                errors.append(
                    f"{rp}:{get_pub_fn.lineno}: [PY-AST] 'BackendService.get_public_config' must declare return type 'PublicConfigResponse'"
                )
            if public_cfg_cls is None:
                errors.append(
                    f"{rp}:{get_pub_fn.lineno}: [PY-AST] missing 'PublicConfigResponse' TypedDict class definition"
                )
            else:
                is_typed_dict = any(
                    (isinstance(b, ast.Name) and b.id == "TypedDict")
                    or (isinstance(b, ast.Attribute) and b.attr == "TypedDict")
                    for b in public_cfg_cls.bases
                )
                if not is_typed_dict:
                    errors.append(
                        f"{rp}:{public_cfg_cls.lineno}: [PY-AST] 'PublicConfigResponse' must inherit from TypedDict"
                    )


def check_caddyfile(errors: list[str], path: Path | None = None) -> None:
    cf = path or (ROOT / "Caddyfile")
    if not cf.is_file():
        errors.append("Caddyfile:1: [CADDY] missing Caddyfile")
        return
    lines = cf.read_text(encoding="utf-8").splitlines()
    has_basic_auth = False
    has_flush = False
    has_backend_ip = False
    not_sse_matchers: set[str] = set()
    encode_directives: list[tuple[int, str | None]] = []

    active_matcher: str | None = None
    for lineno, line in enumerate(lines, start=1):
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if active_matcher is not None:
            if re.search(r"^not\s+path\b.*(?:\s|^)/api/events(?:\s|$|\*)", stripped):
                not_sse_matchers.add(active_matcher)
            if "}" in stripped:
                active_matcher = None
        else:
            m_single = re.match(r"^(@[A-Za-z0-9_]+)\s+not\s+path\b(.*)$", stripped)
            if m_single and re.search(r"(?:\s|^)/api/events(?:\s|$|\*)", m_single.group(2)):
                not_sse_matchers.add(m_single.group(1))
            m_block = re.match(r"^(@[A-Za-z0-9_]+)\s*\{$", stripped)
            if m_block:
                active_matcher = m_block.group(1)

        if re.match(r"^basicauth\b", stripped):
            errors.append(f"Caddyfile:{lineno}: [CADDY] deprecated 'basicauth' directive; use 'basic_auth'")
        if re.match(r"^basic_auth\b", stripped):
            has_basic_auth = True
        if re.search(r"\bflush_interval\s+-1\b", stripped):
            has_flush = True
        if "172.29.0.20:8080" in stripped:
            has_backend_ip = True
        if re.match(r"^encode\b", stripped):
            m_enc = re.match(r"^encode\s+(@[A-Za-z0-9_]+)\b", stripped)
            encode_directives.append((lineno, m_enc.group(1) if m_enc else None))

    if not has_basic_auth:
        errors.append("Caddyfile:1: [CADDY] missing 'basic_auth' directive")
    if not has_flush:
        errors.append("Caddyfile:1: [CADDY] missing 'flush_interval -1' for SSE streaming")
    if not has_backend_ip:
        errors.append("Caddyfile:1: [CADDY] missing reverse_proxy target 172.29.0.20:8080")

    has_safe_encode = False
    for lineno, matcher in encode_directives:
        if matcher is None:
            errors.append(
                f"Caddyfile:{lineno}: [CADDY] 'encode' must exclude /api/events via matcher (e.g. @not_sse)"
            )
        elif matcher not in not_sse_matchers:
            errors.append(
                f"Caddyfile:{lineno}: [CADDY] 'encode {matcher}' does not exclude /api/events"
            )
        else:
            has_safe_encode = True
    if not encode_directives:
        errors.append(
            "Caddyfile:1: [CADDY] missing 'encode' directive excluding /api/events (e.g. @not_sse + encode @not_sse)"
        )
    elif not has_safe_encode and not_sse_matchers:
        errors.append(
            "Caddyfile:1: [CADDY] no 'encode' directive references a matcher excluding /api/events"
        )


def extract_compose_service_entries(
    lines: list[str], service_name: str
) -> list[tuple[int, int, str]]:
    in_services = False
    in_target = False
    service_indent: int | None = None
    result: list[tuple[int, int, str]] = []
    for lineno, line in enumerate(lines, start=1):
        raw = line.rstrip("\r\n")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            in_services = stripped == "services:"
            in_target = False
            service_indent = None
            continue
        if not in_services:
            continue
        if service_indent is None and stripped.endswith(":"):
            service_indent = indent
        if indent == service_indent and stripped.endswith(":"):
            in_target = stripped[:-1].strip() == service_name
            continue
        if in_target:
            result.append((lineno, indent, stripped))
    return result


def extract_compose_service_lines(lines: list[str], service_name: str) -> list[tuple[int, str]]:
    return [(ln, st) for ln, _ind, st in extract_compose_service_entries(lines, service_name)]


def check_docker_compose(errors: list[str], path: Path | None = None) -> None:
    dc = path or (ROOT / "docker-compose.yml")
    if not dc.is_file():
        errors.append("docker-compose.yml:1: [COMPOSE] missing docker-compose.yml")
        return
    lines = dc.read_text(encoding="utf-8").splitlines()
    backend_entries = extract_compose_service_entries(lines, "backend")
    caddy_entries = extract_compose_service_entries(lines, "caddy")
    if not backend_entries:
        errors.append("docker-compose.yml:1: [COMPOSE] missing 'backend' service block")
        return

    has_user = False
    has_no_new_priv = False
    has_read_only = False
    has_cap_drop_all = False
    has_tmpfs_tmp = False
    has_home_tmp = False
    has_xdg_cache = False
    has_static_ip = False

    active_list_key: str | None = None
    active_list_indent = -1

    for lineno, indent, stripped in backend_entries:
        if active_list_key is not None and indent <= active_list_indent and not stripped.startswith("-"):
            active_list_key = None
            active_list_indent = -1

        if re.match(r"^ports\s*:", stripped):
            errors.append(f"docker-compose.yml:{lineno}: [COMPOSE] backend must not expose host ports")
        if re.match(r'^user\s*:\s*["\']?1000:1000["\']?\s*$', stripped):
            has_user = True
        if "no-new-privileges:true" in stripped:
            has_no_new_priv = True
        if re.match(r"^read_only\s*:\s*true\b", stripped):
            has_read_only = True
        if re.match(r"^cap_drop\s*:", stripped):
            if re.search(r"\[.*['\"]?ALL['\"]?.*\]", stripped):
                has_cap_drop_all = True
            else:
                active_list_key = "cap_drop"
                active_list_indent = indent
        elif active_list_key == "cap_drop" and re.match(r'^-\s*["\']?ALL["\']?\s*$', stripped):
            has_cap_drop_all = True

        if re.match(r"^tmpfs\s*:", stripped):
            if re.search(r"\[.*['\"]?/tmp(?::|['\"\s,\]])", stripped):
                has_tmpfs_tmp = True
            else:
                active_list_key = "tmpfs"
                active_list_indent = indent
        elif active_list_key == "tmpfs" and re.match(r'^-\s*["\']?/tmp(?::|["\'\s]|$)', stripped):
            has_tmpfs_tmp = True

        if re.match(r'^-\s*["\']?HOME=/tmp["\']?\s*$', stripped) or re.match(
            r'^HOME\s*:\s*["\']?/tmp["\']?\s*$', stripped
        ):
            has_home_tmp = True
        if re.match(r'^-\s*["\']?XDG_CACHE_HOME=/tmp/\.cache["\']?\s*$', stripped) or re.match(
            r'^XDG_CACHE_HOME\s*:\s*["\']?/tmp/\.cache["\']?\s*$', stripped
        ):
            has_xdg_cache = True
        if "172.29.0.20" in stripped:
            has_static_ip = True

    checks = (
        (has_user, 'backend missing user: "1000:1000"'),
        (has_read_only, "backend missing read_only: true"),
        (has_cap_drop_all, "backend missing cap_drop: [ALL]"),
        (has_no_new_priv, "backend missing no-new-privileges:true"),
        (has_tmpfs_tmp, "backend missing tmpfs /tmp mount"),
        (has_home_tmp, "backend missing HOME=/tmp"),
        (has_xdg_cache, "backend missing XDG_CACHE_HOME=/tmp/.cache"),
        (has_static_ip, "backend missing static IP 172.29.0.20"),
    )
    for ok, msg in checks:
        if not ok:
            errors.append(f"docker-compose.yml:1: [COMPOSE] {msg}")

    if not caddy_entries:
        errors.append("docker-compose.yml:1: [COMPOSE] missing 'caddy' service block")
    elif not any("172.29.0.10" in st for _ln, _ind, st in caddy_entries):
        errors.append("docker-compose.yml:1: [COMPOSE] caddy missing static IP 172.29.0.10")


def _extract_compose_env_default(backend_text: str, key: str) -> str | None:
    ek = re.escape(key)
    for raw in backend_text.splitlines():
        line = raw.strip()
        m = re.match(rf'^-\s*["\']?{ek}=\$\{{{ek}:-([^}}\r\n]+)\}}["\']?$', line)
        if m:
            return m.group(1).strip()
        m = re.match(rf'^-\s*["\']?{ek}=([^"\'\s$\r\n][^"\'\r\n]*)["\']?$', line)
        if m:
            return m.group(1).strip()
        m = re.match(rf'^{ek}\s*:\s*["\']?\$\{{{ek}:-([^}}\r\n]+)\}}["\']?$', line)
        if m:
            return m.group(1).strip()
        m = re.match(rf'^{ek}\s*:\s*["\']?([^"\'\s$\r\n][^"\'\r\n]*)["\']?$', line)
        if m:
            return m.group(1).strip()
    return None


def _extract_dotenv_value(text: str, key: str) -> str | None:
    m = re.search(rf"(?m)^{re.escape(key)}=(.*)$", text)
    if not m:
        return None
    raw = m.group(1).strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"'}:
        return raw[1:-1]
    return raw


def _extract_deploy_sh_default(text: str, key: str) -> str | None:
    m = re.search(
        rf"\$\{{{re.escape(key)}:-\$\{{[A-Za-z0-9_]+:-([^}}]+)\}}\}}",
        text,
    )
    if m:
        return m.group(1)
    m = re.search(rf"\$\{{{re.escape(key)}:-([^}}$]+)\}}", text)
    if m:
        return m.group(1)
    return None


def check_env_example(errors: list[str], path: Path | None = None) -> None:
    ef = path or (ROOT / ".env.example")
    if not ef.is_file():
        errors.append(".env.example:1: [ENV] missing .env.example")
        return
    found = False
    for lineno, raw in enumerate(ef.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("ACCESS_PASS_HASH="):
            found = True
            if stripped != "ACCESS_PASS_HASH=''":
                errors.append(
                    f".env.example:{lineno}: [ENV] ACCESS_PASS_HASH must be single-quoted empty string (ACCESS_PASS_HASH='') to prevent Docker Compose '$' expansion"
                )
    if not found:
        errors.append(".env.example:1: [ENV] missing ACCESS_PASS_HASH='' entry")


def check_env_consistency(
    app_tree: ast.Module | None,
    errors: list[str],
    *,
    compose_path: Path | None = None,
    env_example_path: Path | None = None,
    deploy_path: Path | None = None,
) -> None:
    if app_tree is None:
        return
    found, defaults, err = extract_top_level_literal(app_tree, "ENV_DEFAULTS")
    if not found:
        errors.append(
            "backend/app.py:1: [CONTRACT] missing top-level literal ENV_DEFAULTS "
            f"(expected keys: {', '.join(ENV_DEFAULT_KEYS)})"
        )
        return
    if err or not isinstance(defaults, dict):
        errors.append(f"backend/app.py:1: [CONTRACT] {err or 'ENV_DEFAULTS must be a dict literal'}")
        return

    missing_keys = [k for k in ENV_DEFAULT_KEYS if k not in defaults]
    if missing_keys:
        errors.append(
            f"backend/app.py:1: [CONTRACT] ENV_DEFAULTS missing keys: {', '.join(missing_keys)}"
        )
        return

    dc = compose_path or (ROOT / "docker-compose.yml")
    ef = env_example_path or (ROOT / ".env.example")
    ds = deploy_path or (ROOT / "deploy.sh")

    if dc.is_file():
        backend_text = "\n".join(
            st for _ln, st in extract_compose_service_lines(dc.read_text(encoding="utf-8").splitlines(), "backend")
        )
        for key in ENV_DEFAULT_KEYS:
            expected = str(defaults[key])
            actual = _extract_compose_env_default(backend_text, key)
            if actual != expected:
                errors.append(
                    f"docker-compose.yml:1: [ENV-SYNC] {key} default mismatch (compose={actual!r}, app.py={expected!r})"
                )

    if ef.is_file():
        env_text = ef.read_text(encoding="utf-8")
        for key in ENV_DEFAULT_KEYS:
            expected = str(defaults[key])
            actual = _extract_dotenv_value(env_text, key)
            if key in USER_ENV_DEFAULT_KEYS or actual is not None:
                if actual != expected:
                    errors.append(
                        f".env.example:1: [ENV-SYNC] {key} default mismatch (.env.example={actual!r}, app.py={expected!r})"
                    )

    if ds.is_file():
        deploy_text = ds.read_text(encoding="utf-8")
        for key in ENV_DEFAULT_KEYS:
            expected = str(defaults[key])
            actual = _extract_deploy_sh_default(deploy_text, key)
            if key in USER_ENV_DEFAULT_KEYS or actual is not None:
                if actual != expected:
                    errors.append(
                        f"deploy.sh:1: [ENV-SYNC] {key} default mismatch (deploy.sh={actual!r}, app.py={expected!r})"
                    )


def _extract_balanced_brace_block(text: str, open_idx: int) -> str | None:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "{":
        return None
    depth = 0
    in_str: str | None = None
    escaped = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if in_str is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in {"'", '"', "`"}:
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx : i + 1]
    return None


def _find_js_payload_blocks(html: str, endpoint: str) -> list[str]:
    blocks: list[str] = []
    pat = re.compile(rf"""\bpost\(\s*['"]{re.escape(endpoint)}['"]\s*,\s*\{{""")
    for m in pat.finditer(html):
        blk = _extract_balanced_brace_block(html, m.end() - 1)
        if blk:
            blocks.append(blk)
    fetch_pat = re.compile(
        rf"""\bfetch\(\s*['"]{re.escape(endpoint)}['"][^{{]*\{{[^;]*JSON\.stringify\(\s*\{{""",
        re.S,
    )
    for m in fetch_pat.finditer(html):
        blk = _extract_balanced_brace_block(html, m.end() - 1)
        if blk:
            blocks.append(blk)
    return blocks


def _normalize_field_names(raw: Any) -> list[str] | None:
    if isinstance(raw, (tuple, list, set, frozenset)):
        if all(isinstance(x, str) for x in raw):
            return list(raw)
        return None
    if isinstance(raw, dict):
        if raw and all(isinstance(v, (tuple, list, set, frozenset)) for v in raw.values()):
            out: list[str] = []
            for v in raw.values():
                if not all(isinstance(x, str) for x in v):
                    return None
                out.extend(v)
            return out
        if all(isinstance(k, str) for k in raw.keys()):
            return list(raw.keys())
    return None


def _lookup_endpoint_fields(api_fields: dict[Any, Any], endpoint: str, alias: str) -> list[str] | None:
    candidates = (endpoint, f"POST {endpoint}", alias)
    for key in candidates:
        if key in api_fields:
            return _normalize_field_names(api_fields[key])
    for k, v in api_fields.items():
        if isinstance(k, str) and (k.strip().endswith(endpoint) or k.strip().lower() == alias):
            return _normalize_field_names(v)
    return None


def check_api_contract(
    app_tree: ast.Module | None,
    errors: list[str],
    *,
    index_path: Path | None = None,
) -> None:
    idx = index_path or (ROOT / "backend" / "static" / "index.html")
    rp = "backend/static/index.html"
    if not idx.is_file():
        return
    html = idx.read_text(encoding="utf-8")

    if re.search(r"/cancel\b", html):
        errors.append(f"{rp}:1: [CONTRACT] legacy '/cancel' endpoint reference is forbidden; use DELETE /api/tasks/{{id}}")
    if "muxing" not in html:
        errors.append(f"{rp}:1: [CONTRACT] frontend status rendering must include 'muxing'")

    if app_tree is None:
        return

    found_p, presets, err_p = extract_top_level_literal(app_tree, "PRESET_NAMES")
    if found_p:
        if err_p or not isinstance(presets, (tuple, list, set, frozenset, dict)):
            errors.append(f"backend/app.py:1: [CONTRACT] {err_p or 'PRESET_NAMES must be a literal collection'}")
        else:
            preset_iter = presets.keys() if isinstance(presets, dict) else presets
            for preset in preset_iter:
                if isinstance(preset, str) and f'"{preset}"' not in html and f"'{preset}'" not in html:
                    errors.append(f"{rp}:1: [CONTRACT] missing preset '{preset}' from PRESET_NAMES")

    found_s, statuses, err_s = extract_top_level_literal(app_tree, "TASK_STATUSES")
    if not found_s:
        errors.append("backend/app.py:1: [CONTRACT] missing top-level literal TASK_STATUSES")
    elif err_s or not isinstance(statuses, (tuple, list, set, frozenset, dict)):
        errors.append(f"backend/app.py:1: [CONTRACT] {err_s or 'TASK_STATUSES must be a literal collection'}")
    else:
        status_list = list(statuses.keys() if isinstance(statuses, dict) else statuses)
        if "muxing" not in status_list:
            errors.append("backend/app.py:1: [CONTRACT] TASK_STATUSES must include 'muxing'")
        sm_match = re.search(r"\bconst\s+SM\s*=\s*\{", html)
        sm_block = _extract_balanced_brace_block(html, sm_match.end() - 1) if sm_match else None
        for st in status_list:
            if not isinstance(st, str):
                continue
            target = sm_block if sm_block is not None else html
            key_pat = re.compile(rf"""(?<![A-Za-z0-9_])['"]?{re.escape(st)}['"]?\s*:""")
            if not key_pat.search(target):
                errors.append(f"{rp}:1: [CONTRACT] status rendering missing TASK_STATUSES entry '{st}'")

    found_f, api_fields, err_f = extract_top_level_literal(app_tree, "API_REQUEST_FIELDS")
    if not found_f:
        errors.append("backend/app.py:1: [CONTRACT] missing top-level literal API_REQUEST_FIELDS")
    elif err_f or not isinstance(api_fields, dict):
        errors.append(f"backend/app.py:1: [CONTRACT] {err_f or 'API_REQUEST_FIELDS must be a dict literal'}")
    else:
        for endpoint, alias in (
            ("/api/probe", "probe"),
            ("/api/tasks", "tasks"),
            ("/api/cookie", "cookie"),
        ):
            fields = _lookup_endpoint_fields(api_fields, endpoint, alias)
            if not fields:
                errors.append(
                    f"backend/app.py:1: [CONTRACT] API_REQUEST_FIELDS missing entry for '{endpoint}'"
                )
                continue
            blocks = _find_js_payload_blocks(html, endpoint)
            if not blocks:
                errors.append(f"{rp}:1: [CONTRACT] missing POST payload call to '{endpoint}'")
                continue
            for fname in fields:
                key_re = re.compile(rf"""(?<![A-Za-z0-9_])['"]?{re.escape(fname)}['"]?\s*(?::|,|\}})""")
                if not any(key_re.search(b) for b in blocks):
                    errors.append(
                        f"{rp}:1: [CONTRACT] POST '{endpoint}' payload missing field '{fname}'"
                    )


def check_deploy_script(errors: list[str], path: Path | None = None) -> None:
    ds = path or (ROOT / "deploy.sh")
    if not ds.is_file():
        errors.append("deploy.sh:1: [DEPLOY] missing deploy.sh")
        return
    text = ds.read_text(encoding="utf-8")
    for token in ("--yes", "--check-only", "--update-ytdlp", "--logs", "chmod 600", "chmod 700"):
        if token not in text:
            errors.append(f"deploy.sh:1: [DEPLOY] missing required flag/command '{token}'")
    if not re.search(
        r"grep\s+-[a-zA-Z]*q[a-zA-Z]*E\b[^\n]*\^ACCESS_PASS_HASH='[^\n]*2\[aby\][^\n]*\[0-9\]\{2\}",
        text,
    ):
        errors.append(
            "deploy.sh:1: [DEPLOY] missing silent single-quoted bcrypt format check (grep -qE) for ACCESS_PASS_HASH"
        )

    bash = shutil.which("bash")
    if bash is not None:
        proc = subprocess.run(
            [bash, "-n", str(ds)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "syntax error").strip().splitlines()[0]
            errors.append(f"deploy.sh:1: [BASH-SYNTAX] {detail}")


def check_index_html(errors: list[str], path: Path | None = None) -> None:
    idx = path or (ROOT / "backend" / "static" / "index.html")
    rp = "backend/static/index.html"
    if not idx.is_file():
        errors.append(f"{rp}:1: [WEBUI] missing index.html")
        return
    raw = idx.read_bytes()
    if len(raw) >= MAX_INDEX_BYTES:
        errors.append(f"{rp}:1: [WEBUI] size {len(raw)} bytes exceeds limit (< {MAX_INDEX_BYTES})")
    text = raw.decode("utf-8")
    if "data:image/svg+xml" not in text:
        errors.append(f"{rp}:1: [WEBUI] missing inline SVG favicon (data:image/svg+xml)")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pat in EXTERNAL_CDN_PATTERNS:
            if pat.search(line):
                errors.append(f"{rp}:{lineno}: [WEBUI] external CDN/HTTP asset reference is forbidden")
        for pat, msg in DANGEROUS_DOM_PATTERNS:
            if pat.search(line):
                errors.append(f"{rp}:{lineno}: [WEBUI-XSS] {msg}")

    node = shutil.which("node")
    if node is not None:
        scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", text, re.S | re.I)
        for s_idx, code in enumerate(scripts):
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
                tf.write(code)
                tmp_path = Path(tf.name)
            try:
                proc = subprocess.run(
                    [node, "--check", str(tmp_path)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode != 0:
                    detail = (proc.stderr or proc.stdout or "syntax error").strip().splitlines()[0]
                    errors.append(f"{rp}:1: [JS-SYNTAX] script #{s_idx}: {detail}")
            finally:
                tmp_path.unlink(missing_ok=True)


def check_doc_budgets(errors: list[str], root: Path = ROOT) -> None:
    if os.environ.get("SKIP_DOC_BUDGET") == "1":
        return
    agents = root / "AGENTS.md"
    if not agents.is_file():
        errors.append("AGENTS.md:1: [DOC-BUDGET] missing AGENTS.md")
    else:
        size = agents.stat().st_size
        if size > MAX_AGENTS_BYTES:
            errors.append(
                f"AGENTS.md:1: [DOC-BUDGET] size {size} bytes exceeds budget (<= {MAX_AGENTS_BYTES} bytes)"
            )
    readme = root / "README.md"
    if readme.is_file():
        size = readme.stat().st_size
        if size > MAX_README_BYTES:
            errors.append(
                f"README.md:1: [DOC-BUDGET] size {size} bytes exceeds budget (<= {MAX_README_BYTES} bytes)"
            )


def check_license(errors: list[str], root: Path = ROOT) -> None:
    lic = root / "LICENSE"
    if not lic.is_file():
        errors.append("LICENSE:1: [LICENSE] missing LICENSE file")
        return
    text = lic.read_text(encoding="utf-8", errors="replace")
    if "MIT License" not in text:
        errors.append("LICENSE:1: [LICENSE] LICENSE does not appear to be MIT License")


def main() -> int:
    tracked = git_tracked_files()
    in_git = tracked is not None
    files = tracked if tracked is not None else walk_repo_files()

    errors: list[str] = []
    check_forbidden_files(files, in_git, errors)
    check_remote_pipe_install(files, errors)
    check_text_secrets_and_terms(files, errors)
    check_stale_wrapper_refs(files, errors)
    py_trees = check_python_files(files, errors)
    app_tree = py_trees.get("backend/app.py")
    check_backend_app_ast(app_tree, errors)
    check_caddyfile(errors)
    check_docker_compose(errors)
    check_env_example(errors)
    check_env_consistency(app_tree, errors)
    check_api_contract(app_tree, errors)
    check_deploy_script(errors)
    check_index_html(errors)
    check_doc_budgets(errors)
    check_license(errors)

    if errors:
        for err in errors:
            print(err)
        print(f"AUDIT FAIL ({len(errors)} issue(s) found)")
        return 1

    scope = f"{len(files)} git-tracked" if in_git else f"{len(files)} workspace"
    idx_size = (ROOT / "backend" / "static" / "index.html").stat().st_size
    print(f"AUDIT PASS ({scope} files scanned, index.html={idx_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
