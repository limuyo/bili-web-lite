"""Lightweight personal-use Bilibili non-DRM downloader backend (stdlib HTTP server + yt-dlp)."""

from __future__ import annotations

import json
import logging
import mimetypes
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Literal, TypedDict

try:
    from . import url_utils
except ImportError:
    import url_utils

APP_VERSION = "1.0.0"

PresetName = Literal["1080p_avc", "720p", "best", "audio_m4a"]
TaskStatus = Literal["queued", "downloading", "muxing", "done", "error", "canceled"]

PRESET_NAMES: tuple[PresetName, ...] = ("1080p_avc", "720p", "best", "audio_m4a")
TASK_STATUSES: tuple[TaskStatus, ...] = ("queued", "downloading", "muxing", "done", "error", "canceled")
ENV_DEFAULTS: dict[str, Any] = {
    "DATA_DIR": "/data/downloads",
    "COOKIE_FILE": "/data/secrets/cookies.txt",
    "FILE_TTL_MINUTES": 120,
    "TMP_TTL_MINUTES": 30,
    "MIN_FREE_MB": 2048,
    "MAX_FILESIZE_MB": 2048,
    "COOLDOWN_412_SECONDS": 300,
    "DELETE_AFTER_DOWNLOAD": False,
}
API_REQUEST_FIELDS: dict[str, tuple[str, ...]] = {
    "/api/probe": ("input",),
    "/api/tasks": ("input", "preset", "subtitles", "apple_hevc_tag"),
    "/api/cookie": ("cookies_txt",),
}


class ProbeRequest(TypedDict):
    input: str


class TaskCreateRequest(TypedDict, total=False):
    input: str
    preset: PresetName
    subtitles: bool
    apple_hevc_tag: bool


class CookieRequest(TypedDict):
    cookies_txt: str


class PublicConfigResponse(TypedDict):
    ok: bool
    file_ttl_minutes: int
    tmp_ttl_minutes: int
    min_free_mb: int
    max_filesize_mb: int
    cooldown_412_seconds: int
    delete_after_download: bool
    presets: list[PresetName]
    allowed_hosts: list[str]


VALID_PRESETS = frozenset(PRESET_NAMES)
DEFAULT_PRESET: PresetName = "1080p_avc"
STREAM_CHUNK_BYTES = 65536
SUBTITLE_LANGS = "zh-Hans,zh-CN,ai-zh,en"
YTDLP_CACHE_DIR = "/tmp/yt-dlp-cache"

_SIDECAR_EXTENSIONS = frozenset(
    {
        ".part",
        ".ytdl",
        ".tmp",
        ".temp",
        ".json",
        ".vtt",
        ".srt",
        ".ass",
        ".lrc",
        ".jpg",
        ".jpeg",
        ".png",
        ".webp",
        ".description",
    }
)

_CLASSIC_PROGRESS_RE = re.compile(
    r"\[download\]\s+(\d+(?:\.\d+)?)%.*?(?:at\s+(\S+))?.*?(?:ETA\s+(\S+))?"
)
_PERCENT_NUM_RE = re.compile(r"(\d+(?:\.\d+)?)")
_MIME_OVERRIDES = {
    ".mp4": "video/mp4",
    ".m4a": "audio/mp4",
    ".mkv": "video/x-matroska",
    ".webm": "video/webm",
    ".flv": "video/x-flv",
    ".mp3": "audio/mpeg",
    ".flac": "audio/flac",
}

LOGGER = logging.getLogger("bili_backend")


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, value)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Config:
    host: str = "0.0.0.0"
    port: int = 8080
    data_dir: Path = field(default_factory=lambda: Path(ENV_DEFAULTS["DATA_DIR"]))
    cookie_file: Path = field(default_factory=lambda: Path(ENV_DEFAULTS["COOKIE_FILE"]))
    static_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parent / "static")
    ytdlp_bin: str = "yt-dlp"
    max_filesize_mb: int = ENV_DEFAULTS["MAX_FILESIZE_MB"]
    file_ttl_minutes: int = ENV_DEFAULTS["FILE_TTL_MINUTES"]
    tmp_ttl_minutes: int = ENV_DEFAULTS["TMP_TTL_MINUTES"]
    min_free_mb: int = ENV_DEFAULTS["MIN_FREE_MB"]
    cooldown_412_seconds: int = ENV_DEFAULTS["COOLDOWN_412_SECONDS"]
    delete_after_download: bool = ENV_DEFAULTS["DELETE_AFTER_DOWNLOAD"]
    delete_after_download_delay_seconds: int = 60
    cleanup_interval_seconds: int = 60
    sse_ping_interval_seconds: int = 15
    max_request_body_bytes: int = 262144
    max_tasks_history: int = 50
    probe_timeout_seconds: int = 45
    download_timeout_seconds: int = 3600

    @classmethod
    def from_env(cls) -> Config:
        default_static = Path(__file__).resolve().parent / "static"
        return cls(
            host=os.environ.get("HOST", "0.0.0.0").strip() or "0.0.0.0",
            port=_env_int("PORT", 8080, minimum=1),
            data_dir=Path(os.environ.get("DATA_DIR", ENV_DEFAULTS["DATA_DIR"])),
            cookie_file=Path(os.environ.get("COOKIE_FILE", ENV_DEFAULTS["COOKIE_FILE"])),
            static_dir=Path(os.environ.get("STATIC_DIR", str(default_static))),
            ytdlp_bin=os.environ.get("YTDLP_BIN", "yt-dlp").strip() or "yt-dlp",
            max_filesize_mb=_env_int("MAX_FILESIZE_MB", ENV_DEFAULTS["MAX_FILESIZE_MB"], minimum=1),
            file_ttl_minutes=_env_int("FILE_TTL_MINUTES", ENV_DEFAULTS["FILE_TTL_MINUTES"], minimum=1),
            tmp_ttl_minutes=_env_int("TMP_TTL_MINUTES", ENV_DEFAULTS["TMP_TTL_MINUTES"], minimum=1),
            min_free_mb=_env_int("MIN_FREE_MB", ENV_DEFAULTS["MIN_FREE_MB"], minimum=0),
            cooldown_412_seconds=_env_int("COOLDOWN_412_SECONDS", ENV_DEFAULTS["COOLDOWN_412_SECONDS"], minimum=1),
            delete_after_download=_env_bool("DELETE_AFTER_DOWNLOAD", ENV_DEFAULTS["DELETE_AFTER_DOWNLOAD"]),
            delete_after_download_delay_seconds=_env_int("DELETE_AFTER_DOWNLOAD_DELAY_SECONDS", 60, minimum=1),
            cleanup_interval_seconds=_env_int("CLEANUP_INTERVAL_SECONDS", 60, minimum=1),
            sse_ping_interval_seconds=_env_int("SSE_PING_INTERVAL_SECONDS", 15, minimum=1),
            max_request_body_bytes=_env_int("MAX_REQUEST_BODY_BYTES", 262144, minimum=1024),
            max_tasks_history=_env_int("MAX_TASKS_HISTORY", 50, minimum=1),
            probe_timeout_seconds=_env_int("PROBE_TIMEOUT_SECONDS", 45, minimum=5),
            download_timeout_seconds=_env_int("DOWNLOAD_TIMEOUT_SECONDS", 3600, minimum=10),
        )


@dataclass
class TaskRecord:
    id: str
    url: str
    preset: PresetName
    subtitles: bool = False
    apple_hevc_tag: bool = False
    status: TaskStatus = "queued"
    progress: float = 0.0
    speed: str = ""
    eta: str = ""
    title: str = ""
    filename: str = ""
    size_bytes: int = 0
    error: str = ""
    error_code: str = ""
    created_at: int = 0
    finished_at: int | None = None
    expires_at: int | None = None
    cancel_requested: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "url": self.url,
            "preset": self.preset,
            "status": self.status,
            "progress": round(max(0.0, min(100.0, float(self.progress))), 2),
            "speed": self.speed,
            "eta": self.eta,
            "title": self.title,
            "filename": self.filename,
            "size_bytes": self.size_bytes,
            "error": self.error,
            "error_code": self.error_code,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "expires_at": self.expires_at,
            "download_url": f"/api/files/{self.id}",
        }


class RateLimited412Error(RuntimeError):
    """Raised when global HTTP 412 cooldown is active or triggered."""

    def __init__(self, cooldown_seconds: int, message: str, cooldown_until: int | None = None) -> None:
        super().__init__(message)
        self.cooldown_seconds = max(1, int(cooldown_seconds))
        self.cooldown_until = (
            int(cooldown_until) if cooldown_until is not None else int(time.time()) + self.cooldown_seconds
        )


class InsufficientStorageError(RuntimeError):
    """Raised when available disk space stays below MIN_FREE_MB after eviction."""


class ProbeError(RuntimeError):
    """Raised when yt-dlp metadata probing fails."""

    def __init__(self, message: str, code: str = "PROBE_FAILED", status_code: int = 502) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


def build_probe_command(config: Config, normalized_url: str, has_cookie: bool) -> list[str]:
    """Construct safe argument array for yt-dlp metadata probing."""
    cmd = [
        config.ytdlp_bin,
        "--cache-dir",
        YTDLP_CACHE_DIR,
        "--dump-single-json",
        "--no-playlist",
        "--no-color",
        "--skip-download",
        "--retries",
        "0",
    ]
    if has_cookie:
        cmd.extend(["--cookies", str(config.cookie_file)])
    cmd.extend(["--", normalized_url])
    return cmd


def build_download_command(
    config: Config,
    task: TaskRecord,
    tmp_dir: Path,
    has_cookie: bool,
) -> list[str]:
    """Construct safe argument array for yt-dlp lossless remux download."""
    cmd = [
        config.ytdlp_bin,
        "--cache-dir",
        YTDLP_CACHE_DIR,
        "--no-playlist",
        "--no-color",
        "--newline",
        "--no-simulate",
        "--retries",
        "0",
        "--max-filesize",
        f"{config.max_filesize_mb}M",
        "--print",
        "before_dl:TITLE|%(title)s",
        "--progress-template",
        "download:PROG|%(progress._percent_str)s|%(progress._speed_str)s|%(progress._eta_str)s|%(progress.status)s",
        "--progress-template",
        "postprocess:POST|%(progress.status)s|%(progress.postprocessor)s",
        "-o",
        str(tmp_dir / "%(title).120B.%(ext)s"),
    ]

    if task.preset == "1080p_avc":
        fmt = (
            "bestvideo[height<=1080][vcodec^=avc1]+bestaudio[ext=m4a]/"
            "bestvideo[height<=1080][vcodec^=avc]+bestaudio[ext=m4a]/"
            "bestvideo[height<=1080]+bestaudio/best[height<=1080]/best"
        )
        cmd.extend(["-f", fmt, "--merge-output-format", "mp4", "--remux-video", "mp4"])
    elif task.preset == "720p":
        fmt = (
            "bestvideo[height<=720][vcodec^=avc1]+bestaudio[ext=m4a]/"
            "bestvideo[height<=720][vcodec^=avc]+bestaudio[ext=m4a]/"
            "bestvideo[height<=720]+bestaudio/best[height<=720]/best"
        )
        cmd.extend(["-f", fmt, "--merge-output-format", "mp4", "--remux-video", "mp4"])
    elif task.preset == "best":
        cmd.extend(["-f", "bestvideo+bestaudio/best", "--merge-output-format", "mp4", "--remux-video", "mp4"])
    elif task.preset == "audio_m4a":
        cmd.extend(["-f", "bestaudio[ext=m4a]/bestaudio", "--extract-audio", "--audio-format", "m4a"])
    else:
        raise ValueError(f"Unsupported preset: {task.preset}")

    if task.preset != "audio_m4a":
        ffmpeg_copy_args = (
            "-c copy -tag:v hvc1" if (task.apple_hevc_tag and task.preset == "best") else "-c copy"
        )
        cmd.extend(
            [
                "--postprocessor-args",
                f"Merger:{ffmpeg_copy_args}",
                "--postprocessor-args",
                f"VideoRemuxer:{ffmpeg_copy_args}",
            ]
        )
        if task.subtitles:
            cmd.extend(
                [
                    "--write-subs",
                    "--sub-langs",
                    SUBTITLE_LANGS,
                    "--embed-subs",
                ]
            )

    if has_cookie:
        cmd.extend(["--cookies", str(config.cookie_file)])

    cmd.extend(["--", task.url])
    return cmd


def _clean_metric(val: str) -> str:
    cleaned = val.strip()
    if cleaned in ("", "NA", "N/A", "Unknown", "None"):
        return ""
    return cleaned


def _parse_percent(raw: str) -> float | None:
    match = _PERCENT_NUM_RE.search(raw)
    if not match:
        return None
    try:
        return max(0.0, min(100.0, float(match.group(1))))
    except ValueError:
        return None


def _select_downloaded_file(tmp_dir: Path) -> Path | None:
    """Pick the primary finished media file inside tmp_dir, skipping sidecars."""
    candidates: list[Path] = []
    if not tmp_dir.is_dir():
        return None
    for entry in tmp_dir.iterdir():
        if entry.is_symlink() or not entry.is_file():
            continue
        if entry.name.startswith("."):
            continue
        suffix = entry.suffix.lower()
        if suffix in _SIDECAR_EXTENSIONS or entry.name.endswith(".info.json"):
            continue
        candidates.append(entry)
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_size, reverse=True)
    return candidates[0]


def _terminate_process(proc: subprocess.Popen[str], grace_seconds: float = 3.0) -> None:
    """Gracefully terminate a subprocess, escalating to kill if needed."""
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


class BackendService:
    """Thread-safe serial download manager, SSE broker, cookie store, and cleaner."""

    def __init__(self, config: Config, start_threads: bool = True) -> None:
        self.config = config
        self.tmp_root = self.config.data_dir / ".tmp"
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_root.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._tasks: dict[str, TaskRecord] = {}
        self._task_order: list[str] = []  # newest first
        self._active_task_id: str | None = None
        self._active_proc: subprocess.Popen[str] | None = None
        self._cooldown_until: int | None = None
        self._scheduled_deletions: dict[str, int] = {}  # filename -> unix delete_at
        self._delete_timers: dict[str, threading.Timer] = {}

        self._queue: queue.Queue[str | None] = queue.Queue()
        self._shutdown_event = threading.Event()

        self._sse_lock = threading.Lock()
        self._sse_clients: list[queue.Queue[tuple[str, dict[str, Any]]]] = []

        self._worker_thread: threading.Thread | None = None
        self._cleanup_thread: threading.Thread | None = None
        if start_threads:
            self.start()

    def start(self) -> None:
        if self._worker_thread is None or not self._worker_thread.is_alive():
            self._worker_thread = threading.Thread(
                target=self._worker_loop, name="download-worker", daemon=True
            )
            self._worker_thread.start()
        if self._cleanup_thread is None or not self._cleanup_thread.is_alive():
            self._cleanup_thread = threading.Thread(
                target=self._cleanup_loop, name="ttl-cleanup", daemon=True
            )
            self._cleanup_thread.start()

    def shutdown(self) -> None:
        self._shutdown_event.set()
        with self._lock:
            proc = self._active_proc
            timers = list(self._delete_timers.values())
            self._delete_timers.clear()
        for timer in timers:
            timer.cancel()
        if proc is not None:
            _terminate_process(proc, grace_seconds=1.5)
        self._queue.put(None)
        if self._worker_thread is not None:
            self._worker_thread.join(timeout=3.0)
        if self._cleanup_thread is not None:
            self._cleanup_thread.join(timeout=3.0)

    @property
    def is_shutting_down(self) -> bool:
        return self._shutdown_event.is_set()

    # ------------------------------------------------------------------
    # Cookie storage (write-only, 0600, atomic replace)
    # ------------------------------------------------------------------

    def is_cookie_configured(self) -> bool:
        path = self.config.cookie_file
        try:
            return path.exists() and not path.is_symlink() and path.is_file() and path.stat().st_size > 0
        except OSError:
            return False

    def save_cookie(self, cookies_txt: str) -> None:
        netscape_content = url_utils.normalize_cookies_to_netscape(cookies_txt)
        target = self.config.cookie_file
        parent = target.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass

        fd, tmp_name = tempfile.mkstemp(prefix=".cookies_", suffix=".tmp", dir=str(parent))
        tmp_path = Path(tmp_name)
        try:
            try:
                os.fchmod(fd, 0o600)
            except AttributeError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(netscape_content)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, target)
            os.chmod(target, 0o600)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def delete_cookie(self) -> None:
        try:
            self.config.cookie_file.unlink(missing_ok=True)
        except OSError as exc:
            LOGGER.warning("Failed to remove cookie file: %s", url_utils.sanitize_log_text(str(exc)))
            raise

    # ------------------------------------------------------------------
    # Cooldown & status
    # ------------------------------------------------------------------

    def _active_cooldown_until_locked(self, now: int) -> int | None:
        if self._cooldown_until is not None and self._cooldown_until > now:
            return self._cooldown_until
        self._cooldown_until = None
        return None

    def trigger_412_cooldown(self, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else int(now)
        until = ts + self.config.cooldown_412_seconds
        with self._lock:
            self._cooldown_until = max(self._cooldown_until or 0, until)
            remaining = max(1, self._cooldown_until - ts)
        self._broadcast_sse("snapshot", self.get_snapshot_payload())
        return remaining

    def _check_cooldown_or_raise(self) -> None:
        now = int(time.time())
        with self._lock:
            until = self._active_cooldown_until_locked(now)
            if until is not None:
                remaining = max(1, until - now)
                raise RateLimited412Error(
                    remaining,
                    f"HTTP 412 cooldown active; please wait {remaining} seconds before retrying.",
                    cooldown_until=until,
                )

    def get_disk_mb(self) -> tuple[int, int]:
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        usage = shutil.disk_usage(self.config.data_dir)
        return (int(usage.free // (1024 * 1024)), int(usage.total // (1024 * 1024)))

    def get_status(self) -> dict[str, Any]:
        now = int(time.time())
        free_mb, total_mb = self.get_disk_mb()
        with self._lock:
            cooldown_until = self._active_cooldown_until_locked(now)
            active_task_id = self._active_task_id
            queue_length = sum(1 for tid in self._task_order if self._tasks[tid].status == "queued")
        return {
            "ok": True,
            "version": APP_VERSION,
            "cookie_configured": self.is_cookie_configured(),
            "disk_free_mb": free_mb,
            "disk_total_mb": total_mb,
            "min_free_mb": self.config.min_free_mb,
            "file_ttl_minutes": self.config.file_ttl_minutes,
            "cooldown_until": cooldown_until,
            "active_task_id": active_task_id,
            "queue_length": queue_length,
        }

    def get_public_config(self) -> PublicConfigResponse:
        return {
            "ok": True,
            "file_ttl_minutes": self.config.file_ttl_minutes,
            "tmp_ttl_minutes": self.config.tmp_ttl_minutes,
            "min_free_mb": self.config.min_free_mb,
            "max_filesize_mb": self.config.max_filesize_mb,
            "cooldown_412_seconds": self.config.cooldown_412_seconds,
            "delete_after_download": self.config.delete_after_download,
            "presets": list(PRESET_NAMES),
            "allowed_hosts": sorted(url_utils.ALLOWED_HOSTS),
        }

    # ------------------------------------------------------------------
    # SSE event broker
    # ------------------------------------------------------------------

    def subscribe_sse(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        client_q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=128)
        with self._sse_lock:
            self._sse_clients.append(client_q)
        return client_q

    def unsubscribe_sse(self, client_q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._sse_lock:
            try:
                self._sse_clients.remove(client_q)
            except ValueError:
                pass

    def _broadcast_sse(self, event_name: str, payload: dict[str, Any]) -> None:
        with self._sse_lock:
            clients = list(self._sse_clients)
        for client_q in clients:
            try:
                client_q.put_nowait((event_name, payload))
            except queue.Full:
                try:
                    client_q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    client_q.put_nowait((event_name, payload))
                except queue.Full:
                    pass

    def get_snapshot_payload(self) -> dict[str, Any]:
        return {
            "tasks": self.list_tasks(),
            "status": self.get_status(),
        }

    # ------------------------------------------------------------------
    # Cleanup (orphan .tmp, expired TTL, FIFO low disk, delete-after-dl)
    # ------------------------------------------------------------------

    def _cleanup_loop(self) -> None:
        while not self._shutdown_event.wait(timeout=self.config.cleanup_interval_seconds):
            try:
                self.run_cleanup()
            except Exception as exc:
                LOGGER.warning("Cleanup iteration failed: %s", url_utils.sanitize_log_text(str(exc)))

    def _safe_cookie_resolved(self) -> Path | None:
        try:
            return self.config.cookie_file.resolve()
        except OSError:
            return None

    def _unlink_finished_file(self, filename: str) -> bool:
        target = url_utils.resolve_safe_file(self.config.data_dir, filename)
        if target is None:
            return False
        cookie_resolved = self._safe_cookie_resolved()
        if cookie_resolved is not None and target == cookie_resolved:
            return False
        try:
            target.unlink(missing_ok=True)
            return True
        except OSError:
            return False

    def run_cleanup(self, now: int | None = None) -> dict[str, int]:
        """Run orphan tmp cleanup, expired file removal, and FIFO low-disk eviction."""
        ts = int(time.time()) if now is None else int(now)
        removed_tmp = 0
        removed_expired = 0
        removed_fifo = 0

        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_root.mkdir(parents=True, exist_ok=True)

        with self._lock:
            protected_ids = {
                tid
                for tid, task in self._tasks.items()
                if task.status in ("queued", "downloading", "muxing")
            }
            if self._active_task_id:
                protected_ids.add(self._active_task_id)

        # 1. Orphan temp directories / stray files under DATA_DIR/.tmp/
        tmp_cutoff = ts - (self.config.tmp_ttl_minutes * 60)
        try:
            for entry in list(self.tmp_root.iterdir()):
                if entry.name in protected_ids:
                    continue
                try:
                    mtime = entry.stat().st_mtime
                except OSError:
                    continue
                if mtime < tmp_cutoff:
                    if entry.is_dir() and not entry.is_symlink():
                        shutil.rmtree(entry, ignore_errors=True)
                    else:
                        try:
                            entry.unlink(missing_ok=True)
                        except OSError:
                            pass
                    removed_tmp += 1
        except OSError:
            pass

        # 2. Scheduled short-delay deletions & expired tasks
        due_filenames: set[str] = set()
        with self._lock:
            for fname, del_at in list(self._scheduled_deletions.items()):
                if ts >= del_at:
                    due_filenames.add(fname)
                    self._scheduled_deletions.pop(fname, None)
                    timer = self._delete_timers.pop(fname, None)
                    if timer is not None:
                        timer.cancel()
            for task in self._tasks.values():
                if (
                    task.status == "done"
                    and task.filename
                    and task.expires_at is not None
                    and ts >= task.expires_at
                ):
                    due_filenames.add(task.filename)

        for fname in due_filenames:
            if self._unlink_finished_file(fname):
                removed_expired += 1

        # Also remove stray regular files in DATA_DIR exceeding FILE_TTL_MINUTES.
        file_cutoff = ts - (self.config.file_ttl_minutes * 60)
        cookie_resolved = self._safe_cookie_resolved()
        try:
            for entry in list(self.config.data_dir.iterdir()):
                if entry.name.startswith(".") or entry.is_symlink() or not entry.is_file():
                    continue
                if cookie_resolved is not None and entry.resolve() == cookie_resolved:
                    continue
                try:
                    mtime = entry.stat().st_mtime
                except OSError:
                    continue
                if mtime < file_cutoff:
                    try:
                        entry.unlink(missing_ok=True)
                        removed_expired += 1
                    except OSError:
                        pass
        except OSError:
            pass

        # 3. FIFO eviction when free disk space < MIN_FREE_MB
        free_mb, _ = self.get_disk_mb()
        if free_mb < self.config.min_free_mb:
            candidates: list[tuple[float, Path]] = []
            try:
                for entry in self.config.data_dir.iterdir():
                    if entry.name.startswith(".") or entry.is_symlink() or not entry.is_file():
                        continue
                    if cookie_resolved is not None and entry.resolve() == cookie_resolved:
                        continue
                    try:
                        candidates.append((entry.stat().st_mtime, entry))
                    except OSError:
                        continue
            except OSError:
                pass
            candidates.sort(key=lambda item: (item[0], item[1].name))
            for _, file_path in candidates:
                free_mb, _ = self.get_disk_mb()
                if free_mb >= self.config.min_free_mb:
                    break
                try:
                    file_path.unlink(missing_ok=True)
                    removed_fifo += 1
                    with self._lock:
                        self._scheduled_deletions.pop(file_path.name, None)
                        timer = self._delete_timers.pop(file_path.name, None)
                        if timer is not None:
                            timer.cancel()
                except OSError:
                    pass

        return {
            "removed_tmp": removed_tmp,
            "removed_expired": removed_expired,
            "removed_fifo": removed_fifo,
        }

    def schedule_delete_after_download(self, task_id: str, filename: str) -> None:
        if not self.config.delete_after_download or not filename:
            return
        delay = self.config.delete_after_download_delay_seconds
        delete_at = int(time.time()) + delay
        with self._lock:
            existing = self._scheduled_deletions.get(filename)
            if existing is not None and existing <= delete_at:
                return
            self._scheduled_deletions[filename] = delete_at
            task = self._tasks.get(task_id)
            if task is not None and (task.expires_at is None or delete_at < task.expires_at):
                task.expires_at = delete_at
            old_timer = self._delete_timers.pop(filename, None)
            if old_timer is not None:
                old_timer.cancel()
            if not self._shutdown_event.is_set():
                timer = threading.Timer(delay, self._execute_scheduled_delete, args=(filename,))
                timer.daemon = True
                self._delete_timers[filename] = timer
                timer.start()

    def _execute_scheduled_delete(self, filename: str) -> None:
        with self._lock:
            self._scheduled_deletions.pop(filename, None)
            self._delete_timers.pop(filename, None)
        self._unlink_finished_file(filename)

    # ------------------------------------------------------------------
    # Probing
    # ------------------------------------------------------------------

    def probe(self, raw_input: str) -> dict[str, Any]:
        normalized_url = url_utils.normalize_bilibili_url(raw_input)
        self._check_cooldown_or_raise()

        cmd = build_probe_command(self.config, normalized_url, self.is_cookie_configured())
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                cwd="/tmp",
                capture_output=True,
                text=True,
                timeout=self.config.probe_timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise ProbeError("Metadata probe timed out.", code="PROBE_TIMEOUT", status_code=504) from exc
        except FileNotFoundError as exc:
            raise ProbeError("yt-dlp executable is not available.", code="PROBE_FAILED", status_code=502) from exc
        except OSError as exc:
            raise ProbeError(
                url_utils.sanitize_log_text(f"Failed to launch yt-dlp: {exc}"),
                code="PROBE_FAILED",
                status_code=502,
            ) from exc

        combined_err = f"{proc.stderr or ''}\n{proc.stdout or ''}"
        if url_utils.detect_412(combined_err):
            cooldown = self.trigger_412_cooldown()
            with self._lock:
                until = self._cooldown_until
            raise RateLimited412Error(
                cooldown,
                "Bilibili returned HTTP 412 Precondition Failed; cooldown activated without auto-retry.",
                cooldown_until=until,
            )

        if proc.returncode != 0:
            err_line = (proc.stderr or proc.stdout or "yt-dlp probe failed").strip().splitlines()
            msg = err_line[-1] if err_line else "yt-dlp probe failed"
            raise ProbeError(url_utils.sanitize_log_text(msg), code="PROBE_FAILED", status_code=502)

        raw_stdout = (proc.stdout or "").strip()
        if not raw_stdout:
            raise ProbeError("Empty probe output from yt-dlp.", code="PROBE_FAILED", status_code=502)

        info: dict[str, Any] | None = None
        try:
            parsed = json.loads(raw_stdout)
            if isinstance(parsed, dict):
                info = parsed
        except json.JSONDecodeError:
            for line in reversed(raw_stdout.splitlines()):
                line = line.strip()
                if line.startswith("{") and line.endswith("}"):
                    try:
                        parsed = json.loads(line)
                        if isinstance(parsed, dict):
                            info = parsed
                            break
                    except json.JSONDecodeError:
                        continue
        if info is None:
            raise ProbeError("Unable to parse metadata JSON.", code="PROBE_FAILED", status_code=502)

        duration_raw = info.get("duration")
        duration: int | None = None
        if isinstance(duration_raw, (int, float)) and not isinstance(duration_raw, bool):
            duration = int(round(duration_raw))

        is_playlist = bool(
            info.get("_type") == "playlist"
            or isinstance(info.get("entries"), list)
            or (isinstance(info.get("playlist_count"), int) and info["playlist_count"] > 1)
            or (isinstance(info.get("n_entries"), int) and info["n_entries"] > 1)
        )

        return {
            "ok": True,
            "normalized_url": normalized_url,
            "title": str(info.get("title") or ""),
            "uploader": str(info.get("uploader") or info.get("channel") or ""),
            "duration": duration,
            "thumbnail": str(info.get("thumbnail") or ""),
            "id": str(info.get("id") or ""),
            "is_playlist": is_playlist,
        }

    # ------------------------------------------------------------------
    # Tasks API
    # ------------------------------------------------------------------

    def list_tasks(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._tasks[tid].to_dict() for tid in self._task_order[: self.config.max_tasks_history]]

    def get_task(self, task_id: str) -> TaskRecord | None:
        with self._lock:
            return self._tasks.get(task_id)

    def resolve_task_file(self, task_id: str) -> tuple[TaskRecord, Path] | None:
        if not url_utils.TASK_ID_RE.fullmatch(task_id):
            return None
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None or task.status != "done" or not task.filename:
                return None
            filename = task.filename
        safe_path = url_utils.resolve_safe_file(self.config.data_dir, filename)
        if safe_path is None:
            return None
        return (task, safe_path)

    def _trim_history_locked(self) -> None:
        limit = self.config.max_tasks_history
        if len(self._task_order) <= limit:
            return
        idx = len(self._task_order) - 1
        while len(self._task_order) > limit and idx >= 0:
            tid = self._task_order[idx]
            task = self._tasks.get(tid)
            if task is None or task.status in ("done", "error", "canceled"):
                self._task_order.pop(idx)
                self._tasks.pop(tid, None)
            idx -= 1

    def enqueue_task(
        self,
        raw_input: str,
        preset: str = DEFAULT_PRESET,
        subtitles: bool = False,
        apple_hevc_tag: bool = False,
    ) -> dict[str, Any]:
        normalized_url = url_utils.normalize_bilibili_url(raw_input)
        preset_val = DEFAULT_PRESET if preset is None else str(preset).strip()
        if preset_val not in PRESET_NAMES:
            raise ValueError(f"Unsupported preset: {preset_val}")
        if not isinstance(subtitles, bool) or not isinstance(apple_hevc_tag, bool):
            raise ValueError("subtitles and apple_hevc_tag must be booleans.")

        self._check_cooldown_or_raise()

        # Run cleanup before checking free space and enqueuing.
        self.run_cleanup()
        free_mb, _ = self.get_disk_mb()
        if free_mb < self.config.min_free_mb:
            raise InsufficientStorageError(
                f"Insufficient disk space: {free_mb} MB free, minimum required is {self.config.min_free_mb} MB."
            )

        now = int(time.time())
        task_id = uuid.uuid4().hex[:12]
        task = TaskRecord(
            id=task_id,
            url=normalized_url,
            preset=preset_val,
            subtitles=subtitles,
            apple_hevc_tag=apple_hevc_tag,
            status="queued",
            created_at=now,
        )
        with self._lock:
            self._tasks[task_id] = task
            self._task_order.insert(0, task_id)
            self._trim_history_locked()
            payload = task.to_dict()

        self._queue.put(task_id)
        self._broadcast_sse("task", payload)
        return payload

    def delete_or_cancel_task(self, task_id: str) -> bool:
        if not url_utils.TASK_ID_RE.fullmatch(task_id):
            return False

        proc_to_stop: subprocess.Popen[str] | None = None
        file_to_remove: str | None = None
        broadcast_task: dict[str, Any] | None = None
        broadcast_snapshot = False

        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return False

            now = int(time.time())
            if task.status == "queued":
                task.cancel_requested = True
                task.status = "canceled"
                task.error_code = "CANCELED"
                task.error = "Canceled by user."
                task.speed = ""
                task.eta = ""
                task.finished_at = now
                broadcast_task = task.to_dict()
            elif task.status in ("downloading", "muxing"):
                task.cancel_requested = True
                task.status = "canceled"
                task.error_code = "CANCELED"
                task.error = "Canceled by user."
                task.speed = ""
                task.eta = ""
                task.finished_at = now
                if self._active_task_id == task_id:
                    proc_to_stop = self._active_proc
                broadcast_task = task.to_dict()
            else:
                file_to_remove = task.filename or None
                self._tasks.pop(task_id, None)
                try:
                    self._task_order.remove(task_id)
                except ValueError:
                    pass
                if file_to_remove:
                    self._scheduled_deletions.pop(file_to_remove, None)
                    timer = self._delete_timers.pop(file_to_remove, None)
                    if timer is not None:
                        timer.cancel()
                broadcast_snapshot = True

        if proc_to_stop is not None:
            _terminate_process(proc_to_stop, grace_seconds=3.0)
        if file_to_remove is not None:
            self._unlink_finished_file(file_to_remove)

        if broadcast_task is not None:
            self._broadcast_sse("task", broadcast_task)
        elif broadcast_snapshot:
            self._broadcast_sse("snapshot", self.get_snapshot_payload())
        return True

    # ------------------------------------------------------------------
    # Serial download worker (concurrency=1)
    # ------------------------------------------------------------------

    def _worker_loop(self) -> None:
        while not self._shutdown_event.is_set():
            try:
                task_id = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if task_id is None:
                self._queue.task_done()
                break
            try:
                self._run_single_task(task_id)
            except Exception as exc:
                LOGGER.exception(
                    "Unexpected worker error for task %s: %s",
                    task_id,
                    url_utils.sanitize_log_text(str(exc)),
                )
                with self._lock:
                    task = self._tasks.get(task_id)
                    if task is not None and task.status not in ("done", "error", "canceled"):
                        task.status = "error"
                        task.error_code = "INTERNAL_ERROR"
                        task.error = url_utils.sanitize_log_text(str(exc))
                        task.finished_at = int(time.time())
                        payload = task.to_dict()
                    else:
                        payload = None
                if payload is not None:
                    self._broadcast_sse("task", payload)
            finally:
                self._queue.task_done()

    def _run_single_task(self, task_id: str) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None or task.cancel_requested or task.status != "queued":
                return
            now = int(time.time())
            cooldown_until = self._active_cooldown_until_locked(now)
            if cooldown_until is not None:
                remaining = max(1, cooldown_until - now)
                task.status = "error"
                task.error_code = "RATE_LIMITED_412"
                task.error = f"Skipped during HTTP 412 cooldown ({remaining}s remaining)."
                task.finished_at = now
                self._broadcast_sse("task", task.to_dict())
                return
            task.status = "downloading"
            task.progress = 0.0
            self._active_task_id = task_id
            start_payload = task.to_dict()

        self._broadcast_sse("task", start_payload)

        tmp_dir = self.tmp_root / task_id
        shutil.rmtree(tmp_dir, ignore_errors=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)

        proc: subprocess.Popen[str] | None = None
        last_lines: list[str] = []
        hit_412 = False
        hit_max_filesize = False
        timed_out = False
        last_push = 0.0
        started_monotonic = time.monotonic()

        try:
            cmd = build_download_command(self.config, task, tmp_dir, self.is_cookie_configured())
            proc = subprocess.Popen(
                cmd,
                shell=False,
                cwd=str(tmp_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            with self._lock:
                self._active_proc = proc
                if task.cancel_requested:
                    _terminate_process(proc, grace_seconds=2.0)

            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                safe_line = url_utils.sanitize_log_text(line)

                if time.monotonic() - started_monotonic > self.config.download_timeout_seconds:
                    timed_out = True
                    _terminate_process(proc, grace_seconds=2.0)
                    break

                if url_utils.detect_412(line):
                    hit_412 = True
                    self.trigger_412_cooldown()
                    _terminate_process(proc, grace_seconds=1.5)
                    break

                if "larger than max-filesize" in line.lower():
                    hit_max_filesize = True

                changed_status = False
                changed_progress = False

                with self._lock:
                    if task.cancel_requested or self._shutdown_event.is_set():
                        _terminate_process(proc, grace_seconds=1.5)
                        break

                    if line.startswith("TITLE|"):
                        title_val = line[6:].strip()
                        if title_val and title_val != "NA":
                            task.title = title_val
                            changed_status = True
                    elif line.startswith("PROG|"):
                        parts = line.split("|")
                        if len(parts) >= 5:
                            pct = _parse_percent(parts[1])
                            if pct is not None:
                                task.progress = min(pct, 99.0) if task.status == "downloading" else task.progress
                            task.speed = _clean_metric(parts[2])
                            task.eta = _clean_metric(parts[3])
                            if parts[4].strip() == "finished" and task.progress < 99.0:
                                task.progress = 99.0
                            changed_progress = True
                    elif line.startswith("POST|"):
                        parts = line.split("|")
                        if len(parts) >= 2 and parts[1].strip() in ("started", "processing"):
                            if task.status != "muxing":
                                task.status = "muxing"
                                task.progress = max(task.progress, 99.0)
                                task.speed = ""
                                task.eta = ""
                                changed_status = True
                    else:
                        if any(
                            tag in line
                            for tag in ("[Merger]", "[VideoRemuxer]", "[ExtractAudio]", "[EmbedSubtitle]")
                        ):
                            if task.status != "muxing":
                                task.status = "muxing"
                                task.progress = max(task.progress, 99.0)
                                task.speed = ""
                                task.eta = ""
                                changed_status = True
                        else:
                            m = _CLASSIC_PROGRESS_RE.search(line)
                            if m:
                                pct = _parse_percent(m.group(1))
                                if pct is not None:
                                    task.progress = min(pct, 99.0)
                                if m.group(2):
                                    task.speed = _clean_metric(m.group(2))
                                if m.group(3):
                                    task.eta = _clean_metric(m.group(3))
                                changed_progress = True
                        last_lines.append(safe_line)
                        if len(last_lines) > 20:
                            last_lines.pop(0)

                    now_mono = time.monotonic()
                    push_payload: dict[str, Any] | None = None
                    if changed_status or (changed_progress and now_mono - last_push >= 0.3):
                        last_push = now_mono
                        push_payload = task.to_dict()

                if push_payload is not None:
                    self._broadcast_sse("task", push_payload)

            rc = proc.wait(timeout=10.0) if proc.poll() is None else proc.returncode

            with self._lock:
                canceled = task.cancel_requested

            if canceled:
                with self._lock:
                    task.status = "canceled"
                    task.error_code = "CANCELED"
                    if not task.error:
                        task.error = "Canceled by user."
                    task.speed = ""
                    task.eta = ""
                    task.finished_at = task.finished_at or int(time.time())
                    final_payload = task.to_dict()
                self._broadcast_sse("task", final_payload)
                return

            if hit_412:
                with self._lock:
                    task.status = "error"
                    task.error_code = "RATE_LIMITED_412"
                    task.error = "HTTP 412 Precondition Failed; download aborted and cooldown activated."
                    task.speed = ""
                    task.eta = ""
                    task.finished_at = int(time.time())
                    final_payload = task.to_dict()
                self._broadcast_sse("task", final_payload)
                return

            if timed_out:
                with self._lock:
                    task.status = "error"
                    task.error_code = "TIMEOUT"
                    task.error = "Download exceeded maximum allowed duration."
                    task.speed = ""
                    task.eta = ""
                    task.finished_at = int(time.time())
                    final_payload = task.to_dict()
                self._broadcast_sse("task", final_payload)
                return

            if hit_max_filesize:
                with self._lock:
                    task.status = "error"
                    task.error_code = "MAX_FILESIZE"
                    task.error = f"File exceeds max-filesize limit ({self.config.max_filesize_mb} MB)."
                    task.speed = ""
                    task.eta = ""
                    task.finished_at = int(time.time())
                    final_payload = task.to_dict()
                self._broadcast_sse("task", final_payload)
                return

            if rc != 0:
                detail = last_lines[-1] if last_lines else f"yt-dlp exited with code {rc}"
                with self._lock:
                    task.status = "error"
                    task.error_code = "DOWNLOAD_FAILED"
                    task.error = url_utils.sanitize_log_text(detail)
                    task.speed = ""
                    task.eta = ""
                    task.finished_at = int(time.time())
                    final_payload = task.to_dict()
                self._broadcast_sse("task", final_payload)
                return

            src_file = _select_downloaded_file(tmp_dir)
            if src_file is None:
                with self._lock:
                    task.status = "error"
                    task.error_code = "OUTPUT_MISSING"
                    task.error = "Download finished but no output media file was produced."
                    task.speed = ""
                    task.eta = ""
                    task.finished_at = int(time.time())
                    final_payload = task.to_dict()
                self._broadcast_sse("task", final_payload)
                return

            ext = re.sub(r"[^A-Za-z0-9]", "", src_file.suffix.lstrip(".").lower())
            if not ext:
                ext = "m4a" if task.preset == "audio_m4a" else "mp4"

            base_title = task.title or src_file.stem
            safe_stem = url_utils.sanitize_filename(base_title)
            final_filename = f"{task_id}_{safe_stem}.{ext}"
            data_resolved = self.config.data_dir.resolve()
            dest_path = (data_resolved / final_filename).resolve()
            if dest_path.parent != data_resolved:
                raise RuntimeError("Computed output path escaped DATA_DIR.")

            os.replace(src_file, dest_path)
            size_bytes = dest_path.stat().st_size
            done_ts = int(time.time())

            with self._lock:
                task.status = "done"
                task.progress = 100.0
                task.speed = ""
                task.eta = ""
                task.title = task.title or safe_stem
                task.filename = final_filename
                task.size_bytes = size_bytes
                task.error = ""
                task.error_code = ""
                task.finished_at = done_ts
                task.expires_at = done_ts + (self.config.file_ttl_minutes * 60)
                final_payload = task.to_dict()
            self._broadcast_sse("task", final_payload)
        except FileNotFoundError:
            with self._lock:
                task.status = "error"
                task.error_code = "DOWNLOAD_FAILED"
                task.error = "yt-dlp executable is not available."
                task.speed = ""
                task.eta = ""
                task.finished_at = int(time.time())
                final_payload = task.to_dict()
            self._broadcast_sse("task", final_payload)
        finally:
            if proc is not None and proc.poll() is None:
                _terminate_process(proc, grace_seconds=1.5)
            with self._lock:
                if self._active_task_id == task_id:
                    self._active_task_id = None
                    self._active_proc = None
            shutil.rmtree(tmp_dir, ignore_errors=True)


class AppHTTPServer(ThreadingHTTPServer):

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        service: BackendService,
    ) -> None:
        self.service = service
        super().__init__(server_address, AppRequestHandler)

    def handle_error(self, request: Any, client_address: Any) -> None:  # noqa: ARG002
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return
        LOGGER.warning(
            "Request error from %s: %s",
            client_address,
            url_utils.sanitize_log_text(repr(exc)),
        )


class AppRequestHandler(BaseHTTPRequestHandler):
    """HTTP API, static index, Range file streaming, and SSE request handler."""

    protocol_version = "HTTP/1.1"
    server: AppHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        msg = format % args
        LOGGER.info("%s - %s", self.address_string(), url_utils.sanitize_log_text(msg))

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _send_json(
        self,
        status_code: int,
        payload: Mapping[str, Any],
        head_only: bool = False,
        close_connection: bool = False,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status_code)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if close_connection:
            self.close_connection = True
            self.send_header("Connection", "close")
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any] | None:
        max_bytes = self.server.service.config.max_request_body_bytes
        if "transfer-encoding" in {k.lower() for k in self.headers.keys()}:
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                self._send_json(
                    HTTPStatus.LENGTH_REQUIRED,
                    {"ok": False, "code": "LENGTH_REQUIRED", "error": "Content-Length header is required."},
                    close_connection=True,
                )
                return None

        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "code": "INVALID_BODY", "error": "Missing Content-Length header."},
                close_connection=True,
            )
            return None
        try:
            length = int(raw_len.strip())
        except ValueError:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "code": "INVALID_BODY", "error": "Invalid Content-Length header."},
                close_connection=True,
            )
            return None
        if length < 0:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "code": "INVALID_BODY", "error": "Negative Content-Length header."},
                close_connection=True,
            )
            return None
        if length > max_bytes:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {
                    "ok": False,
                    "code": "PAYLOAD_TOO_LARGE",
                    "error": f"Request body exceeds {max_bytes} bytes limit.",
                },
                close_connection=True,
            )
            return None

        raw_body = self.rfile.read(length)
        if len(raw_body) > max_bytes:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {
                    "ok": False,
                    "code": "PAYLOAD_TOO_LARGE",
                    "error": f"Request body exceeds {max_bytes} bytes limit.",
                },
                close_connection=True,
            )
            return None

        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "code": "INVALID_JSON", "error": "Request body must be valid UTF-8 JSON."},
            )
            return None
        if not isinstance(data, dict):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "code": "INVALID_JSON", "error": "JSON body must be an object."},
            )
            return None
        return data

    def _parsed_path(self) -> str:
        return urllib.parse.urlsplit(self.path).path

    def _serve_index(self, head_only: bool = False) -> None:
        safe_index = url_utils.resolve_safe_file(self.server.service.config.static_dir, "index.html")
        if safe_index is None:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "code": "NOT_FOUND", "error": "Frontend index.html not found."},
                head_only=head_only,
            )
            return
        data = safe_index.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def _serve_static_asset(self, rel_path: str, head_only: bool = False) -> None:
        decoded = urllib.parse.unquote(rel_path)
        if "\x00" in decoded or "\\" in decoded:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "code": "NOT_FOUND", "error": "Static asset not found."},
                head_only=head_only,
            )
            return
        base = self.server.service.config.static_dir.resolve()
        candidate_raw = base / decoded
        if candidate_raw.is_symlink():
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "code": "NOT_FOUND", "error": "Static asset not found."},
                head_only=head_only,
            )
            return
        resolved = candidate_raw.resolve()
        try:
            rel = resolved.relative_to(base)
        except ValueError:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "code": "NOT_FOUND", "error": "Static asset not found."},
                head_only=head_only,
            )
            return
        if not resolved.is_file() or any(part.startswith(".") for part in rel.parts):
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "code": "NOT_FOUND", "error": "Static asset not found."},
                head_only=head_only,
            )
            return
        mime, _ = mimetypes.guess_type(str(resolved))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
            content_type = f"{content_type}; charset=utf-8"
        data = resolved.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def _serve_file(self, raw_task_id: str, head_only: bool = False) -> None:
        if "/" in raw_task_id or "\\" in raw_task_id or ".." in raw_task_id or "%" in raw_task_id:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "code": "NOT_FOUND", "error": "File not found."},
                head_only=head_only,
            )
            return

        resolved_pair = self.server.service.resolve_task_file(raw_task_id)
        if resolved_pair is None:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "code": "NOT_FOUND", "error": "File not found."},
                head_only=head_only,
            )
            return

        task, file_path = resolved_pair
        try:
            file_size = file_path.stat().st_size
        except OSError:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "code": "NOT_FOUND", "error": "File not found."},
                head_only=head_only,
            )
            return

        ext = file_path.suffix.lower()
        content_type = (
            _MIME_OVERRIDES.get(ext) or mimetypes.guess_type(str(file_path))[0] or "application/octet-stream"
        )
        content_disp = url_utils.build_content_disposition(file_path.name)

        range_header = self.headers.get("Range")
        is_partial = False
        start = 0
        end = max(0, file_size - 1)

        if range_header is not None and range_header.strip():
            try:
                parsed_range = url_utils.parse_range_header(range_header, file_size)
            except url_utils.RangeNotSatisfiableError:
                err_body = json.dumps(
                    {"ok": False, "code": "RANGE_NOT_SATISFIABLE", "error": "Requested Range Not Satisfiable."}
                ).encode("utf-8")
                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                self._send_security_headers()
                self.send_header("Content-Range", f"bytes */{file_size}")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(err_body)))
                self.end_headers()
                if not head_only:
                    self.wfile.write(err_body)
                return
            if parsed_range is not None:
                start, end = parsed_range
                is_partial = True

        content_length = 0 if file_size == 0 else (end - start + 1)

        self.send_response(HTTPStatus.PARTIAL_CONTENT if is_partial else HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", content_disp)
        self.send_header("Cache-Control", "no-store")
        if is_partial:
            self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
        self.send_header("Content-Length", str(content_length))
        self.end_headers()

        if head_only:
            return

        sent_ok = False
        try:
            if content_length > 0:
                remaining = content_length
                with open(file_path, "rb") as handle:
                    handle.seek(start)
                    while remaining > 0:
                        chunk = handle.read(min(STREAM_CHUNK_BYTES, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
                sent_ok = remaining == 0
            else:
                sent_ok = True
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            self.close_connection = True
            return

        if sent_ok and self.server.service.config.delete_after_download:
            if (not is_partial) or (file_size > 0 and end == file_size - 1):
                self.server.service.schedule_delete_after_download(task.id, file_path.name)

    def _serve_sse(self) -> None:
        service = self.server.service
        client_q = service.subscribe_sse()
        self.close_connection = True
        try:
            self.send_response(HTTPStatus.OK)
            self._send_security_headers()
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-transform")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            def _write_event(name: str, data: dict[str, Any]) -> None:
                encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
                frame = f"event: {name}\ndata: {encoded}\n\n".encode("utf-8")
                self.wfile.write(frame)
                self.wfile.flush()

            _write_event("snapshot", service.get_snapshot_payload())

            ping_interval = float(service.config.sse_ping_interval_seconds)
            last_ping = time.monotonic()

            while not service.is_shutting_down:
                wait_for = min(1.0, max(0.05, ping_interval - (time.monotonic() - last_ping)))
                try:
                    event_name, payload = client_q.get(timeout=wait_for)
                    _write_event(event_name, payload)
                except queue.Empty:
                    now_mono = time.monotonic()
                    if now_mono - last_ping >= ping_interval:
                        last_ping = now_mono
                        _write_event("ping", {"ts": int(time.time())})
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            service.unsubscribe_sse(client_q)

    # ------------------------------------------------------------------
    # HTTP method dispatch
    # ------------------------------------------------------------------

    def do_HEAD(self) -> None:  # noqa: N802
        path = self._parsed_path()
        if path == "/":
            self._serve_index(head_only=True)
            return
        if path == "/healthz":
            self._send_json(HTTPStatus.OK, {"ok": True, "version": APP_VERSION}, head_only=True)
            return
        if path == "/api/config":
            self._send_json(HTTPStatus.OK, self.server.service.get_public_config(), head_only=True)
            return
        if path.startswith("/api/files/"):
            self._serve_file(path[len("/api/files/") :], head_only=True)
            return
        if path.startswith("/static/"):
            self._serve_static_asset(path[len("/static/") :], head_only=True)
            return
        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"ok": False, "code": "NOT_FOUND", "error": "Endpoint not found."},
            head_only=True,
        )

    def do_GET(self) -> None:  # noqa: N802
        path = self._parsed_path()
        if path == "/":
            self._serve_index(head_only=False)
            return
        if path == "/healthz":
            self._send_json(HTTPStatus.OK, {"ok": True, "version": APP_VERSION})
            return
        if path == "/api/status":
            self._send_json(HTTPStatus.OK, self.server.service.get_status())
            return
        if path == "/api/config":
            self._send_json(HTTPStatus.OK, self.server.service.get_public_config())
            return
        if path == "/api/tasks":
            self._send_json(HTTPStatus.OK, {"ok": True, "tasks": self.server.service.list_tasks()})
            return
        if path == "/api/events":
            self._serve_sse()
            return
        if path.startswith("/api/files/"):
            self._serve_file(path[len("/api/files/") :], head_only=False)
            return
        if path.startswith("/static/"):
            self._serve_static_asset(path[len("/static/") :], head_only=False)
            return
        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"ok": False, "code": "NOT_FOUND", "error": "Endpoint not found."},
        )

    def do_POST(self) -> None:  # noqa: N802
        path = self._parsed_path()
        if path == "/api/probe":
            body = self._read_json_body()
            if body is None:
                return
            raw_input = body.get("input", "")
            try:
                result = self.server.service.probe(raw_input)
            except ValueError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "code": "INVALID_URL", "error": url_utils.sanitize_log_text(str(exc))},
                )
                return
            except RateLimited412Error as exc:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "ok": False,
                        "code": "RATE_LIMITED_412",
                        "error": str(exc),
                        "cooldown_seconds": exc.cooldown_seconds,
                        "cooldown_until": exc.cooldown_until,
                    },
                )
                return
            except ProbeError as exc:
                self._send_json(
                    exc.status_code,
                    {"ok": False, "code": exc.code, "error": url_utils.sanitize_log_text(str(exc))},
                )
                return
            self._send_json(HTTPStatus.OK, result)
            return

        if path == "/api/tasks":
            body = self._read_json_body()
            if body is None:
                return
            raw_input = body.get("input", "")
            preset = body.get("preset", DEFAULT_PRESET)
            subtitles = body.get("subtitles", False)
            apple_hevc_tag = body.get("apple_hevc_tag", False)
            try:
                task_dict = self.server.service.enqueue_task(
                    raw_input=raw_input,
                    preset=preset,
                    subtitles=subtitles,
                    apple_hevc_tag=apple_hevc_tag,
                )
            except ValueError as exc:
                msg = str(exc)
                code = "INVALID_PRESET" if "preset" in msg.lower() else "INVALID_INPUT"
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "code": code, "error": url_utils.sanitize_log_text(msg)},
                )
                return
            except RateLimited412Error as exc:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "ok": False,
                        "code": "RATE_LIMITED_412",
                        "error": str(exc),
                        "cooldown_seconds": exc.cooldown_seconds,
                        "cooldown_until": exc.cooldown_until,
                    },
                )
                return
            except InsufficientStorageError as exc:
                self._send_json(
                    HTTPStatus.INSUFFICIENT_STORAGE,
                    {"ok": False, "code": "INSUFFICIENT_STORAGE", "error": str(exc)},
                )
                return
            self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "task": task_dict})
            return

        if path == "/api/cookie":
            body = self._read_json_body()
            if body is None:
                return
            cookies_txt = body.get("cookies_txt")
            if not isinstance(cookies_txt, str):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "code": "INVALID_COOKIE", "error": "Field 'cookies_txt' must be a string."},
                )
                return
            try:
                self.server.service.save_cookie(cookies_txt)
            except ValueError:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "code": "INVALID_COOKIE",
                        "error": "Invalid cookie format. Provide Netscape cookies.txt or SESSDATA=value pairs.",
                    },
                )
                return
            except OSError:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"ok": False, "code": "COOKIE_WRITE_ERROR", "error": "Failed to persist cookie file."},
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "cookie_configured": True})
            return

        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"ok": False, "code": "NOT_FOUND", "error": "Endpoint not found."},
        )

    def do_DELETE(self) -> None:  # noqa: N802
        path = self._parsed_path()
        if path == "/api/cookie":
            try:
                self.server.service.delete_cookie()
            except OSError:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"ok": False, "code": "COOKIE_DELETE_ERROR", "error": "Failed to delete cookie file."},
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "cookie_configured": False})
            return

        if path.startswith("/api/tasks/"):
            raw_task_id = path[len("/api/tasks/") :]
            if "/" in raw_task_id or "\\" in raw_task_id or ".." in raw_task_id or "%" in raw_task_id:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "code": "NOT_FOUND", "error": "Task not found."},
                )
                return
            if not self.server.service.delete_or_cancel_task(raw_task_id):
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "code": "NOT_FOUND", "error": "Task not found."},
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"ok": False, "code": "NOT_FOUND", "error": "Endpoint not found."},
        )


def create_server(config: Config | None = None, start_threads: bool = True) -> AppHTTPServer:
    cfg = config if config is not None else Config.from_env()
    service = BackendService(cfg, start_threads=start_threads)
    return AppHTTPServer((cfg.host, cfg.port), service)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    cfg = Config.from_env()
    server = create_server(cfg, start_threads=True)

    def _handle_signal(signum: int, _frame: Any) -> None:
        LOGGER.info("Received signal %d; shutting down.", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    LOGGER.info("Server listening on http://%s:%d (version %s)", cfg.host, cfg.port, APP_VERSION)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        server.service.shutdown()


if __name__ == "__main__":
    main()
