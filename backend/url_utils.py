"""URL validation, cookie normalization, log redaction, and HTTP Range helpers."""

from __future__ import annotations

import ipaddress
import re
import time
import urllib.parse
from pathlib import Path

MAX_INPUT_LENGTH = 2048
MAX_COOKIE_INPUT_LENGTH = 131072  # 128 KiB
DEFAULT_COOKIE_TTL_SECONDS = 180 * 86400

ALLOWED_HOSTS = frozenset(
    {
        "www.bilibili.com",
        "bilibili.com",
        "m.bilibili.com",
        "b23.tv",
        "bili2233.cn",
        "bili22.cn",
        "bili23.cn",
        "bili33.cn",
    }
)

# Forbidden ASCII control characters (everything < 0x20 except '\n', plus 0x7F).
_HARD_CTRL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
_ANY_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

# Hard shell injection tokens rejected outright anywhere in raw input.
_HARD_SHELL_META_RE = re.compile(r"(?:[;$`\\<>]|&&|\|\|)")
_CONSECUTIVE_PIPE_RE = re.compile(r"\|\s*\|")

# Characters never permitted inside the normalized URL token itself.
_URL_UNSAFE_RE = re.compile(r'[\x00-\x20\x7f;|$`\\<>"\'\(\)\{\}\[\]]')

# Stop characters that terminate URLs embedded in Chinese/English share text.
_URL_STOP_CHARS = (
    r"\s\u3000\u4e00-\u9fff"
    r"\uff0c\u3002\u3001\uff1b\uff1a\uff01\uff1f"
    r"【（《「『）】》」』"
    r"\]\"'<>"
)

# Detect any URI scheme present in input (e.g. http://, file://, javascript:, data:).
_SCHEME_URL_RE = re.compile(rf"([A-Za-z][A-Za-z0-9+.-]*://[^{_URL_STOP_CHARS}]+)")
_DANGEROUS_SCHEME_RE = re.compile(
    r"\b(?:file|ftp|ftps|gopher|dict|ldap|ldaps|ssh|telnet|javascript|data|vbscript|mailto):",
    re.IGNORECASE,
)

# Detect credential / email-like patterns targeting hosts (e.g. user@bilibili.com).
_CRED_HOST_RE = re.compile(r"[^\s/]+@[^\s/]+\.[A-Za-z0-9-]+")

# Detect scheme-less domain/IP/localhost URLs so we can normalize allowed hosts
# embedded in share text while never extracting BV/av IDs from disallowed hosts.
_HOST_PATH_OPT_TAIL = rf"(?::\d+)?(?:/[^{_URL_STOP_CHARS}]*)?"
_HOST_PATH_REQ_TAIL = rf"(?::\d+)?/[^{_URL_STOP_CHARS}]*"
_BARE_HOST_PATH_RE = re.compile(
    r"(?<![0-9A-Za-z_./@:-])"
    r"(?:"
    # localhost (must not match words like "localhosting")
    rf"localhost(?![A-Za-z0-9._-]){_HOST_PATH_OPT_TAIL}"
    # IPv4 literal (must not match tokens like "1.2.3.4.5" or "1.2.3.4beta")
    rf"|(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?![A-Za-z0-9._-]){_HOST_PATH_OPT_TAIL}"
    # Bracketed IPv6 literal (require >= 2 colons to avoid "[2026]" or "[01:23]")
    rf"|\[[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:]+\]{_HOST_PATH_OPT_TAIL}"
    # Generic bare domain with alphabetic or punycode TLD and explicit "/" path
    rf"|(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+"
    rf"(?:[A-Za-z]{{2,}}|xn--[A-Za-z0-9-]{{2,}}){_HOST_PATH_REQ_TAIL}"
    r")",
    re.IGNORECASE,
)

# Bare Bilibili video IDs.
_BVID_RE = re.compile(r"(?<![0-9A-Za-z_/-])(BV[0-9A-Za-z]{10})(?![0-9A-Za-z_-])")
_AVID_RE = re.compile(r"(?<![0-9A-Za-z_/-])([aA][vV][0-9]{1,12})(?![0-9A-Za-z_-])")

# Trailing Chinese/ASCII punctuation sometimes stuck to shared URLs.
_TRAILING_PUNCT = ".,;:!?)]}'\"，。、；：！？【（《「『）】》」』"

# Sensitive cookie names and headers to redact from logs and error text.
_SENSITIVE_COOKIE_KEYS = (
    "SESSDATA",
    "DedeUserID__ckMd5",
    "DedeUserID",
    "bili_jct",
    "buvid3",
    "buvid4",
    "b_nut",
    "sid",
)
_SENSITIVE_KEY_ALT = "|".join(re.escape(k) for k in _SENSITIVE_COOKIE_KEYS)

# Patterns for log sanitization.
_HEADER_COOKIE_RE = re.compile(
    r"(?i)(\b(?:set-cookie|cookie)\b\s*[:=]\s*)(['\"]?)([^\r\n'\"]+?)(\2)(?=$|[\r\n])"
)
_KV_COOKIE_RE = re.compile(
    rf"(?i)(\b(?:{_SENSITIVE_KEY_ALT})\b\s*=\s*)([^\s;,&'\"\\]+)"
)
_JSON_COOKIE_RE = re.compile(
    rf'(?i)(["\'](?:{_SENSITIVE_KEY_ALT})["\']\s*:\s*["\'])([^"\'\r\n]+)(["\'])'
)
_NETSCAPE_TSV_COOKIE_RE = re.compile(
    rf"(?im)^([^\t\r\n]+\t(?:TRUE|FALSE)\t[^\t\r\n]+\t(?:TRUE|FALSE)\t\d+\t(?:{_SENSITIVE_KEY_ALT})\t)([^\r\n]+)$"
)

# Cookie name/value validation for key=value pairs.
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_COOKIE_VALUE_RE = re.compile(r"^[A-Za-z0-9._~%+*:\/,=-]{1,4096}$")

# Safe task ID pattern.
TASK_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

# HTTP 412 detection.
_HTTP_412_RE = re.compile(
    r"(?:HTTP\s+Error\s+412|\b412\b\s*Precondition\s+Failed|status(?:\s+code)?\s*[:=]?\s*412)",
    re.IGNORECASE,
)

# Filename sanitization.
_UNSAFE_FILENAME_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]+')
_WHITESPACE_RE = re.compile(r"\s+")

# HTTP Range header pattern (single byte range only).
_RANGE_RE = re.compile(r"^\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*$", re.IGNORECASE)


class RangeNotSatisfiableError(ValueError):
    """Raised when an HTTP Range header cannot be satisfied (HTTP 416)."""


def _reject_pipe_injection(raw: str, start: int, end: int) -> None:
    """Allow safe single '|' title separators before the match; reject shell pipes."""
    if "||" in raw or _CONSECUTIVE_PIPE_RE.search(raw):
        raise ValueError("Input contains disallowed shell pipe operator.")
    if "|" in raw[start:end]:
        raise ValueError("URL contains disallowed pipe character.")
    if "|" in raw[end:]:
        raise ValueError("Input contains disallowed shell pipe after URL or ID.")
    prefix = raw[:start]
    if "|" not in prefix:
        return
    stripped_prefix = prefix.strip()
    if stripped_prefix.startswith("|") or stripped_prefix.endswith("|"):
        raise ValueError("Input contains disallowed shell pipe before URL or ID.")
    for line in prefix.splitlines():
        seg = line.strip()
        if seg and (seg.startswith("|") or seg.endswith("|")):
            raise ValueError("Input contains disallowed shell pipe before URL or ID.")


def _is_ip_literal(host: str) -> bool:
    """Return True if host is an IPv4/IPv6 literal (including integer/bracketed forms)."""
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass
    if cleaned.isdigit():
        return True
    if re.fullmatch(r"0x[0-9a-fA-F]+", cleaned):
        return True
    return False


def _validate_and_normalize_url(raw_url: str) -> str:
    """Validate a single URL string against the strict Bilibili host whitelist."""
    candidate = raw_url.strip().rstrip(_TRAILING_PUNCT)
    if not candidate:
        raise ValueError("Empty URL.")
    if len(candidate) > MAX_INPUT_LENGTH:
        raise ValueError("URL exceeds maximum allowed length.")
    if _ANY_CTRL_RE.search(candidate):
        raise ValueError("URL contains illegal control characters.")
    if _URL_UNSAFE_RE.search(candidate):
        raise ValueError("URL contains disallowed characters.")

    parsed = urllib.parse.urlsplit(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs are allowed.")

    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing credentials are not allowed.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError("URL is missing a hostname.")

    if hostname == "localhost" or hostname.endswith(".localhost") or _is_ip_literal(hostname):
        raise ValueError("Localhost and IP addresses are not allowed.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL port.") from exc
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        raise ValueError("Non-standard ports are not allowed.")

    if hostname not in ALLOWED_HOSTS:
        raise ValueError(f"Host is not in the Bilibili allowlist: {hostname}")

    path = parsed.path or ""
    if not path or path == "/":
        raise ValueError("URL must specify a video or short-link path.")

    if any(seg == ".." for seg in path.split("/")):
        raise ValueError("URL path must not contain traversal segments.")

    normalized = urllib.parse.urlunsplit(("https", hostname, path, parsed.query, ""))
    if _URL_UNSAFE_RE.search(normalized):
        raise ValueError("Normalized URL contains disallowed characters.")
    return normalized


def normalize_bilibili_url(raw_input: str) -> str:
    """Extract and normalize a Bilibili video URL or bare BV/av ID.

    Rejects empty/overlong input, illegal control characters, shell injection
    characters, credentials (user@host), private IPs, localhost, non-HTTP(S)
    schemes, and non-Bilibili hosts.
    """
    if not isinstance(raw_input, str):
        raise ValueError("Input must be a string.")

    if len(raw_input) > MAX_INPUT_LENGTH:
        raise ValueError("Input exceeds maximum allowed length.")

    if _HARD_CTRL_RE.search(raw_input):
        raise ValueError("Input contains illegal control characters.")

    stripped = raw_input.strip()
    if not stripped:
        raise ValueError("Input must not be empty.")

    # Reject embedded newlines when input starts directly with a URL or video ID.
    if "\n" in stripped:
        first_line = stripped.split("\n", 1)[0].strip()
        if re.match(
            r"^(?:[A-Za-z][A-Za-z0-9+.-]*://|BV[0-9A-Za-z]{10}|av[0-9]+)",
            first_line,
            re.IGNORECASE,
        ):
            raise ValueError("Input contains illegal newline characters.")

    if _DANGEROUS_SCHEME_RE.search(stripped):
        raise ValueError("Unsupported URL scheme.")

    if _CRED_HOST_RE.search(stripped):
        raise ValueError("Credentials or email-style addresses are not allowed.")

    if _HARD_SHELL_META_RE.search(stripped):
        raise ValueError("Input contains disallowed shell characters.")

    # 1. If any scheme:// URL exists, validate it strictly (never extract BV from a disallowed URL).
    url_match = _SCHEME_URL_RE.search(stripped)
    if url_match:
        _reject_pipe_injection(stripped, url_match.start(1), url_match.end(1))
        return _validate_and_normalize_url(url_match.group(1))

    # 2. Scheme-less host/IP/localhost path (normalize allowed hosts; reject disallowed hosts/IPs).
    bare_host_match = _BARE_HOST_PATH_RE.search(stripped)
    if bare_host_match:
        _reject_pipe_injection(stripped, bare_host_match.start(0), bare_host_match.end(0))
        return _validate_and_normalize_url(f"https://{bare_host_match.group(0)}")

    if stripped.lower() == "localhost" or _is_ip_literal(stripped):
        raise ValueError("Localhost and IP addresses are not allowed.")

    # 3. Bare BV ID.
    bv_match = _BVID_RE.search(stripped)
    if bv_match:
        _reject_pipe_injection(stripped, bv_match.start(1), bv_match.end(1))
        return f"https://www.bilibili.com/video/{bv_match.group(1)}"

    # 4. Bare av ID.
    av_match = _AVID_RE.search(stripped)
    if av_match:
        _reject_pipe_injection(stripped, av_match.start(1), av_match.end(1))
        return f"https://www.bilibili.com/video/{av_match.group(1).lower()}"

    raise ValueError("No valid Bilibili URL, BV ID, or av ID found in input.")


def detect_412(text: str) -> bool:
    """Return True when tool output indicates HTTP 412 Precondition Failed."""
    if not text:
        return False
    return bool(_HTTP_412_RE.search(text))


def sanitize_log_text(text: str) -> str:
    """Redact sensitive Bilibili cookie values and Cookie/Set-Cookie headers."""
    if not isinstance(text, str) or not text:
        return ""
    out = _NETSCAPE_TSV_COOKIE_RE.sub(r"\1[REDACTED]", text)
    out = _JSON_COOKIE_RE.sub(r"\1[REDACTED]\3", out)
    out = _KV_COOKIE_RE.sub(r"\1[REDACTED]", out)
    out = _HEADER_COOKIE_RE.sub(r"\1\2[REDACTED]\4", out)
    return out


def _is_allowed_cookie_domain(domain: str) -> bool:
    """Allow only bilibili.com and its subdomains."""
    raw = domain
    if raw.startswith("#HttpOnly_"):
        raw = raw[len("#HttpOnly_") :]
    raw = raw.lower()
    if not raw or any(c.isspace() for c in raw):
        return False
    if raw in ("bilibili.com", ".bilibili.com"):
        return True
    return raw.endswith(".bilibili.com") and len(raw) > len(".bilibili.com")


def _parse_netscape_line(line: str) -> str | None:
    """Validate a single Netscape TSV cookie line.

    Returns the cleaned line if it belongs to bilibili.com, or None if it is a
    valid Netscape line for another unrelated domain. Raises ValueError on
    malformed lines.
    """
    parts = line.split("\t")
    if len(parts) != 7:
        raise ValueError("Invalid Netscape cookie entry.")
    domain, flag, path, secure, expiration, name, value = parts

    if any(_ANY_CTRL_RE.search(field) for field in parts):
        raise ValueError("Cookie entry contains illegal control characters.")

    if flag not in ("TRUE", "FALSE") or secure not in ("TRUE", "FALSE"):
        raise ValueError("Invalid Netscape boolean flag.")
    if not path.startswith("/"):
        raise ValueError("Invalid Netscape cookie path.")
    if not expiration.isdigit():
        raise ValueError("Invalid Netscape cookie expiration.")
    if not _COOKIE_NAME_RE.fullmatch(name):
        raise ValueError("Invalid cookie name.")
    if not value or not _COOKIE_VALUE_RE.fullmatch(value):
        raise ValueError("Invalid cookie value.")

    if not _is_allowed_cookie_domain(domain):
        return None

    return "\t".join((domain, flag, path, secure, expiration, name, value))


def normalize_cookies_to_netscape(raw_text: str, now_ts: int | None = None) -> str:
    """Validate and convert Netscape cookies.txt or key=value cookies to Netscape format.

    Never echoes input cookie values in error messages. Prevents newline and tab
    injection into the generated Netscape file.
    """
    if not isinstance(raw_text, str):
        raise ValueError("Invalid cookie input.")
    if len(raw_text) > MAX_COOKIE_INPUT_LENGTH:
        raise ValueError("Cookie input exceeds maximum allowed size.")
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", raw_text):
        raise ValueError("Cookie input contains illegal control characters.")

    stripped = raw_text.strip()
    if not stripped:
        raise ValueError("Cookie input must not be empty.")

    header = "# Netscape HTTP Cookie File"
    expiry = str((int(time.time()) if now_ts is None else int(now_ts)) + DEFAULT_COOKIE_TTL_SECONDS)

    lines = raw_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    non_empty_lines = [ln for ln in lines if ln.strip()]
    has_netscape_header = non_empty_lines[0].strip().startswith(
        ("# Netscape HTTP Cookie File", "# HTTP Cookie File")
    )
    has_tsv_cookie_line = any(
        ln.count("\t") == 6 for ln in non_empty_lines if not ln.startswith("# ") and ln != "#"
    )

    output_lines: list[str] = [header]

    if has_netscape_header or has_tsv_cookie_line:
        for line in non_empty_lines:
            if line.startswith("#") and not line.startswith("#HttpOnly_"):
                continue
            cleaned = _parse_netscape_line(line)
            if cleaned is not None:
                output_lines.append(cleaned)
        if len(output_lines) <= 1:
            raise ValueError("No valid Bilibili cookies found in Netscape file.")
        return "\n".join(output_lines) + "\n"

    # Key=value format (e.g. "SESSDATA=xxx; bili_jct=yyy" or optional "Cookie: ..." prefix).
    # Reject any embedded tab or newline injection while allowing trailing clipboard newline.
    if "\t" in stripped or "\r" in stripped or "\n" in stripped:
        raise ValueError("Invalid characters in cookie key-value input.")

    kv_source = stripped
    if kv_source.lower().startswith("cookie:"):
        kv_source = kv_source[7:].strip()

    seen: dict[str, str] = {}
    for item in kv_source.split(";"):
        part = item.strip()
        if not part:
            continue
        if "=" not in part:
            raise ValueError("Malformed cookie key-value pair.")
        name, value = part.split("=", 1)
        name = name.strip()
        value = value.strip()
        if not _COOKIE_NAME_RE.fullmatch(name) or not _COOKIE_VALUE_RE.fullmatch(value):
            raise ValueError("Invalid cookie key or value characters.")
        if any(ch in name or ch in value for ch in ("\t", "\r", "\n")):
            raise ValueError("Illegal delimiter in cookie pair.")
        seen[name] = value

    if not seen:
        raise ValueError("No valid cookie pairs found.")

    for name, value in seen.items():
        output_lines.append(f".bilibili.com\tTRUE\t/\tTRUE\t{expiry}\t{name}\t{value}")

    return "\n".join(output_lines) + "\n"


def sanitize_filename(name: str, max_chars: int = 100, max_bytes: int = 160) -> str:
    """Produce a safe, cross-platform filename stem without path separators."""
    if not isinstance(name, str):
        return "video"
    cleaned = _UNSAFE_FILENAME_RE.sub("_", name)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip(" ._")
    cleaned = cleaned.replace("..", "_")
    if not cleaned:
        return "video"
    cleaned = cleaned[:max_chars].strip(" ._")
    while cleaned and len(cleaned.encode("utf-8")) > max_bytes:
        cleaned = cleaned[:-1].strip(" ._")
    return cleaned or "video"


def build_content_disposition(filename: str) -> str:
    """Build an RFC 5987 attachment Content-Disposition header value."""
    safe_base = Path(filename).name
    safe_base = _ANY_CTRL_RE.sub("", safe_base).replace('"', "_").replace("\\", "_")
    if not safe_base:
        safe_base = "download.bin"

    stem = Path(safe_base).stem
    suffix = Path(safe_base).suffix
    ascii_stem = "".join(c if 0x20 <= ord(c) < 0x7F and c not in '"\\;' else "_" for c in stem).strip(" ._")
    ascii_suffix = "".join(c if 0x20 <= ord(c) < 0x7F and c not in '"\\;' else "" for c in suffix)
    ascii_name = f"{ascii_stem or 'video'}{ascii_suffix}"
    encoded = urllib.parse.quote(safe_base, safe="-._~")
    return f'attachment; filename="{ascii_name}"; filename*=UTF-8\'\'{encoded}'


def parse_range_header(range_header: str | None, file_size: int) -> tuple[int, int] | None:
    """Parse a single HTTP byte Range header.

    Returns (start, end) inclusive, None if header is absent, or raises
    RangeNotSatisfiableError (HTTP 416) for invalid/out-of-bounds ranges.
    """
    if range_header is None or not range_header.strip():
        return None
    if file_size <= 0:
        raise RangeNotSatisfiableError("File is empty.")
    if "," in range_header:
        raise RangeNotSatisfiableError("Multiple byte ranges are not supported.")

    match = _RANGE_RE.match(range_header)
    if not match:
        raise RangeNotSatisfiableError("Malformed Range header.")

    start_str, end_str = match.group(1), match.group(2)
    if not start_str and not end_str:
        raise RangeNotSatisfiableError("Empty byte range.")

    if not start_str:
        suffix_len = int(end_str)
        if suffix_len <= 0:
            raise RangeNotSatisfiableError("Suffix range length must be positive.")
        if suffix_len >= file_size:
            return (0, file_size - 1)
        return (file_size - suffix_len, file_size - 1)

    start = int(start_str)
    if start >= file_size:
        raise RangeNotSatisfiableError("Range start exceeds file size.")

    if not end_str:
        return (start, file_size - 1)

    end = int(end_str)
    if end < start:
        raise RangeNotSatisfiableError("Range end precedes range start.")

    return (start, min(end, file_size - 1))


def resolve_safe_file(base_dir: Path, filename: str) -> Path | None:
    """Resolve a direct child regular file inside base_dir without symlink/path escapes."""
    if not filename or "/" in filename or "\\" in filename or "\x00" in filename:
        return None
    if filename in (".", "..") or filename.startswith("."):
        return None

    base = base_dir.resolve()
    raw_target = base / filename
    if raw_target.is_symlink():
        return None

    resolved = raw_target.resolve()
    try:
        resolved.relative_to(base)
    except ValueError:
        return None
    if resolved.parent != base:
        return None
    if not resolved.is_file():
        return None
    return resolved
