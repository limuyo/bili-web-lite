"""Standard-library unittest suite for backend/url_utils.py and backend/app.py."""

from __future__ import annotations

import ast
import http.client
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import typing
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

# Allow running from repository root without installing a package.
REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import app as backend_app  # noqa: E402
import url_utils  # noqa: E402

DiskUsage = namedtuple("DiskUsage", ["total", "used", "free"])


class _FakePopen:
    """Controllable mock for subprocess.Popen."""

    def __init__(
        self,
        cmd: list[str],
        lines: list[str],
        returncode: int = 0,
        output_file_name: str | None = None,
        output_bytes: bytes = b"fake-mp4-data",
        delay_per_line: float = 0.0,
        block_event: threading.Event | None = None,
    ) -> None:
        self.cmd = cmd
        self._lines = list(lines)
        self._final_rc = returncode
        self.returncode: int | None = None
        self.terminated = False
        self.killed = False
        self._block_event = block_event
        self._delay = delay_per_line
        self._output_file_name = output_file_name
        self._output_bytes = output_bytes
        self.stdout = self._iter_lines()

    def _find_tmp_dir(self) -> Path | None:
        if "-o" in self.cmd:
            idx = self.cmd.index("-o")
            if idx + 1 < len(self.cmd):
                return Path(self.cmd[idx + 1]).parent
        return None

    def _iter_lines(self):
        for line in self._lines:
            if self.terminated or self.killed:
                break
            if self._delay > 0:
                time.sleep(self._delay)
            yield line + "\n"
        if self._block_event is not None:
            while not self._block_event.wait(timeout=0.05):
                if self.terminated or self.killed:
                    break
        if not self.terminated and not self.killed and self._final_rc == 0 and self._output_file_name:
            tmp_dir = self._find_tmp_dir()
            if tmp_dir is not None:
                tmp_dir.mkdir(parents=True, exist_ok=True)
                (tmp_dir / self._output_file_name).write_bytes(self._output_bytes)
        if self.returncode is None:
            self.returncode = -15 if self.terminated else (-9 if self.killed else self._final_rc)

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = -15
        if self._block_event is not None:
            self._block_event.set()

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9
        if self._block_event is not None:
            self._block_event.set()

    def wait(self, timeout: float | None = None) -> int:  # noqa: ARG002
        if self.returncode is None:
            self.returncode = -15 if self.terminated else self._final_rc
        return self.returncode


class TestUrlUtils(unittest.TestCase):
    """Tests for URL extraction, normalization, malicious input rejection, cookies, and Range."""

    def test_valid_hosts_and_http_upgrade(self) -> None:
        cases = [
            (
                "http://www.bilibili.com/video/BV1xx411c7mD?p=2#reply10",
                "https://www.bilibili.com/video/BV1xx411c7mD?p=2",
            ),
            (
                "https://bilibili.com/video/BV1xx411c7mD/",
                "https://bilibili.com/video/BV1xx411c7mD/",
            ),
            (
                "http://m.bilibili.com/video/BV1xx411c7mD",
                "https://m.bilibili.com/video/BV1xx411c7mD",
            ),
            ("http://b23.tv/abc1234", "https://b23.tv/abc1234"),
            ("https://bili2233.cn/xyz987", "https://bili2233.cn/xyz987"),
            ("https://bili22.cn/short1", "https://bili22.cn/short1"),
            ("http://bili23.cn/short2", "https://bili23.cn/short2"),
            ("https://bili33.cn/short3", "https://bili33.cn/short3"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(url_utils.normalize_bilibili_url(raw), expected)

    def test_share_text_and_bare_ids(self) -> None:
        share = "【超清测试】快来看这个精彩视频 https://b23.tv/aBc1234，"
        self.assertEqual(url_utils.normalize_bilibili_url(share), "https://b23.tv/aBc1234")
        pipe_share = "【洛天依 | 4K】霜雪千年 https://b23.tv/9xYzAbC"
        self.assertEqual(url_utils.normalize_bilibili_url(pipe_share), "https://b23.tv/9xYzAbC")
        cjk_adjacent = "https://bili2233.cn/test123真的绝了！"
        self.assertEqual(url_utils.normalize_bilibili_url(cjk_adjacent), "https://bili2233.cn/test123")
        multiline_share = "【标题】\nhttps://www.bilibili.com/video/BV1xx411c7mD"
        self.assertEqual(
            url_utils.normalize_bilibili_url(multiline_share),
            "https://www.bilibili.com/video/BV1xx411c7mD",
        )
        self.assertEqual(
            url_utils.normalize_bilibili_url("BV1xx411c7mD"),
            "https://www.bilibili.com/video/BV1xx411c7mD",
        )
        self.assertEqual(
            url_utils.normalize_bilibili_url("av170001"),
            "https://www.bilibili.com/video/av170001",
        )
        self.assertEqual(
            url_utils.normalize_bilibili_url("AV170001"),
            "https://www.bilibili.com/video/av170001",
        )

    def test_fullwidth_brackets_colon_ideographic_comma_and_bare_hosts(self) -> None:
        cases = [
            # All 5 left fullwidth brackets + ideographic comma + fullwidth colon (with scheme)
            ("https://b23.tv/abc【标题】", "https://b23.tv/abc"),
            ("https://b23.tv/abc（标题）", "https://b23.tv/abc"),
            ("https://b23.tv/abc《标题》", "https://b23.tv/abc"),
            ("https://b23.tv/abc「标题」", "https://b23.tv/abc"),
            ("https://b23.tv/abc『标题』", "https://b23.tv/abc"),
            ("https://b23.tv/abc、下一个", "https://b23.tv/abc"),
            ("https://b23.tv/abc：说明文字", "https://b23.tv/abc"),
            # All 5 right fullwidth brackets
            ("【https://b23.tv/abc】", "https://b23.tv/abc"),
            ("（https://b23.tv/abc）", "https://b23.tv/abc"),
            ("《https://b23.tv/abc》", "https://b23.tv/abc"),
            ("「https://b23.tv/abc」", "https://b23.tv/abc"),
            ("『https://b23.tv/abc』", "https://b23.tv/abc"),
            # Scheme-less allowed hosts adjacent to Chinese text and punctuation
            ("看这个b23.tv/abc999太强了", "https://b23.tv/abc999"),
            ("看这个bili2233.cn/xyz123【测试】", "https://bili2233.cn/xyz123"),
            ("看这个b23.tv/abc999（4K）", "https://b23.tv/abc999"),
            ("看这个b23.tv/abc999《MV》", "https://b23.tv/abc999"),
            ("看这个b23.tv/abc999「精选」", "https://b23.tv/abc999"),
            ("看这个b23.tv/abc999『官方』", "https://b23.tv/abc999"),
            ("链接：b23.tv/abc999、推荐", "https://b23.tv/abc999"),
            ("链接：b23.tv/abc999：高清", "https://b23.tv/abc999"),
            (
                "分享www.bilibili.com/video/BV1xx411c7mD?p=2给你",
                "https://www.bilibili.com/video/BV1xx411c7mD?p=2",
            ),
            # Single and multiple safe '|' title separators before bare BV/av/host
            ("【洛天依 | 4K】BV1xx411c7mD", "https://www.bilibili.com/video/BV1xx411c7mD"),
            ("【A | B | C】av170001", "https://www.bilibili.com/video/av170001"),
            ("【洛天依 | 4K | 官方】b23.tv/abc999", "https://b23.tv/abc999"),
            # False-positive regressions (scores, versions, timestamps, years, localhosting, IPv4-like)
            ("评分9.8/10 BV1xx411c7mD", "https://www.bilibili.com/video/BV1xx411c7mD"),
            ("【v2.0/4K】BV1xx411c7mD", "https://www.bilibili.com/video/BV1xx411c7mD"),
            ("合集[01:23]BV1xx411c7mD", "https://www.bilibili.com/video/BV1xx411c7mD"),
            ("[2026]BV1xx411c7mD", "https://www.bilibili.com/video/BV1xx411c7mD"),
            ("【localhosting教程】BV1xx411c7mD", "https://www.bilibili.com/video/BV1xx411c7mD"),
            ("版本1.2.3.4.5 BV1xx411c7mD", "https://www.bilibili.com/video/BV1xx411c7mD"),
            ("1.2.3.4beta BV1xx411c7mD", "https://www.bilibili.com/video/BV1xx411c7mD"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(url_utils.normalize_bilibili_url(raw), expected)

        for ch in "【（《「『）】》」』：、":
            self.assertIn(ch, url_utils._TRAILING_PUNCT)

    def test_reject_blind_ablation_malicious_inputs(self) -> None:
        bad_cases = [
            "https://b23.tv/abc|id",
            "b23.tv/abc|id",
            "id | https://b23.tv/abc",
            "id | b23.tv/abc",
            "id | BV1xx411c7mD",
            "| 标题 BV1xx411c7mD",
            "BV1xx411c7mD | ls",
            "看这个b23.tv/abc999太强了 | id",
            "【A || B】BV1xx411c7mD",
            "【A | | B】BV1xx411c7mD",
            "【标题;ls】BV1xx411c7mD",
            "【标题;ls】https://b23.tv/abc",
            "BV1xx411c7mD;ls",
            "/dir/b23.tv/abc",
            "//b23.tv/abc",
            "看这个myb23.tv/abc999太强了",
            "看这个evil.com/abc太强了",
            "evil.com/BV1xx411c7mD",
            "evil.bilibili.com/video/BV1xx411c7mD",
            "127.0.0.1/video/BV1xx411c7mD",
            "[::1]/video/BV1xx411c7mD",
            "localhost:8080/video/BV1xx411c7mD",
            "user@bilibili.com/video/BV1xx411c7mD",
            "user@b23.tv/abc",
            "file:///etc/passwd",
        ]
        for raw in bad_cases:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    url_utils.normalize_bilibili_url(raw)

        # Direct sanity check for module-level _reject_pipe_injection helper.
        url_utils._reject_pipe_injection("【A | B】BV1xx411c7mD", 7, 19)
        with self.assertRaises(ValueError):
            url_utils._reject_pipe_injection("id | https://b23.tv/abc", 5, 23)

    def test_reject_malicious_inputs(self) -> None:
        bad_inputs = [
            "",
            "   ",
            "http://127.0.0.1/video/BV1xx411c7mD",
            "http://10.0.0.1/test",
            "http://172.16.0.5/test",
            "http://192.168.1.1/test",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/video/BV1xx411c7mD",
            "http://localhost:8080/video/BV1xx411c7mD",
            "localhost",
            "127.0.0.1",
            "file:///etc/passwd",
            "ftp://www.bilibili.com/video/BV1xx411c7mD",
            "javascript:alert(1)",
            "https://evil.com/video/BV1xx411c7mD",
            "https://bilibili.com.evil.com/video/BV1xx411c7mD",
            "https://fakebilibili.com/video/BV1xx411c7mD",
            "https://user:pass@www.bilibili.com/video/BV1xx411c7mD",
            "https://evil.com@www.bilibili.com/video/BV1xx411c7mD",
            "user@bilibili.com",
            "https://www.bilibili.com:8443/video/BV1xx411c7mD",
            "https://www.bilibili.com/video/BV1xx411c7mD;rm -rf /",
            "https://www.bilibili.com/video/BV1xx411c7mD|id",
            "https://www.bilibili.com/video/BV1xx411c7mD | id",
            "https://www.bilibili.com/video/BV1xx411c7mD && whoami",
            "https://www.bilibili.com/video/BV1xx411c7mD$(whoami)",
            "https://www.bilibili.com/video/BV1xx411c7mD`id`",
            "BV1xx411c7mD && whoami",
            "https://www.bilibili.com/video/BV1xx411c7mD\x00abc",
            "https://www.bilibili.com/video/BV1xx411c7mD\r\nX-Injected: 1",
            "https://www.bilibili.com/video/BV1xx411c7mD\nrm -rf /",
            "https://www.bilibili.com/../etc/passwd",
            "https://www.bilibili.com/",
            "https://b23.tv/",
            "https://www.bilibili.com/video/" + "a" * 2100,
        ]
        for raw in bad_inputs:
            with self.subTest(raw=raw[:60]):
                with self.assertRaises(ValueError):
                    url_utils.normalize_bilibili_url(raw)

    def test_sanitize_log_text(self) -> None:
        raw = (
            "Cookie: SESSDATA=test_secret_123; DedeUserID=test_uid_998877; bili_jct=test_csrf_abc\n"
            "Set-Cookie: SESSDATA=test_another_secret; HttpOnly\n"
            '{"SESSDATA": "test_json_secret", "bili_jct": "test_json_csrf"}\n'
            ".bilibili.com\tTRUE\t/\tTRUE\t1893456000\tSESSDATA\ttest_tsv_secret_val\n"
        )
        sanitized = url_utils.sanitize_log_text(raw)
        for secret in (
            "test_secret_123",
            "test_uid_998877",
            "test_csrf_abc",
            "test_another_secret",
            "test_json_secret",
            "test_json_csrf",
            "test_tsv_secret_val",
        ):
            self.assertNotIn(secret, sanitized)
        self.assertIn("[REDACTED]", sanitized)

    def test_cookie_normalization_and_injection_rejection(self) -> None:
        kv = "SESSDATA=test_abc%2C123*xyz; bili_jct=test_tok_456; DedeUserID=test_uid_42\r\n"
        out = url_utils.normalize_cookies_to_netscape(kv, now_ts=1700000000)
        lines = out.strip().splitlines()
        self.assertEqual(lines[0], "# Netscape HTTP Cookie File")
        self.assertEqual(len(lines), 4)
        for row in lines[1:]:
            cols = row.split("\t")
            self.assertEqual(len(cols), 7)
            self.assertEqual(cols[0], ".bilibili.com")

        netscape = (
            "# Netscape HTTP Cookie File\n"
            "#HttpOnly_.bilibili.com\tTRUE\t/\tTRUE\t1893456000\tSESSDATA\ttest_myval123\n"
            ".other-site.example\tTRUE\t/\tTRUE\t1893456000\tsid\ttest_ignored\n"
        )
        cleaned = url_utils.normalize_cookies_to_netscape(netscape)
        self.assertIn("#HttpOnly_.bilibili.com", cleaned)
        self.assertNotIn("other-site.example", cleaned)

        for bad in (
            "SESSDATA=test_sec123\tTRUE\t/\tTRUE\t0\tevil\t1",
            "SESSDATA=test_sec123\r\n.evil.com\tTRUE\t/\tTRUE\t0\tx\ty",
            "SESSDATA=test_sec123\nbili_jct=test_abc",
            "SESSDATA=test_sec\x00123",
            "# Netscape HTTP Cookie File\n.evil.com\tTRUE\t/\tTRUE\t0\tfoo\tbar\n",
            "   ",
        ):
            with self.subTest(bad=bad[:30]):
                with self.assertRaises(ValueError) as ctx:
                    url_utils.normalize_cookies_to_netscape(bad)
                self.assertNotIn("test_sec123", str(ctx.exception))

    def test_range_header_parsing(self) -> None:
        self.assertIsNone(url_utils.parse_range_header(None, 100))
        self.assertEqual(url_utils.parse_range_header("bytes=0-9", 100), (0, 9))
        self.assertEqual(url_utils.parse_range_header("bytes=5-5", 100), (5, 5))
        self.assertEqual(url_utils.parse_range_header("bytes=90-999", 100), (90, 99))
        self.assertEqual(url_utils.parse_range_header("bytes=50-", 100), (50, 99))
        self.assertEqual(url_utils.parse_range_header("bytes=-10", 100), (90, 99))
        self.assertEqual(url_utils.parse_range_header("bytes=-500", 100), (0, 99))

        invalid_cases = [
            ("bytes=100-105", 100),
            ("bytes=100-", 100),
            ("bytes=20-10", 100),
            ("bytes=-0", 100),
            ("bytes=-", 100),
            ("bytes=abc-def", 100),
            ("items=0-5", 100),
            ("bytes=0-1,2-3", 100),
            ("bytes=0-0", 0),
        ]
        for hdr, size in invalid_cases:
            with self.subTest(hdr=hdr, size=size):
                with self.assertRaises(url_utils.RangeNotSatisfiableError):
                    url_utils.parse_range_header(hdr, size)

    def test_content_disposition_rfc5987(self) -> None:
        hdr = url_utils.build_content_disposition("abc123_中文标题.mp4")
        self.assertIn("attachment;", hdr)
        self.assertIn('filename="', hdr)
        self.assertIn("filename*=UTF-8''abc123_%E4%B8%AD%E6%96%87%E6%A0%87%E9%A2%98.mp4", hdr)

    def test_preset_download_commands_no_transcoding(self) -> None:
        cfg = backend_app.Config(data_dir=Path("/tmp/d"), cookie_file=Path("/tmp/c.txt"))
        tmp_dir = Path("/tmp/d/.tmp/t1")
        for preset in ("1080p_avc", "720p", "best", "audio_m4a"):
            task = backend_app.TaskRecord(
                id="t1",
                url="https://www.bilibili.com/video/BV1xx411c7mD",
                preset=preset,
            )
            cmd = backend_app.build_download_command(cfg, task, tmp_dir, has_cookie=True)
            self.assertNotIn("--recode-video", cmd)
            self.assertIn("--cache-dir", cmd)
            self.assertIn("/tmp/yt-dlp-cache", cmd)
            self.assertIn("--no-playlist", cmd)
            self.assertIn("--cookies", cmd)
            self.assertEqual(cmd[-2:], ["--", task.url])
            if preset == "audio_m4a":
                self.assertIn("--extract-audio", cmd)
                self.assertIn("m4a", cmd)
            else:
                self.assertIn("--remux-video", cmd)
                self.assertTrue(any("-c copy" in arg for arg in cmd))

        # apple_hevc_tag must only attach -tag:v hvc1 for preset == "best".
        for preset, expect_hvc1 in (("1080p_avc", False), ("720p", False), ("best", True), ("audio_m4a", False)):
            task = backend_app.TaskRecord(
                id="t2",
                url="https://www.bilibili.com/video/BV1xx411c7mD",
                preset=preset,
                apple_hevc_tag=True,
            )
            cmd = backend_app.build_download_command(cfg, task, tmp_dir, has_cookie=False)
            self.assertEqual(any("-tag:v hvc1" in arg for arg in cmd), expect_hvc1)

        # Verify shared contract defaults.
        with mock.patch.dict(os.environ, {}, clear=True):
            defaults = backend_app.Config.from_env()
        self.assertEqual(defaults.data_dir, Path("/data/downloads"))
        self.assertEqual(defaults.cookie_file, Path("/data/secrets/cookies.txt"))
        self.assertEqual(defaults.cooldown_412_seconds, 300)
        self.assertEqual(defaults.min_free_mb, 2048)

    def test_env_defaults_match_config_from_env(self) -> None:
        expected_env_defaults = {
            "DATA_DIR": "/data/downloads",
            "COOKIE_FILE": "/data/secrets/cookies.txt",
            "FILE_TTL_MINUTES": 120,
            "TMP_TTL_MINUTES": 30,
            "MIN_FREE_MB": 2048,
            "MAX_FILESIZE_MB": 2048,
            "COOLDOWN_412_SECONDS": 300,
            "DELETE_AFTER_DOWNLOAD": False,
        }
        self.assertEqual(backend_app.ENV_DEFAULTS, expected_env_defaults)

        with mock.patch.dict(os.environ, {}, clear=True):
            cfg = backend_app.Config.from_env()
        direct = backend_app.Config()
        for inst in (cfg, direct):
            self.assertEqual(inst.data_dir, Path(backend_app.ENV_DEFAULTS["DATA_DIR"]))
            self.assertEqual(inst.cookie_file, Path(backend_app.ENV_DEFAULTS["COOKIE_FILE"]))
            self.assertEqual(inst.file_ttl_minutes, backend_app.ENV_DEFAULTS["FILE_TTL_MINUTES"])
            self.assertEqual(inst.tmp_ttl_minutes, backend_app.ENV_DEFAULTS["TMP_TTL_MINUTES"])
            self.assertEqual(inst.min_free_mb, backend_app.ENV_DEFAULTS["MIN_FREE_MB"])
            self.assertEqual(inst.max_filesize_mb, backend_app.ENV_DEFAULTS["MAX_FILESIZE_MB"])
            self.assertEqual(inst.cooldown_412_seconds, backend_app.ENV_DEFAULTS["COOLDOWN_412_SECONDS"])
            self.assertIs(inst.delete_after_download, backend_app.ENV_DEFAULTS["DELETE_AFTER_DOWNLOAD"])

    def test_contract_constants_ast_literal_eval(self) -> None:
        tree = ast.parse((BACKEND_DIR / "app.py").read_text(encoding="utf-8"))
        extracted: dict[str, object] = {}
        targets = {"PRESET_NAMES", "TASK_STATUSES", "ENV_DEFAULTS", "API_REQUEST_FIELDS"}
        for node in tree.body:
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id in targets:
                self.assertIsNotNone(node.value)
                extracted[node.target.id] = ast.literal_eval(node.value)
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id in targets:
                        extracted[tgt.id] = ast.literal_eval(node.value)

        self.assertEqual(set(extracted.keys()), targets)
        self.assertEqual(extracted["PRESET_NAMES"], ("1080p_avc", "720p", "best", "audio_m4a"))
        self.assertEqual(
            extracted["TASK_STATUSES"],
            ("queued", "downloading", "muxing", "done", "error", "canceled"),
        )
        self.assertEqual(
            extracted["API_REQUEST_FIELDS"],
            {
                "/api/probe": ("input",),
                "/api/tasks": ("input", "preset", "subtitles", "apple_hevc_tag"),
                "/api/cookie": ("cookies_txt",),
            },
        )
        self.assertEqual(extracted["ENV_DEFAULTS"], backend_app.ENV_DEFAULTS)
        self.assertEqual(extracted["PRESET_NAMES"], backend_app.PRESET_NAMES)
        self.assertEqual(extracted["TASK_STATUSES"], backend_app.TASK_STATUSES)
        self.assertEqual(extracted["API_REQUEST_FIELDS"], backend_app.API_REQUEST_FIELDS)
        self.assertEqual(set(backend_app.ProbeRequest.__annotations__), {"input"})
        self.assertEqual(
            set(backend_app.TaskCreateRequest.__annotations__),
            {"input", "preset", "subtitles", "apple_hevc_tag"},
        )
        self.assertEqual(set(backend_app.CookieRequest.__annotations__), {"cookies_txt"})
        self.assertEqual(backend_app.TaskRecord.__annotations__["preset"], "PresetName")
        self.assertEqual(backend_app.TaskRecord.__annotations__["status"], "TaskStatus")

    def test_probe_subprocess_cwd_tmp_shell_false_and_cache_dir(self) -> None:
        tmpdir = Path(tempfile.mkdtemp(prefix="bili_probe_test_"))
        try:
            cfg = backend_app.Config(
                data_dir=tmpdir / "data",
                cookie_file=tmpdir / "secrets" / "cookies.txt",
            )
            svc = backend_app.BackendService(cfg, start_threads=False)
            fake_json = json.dumps({"id": "BV1xx411c7mD", "title": "t", "uploader": "u", "duration": 10})
            with mock.patch("subprocess.run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(
                    args=["yt-dlp"], returncode=0, stdout=fake_json, stderr=""
                )
                svc.probe("BV1xx411c7mD")
            self.assertEqual(mock_run.call_count, 1)
            cmd = mock_run.call_args.args[0]
            kwargs = mock_run.call_args.kwargs
            self.assertEqual(kwargs.get("cwd"), "/tmp")
            self.assertIs(kwargs.get("shell"), False)
            self.assertIn("--cache-dir", cmd)
            cache_idx = cmd.index("--cache-dir")
            self.assertEqual(cmd[cache_idx + 1], backend_app.YTDLP_CACHE_DIR)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestBackendHTTPAndCleanup(unittest.TestCase):
    """Integration tests running a real ThreadingHTTPServer on an ephemeral port."""

    def setUp(self) -> None:
        self._tmpdir = Path(tempfile.mkdtemp(prefix="bili_test_"))
        self.data_dir = self._tmpdir / "data"
        self.cookie_file = self.data_dir / "secrets" / "cookies.txt"
        self.static_dir = self._tmpdir / "static"
        self.static_dir.mkdir(parents=True, exist_ok=True)
        (self.static_dir / "index.html").write_text("<!doctype html><h1>OK</h1>", encoding="utf-8")

        self.config = backend_app.Config(
            host="127.0.0.1",
            port=0,
            data_dir=self.data_dir,
            cookie_file=self.cookie_file,
            static_dir=self.static_dir,
            min_free_mb=1,
            file_ttl_minutes=120,
            tmp_ttl_minutes=30,
            cooldown_412_seconds=300,
            cleanup_interval_seconds=3600,
            sse_ping_interval_seconds=1,
            max_request_body_bytes=262144,
        )
        self.server = backend_app.create_server(self.config, start_threads=True)
        self.port = self.server.server_address[1]
        self._server_thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
        )
        self._server_thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server.service.shutdown()
        self._server_thread.join(timeout=3.0)
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        hdrs = dict(headers or {})
        payload: bytes | None = None
        if isinstance(body, dict):
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            payload = body
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, resp.headers, data
        finally:
            conn.close()

    def _wait_task_status(self, task_id: str, targets: set[str], timeout: float = 5.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status, _, data = self._request("GET", "/api/tasks")
            self.assertEqual(status, 200)
            for item in json.loads(data)["tasks"]:
                if item["id"] == task_id and item["status"] in targets:
                    return item
            time.sleep(0.05)
        self.fail(f"Task {task_id} did not reach {targets} within {timeout}s")

    def test_healthz_index_and_status(self) -> None:
        st, hdrs, body = self._request("GET", "/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"ok": True, "version": "1.0.0"})
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
        self.assertIsNone(hdrs.get("Access-Control-Allow-Origin"))

        st, hdrs, body = self._request("GET", "/")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")
        self.assertIn(b"<h1>OK</h1>", body)

        (self.static_dir / "index.html").unlink()
        st, _, body = self._request("GET", "/")
        self.assertEqual(st, 404)
        self.assertFalse(json.loads(body)["ok"])

        st, _, body = self._request("GET", "/api/status")
        self.assertEqual(st, 200)
        payload = json.loads(body)
        for key in (
            "ok",
            "version",
            "cookie_configured",
            "disk_free_mb",
            "disk_total_mb",
            "min_free_mb",
            "file_ttl_minutes",
            "cooldown_until",
            "active_task_id",
            "queue_length",
        ):
            self.assertIn(key, payload)
        self.assertFalse(payload["cookie_configured"])
        self.assertIsNone(payload["cooldown_until"])

    def test_public_config_endpoint_get_head_post_and_no_secret_leak(self) -> None:
        hints = typing.get_type_hints(backend_app.BackendService.get_public_config)
        self.assertIs(hints["return"], backend_app.PublicConfigResponse)

        secret_val = "test_secret_cfg_leak_999"
        self.server.service.save_cookie(f"SESSDATA={secret_val}")

        st, hdrs, body = self._request("GET", "/api/config")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
        self.assertIsNone(hdrs.get("Access-Control-Allow-Origin"))

        payload = json.loads(body)
        expected_keys = {
            "ok",
            "file_ttl_minutes",
            "tmp_ttl_minutes",
            "min_free_mb",
            "max_filesize_mb",
            "cooldown_412_seconds",
            "delete_after_download",
            "presets",
            "allowed_hosts",
        }
        self.assertEqual(set(payload.keys()), expected_keys)
        self.assertIs(payload["ok"], True)
        for int_key in (
            "file_ttl_minutes",
            "tmp_ttl_minutes",
            "min_free_mb",
            "max_filesize_mb",
            "cooldown_412_seconds",
        ):
            self.assertIsInstance(payload[int_key], int)
            self.assertNotIsInstance(payload[int_key], bool)
        self.assertEqual(payload["file_ttl_minutes"], self.config.file_ttl_minutes)
        self.assertEqual(payload["tmp_ttl_minutes"], self.config.tmp_ttl_minutes)
        self.assertEqual(payload["min_free_mb"], self.config.min_free_mb)
        self.assertEqual(payload["max_filesize_mb"], self.config.max_filesize_mb)
        self.assertEqual(payload["cooldown_412_seconds"], self.config.cooldown_412_seconds)
        self.assertIsInstance(payload["delete_after_download"], bool)
        self.assertIs(payload["delete_after_download"], self.config.delete_after_download)
        self.assertEqual(payload["presets"], list(backend_app.PRESET_NAMES))
        self.assertEqual(payload["allowed_hosts"], sorted(url_utils.ALLOWED_HOSTS))
        self.assertEqual(payload["allowed_hosts"], sorted(payload["allowed_hosts"]))

        body_lower = body.decode("utf-8").lower()
        for forbidden in ("sessdata", secret_val.lower(), "cookies.txt", "cookie_file", "password", "hash"):
            self.assertNotIn(forbidden, body_lower)

        st_head, hdrs_head, body_head = self._request("HEAD", "/api/config")
        self.assertEqual(st_head, 200)
        self.assertEqual(body_head, b"")
        self.assertEqual(int(hdrs_head.get("Content-Length", "-1")), len(body))
        self.assertEqual(hdrs_head.get("Cache-Control"), "no-store")
        self.assertEqual(hdrs_head.get("X-Content-Type-Options"), "nosniff")
        self.assertIsNone(hdrs_head.get("Access-Control-Allow-Origin"))

        st_post, _, _ = self._request("POST", "/api/config", {})
        self.assertIn(st_post, (404, 405))

    def test_cookie_write_only_chmod_600_and_delete(self) -> None:
        secret = "test_secret_sess_98765"
        st, _, body = self._request("POST", "/api/cookie", {"cookies_txt": f"SESSDATA={secret}"})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"ok": True, "cookie_configured": True})
        self.assertNotIn(secret.encode(), body)

        mode = stat.S_IMODE(self.cookie_file.stat().st_mode)
        self.assertEqual(mode, 0o600)

        st, _, body = self._request("GET", "/api/status")
        self.assertTrue(json.loads(body)["cookie_configured"])

        st, _, body = self._request("POST", "/api/cookie", {"cookies_txt": f"SESSDATA={secret}\tINJECT"})
        self.assertEqual(st, 400)
        self.assertNotIn(secret.encode(), body)

        st, _, body = self._request("DELETE", "/api/cookie")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"ok": True, "cookie_configured": False})
        self.assertFalse(self.cookie_file.exists())

    def test_probe_success_and_412_cooldown(self) -> None:
        fake_json = json.dumps(
            {
                "id": "BV1xx411c7mD",
                "title": "测试视频",
                "uploader": "测试UP主",
                "duration": 125.4,
                "thumbnail": "https://i0.hdslb.com/bfs/archive/test.jpg",
            }
        )
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(
                args=["yt-dlp"], returncode=0, stdout=fake_json, stderr=""
            )
            st, _, body = self._request("POST", "/api/probe", {"input": "BV1xx411c7mD"})
            self.assertEqual(st, 200)
            res = json.loads(body)
            self.assertEqual(
                res,
                {
                    "ok": True,
                    "normalized_url": "https://www.bilibili.com/video/BV1xx411c7mD",
                    "title": "测试视频",
                    "uploader": "测试UP主",
                    "duration": 125,
                    "thumbnail": "https://i0.hdslb.com/bfs/archive/test.jpg",
                    "id": "BV1xx411c7mD",
                    "is_playlist": False,
                },
            )
            called_cmd = mock_run.call_args.args[0]
            self.assertFalse(mock_run.call_args.kwargs["shell"])
            self.assertEqual(mock_run.call_args.kwargs.get("cwd"), "/tmp")
            self.assertIn("--cache-dir", called_cmd)
            self.assertIn("/tmp/yt-dlp-cache", called_cmd)
            self.assertEqual(called_cmd[-2:], ["--", "https://www.bilibili.com/video/BV1xx411c7mD"])

        sse_q = self.server.service.subscribe_sse()
        try:
            with mock.patch("subprocess.run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(
                    args=["yt-dlp"],
                    returncode=1,
                    stdout="",
                    stderr="ERROR: [BiliBili] HTTP Error 412: Precondition Failed",
                )
                st, _, body = self._request("POST", "/api/probe", {"input": "BV1xx411c7mD"})
                self.assertEqual(st, 429)
                err = json.loads(body)
                self.assertEqual(err["code"], "RATE_LIMITED_412")
                self.assertGreater(err["cooldown_seconds"], 0)
                self.assertIsInstance(err["cooldown_until"], int)
                self.assertGreater(err["cooldown_until"], int(time.time()) - 1)
                self.assertEqual(mock_run.call_count, 1)

                evt_name, evt_payload = sse_q.get(timeout=1.0)
                self.assertEqual(evt_name, "snapshot")
                self.assertEqual(evt_payload["status"]["cooldown_until"], err["cooldown_until"])

                st2, _, body2 = self._request("POST", "/api/probe", {"input": "BV1xx411c7mD"})
                self.assertEqual(st2, 429)
                err2 = json.loads(body2)
                self.assertEqual(err2["code"], "RATE_LIMITED_412")
                self.assertEqual(err2["cooldown_until"], err["cooldown_until"])
                self.assertEqual(mock_run.call_count, 1)
        finally:
            self.server.service.unsubscribe_sse(sse_q)

    def test_task_download_range_streaming_symlink_block_and_delete(self) -> None:
        media_bytes = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        captured_cmds: list[list[str]] = []
        captured_cwds: list[str | None] = []

        def fake_popen(cmd, **kwargs):
            self.assertFalse(kwargs.get("shell"))
            captured_cmds.append(cmd)
            captured_cwds.append(kwargs.get("cwd"))
            return _FakePopen(
                cmd=cmd,
                lines=[
                    "TITLE|中文演示视频",
                    "PROG| 50.0%|5.00MiB/s|00:05|downloading",
                    "POST|started|Merger",
                ],
                returncode=0,
                output_file_name="中文演示视频.mp4",
                output_bytes=media_bytes,
            )

        with mock.patch("subprocess.Popen", side_effect=fake_popen):
            st, _, body = self._request(
                "POST",
                "/api/tasks",
                {
                    "input": "http://www.bilibili.com/video/BV1xx411c7mD",
                    "preset": "1080p_avc",
                    "subtitles": True,
                    "apple_hevc_tag": True,
                },
            )
            self.assertEqual(st, 202)
            created = json.loads(body)["task"]
            task_id = created["id"]
            self.assertEqual(created["download_url"], f"/api/files/{task_id}")

            done_task = self._wait_task_status(task_id, {"done"})
            self.assertEqual(done_task["progress"], 100.0)
            self.assertEqual(done_task["size_bytes"], len(media_bytes))
            self.assertEqual(done_task["title"], "中文演示视频")
            self.assertIsNotNone(done_task["finished_at"])
            self.assertIsNotNone(done_task["expires_at"])

        cmd = captured_cmds[0]
        self.assertIn("--remux-video", cmd)
        self.assertIn("mp4", cmd)
        self.assertIn("--write-subs", cmd)
        self.assertIn("--embed-subs", cmd)
        self.assertFalse(any("-tag:v hvc1" in arg for arg in cmd))
        self.assertIn("--cache-dir", cmd)
        self.assertIn("/tmp/yt-dlp-cache", cmd)
        self.assertEqual(captured_cwds[0], str(self.data_dir / ".tmp" / task_id))
        self.assertEqual(cmd[-2:], ["--", "https://www.bilibili.com/video/BV1xx411c7mD"])
        self.assertFalse((self.data_dir / ".tmp" / task_id).exists())

        st, hdrs, body = self._request("HEAD", f"/api/files/{task_id}")
        self.assertEqual(st, 200)
        self.assertEqual(body, b"")
        self.assertEqual(hdrs.get("Accept-Ranges"), "bytes")
        self.assertEqual(int(hdrs.get("Content-Length", "0")), len(media_bytes))
        self.assertIn("filename*=UTF-8''", hdrs.get("Content-Disposition", ""))

        st, _, body = self._request("GET", f"/api/files/{task_id}")
        self.assertEqual(st, 200)
        self.assertEqual(body, media_bytes)

        st, hdrs, body = self._request("GET", f"/api/files/{task_id}", headers={"Range": "bytes=10-19"})
        self.assertEqual(st, 206)
        self.assertEqual(body, media_bytes[10:20])
        self.assertEqual(hdrs.get("Content-Range"), f"bytes 10-19/{len(media_bytes)}")

        st, hdrs, _ = self._request("GET", f"/api/files/{task_id}", headers={"Range": "bytes=999-1000"})
        self.assertEqual(st, 416)
        self.assertEqual(hdrs.get("Content-Range"), f"bytes */{len(media_bytes)}")

        for bad_path in ("/api/files/..%2fsecrets%2fcookies.txt", "/api/files/../etc/passwd"):
            st, _, _ = self._request("GET", bad_path)
            self.assertEqual(st, 404)

        # Symlink inside DATA_DIR pointing outside must be rejected.
        outside = self._tmpdir / "secret.txt"
        outside.write_text("outside-secret", encoding="utf-8")
        sym_name = "symescape001_link.mp4"
        (self.data_dir / sym_name).symlink_to(outside)
        sym_task = backend_app.TaskRecord(
            id="symescape001",
            url="https://www.bilibili.com/video/BV1xx411c7mD",
            preset="1080p_avc",
            status="done",
            filename=sym_name,
            size_bytes=14,
            created_at=int(time.time()),
        )
        with self.server.service._lock:
            self.server.service._tasks[sym_task.id] = sym_task
        st, _, _ = self._request("GET", f"/api/files/{sym_task.id}")
        self.assertEqual(st, 404)

        st, _, body = self._request("DELETE", f"/api/tasks/{task_id}")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body), {"ok": True})
        st, _, _ = self._request("GET", f"/api/files/{task_id}")
        self.assertEqual(st, 404)

    def test_cancel_running_task_and_412_abort(self) -> None:
        block = threading.Event()
        running_started = threading.Event()
        holder: list[_FakePopen] = []

        def fake_popen(cmd, **kwargs):  # noqa: ARG001
            proc = _FakePopen(
                cmd=cmd,
                lines=["PROG| 10.0%|1.0MiB/s|00:30|downloading"],
                returncode=0,
                block_event=block,
            )
            holder.append(proc)
            running_started.set()
            return proc

        with mock.patch("subprocess.Popen", side_effect=fake_popen):
            st, _, body = self._request("POST", "/api/tasks", {"input": "BV1xx411c7mD"})
            self.assertEqual(st, 202)
            tid = json.loads(body)["task"]["id"]
            self.assertTrue(running_started.wait(timeout=3.0))
            time.sleep(0.05)

            st, _, _ = self._request("DELETE", f"/api/tasks/{tid}")
            self.assertEqual(st, 200)
            canceled = self._wait_task_status(tid, {"canceled"})
            self.assertEqual(canceled["error_code"], "CANCELED")
            self.assertTrue(holder[0].terminated)

        time.sleep(0.1)
        self.assertFalse((self.data_dir / ".tmp" / tid).exists())

        calls = 0

        def fake_412(cmd, **kwargs):  # noqa: ARG001
            nonlocal calls
            calls += 1
            return _FakePopen(
                cmd=cmd,
                lines=["ERROR: HTTP Error 412: Precondition Failed"],
                returncode=1,
            )

        with mock.patch("subprocess.Popen", side_effect=fake_412):
            st, _, body = self._request("POST", "/api/tasks", {"input": "BV1xx411c7mD"})
            self.assertEqual(st, 202)
            tid2 = json.loads(body)["task"]["id"]
            failed = self._wait_task_status(tid2, {"error"})
            self.assertEqual(failed["error_code"], "RATE_LIMITED_412")
            self.assertEqual(calls, 1)

        st, _, body = self._request("POST", "/api/tasks", {"input": "BV1xx411c7mD"})
        self.assertEqual(st, 429)
        t_err = json.loads(body)
        self.assertEqual(t_err["code"], "RATE_LIMITED_412")
        self.assertGreater(t_err["cooldown_seconds"], 0)
        self.assertIsInstance(t_err["cooldown_until"], int)

    def test_sse_snapshot_and_body_size_limit(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", "/api/events")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
            self.assertEqual(resp.headers.get("Cache-Control"), "no-cache, no-transform")
            self.assertEqual(resp.headers.get("X-Accel-Buffering"), "no")
            first_line = resp.readline().decode("utf-8").strip()
            second_line = resp.readline().decode("utf-8").strip()
            self.assertEqual(first_line, "event: snapshot")
            self.assertTrue(second_line.startswith("data: "))
            snap = json.loads(second_line[6:])
            self.assertIn("tasks", snap)
            self.assertIn("status", snap)
        finally:
            conn.close()

        oversized = b'{"input":"' + b"a" * (self.config.max_request_body_bytes + 100) + b'"}'
        st, hdrs, body = self._request("POST", "/api/probe", oversized, {"Content-Type": "application/json"})
        self.assertEqual(st, 413)
        self.assertEqual(hdrs.get("Connection"), "close")
        self.assertEqual(json.loads(body)["code"], "PAYLOAD_TOO_LARGE")

    def test_delete_after_download_flag(self) -> None:
        self.config.delete_after_download = True
        self.config.delete_after_download_delay_seconds = 60
        content = b"abcdefghij"
        fname = "deadbeef1234_demo.mp4"
        (self.data_dir / fname).write_bytes(content)
        task = backend_app.TaskRecord(
            id="deadbeef1234",
            url="https://www.bilibili.com/video/BV1xx411c7mD",
            preset="1080p_avc",
            status="done",
            filename=fname,
            size_bytes=len(content),
            created_at=int(time.time()),
            finished_at=int(time.time()),
            expires_at=int(time.time()) + 7200,
        )
        with self.server.service._lock:
            self.server.service._tasks[task.id] = task
            self.server.service._task_order.insert(0, task.id)

        st, _, _ = self._request("HEAD", f"/api/files/{task.id}")
        self.assertEqual(st, 200)
        self.assertNotIn(fname, self.server.service._scheduled_deletions)

        st, _, _ = self._request("GET", f"/api/files/{task.id}", headers={"Range": "bytes=0-3"})
        self.assertEqual(st, 206)
        self.assertNotIn(fname, self.server.service._scheduled_deletions)

        st, _, _ = self._request("GET", f"/api/files/{task.id}", headers={"Range": "bytes=4-9"})
        self.assertEqual(st, 206)
        deadline = time.monotonic() + 2.0
        while fname not in self.server.service._scheduled_deletions and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn(fname, self.server.service._scheduled_deletions)

    def test_cleanup_orphan_tmp_expired_ttl_and_fifo_507(self) -> None:
        now = int(time.time())
        tmp_root = self.data_dir / ".tmp"
        old_tmp = tmp_root / "oldorphan0001"
        fresh_tmp = tmp_root / "neworphan0002"
        active_tmp = tmp_root / "activetask003"
        for d in (old_tmp, fresh_tmp, active_tmp):
            d.mkdir(parents=True, exist_ok=True)
            (d / "chunk.part").write_bytes(b"x")

        old_tmp_ts = now - (self.config.tmp_ttl_minutes * 60 + 120)
        os.utime(old_tmp, (old_tmp_ts, old_tmp_ts))
        os.utime(active_tmp, (old_tmp_ts, old_tmp_ts))
        self.server.service._active_task_id = "activetask003"

        expired_file = self.data_dir / "t1_expired.mp4"
        fresh_old = self.data_dir / "t2_oldest.mp4"
        fresh_new = self.data_dir / "t3_newest.mp4"
        expired_file.write_bytes(b"1111")
        fresh_old.write_bytes(b"2222")
        fresh_new.write_bytes(b"3333")
        exp_ts = now - (self.config.file_ttl_minutes * 60 + 120)
        os.utime(expired_file, (exp_ts, exp_ts))
        os.utime(fresh_old, (now - 300, now - 300))
        os.utime(fresh_new, (now - 100, now - 100))

        self.server.service.save_cookie("SESSDATA=test_keepme123")

        with mock.patch("shutil.disk_usage", return_value=DiskUsage(total=10**10, used=10**9, free=9 * 10**9)):
            stats = self.server.service.run_cleanup(now=now)
        self.assertEqual(stats["removed_tmp"], 1)
        self.assertEqual(stats["removed_expired"], 1)
        self.assertFalse(old_tmp.exists())
        self.assertTrue(fresh_tmp.exists())
        self.assertTrue(active_tmp.exists())
        self.assertFalse(expired_file.exists())
        self.assertTrue(fresh_old.exists())
        self.assertTrue(fresh_new.exists())
        self.assertTrue(self.cookie_file.exists())

        self.config.min_free_mb = 2048
        usage_seq = iter(
            [
                DiskUsage(total=10_000 * 1024**2, used=9_000 * 1024**2, free=1000 * 1024**2),
                DiskUsage(total=10_000 * 1024**2, used=9_000 * 1024**2, free=1000 * 1024**2),
                DiskUsage(total=10_000 * 1024**2, used=7_000 * 1024**2, free=3000 * 1024**2),
            ]
        )
        with mock.patch("shutil.disk_usage", side_effect=lambda _p: next(usage_seq)):
            stats2 = self.server.service.run_cleanup(now=now)
        self.assertEqual(stats2["removed_fifo"], 1)
        self.assertFalse(fresh_old.exists())
        self.assertTrue(fresh_new.exists())
        self.assertTrue(self.cookie_file.exists())

        low = DiskUsage(total=10_000 * 1024**2, used=9_500 * 1024**2, free=500 * 1024**2)
        with mock.patch("shutil.disk_usage", return_value=low):
            st, _, body = self._request("POST", "/api/tasks", {"input": "BV1xx411c7mD"})
        self.assertEqual(st, 507)
        self.assertEqual(json.loads(body)["code"], "INSUFFICIENT_STORAGE")
        self.assertFalse(fresh_new.exists())
        self.assertTrue(self.cookie_file.exists())


if __name__ == "__main__":
    unittest.main()
