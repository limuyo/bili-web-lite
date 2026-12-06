"""Standard-library unittest suite validating owned WebUI, Caddyfile, Compose, deploy.sh, and audit rules."""

from __future__ import annotations

import ast
import importlib.util
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML = ROOT / "backend" / "static" / "index.html"
CADDYFILE = ROOT / "Caddyfile"
COMPOSE_FILE = ROOT / "docker-compose.yml"
ENV_EXAMPLE = ROOT / ".env.example"
DEPLOY_SH = ROOT / "deploy.sh"
AGENTS_MD = ROOT / "AGENTS.md"
README_MD = ROOT / "README.md"
LICENSE_FILE = ROOT / "LICENSE"
AUDIT_PY = ROOT / "audit" / "check_repo.py"


def _extract_service_block(text: str, service_name: str) -> str:
    in_services = False
    in_target = False
    svc_indent: int | None = None
    out: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            in_services = stripped == "services:"
            in_target = False
            svc_indent = None
            continue
        if not in_services:
            continue
        if svc_indent is None and stripped.endswith(":"):
            svc_indent = indent
        if indent == svc_indent and stripped.endswith(":"):
            in_target = stripped[:-1].strip() == service_name
            continue
        if in_target:
            out.append(stripped)
    return "\n".join(out)


def _load_audit_module():
    spec = importlib.util.spec_from_file_location("check_repo", AUDIT_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWebUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw_bytes = INDEX_HTML.read_bytes()
        cls.html = cls.raw_bytes.decode("utf-8")

    def test_size_budget(self) -> None:
        self.assertTrue(INDEX_HTML.is_file(), "backend/static/index.html must exist")
        self.assertGreater(len(self.raw_bytes), 4096, "index.html unexpectedly tiny")
        self.assertLess(
            len(self.raw_bytes),
            23552,
            f"index.html is {len(self.raw_bytes)} bytes, exceeds 23 KB (23552 byte) limit",
        )

    def test_zero_external_cdn(self) -> None:
        patterns = (
            r"<script\b[^>]*\bsrc\s*=\s*['\"]https?://",
            r"<link\b[^>]*\bhref\s*=\s*['\"]https?://",
            r"@import\s+(?:url\(\s*)?['\"]?https?://",
            r"url\(\s*['\"]?https?://",
        )
        for pat in patterns:
            self.assertIsNone(
                re.search(pat, self.html, re.I),
                f"Found forbidden external asset matching {pat}",
            )

    def test_inline_svg_favicon(self) -> None:
        self.assertRegex(
            self.html,
            r"<link\b[^>]*rel=['\"]icon['\"][^>]*href=['\"]data:image/svg\+xml,",
        )

    def test_no_dangerous_dom_sinks(self) -> None:
        forbidden = (
            r"\.inner" + r"HTML\b",
            r"\.outer" + r"HTML\b",
            r"\binsertAdjacent" + r"HTML\s*\(",
            r"\bdocument\." + r"write\s*\(",
            r"\beval\s*\(",
            r"\bnew\s+Function\s*\(",
        )
        for pat in forbidden:
            self.assertIsNone(
                re.search(pat, self.html),
                f"Dangerous sink detected matching {pat}",
            )

    def test_api_contract_and_controls(self) -> None:
        required_tokens = (
            "/api/probe",
            "/api/tasks",
            "/api/events",
            "/api/files/",
            "/api/cookie",
            "EventSource",
            '"snapshot"',
            '"task"',
            '"ping"',
            "1080p_avc",
            "720p",
            "best",
            "audio_m4a",
            "subtitles",
            "apple_hevc_tag",
            "disk_free_mb",
            "cooldown_until",
            "cooldown_seconds",
            "muxing",
            "cookies_txt",
            "is_playlist",
            "DELETE",
            "POST",
            "download",
            "prefers-color-scheme",
        )
        for token in required_tokens:
            self.assertIn(token, self.html, f"Missing required contract token: {token}")

    def test_api_payload_fields_and_cancel(self) -> None:
        self.assertRegex(self.html, r'post\(\s*["\']/api/probe["\']\s*,\s*\{\s*input\s*:\s*url\s*\}')
        self.assertRegex(self.html, r'post\(\s*["\']/api/tasks["\']\s*,\s*\{\s*input\s*:\s*url\s*,')
        self.assertRegex(self.html, r'post\(\s*["\']/api/cookie["\']\s*,\s*\{\s*cookies_txt\s*:\s*raw\s*\}')
        self.assertNotIn("{ cookie: raw }", self.html)
        self.assertNotIn("/cancel", self.html)
        self.assertRegex(self.html, r"muxing\s*:\s*\[\s*[\"']封装中[\"']")
        self.assertRegex(self.html, r"\^\(muxing\|merging\|processing\|postprocessing\|probing\)\$")
        self.assertIn("info.id ?? info.bvid", self.html)
        self.assertIn("合集链接将默认仅下载当前单 P", self.html)
        can_match = re.search(r"(?m)^async\s+function\s+canT\([^)]*\).*$", self.html)
        self.assertIsNotNone(can_match, "canT function missing")
        self.assertIn('method: "DELETE"', can_match.group(0))
        self.assertNotIn("S.m.delete", can_match.group(0))
        self.assertIn("syncHevc", self.html)

    def test_share_url_query_param(self) -> None:
        self.assertIn("URLSearchParams(location.search)", self.html)
        self.assertRegex(self.html, r"\.get\(\s*['\"]url['\"]\s*\)")
        self.assertIn("history.replaceState", self.html)

    def test_cookie_and_compliance_notices(self) -> None:
        self.assertIn("只写不回显", self.html)
        self.assertIn("chmod 600", self.html)
        self.assertIn("<dialog", self.html)
        self.assertIn("仅限个人合法离线归档", self.html)

    def test_inline_script_node_syntax(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node binary not available in PATH")
        scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", self.html, re.S | re.I)
        self.assertGreaterEqual(len(scripts), 1, "Expected inline <script> block")
        for idx, code in enumerate(scripts):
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
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"node --check failed on script #{idx}:\n{proc.stderr}",
                )
            finally:
                tmp_path.unlink(missing_ok=True)


class TestOpsConfig(unittest.TestCase):
    def test_android_wrapper_removed(self) -> None:
        self.assertFalse((ROOT / "android").exists(), "android/ directory must be deleted")
        self.assertFalse(
            (ROOT / ".github" / "workflows" / "android-apk.yml").exists(),
            "android-apk.yml workflow must be deleted",
        )

    def test_caddyfile_syntax_and_sse(self) -> None:
        text = CADDYFILE.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^\s*basic_auth\b")
        self.assertIsNone(re.search(r"(?m)^\s*basicauth\b", text))
        self.assertRegex(text, r"(?m)^\s*@not_sse\s+not\s+path\s+/api/events\s*$")
        self.assertRegex(text, r"(?m)^\s*encode\s+@not_sse\s+zstd\s+gzip\s*$")
        self.assertIsNone(re.search(r"(?m)^\s*encode\s+zstd\s+gzip\s*$", text))
        self.assertIn("flush_interval -1", text)
        self.assertIn("172.29.0.20:8080", text)
        self.assertIn("nosniff", text)
        self.assertIn("DENY", text)
        self.assertIn("no-referrer", text)

    def test_docker_compose_hardening_and_env(self) -> None:
        text = COMPOSE_FILE.read_text(encoding="utf-8")
        backend = _extract_service_block(text, "backend")
        caddy = _extract_service_block(text, "caddy")
        self.assertTrue(backend, "backend service block missing")
        self.assertTrue(caddy, "caddy service block missing")
        self.assertIsNone(re.search(r"(?m)^ports\s*:", backend), "backend must not publish ports")
        self.assertIn("no-new-privileges:true", backend)
        self.assertRegex(backend, r"(?m)^read_only\s*:\s*true\b")
        self.assertIn("cap_drop:", backend)
        self.assertIn("- ALL", backend)
        self.assertIn("172.29.0.20", backend)
        self.assertIn('user: "1000:1000"', backend)
        self.assertIn("/tmp", backend)
        self.assertIn("DATA_DIR=/data/downloads", backend)
        self.assertIn("COOKIE_FILE=/data/secrets/cookies.txt", backend)
        self.assertIn("HOME=/tmp", backend)
        self.assertIn("XDG_CACHE_HOME=/tmp/.cache", backend)
        self.assertIn("COOLDOWN_412_SECONDS=${COOLDOWN_412_SECONDS:-300}", backend)
        self.assertIn("MIN_FREE_MB=${MIN_FREE_MB:-2048}", backend)
        self.assertIn("/healthz", backend)
        self.assertNotIn("/api/healthz", backend)
        self.assertNotIn("DOWNLOAD_DIR", backend)
        self.assertNotIn("MAX_CONCURRENT_DOWNLOADS", text)
        self.assertIsNone(re.search(r"\bCOOLDOWN_SECONDS\b", text))
        self.assertIn("service_healthy", caddy)
        self.assertIn("172.29.0.10", caddy)
        self.assertIn("172.29.0.0/24", text)

    def test_env_contract_consistency(self) -> None:
        env_text = ENV_EXAMPLE.read_text(encoding="utf-8")
        self.assertRegex(env_text, r"(?m)^ACCESS_PASS_HASH=''$")
        for path in (ENV_EXAMPLE, DEPLOY_SH):
            content = path.read_text(encoding="utf-8")
            for key in ("FILE_TTL_MINUTES", "MIN_FREE_MB", "MAX_FILESIZE_MB", "COOLDOWN_412_SECONDS"):
                self.assertIn(key, content, f"{path.name} missing {key}")
            self.assertIn("120", content)
            self.assertIn("2048", content)
            self.assertIn("300", content)
        for path in (ENV_EXAMPLE, DEPLOY_SH, AGENTS_MD):
            content = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\bDOWNLOAD_DIR\b", content), f"{path.name} still has DOWNLOAD_DIR")
            self.assertIsNone(re.search(r"\bCOOLDOWN_SECONDS\b", content), f"{path.name} still has COOLDOWN_SECONDS")
            self.assertNotIn("MAX_CONCURRENT_DOWNLOADS", content, f"{path.name} still has MAX_CONCURRENT_DOWNLOADS")

    def test_doc_budgets(self) -> None:
        self.assertTrue(AGENTS_MD.is_file(), "AGENTS.md must exist")
        self.assertLessEqual(AGENTS_MD.stat().st_size, 256)
        self.assertEqual(AGENTS_MD.stat().st_size, 129)
        self.assertFalse(README_MD.exists(), "README.md must remain pruned")

    def test_deploy_sh_syntax_and_flags(self) -> None:
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "bash binary is required")
        proc = subprocess.run(
            [str(bash), "-n", str(DEPLOY_SH)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, f"bash -n deploy.sh failed:\n{proc.stderr}")
        self.assertTrue(os.access(DEPLOY_SH, os.X_OK), "deploy.sh must be executable (0755)")
        text = DEPLOY_SH.read_text(encoding="utf-8")
        for token in (
            "set -euo pipefail",
            "--yes",
            "--check-only",
            "--update-ytdlp",
            "--logs",
            "chmod 600",
            "chmod 700",
            "hash-password",
            "SESSDATA|Cookie:|Authorization:|ACCESS_PASS",
            "ACCESS_PASS='...' bash deploy.sh --yes",
        ):
            self.assertIn(token, text)
        self.assertRegex(
            text,
            r"grep\s+-qE\s+\"\^ACCESS_PASS_HASH='.*2\[aby\].*\[0-9\]\{2\}.*\'",
        )
        self.assertNotIn("APK", text)

        help_proc = subprocess.run(
            [str(bash), str(DEPLOY_SH), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(help_proc.returncode, 0)
        for flag in ("--yes", "--check-only", "--update-ytdlp", "--logs"):
            self.assertIn(flag, help_proc.stdout)

    def test_license_and_audit_rules(self) -> None:
        lic = LICENSE_FILE.read_text(encoding="utf-8")
        self.assertIn("MIT License", lic)
        self.assertIn("Copyright (c) 2026 limuyo", lic)
        ast.parse(AUDIT_PY.read_text(encoding="utf-8"), filename=str(AUDIT_PY))

        mod = _load_audit_module()
        # PREF_KEY_CONST_RE was removed: constant assignment below must now be blocked
        self.assertFalse(hasattr(mod, "PREF_KEY_CONST_RE"))
        self.assertTrue(mod.is_hardcoded_password("KEY_" + "PASSWORD" + ' = "password"'))
        self.assertTrue(mod.is_hardcoded_password("KEY_" + "PASSWORD" + ' = "myRealSecret99"'))
        self.assertTrue(mod.is_hardcoded_password("PASS" + "WORD" + ' = "password"'))
        self.assertTrue(mod.is_hardcoded_password("DB_" + "PASSWORD" + ' = "supersecret123"'))
        self.assertTrue(mod.is_hardcoded_password("ACCESS_" + "PASS" + ' = "supersecret123"'))

        # Forbidden files: .jar, .apk, android/, android-apk.yml
        for sample in (
            "vendor/foo.jar",
            "dist/app-release.apk",
            "android/build.gradle.kts",
            ".github/workflows/android-apk.yml",
        ):
            self.assertTrue(
                any(p.search(sample) for p in mod.FORBIDDEN_FILE_PATTERNS),
                f"Expected forbidden pattern match for {sample}",
            )


class TestAuditNegativeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_audit_module()

    def test_blocks_remote_pipe_install(self) -> None:
        for cmd in (
            "curl -fsSL https://get.docker.com | sh",
            "curl -s https://example.com/install.sh | sudo bash",
            "wget -qO- https://example.com/setup.sh | bash",
            "curl -fsSL https://example.com/x.sh \\\n  | /bin/sh",
        ):
            errs: list[str] = []
            self.mod.check_remote_pipe_in_text(cmd, "deploy.sh", errs)
            self.assertTrue(errs, f"Expected remote pipe violation for: {cmd}")

        ok_errs: list[str] = []
        self.mod.check_remote_pipe_in_text("# comment curl x | sh\ncurl -sS https://example.com -o /dev/null\n", "deploy.sh", ok_errs)
        self.assertEqual(ok_errs, [])

    def test_blocks_forbidden_android_dir_and_apk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "android").mkdir()
            apk = tmp / "release.apk"
            apk.write_bytes(b"fake")
            errs: list[str] = []
            self.mod.check_forbidden_files([apk], False, errs, root=tmp)
            joined = "\n".join(errs)
            self.assertIn("android/", joined)
            self.assertIn("release.apk", joined)

    def test_blocks_caddyfile_without_sse_encode_exclusion(self) -> None:
        bad_caddy = (
            ":80 {\n"
            "  encode zstd gzip\n"
            "  basic_auth * {\n"
            "    admin hash\n"
            "  }\n"
            "  reverse_proxy 172.29.0.20:8080 {\n"
            "    flush_interval -1\n"
            "  }\n"
            "}\n"
        )
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write(bad_caddy)
            p = Path(tf.name)
        try:
            errs: list[str] = []
            self.mod.check_caddyfile(errs, path=p)
            self.assertTrue(any("/api/events" in e for e in errs), f"Got errors: {errs}")
        finally:
            p.unlink(missing_ok=True)

    def test_blocks_unquoted_or_double_quoted_access_pass_hash(self) -> None:
        for bad in ("ACCESS_PASS_HASH=\n", 'ACCESS_PASS_HASH=""\n', "ACCESS_PASS_HASH=$2a$14$abc\n"):
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
                tf.write(bad)
                p = Path(tf.name)
            try:
                errs: list[str] = []
                self.mod.check_env_example(errs, path=p)
                self.assertTrue(errs, f"Expected error for {bad!r}")
            finally:
                p.unlink(missing_ok=True)

    def test_blocks_dead_env_vars_without_false_positives(self) -> None:
        bad_errs: list[str] = []
        self.mod.check_dead_env_vars_in_text("DOWNLOAD_DIR=/tmp\n", "docker-compose.yml", bad_errs)
        self.mod.check_dead_env_vars_in_text("COOLDOWN_SECONDS=300\n", "deploy.sh", bad_errs)
        self.mod.check_dead_env_vars_in_text("MAX_CONCURRENT_DOWNLOADS=2\n", ".env.example", bad_errs)
        self.assertEqual(len(bad_errs), 3, bad_errs)

        ok_errs: list[str] = []
        self.mod.check_dead_env_vars_in_text(
            "COOLDOWN_412_SECONDS=300\nconst x = s.cooldown_seconds;\n",
            "deploy.sh",
            ok_errs,
        )
        self.assertEqual(ok_errs, [])

    def test_blocks_deploy_sh_missing_logs_flag(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".sh", encoding="utf-8", delete=False) as tf:
            tf.write("#!/usr/bin/env bash\n# --yes --check-only --update-ytdlp chmod 600 chmod 700\n")
            p = Path(tf.name)
        try:
            errs: list[str] = []
            self.mod.check_deploy_script(errs, path=p)
            self.assertTrue(any("--logs" in e for e in errs), errs)
        finally:
            p.unlink(missing_ok=True)

    def test_blocks_stale_wrapper_refs(self) -> None:
        for token in ("android-apk.yml", "android/", "BiliLite", "ACTION_SEND", "gradle"):
            errs: list[str] = []
            self.mod.check_stale_wrapper_refs_in_text(f"see {token} here\n", "README.md", errs)
            self.assertTrue(errs, f"Expected stale ref error for {token}")

        ok_errs: list[str] = []
        self.mod.check_stale_wrapper_refs_in_text("upgrade yt-dlp cleanly\n", "README.md", ok_errs)
        self.assertEqual(ok_errs, [])

    def test_doc_budget_and_skip_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # Pruned README.md absent + compact AGENTS.md passes
            (tmp / "AGENTS.md").write_bytes(b"a" * 129)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SKIP_DOC_BUDGET", None)
                ok_errs: list[str] = []
                self.mod.check_doc_budgets(ok_errs, root=tmp)
                self.assertEqual(ok_errs, [], ok_errs)

                # Oversized AGENTS.md (> 256) and oversized optional README.md (> 512) fail
                (tmp / "AGENTS.md").write_bytes(b"a" * 257)
                (tmp / "README.md").write_bytes(b"b" * 513)
                errs: list[str] = []
                self.mod.check_doc_budgets(errs, root=tmp)
                self.assertEqual(len(errs), 2, errs)

                # Compact optional README.md (<= 512) passes
                (tmp / "AGENTS.md").write_bytes(b"a" * 256)
                (tmp / "README.md").write_bytes(b"b" * 512)
                ok_both: list[str] = []
                self.mod.check_doc_budgets(ok_both, root=tmp)
                self.assertEqual(ok_both, [], ok_both)

            (tmp / "AGENTS.md").write_bytes(b"a" * 600)
            (tmp / "README.md").write_bytes(b"b" * 900)
            with mock.patch.dict(os.environ, {"SKIP_DOC_BUDGET": "1"}):
                skipped: list[str] = []
                self.mod.check_doc_budgets(skipped, root=tmp)
                self.assertEqual(skipped, [])

    def test_blocks_deploy_sh_missing_bcrypt_quote_check(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".sh", encoding="utf-8", delete=False) as tf:
            tf.write("#!/usr/bin/env bash\n# --yes --check-only --update-ytdlp --logs chmod 600 chmod 700\n")
            p = Path(tf.name)
        try:
            errs: list[str] = []
            self.mod.check_deploy_script(errs, path=p)
            self.assertTrue(any("bcrypt" in e for e in errs), errs)
        finally:
            p.unlink(missing_ok=True)

    def test_deploy_sh_bcrypt_quote_grep_is_silent_and_strict(self) -> None:
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        dtext = DEPLOY_SH.read_text(encoding="utf-8")
        m = re.search(r'(grep -qE "\^ACCESS_PASS_HASH=[^"]+" "\$ENV_FILE")', dtext)
        self.assertIsNotNone(m, "silent single-quoted bcrypt grep line missing from deploy.sh")
        grep_stmt = m.group(1)
        fake_hash = "$2a$" + "14$" + "a" * 53
        cases = (
            (f"ACCESS_PASS_HASH='{fake_hash}'\n", 0),
            (f'ACCESS_PASS_HASH="{fake_hash}"\n', 1),
            (f"ACCESS_PASS_HASH={fake_hash}\n", 1),
            ("ACCESS_PASS_HASH=''\n", 1),
            ("ACCESS_PASS_HASH='plaintext123'\n", 1),
        )
        for content, expected_rc in cases:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
                tf.write(content)
                env_path = Path(tf.name)
            try:
                proc = subprocess.run(
                    [str(bash), "-c", f'ENV_FILE="$1"; {grep_stmt}', "_", str(env_path)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, expected_rc, f"Case {content!r} got rc={proc.returncode}")
                self.assertEqual(proc.stdout, "", "bcrypt check must never echo hash to stdout")
                self.assertNotIn(fake_hash, proc.stderr, "bcrypt check must never echo hash to stderr")
            finally:
                env_path.unlink(missing_ok=True)

    def test_blocks_get_public_config_without_typeddict_return(self) -> None:
        base_funcs = (
            "def build_probe_command(): return ['yt-dlp', '--cache-dir', '/tmp/c']\n"
            "def build_download_command(): return ['yt-dlp', '--cache-dir', '/tmp/c']\n"
            "def probe(): return subprocess.run(['yt-dlp'], cwd='/tmp')\n"
        )
        # 1. Valid TypedDict + return annotation passes
        good_cls = (
            base_funcs
            + "class PublicConfigResponse(TypedDict):\n    file_ttl_minutes: int\n"
            + "class BackendService:\n    def get_public_config(self) -> PublicConfigResponse:\n        return {}\n"
        )
        errs_good: list[str] = []
        self.mod.check_backend_app_ast(ast.parse(good_cls), errs_good)
        self.assertEqual(errs_good, [], errs_good)

        # 2. Missing return annotation blocked
        no_ret = (
            base_funcs
            + "class PublicConfigResponse(TypedDict):\n    file_ttl_minutes: int\n"
            + "class BackendService:\n    def get_public_config(self):\n        return {}\n"
        )
        errs_no_ret: list[str] = []
        self.mod.check_backend_app_ast(ast.parse(no_ret), errs_no_ret)
        self.assertTrue(any("PublicConfigResponse" in e for e in errs_no_ret), errs_no_ret)

        # 3. dict[str, Any] return annotation blocked
        dict_ret = (
            base_funcs
            + "class PublicConfigResponse(TypedDict):\n    file_ttl_minutes: int\n"
            + "class BackendService:\n    def get_public_config(self) -> dict[str, Any]:\n        return {}\n"
        )
        errs_dict: list[str] = []
        self.mod.check_backend_app_ast(ast.parse(dict_ret), errs_dict)
        self.assertTrue(any("PublicConfigResponse" in e for e in errs_dict), errs_dict)

        # 4. Non-TypedDict PublicConfigResponse blocked
        not_td = (
            base_funcs
            + "class PublicConfigResponse(dict):\n    pass\n"
            + "class BackendService:\n    def get_public_config(self) -> PublicConfigResponse:\n        return {}\n"
        )
        errs_not_td: list[str] = []
        self.mod.check_backend_app_ast(ast.parse(not_td), errs_not_td)
        self.assertTrue(any("TypedDict" in e for e in errs_not_td), errs_not_td)

    def test_contract_and_ast_checks_with_synthetic_app(self) -> None:
        good_src = """
PRESET_NAMES = ("1080p_avc", "720p", "best", "audio_m4a")
TASK_STATUSES = ("queued", "probing", "downloading", "muxing", "completed", "failed", "cancelled", "expired")
ENV_DEFAULTS = {
    "DATA_DIR": "/data/downloads",
    "COOKIE_FILE": "/data/secrets/cookies.txt",
    "FILE_TTL_MINUTES": 120,
    "MIN_FREE_MB": 2048,
    "MAX_FILESIZE_MB": 2048,
    "COOLDOWN_412_SECONDS": 300,
}
API_REQUEST_FIELDS = {
    "/api/probe": ("input",),
    "/api/tasks": ("input", "preset", "subtitles", "apple_hevc_tag"),
    "/api/cookie": ("cookies_txt",),
}
def build_probe_command():
    return ["yt-dlp", "--cache-dir", "/tmp/c"]
def build_download_command():
    return ["yt-dlp", "--cache-dir", "/tmp/c"]
def probe():
    return subprocess.run(["yt-dlp"], cwd="/tmp")
"""
        tree = ast.parse(good_src)
        errs: list[str] = []
        self.mod.check_backend_app_ast(tree, errs)
        self.mod.check_env_consistency(tree, errs)
        self.mod.check_api_contract(tree, errs)
        self.assertEqual(errs, [], f"Synthetic good app failed: {errs}")

        bad_src = """
ENV_DEFAULTS = {
    "DATA_DIR": "/wrong",
    "COOKIE_FILE": "/data/secrets/cookies.txt",
    "FILE_TTL_MINUTES": 999,
    "MIN_FREE_MB": 2048,
    "MAX_FILESIZE_MB": 2048,
    "COOLDOWN_412_SECONDS": 300,
}
TASK_STATUSES = ("queued", "nonexistent_state")
API_REQUEST_FIELDS = {
    "/api/probe": ("missing_field",),
    "/api/tasks": ("input",),
    "/api/cookie": ("cookies_txt",),
}
def build_probe_command():
    return ["yt-dlp"]
def build_download_command():
    return ["yt-dlp"]
def probe():
    return subprocess.run(["yt-dlp"])
"""
        bad_tree = ast.parse(bad_src)
        bad_errs: list[str] = []
        self.mod.check_backend_app_ast(bad_tree, bad_errs)
        self.mod.check_env_consistency(bad_tree, bad_errs)
        self.mod.check_api_contract(bad_tree, bad_errs)
        joined = "\n".join(bad_errs)
        self.assertIn("--cache-dir", joined)
        self.assertIn("cwd=", joined)
        self.assertIn("DATA_DIR", joined)
        self.assertIn("FILE_TTL_MINUTES", joined)
        self.assertIn("nonexistent_state", joined)
        self.assertIn("missing_field", joined)


if __name__ == "__main__":
    unittest.main()
