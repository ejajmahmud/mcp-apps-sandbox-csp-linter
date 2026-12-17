"""Unit tests for mcp-apps-sandbox-csp-linter."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_apps_sandbox_csp_linter import (
    CspLintPolicy,
    McpAppLintError,
    lint_mcp_app_bundle,
    parse_csp_directives,
)
from mcp_apps_sandbox_csp_linter.cli import SAFE_DEMO_HTML, UNSAFE_DEMO_HTML, main as cli_main


class TestMcpAppsSandboxCspLinter(unittest.TestCase):
    def test_safe_bundle_passes(self) -> None:
        rep = lint_mcp_app_bundle(SAFE_DEMO_HTML)
        self.assertTrue(rep.passed)
        self.assertEqual(rep.risk_score, 0)

    def test_unsafe_bundle_detects_all_critical_flaws(self) -> None:
        rep = lint_mcp_app_bundle(UNSAFE_DEMO_HTML)
        self.assertFalse(rep.passed)
        codes = {f.code for f in rep.findings}
        self.assertIn("CSP_UNSAFE_INLINE_SCRIPT", codes)
        self.assertIn("CSP_UNSAFE_EVAL", codes)
        self.assertIn("SANDBOX_ESCAPE_COMBO", codes)
        self.assertIn("POSTMESSAGE_WILDCARD_ORIGIN", codes)
        self.assertIn("MISSING_MESSAGE_ORIGIN_CHECK", codes)
        self.assertIn("DANGEROUS_DOM_XSS_SINK", codes)

    def test_http_csp_header_overrides_missing_meta(self) -> None:
        html = "<html><body><p>Widget</p></body></html>"
        rep = lint_mcp_app_bundle(
            html,
            http_csp_header="default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'",
        )
        self.assertTrue(rep.passed)

    def test_inline_event_handler_and_bridge_pinning(self) -> None:
        html = """<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'"></head>
        <body><button onclick="doIt()">Go</button><script>window.parent.postMessage({}, "https://other.org");</script></body></html>"""
        rep = lint_mcp_app_bundle(html, policy=CspLintPolicy(allowed_bridge_origins=("https://host.example",)))
        codes = {f.code for f in rep.findings}
        self.assertIn("INLINE_EVENT_HANDLER", codes)
        self.assertIn("BRIDGE_ORIGIN_NOT_PINNED", codes)

    def test_parse_csp_directives_and_empty_error(self) -> None:
        parsed = parse_csp_directives("default-src 'none'; Script-Src 'self' https://cdn.example;")
        self.assertEqual(parsed["script-src"], ("'self'", "https://cdn.example"))
        with self.assertRaises(McpAppLintError):
            lint_mcp_app_bundle("   ")

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["results"][0]["report"]["passed"])
        self.assertFalse(data["results"][1]["report"]["passed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.html"
            p.write_text(SAFE_DEMO_HTML, encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["passed"])
