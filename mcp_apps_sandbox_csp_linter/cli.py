"""CLI entrypoint for mcp-apps-sandbox-csp-linter."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import CspLintPolicy, McpAppLintError, lint_mcp_app_bundle


SAFE_DEMO_HTML = """<!doctype html>
<html>
<head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'"></head>
<body>
<script>
window.addEventListener("message", (event) => {
  if (event.origin !== "https://host.mcp.example") return;
  window.parent.postMessage({ jsonrpc: "2.0", method: "ui/initialize" }, "https://host.mcp.example");
});
</script>
</body>
</html>"""

UNSAFE_DEMO_HTML = """<!doctype html>
<html>
<head><meta http-equiv="Content-Security-Policy" content="default-src *; script-src 'unsafe-inline' 'unsafe-eval'"></head>
<body>
<iframe sandbox="allow-scripts allow-same-origin" src="https://widget.example"></iframe>
<script>
window.addEventListener("message", (e) => {
  document.getElementById("out").innerHTML = e.data;
  window.parent.postMessage({ method: "tools/call" }, "*");
});
</script>
</body>
</html>"""


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-apps-sandbox-csp-linter", description="Lint MCP Apps HTML bundles for CSP and postMessage safety.")
    parser.add_argument("--demo", action="store_true", help="Run built-in safe vs unsafe MCP App lint demo")
    parser.add_argument("--input", type=str, help="Path to HTML bundle file")
    parser.add_argument("--csp", type=str, default=None, help="Optional HTTP Content-Security-Policy header value")
    args = parser.parse_args(argv)

    policy = CspLintPolicy()
    if args.demo:
        safe_rep = lint_mcp_app_bundle(SAFE_DEMO_HTML, policy=policy)
        unsafe_rep = lint_mcp_app_bundle(UNSAFE_DEMO_HTML, policy=policy)
        print(json.dumps({
            "demo": True,
            "results": [
                {"case": "safe_mcp_app", "report": safe_rep.to_dict()},
                {"case": "unsafe_mcp_app", "report": unsafe_rep.to_dict()},
            ],
        }, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <bundle.html> or --demo")

    try:
        html = Path(args.input).read_text(encoding="utf-8")
        rep = lint_mcp_app_bundle(html, http_csp_header=args.csp, policy=policy)
    except (OSError, McpAppLintError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
