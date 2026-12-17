"""MCP Apps Sandbox CSP Linter: audits MCP App HTML/iframe bundles for CSP and bridge safety."""
from .core import (
    CspLintPolicy,
    LintFinding,
    McpAppLintError,
    McpAppLintReport,
    lint_mcp_app_bundle,
    parse_csp_directives,
)

__version__ = "0.1.0"
__all__ = [
    "CspLintPolicy",
    "LintFinding",
    "McpAppLintError",
    "McpAppLintReport",
    "lint_mcp_app_bundle",
    "parse_csp_directives",
]
