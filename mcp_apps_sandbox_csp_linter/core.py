"""Core static linter for MCP Apps HTML bundles, CSP policies, and postMessage bridges."""
import hashlib
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple


WILDCARD_POSTMESSAGE_RE = re.compile(r"""\.postMessage\s*\([^;]{0,300},\s*['"]\*['"]\s*\)""", re.S)
POSTMESSAGE_CALL_RE = re.compile(r"""\.postMessage\s*\(""", re.S)
MESSAGE_LISTENER_RE = re.compile(r"""addEventListener\s*\(\s*['"]message['"]|onmessage\s*=""", re.I)
ORIGIN_CHECK_RE = re.compile(r"""(?:event|ev|e|msg)\.origin\s*(?:===|!==|==|!=)""")
DANGEROUS_SINK_RE = re.compile(r"""\b(?:eval|Function)\s*\(|\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(""")
BRIDGE_TOOL_CALL_RE = re.compile(r"""['"]tools/call['"]""")
INLINE_EVENT_ATTR_PREFIX = "on"
SEVERITY_WEIGHTS = {"critical": 45, "high": 25, "medium": 10, "low": 3}


class McpAppLintError(ValueError):
    """Raised when an MCP App bundle cannot be parsed or is empty."""


@dataclass(frozen=True)
class CspLintPolicy:
    """Configurable security rules for MCP Apps sandboxed UI bundles."""

    require_csp: bool = True
    allow_unsafe_inline_styles: bool = False
    allow_external_script_origins: Tuple[str, ...] = ()
    allowed_bridge_origins: Tuple[str, ...] = ()


@dataclass(frozen=True)
class LintFinding:
    """Single security or sandbox hygiene finding."""

    code: str
    severity: str
    location: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "location": self.location,
            "message": self.message,
        }


@dataclass(frozen=True)
class McpAppLintReport:
    """Aggregated lint verdict for an MCP App HTML/CSP bundle."""

    passed: bool
    risk_score: int
    bundle_sha256: str
    csp_directives: Dict[str, Tuple[str, ...]]
    findings: Tuple[LintFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "risk_score": self.risk_score,
            "bundle_sha256": self.bundle_sha256,
            "csp_directives": {k: list(v) for k, v in self.csp_directives.items()},
            "findings": [f.to_dict() for f in self.findings],
        }


class _McpAppHtmlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.meta_csps: List[str] = []
        self.scripts: List[Tuple[Optional[str], str]] = []
        self.iframes: List[Dict[str, str]] = []
        self.inline_event_attrs: List[Tuple[str, str]] = []
        self._in_script = False
        self._current_script_src: Optional[str] = None
        self._script_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        for k in attr_map:
            if k.startswith(INLINE_EVENT_ATTR_PREFIX) and len(k) > 2:
                self.inline_event_attrs.append((tag_l, k))

        if tag_l == "meta" and attr_map.get("http-equiv", "").lower() == "content-security-policy":
            if attr_map.get("content"):
                self.meta_csps.append(attr_map["content"])
        elif tag_l == "iframe":
            self.iframes.append(attr_map)
        elif tag_l == "script":
            self._in_script = True
            self._current_script_src = attr_map.get("src") or None
            self._script_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            self.scripts.append((self._current_script_src, "".join(self._script_buf)))
            self._in_script = False
            self._current_script_src = None
            self._script_buf = []


def parse_csp_directives(csp_header: str) -> Dict[str, Tuple[str, ...]]:
    """Parse a Content-Security-Policy header string into normalized directive tokens."""
    directives: Dict[str, Tuple[str, ...]] = {}
    for raw_part in csp_header.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        directives[name] = tuple(tokens[1:])
    return directives


def _audit_csp(
    directives: Dict[str, Tuple[str, ...]],
    policy: CspLintPolicy,
    findings: List[LintFinding],
) -> None:
    if not directives:
        if policy.require_csp:
            findings.append(LintFinding("MISSING_CSP", "critical", "csp", "MCP App bundle is missing Content-Security-Policy"))
        return

    script_src = directives.get("script-src") or directives.get("default-src") or ()
    if not script_src:
        findings.append(LintFinding("MISSING_SCRIPT_SRC", "high", "csp.script-src", "Neither script-src nor default-src is defined"))
    else:
        for tok in script_src:
            tl = tok.lower()
            if tl == "'unsafe-inline'":
                findings.append(LintFinding("CSP_UNSAFE_INLINE_SCRIPT", "critical", "csp.script-src", "'unsafe-inline' in script-src enables XSS"))
            elif tl == "'unsafe-eval'":
                findings.append(LintFinding("CSP_UNSAFE_EVAL", "critical", "csp.script-src", "'unsafe-eval' in script-src enables dynamic code execution"))
            elif tl == "*" or tl.startswith("data:") or tl.startswith("http:"):
                findings.append(LintFinding("CSP_WILDCARD_OR_INSECURE_SCRIPT", "critical", "csp.script-src", f"Insecure script-src source '{tok}'"))
            elif tl.startswith("https://") and policy.allow_external_script_origins:
                if not any(tl.startswith(orig.lower()) for orig in policy.allow_external_script_origins):
                    findings.append(LintFinding("CSP_UNALLOWED_SCRIPT_ORIGIN", "high", "csp.script-src", f"External script origin '{tok}' not allowlisted"))

    obj_src = directives.get("object-src", ())
    if "'none'" not in [x.lower() for x in obj_src]:
        findings.append(LintFinding("MISSING_OBJECT_SRC_NONE", "medium", "csp.object-src", "object-src should be set to 'none'"))

    base_uri = directives.get("base-uri", ())
    if "'none'" not in [x.lower() for x in base_uri] and "'self'" not in [x.lower() for x in base_uri]:
        findings.append(LintFinding("MISSING_BASE_URI", "medium", "csp.base-uri", "base-uri should restrict document base hijacking"))

    style_src = directives.get("style-src", ())
    if not policy.allow_unsafe_inline_styles and "'unsafe-inline'" in [x.lower() for x in style_src]:
        findings.append(LintFinding("CSP_UNSAFE_INLINE_STYLE", "low", "csp.style-src", "Avoid 'unsafe-inline' in style-src"))


def lint_mcp_app_bundle(
    html_content: str,
    http_csp_header: Optional[str] = None,
    policy: Optional[CspLintPolicy] = None,
) -> McpAppLintReport:
    """Lint an MCP App HTML bundle and CSP policy for sandbox, XSS, and bridge flaws."""
    if not isinstance(html_content, str) or not html_content.strip():
        raise McpAppLintError("MCP App HTML bundle must be a non-empty string")

    cfg = policy or CspLintPolicy()
    parser = _McpAppHtmlParser()
    parser.feed(html_content)
    parser.close()

    findings: List[LintFinding] = []
    combined_csp = http_csp_header or (parser.meta_csps[0] if parser.meta_csps else "")
    directives = parse_csp_directives(combined_csp) if combined_csp else {}
    _audit_csp(directives, cfg, findings)

    for tag, attr in parser.inline_event_attrs:
        findings.append(
            LintFinding("INLINE_EVENT_HANDLER", "high", f"<{tag} {attr}>", f"Inline DOM event handler '{attr}' bypasses strict script CSP")
        )

    for idx, iframe in enumerate(parser.iframes):
        sandbox = iframe.get("sandbox", "")
        if "sandbox" not in iframe:
            findings.append(LintFinding("IFRAME_MISSING_SANDBOX", "high", f"iframe[{idx}]", "Nested iframe is missing sandbox attribute"))
        else:
            tokens = {t.lower() for t in sandbox.split()}
            if "allow-scripts" in tokens and "allow-same-origin" in tokens:
                findings.append(
                    LintFinding(
                        "SANDBOX_ESCAPE_COMBO",
                        "critical",
                        f"iframe[{idx}].sandbox",
                        "Combining allow-scripts and allow-same-origin allows iframe to strip its own sandbox",
                    )
                )

    all_js = "\n".join(body for _, body in parser.scripts)
    for idx, (src, _) in enumerate(parser.scripts):
        if src and (src.startswith("http://") or src.startswith("javascript:")):
            findings.append(LintFinding("INSECURE_SCRIPT_SRC", "critical", f"script[{idx}]", f"Insecure external script src '{src}'"))

    if WILDCARD_POSTMESSAGE_RE.search(all_js):
        findings.append(
            LintFinding("POSTMESSAGE_WILDCARD_ORIGIN", "critical", "script.postMessage", "postMessage(..., '*') leaks MCP bridge payloads to any origin")
        )

    if MESSAGE_LISTENER_RE.search(all_js) and not ORIGIN_CHECK_RE.search(all_js):
        findings.append(
            LintFinding("MISSING_MESSAGE_ORIGIN_CHECK", "critical", "script.onmessage", "Message listener does not verify event.origin before handling bridge messages")
        )

    if DANGEROUS_SINK_RE.search(all_js):
        findings.append(
            LintFinding("DANGEROUS_DOM_XSS_SINK", "high", "script", "Detected eval/Function/innerHTML/document.write DOM XSS sink")
        )

    if BRIDGE_TOOL_CALL_RE.search(all_js) and not POSTMESSAGE_CALL_RE.search(all_js):
        findings.append(
            LintFinding("UNEXPECTED_BRIDGE_TOOL_CALL", "medium", "script", "Script references tools/call without explicit postMessage bridge")
        )

    if cfg.allowed_bridge_origins and POSTMESSAGE_CALL_RE.search(all_js):
        has_allowed = any(orig in all_js for orig in cfg.allowed_bridge_origins)
        if not has_allowed:
            findings.append(
                LintFinding("BRIDGE_ORIGIN_NOT_PINNED", "high", "script.postMessage", "None of allowed_bridge_origins appear in postMessage calls")
            )

    risk_score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings))
    passed = not any(f.severity in ("critical", "high") for f in findings)
    digest = hashlib.sha256(html_content.encode("utf-8")).hexdigest()
    return McpAppLintReport(
        passed=passed,
        risk_score=risk_score,
        bundle_sha256=digest,
        csp_directives=directives,
        findings=tuple(findings),
    )
