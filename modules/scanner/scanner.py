"""
Defensive Security Scanner Module (v2.0) — Non-Destructive Auditing Checks
Covers:
- Exposed misconfiguration paths & sensitive files (audit_exposed_paths / dir_fuzz)
- Insecure HTTP methods such as TRACE/TRACK (audit_http_methods)
- Verbose DB/framework error disclosure via benign boundaries (audit_error_disclosure)
- Unencoded benign input reflection in HTML responses (audit_input_reflection)
- Unvalidated redirect detection using RFC 2606 example.invalid (audit_redirect_validation)
- Passive HTTP header/body defensive rules (audit_security_rules)
"""

from __future__ import annotations

import ipaddress
import os
import re
import sys
import threading
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

import requests

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from config import config


AUDIT_REFLECTION_MARKER = "BUGHUNTER_AUDIT_<>_7391"
SAFE_REDIRECT_TARGET = "https://example.invalid"

REDIRECT_PARAM_KEYWORDS = (
    "redirect",
    "url",
    "next",
    "goto",
    "return",
    "redir",
    "location",
    "dest",
    "destination",
    "continue",
    "target",
)

COMMON_AUDIT_PATHS = [
    ".well-known/security.txt",
    ".well-known/openid-configuration",
    ".well-known/jwks.json",
    "robots.txt",
    "sitemap.xml",
    ".git/HEAD",
    ".env",
    ".DS_Store",
    "swagger.json",
    "openapi.json",
    "v2/api-docs",
    "v3/api-docs",
    "graphql",
    "actuator/health",
    "server-status",
    "wp-json/wp/v2/users",
    "xmlrpc.php",
    "admin/",
    "login",
]

BOUNDARY_INPUTS = ("'", '"', "[]")

ERROR_PATTERNS = (
    "sql syntax",
    "mysql_fetch",
    "ora-01756",
    "quoted string not properly",
    "you have an error in your sql",
    "unclosed quotation",
    "sqliteexception",
    "pg_query()",
    "traceback (most recent call last)",
    "fatal error",
    "unhandled exception",
    "microsoft ole db provider",
    "supplied argument is not a valid mysql",
    "warning: mysql",
    "odbc sql server driver",
)

_SENSITIVE_ENDPOINT_KEYWORDS = (
    "login",
    "signin",
    "auth",
    "account",
    "profile",
    "session",
    "token",
    "password",
)

_API_OR_HEALTH_PATHS = ("swagger.json", "openapi.json", "actuator/health")
_SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_DOM_SOURCE_RE = re.compile(
    r"\b(?:location\.(?:search|hash|href)|document\.(?:URL|documentURI|referrer)|window\.name)\b"
)
_DOM_SINK_RE = re.compile(
    r"\.(?:innerHTML|outerHTML)\s*=|\.(?:insertAdjacentHTML|createContextualFragment)\s*\(|\bdocument\.(?:write|writeln)\s*\(|\b(?:eval|Function)\s*\("
)
_SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)", re.IGNORECASE)
_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
_POSTMESSAGE_WILDCARD_RE = re.compile(r"\.postMessage\s*\([^)]*,\s*['\"]\*['\"]\s*\)")
_POSTMESSAGE_LISTENER_RE = re.compile(r"addEventListener\s*\(\s*['\"]message['\"]")

_ROE_RATE_LOCK = threading.Lock()
_LAST_ROE_REQUEST_TS = 0.0


def apply_roe_throttle(max_rps: float | None = None) -> None:
    """Enforce polite requests-per-second pacing when Bug Bounty ROE max_rps is configured."""
    global _LAST_ROE_REQUEST_TS
    raw = config.get("max_rps", 0.0) if max_rps is None else max_rps
    if isinstance(raw, bool):
        return
    try:
        rps = float(raw)
    except (TypeError, ValueError):
        return
    if rps <= 0:
        return
    min_interval = 1.0 / rps
    with _ROE_RATE_LOCK:
        now = time.monotonic()
        wait = (_LAST_ROE_REQUEST_TS + min_interval) - now
        if wait > 0:
            time.sleep(wait)
            now = time.monotonic()
        _LAST_ROE_REQUEST_TS = now


def get_headers() -> dict[str, str]:
    h = {"User-Agent": config.get("user_agent", "BugHunterAI/2.0")}
    custom = config.get("custom_headers")
    if isinstance(custom, dict) and custom:
        h.update({str(k): str(v) for k, v in custom.items()})
    return h


def _timeout() -> float:
    return float(config.get("timeout", 10))


def _verify_ssl() -> bool:
    return bool(config.get("verify_ssl", True))


def _normalize_base_url(base_url: str) -> str:
    url = (base_url or "").strip()
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    return url.rstrip("/")


def _emit(finding: dict, findings: list[dict], callback) -> None:
    findings.append(finding)
    if callback:
        callback(finding)


def _classify_exposed_path(path: str, full_url: str, status: int, body: str) -> dict | None:
    norm_path = path.lstrip("/").lower()
    lower_body = (body or "").lower()
    full_url = _scrub_public_ips(full_url)
    safe_url = full_url

    if status == 200:
        if norm_path.endswith(".git/head") and "ref:" in lower_body:
            return {
                "type": "Sensitive File Exposure",
                "severity": "HIGH",
                "url": safe_url,
                "parameter": "",
                "payload": path,
                "evidence": "Exposed Git repository HEAD reference (`ref:` found).",
                "cvss": 7.5,
            }
        if norm_path == ".env" or norm_path.endswith("/.env"):
            if "=" in body and "<html" not in lower_body:
                return {
                    "type": "Sensitive File Exposure",
                    "severity": "HIGH",
                    "url": full_url,
                    "parameter": "",
                    "payload": path,
                    "evidence": "Exposed environment configuration file (`.env` contains key=value entries).",
                    "cvss": 7.5,
                }
        if norm_path.endswith("server-status") and any(
            m in lower_body for m in ("apache server status", "server uptime:", "total accesses:", "scoreboard:")
        ):
            return {
                "type": "Sensitive File Exposure",
                "severity": "HIGH",
                "url": full_url,
                "parameter": "",
                "payload": path,
                "evidence": "Server diagnostic status endpoint (`server-status`) is publicly accessible.",
                "cvss": 7.5,
            }
        if norm_path.endswith(".ds_store") and "bud1" in lower_body[:32]:
            return {
                "type": "Sensitive File Exposure",
                "severity": "MEDIUM",
                "url": full_url,
                "parameter": "",
                "payload": path,
                "evidence": "Exposed macOS `.DS_Store` directory index metadata (`Bud1` signature).",
                "cvss": 5.3,
            }
        if any(norm_path == p or norm_path.endswith(f"/{p}") for p in ("v2/api-docs", "v3/api-docs")):
            if "<html" not in lower_body and ('"openapi"' in lower_body or '"swagger"' in lower_body):
                return {
                    "type": "Sensitive File Exposure",
                    "severity": "LOW",
                    "url": full_url,
                    "parameter": "",
                    "payload": path,
                    "evidence": f"Publicly accessible OpenAPI/Swagger specification (`{norm_path}`).",
                    "cvss": 3.1,
                }
        if norm_path.endswith(".well-known/openid-configuration") and '"issuer"' in lower_body and '"authorization_endpoint"' in lower_body:
            extra = " (includes registration_endpoint)" if '"registration_endpoint"' in lower_body else ""
            return {
                "type": "OIDC / JWKS Metadata Exposed",
                "severity": "INFO",
                "url": full_url,
                "parameter": "",
                "payload": path,
                "evidence": f"Public OpenID Connect discovery metadata observed{extra}.",
                "cvss": 0.0,
            }
        if norm_path.endswith(".well-known/jwks.json") and '"keys"' in lower_body:
            return {
                "type": "OIDC / JWKS Metadata Exposed",
                "severity": "INFO",
                "url": full_url,
                "parameter": "",
                "payload": path,
                "evidence": "Public JWKS key set endpoint exposed.",
                "cvss": 0.0,
            }
        if norm_path == "graphql" or norm_path.endswith("/graphql"):
            if "graphiql" in lower_body or (
                "<html" not in lower_body and any(tok in lower_body for tok in ('"__schema"', "must provide query string", '"errors"'))
            ):
                return {
                    "type": "GraphQL Endpoint Exposed",
                    "severity": "LOW",
                    "url": full_url,
                    "parameter": "",
                    "payload": path,
                    "evidence": "GraphQL endpoint responded with API/GraphiQL markers; verify introspection and complexity caps.",
                    "cvss": 3.1,
                }
        if norm_path.endswith("wp-json/wp/v2/users") and '"slug"' in lower_body and '"id"' in lower_body:
            return {
                "type": "WordPress User Enumeration",
                "severity": "LOW",
                "url": full_url,
                "parameter": "",
                "payload": path,
                "evidence": "WordPress REST `/wp-json/wp/v2/users` endpoint exposes account slugs.",
                "cvss": 3.5,
            }
        if norm_path.endswith("xmlrpc.php") and "xml-rpc server accepts post requests only" in lower_body:
            return {
                "type": "WordPress XML-RPC Enabled",
                "severity": "LOW",
                "url": full_url,
                "parameter": "",
                "payload": path,
                "evidence": "WordPress `xmlrpc.php` interface is enabled (`system.multicall` / pingback surface).",
                "cvss": 3.5,
            }
        if norm_path in ("swagger.json", "openapi.json") or norm_path.endswith(("/swagger.json", "/openapi.json")):
            if "<html" not in lower_body and ('"openapi"' in lower_body or '"swagger"' in lower_body or '"paths"' in lower_body):
                return {
                    "type": "Sensitive File Exposure",
                    "severity": "LOW",
                    "url": full_url,
                    "parameter": "",
                    "payload": path,
                    "evidence": f"Publicly accessible OpenAPI/Swagger specification (`{norm_path}`).",
                    "cvss": 3.1,
                }
        if norm_path == "actuator/health" or norm_path.endswith("/actuator/health"):
            if "<html" not in lower_body and '"status"' in lower_body:
                return {
                    "type": "Sensitive File Exposure",
                    "severity": "LOW",
                    "url": full_url,
                    "parameter": "",
                    "payload": path,
                    "evidence": "Publicly accessible Spring Actuator health endpoint (`actuator/health`).",
                    "cvss": 3.1,
                }
    elif status == 403 and any(k in norm_path for k in ("admin", "panel", "dashboard")):
        return {
            "type": "Restricted Admin Interface",
            "severity": "INFO",
            "url": full_url,
            "parameter": "",
            "payload": path,
            "evidence": "Administrative interface responded with 403 Forbidden; verify strict access controls and IP allowlisting.",
            "cvss": 0.0,
        }

    return None


def audit_exposed_paths(
    base_url: str,
    callback=None,
    extra_paths: list[str] | None = None,
) -> list[dict]:
    """Audit common defensive misconfiguration paths without destructive fuzzing."""
    norm_base = _normalize_base_url(base_url)
    paths = list(dict.fromkeys(str(p).lstrip("/") for p in (list(COMMON_AUDIT_PATHS) + list(extra_paths or [])) if str(p).strip()))
    findings: list[dict] = []

    for rel in paths:
        url = f"{norm_base}/{rel}"
        try:
            apply_roe_throttle()
            resp = requests.get(
                url,
                headers=get_headers(),
                timeout=_timeout(),
                verify=_verify_ssl(),
                allow_redirects=False,
            )
            finding = _classify_exposed_path(rel, url, resp.status_code, resp.text or "")
            if finding:
                _emit(finding, findings, callback)
        except Exception:
            pass

    return findings


def dir_fuzz(
    base_url: str,
    callback=None,
    extra_paths: list[str] | None = None,
) -> list[dict]:
    """Check defensive audit paths and return structured path discovery records."""
    norm_base = _normalize_base_url(base_url)
    paths = list(COMMON_AUDIT_PATHS) + list(extra_paths or [])
    found: list[dict] = []

    for raw_path in paths:
        rel = str(raw_path).lstrip("/")
        url = f"{norm_base}/{rel}"
        try:
            apply_roe_throttle()
            resp = requests.get(
                url,
                headers=get_headers(),
                timeout=_timeout(),
                verify=_verify_ssl(),
                allow_redirects=False,
            )
            status = resp.status_code
            if status in (200, 201, 301, 302, 403):
                finding = _classify_exposed_path(rel, url, status, resp.text or "")
                result = {
                    "url": _scrub_public_ips(url),
                    "status": status,
                    "size": len(resp.content or b""),
                    "interesting": bool(finding) or status == 200 or (status == 403 and "admin" in rel.lower()),
                    "finding": finding,
                }
                found.append(result)
                if callback:
                    callback(result)
        except Exception:
            pass

    return found


def audit_http_methods(base_url: str, callback=None) -> list[dict]:
    """Check whether insecure legacy HTTP methods (TRACE/TRACK) are advertised or enabled."""
    norm_base = _normalize_base_url(base_url)
    findings: list[dict] = []
    flagged = False

    try:
        apply_roe_throttle()
        resp = requests.options(
            norm_base,
            headers=get_headers(),
            timeout=_timeout(),
            verify=_verify_ssl(),
            allow_redirects=False,
        )
        allow_hdr = resp.headers.get("Allow") or resp.headers.get("Public") or ""
        methods = {m.strip().upper() for m in allow_hdr.split(",") if m.strip()}
        insecure = sorted(methods.intersection({"TRACE", "TRACK"}))
        if insecure:
            flagged = True
            _emit(
                {
                    "type": "Insecure HTTP Method (TRACE)",
                    "severity": "MEDIUM",
                    "url": _scrub_public_ips(norm_base),
                    "parameter": "",
                    "payload": ", ".join(insecure),
                    "evidence": f"HTTP OPTIONS Allow header advertises {', '.join(insecure)}: {_scrub_public_ips(allow_hdr)}",
                    "cvss": 5.3,
                },
                findings,
                callback,
            )
    except Exception:
        pass

    if not flagged:
        try:
            apply_roe_throttle()
            trace_resp = requests.request(
                "TRACE",
                norm_base,
                headers=get_headers(),
                timeout=_timeout(),
                verify=_verify_ssl(),
                allow_redirects=False,
            )
            body_lower = (trace_resp.text or "").lower()
            if trace_resp.status_code == 200 and ("trace" in body_lower or "user-agent" in body_lower):
                _emit(
                    {
                        "type": "Insecure HTTP Method (TRACE)",
                        "severity": "MEDIUM",
                        "url": _scrub_public_ips(norm_base),
                        "parameter": "",
                        "payload": "TRACE",
                        "evidence": "Server responded HTTP 200 to TRACE request and echoed request metadata.",
                        "cvss": 5.3,
                    },
                    findings,
                    callback,
                )
        except Exception:
            pass

    return findings


def _safe_status(resp) -> int | None:
    """Return integer HTTP status code from a response object, or None."""
    sc = getattr(resp, "status_code", None)
    return sc if isinstance(sc, int) and not isinstance(sc, bool) else None


def _format_probe_url(url: str, params: dict) -> str:
    """Build full URL combining any existing query parameters with probe params."""
    if not params:
        return url
    parts = urlsplit(url)
    merged = dict(parse_qsl(parts.query, keep_blank_values=True))
    merged.update({str(k): str(v) for k, v in params.items()})
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(merged), parts.fragment))


_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_LOCAL_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d|\.\d)")
_IPV6_CORE = (
    r"(?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"::(?:ffff:(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|"
    r"(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|1))(?:%[A-Za-z0-9_.-]+)?"
)
_BRACKETED_IPV6_RE = re.compile(rf"\[({_IPV6_CORE})\]")
_IPV6_RE = re.compile(rf"(?<![A-Za-z0-9:.])({_IPV6_CORE})(?![A-Za-z0-9:.])")
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+@)")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(nonnumeric port:\s*'?)((?!\[REDACTED\b)[^/'\"@\s]+@)",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)("
    r"\b(?:proxy-)?authorization[\"']?\s*:\s*[\"']?(?:(?:bearer|basic|token|apikey|api-key)\s+)?"
    r"|\b(?:x-goog-api-key|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token|api-key)[\"']?\s*:\s*[\"']?"
    r"|(?<!-)\bbearer\s+"
    r"|(?<=-)\bbearer\s+(?=(?-i:[A-Za-z0-9._~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|(?<!-)\b(?:basic|token|apikey|api-key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:bearer|basic|token|apikey|api-key)\s+\[REDACTED\b)([^\s&,;'\}\]\")]+)"
)
_KV_SECRET_NAMES = (
    r"(?:x-api-key|x-goog-api-key|x-auth-token|x[-_]csrf[-_]token|x[-_]xsrf[-_]token|"
    r"xsrf[-_]?token|csrftoken|apikey|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|session[_-]?token|id[_-]?token|csrf[_-]?token|client[_-]?secret|"
    r"private[_-]?key|token|secret(?:[_-]?key)?|proxy[_-]?pass(?:word)?|"
    r"smtp[_-]?pass(?:word)?|db[_-]?password|password|passwd|pwd|auth)"
)
_SECRET_KV_RE = re.compile(
    r"(?i)((?:^|(?<=[\s(\[{,;\"'=]))--?" + _KV_SECRET_NAMES
    + r"(?:[\"']?\s*[:=]\s*[\"']?|\s+(?![\"']?\[REDACTED\b))"
    r"|(?<![A-Za-z0-9_-])" + _KV_SECRET_NAMES + r"[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b" + _KV_SECRET_NAMES
    + r"[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s\"'&,;\}\])]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,})))"
    r"(?!\[REDACTED\b|(?:bearer|basic|token|apikey|api-key)\s+\[REDACTED\b)([^\s&,;'\}\]\")]+)"
)
_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|gsk_[A-Za-z0-9_-]{12,}|"
    r"pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})|hf_[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_-]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/;>\"'\]\}\),\s]|$))([^\\/:*?\"<>|\r\n';\]\}\),]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|;|>|\]|\}|,|[\"')\s]|$))([^/\r\n\s\"';\]\}\),]+)"
)


def _is_local_ip_addr(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return any(addr.ipv4_mapped in net for net in _LOCAL_IPV4_NETS)
        return any(addr in net for net in _LOCAL_IPV6_NETS)
    return any(addr in net for net in _LOCAL_IPV4_NETS)


def _scrub_public_ips(text: object) -> str:
    """Redact URL/nonnumeric-port credentials, auth/KV tokens, Windows/Linux user paths, and public IPv4/IPv6."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return text

    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED]@", text)
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _TOKEN_RE.sub("[REDACTED]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)

    def _repl_v6(match: re.Match) -> str:
        raw = match.group(1)
        try:
            addr = ipaddress.IPv6Address(raw.split("%", 1)[0])
        except ValueError:
            return match.group(0)
        return match.group(0) if _is_local_ip_addr(addr) else "[REDACTED-IP]"

    def _repl_v4(match: re.Match) -> str:
        raw = match.group(0)
        try:
            addr = ipaddress.IPv4Address(raw)
        except ValueError:
            return raw
        return raw if _is_local_ip_addr(addr) else "[REDACTED-IP]"

    cleaned = _BRACKETED_IPV6_RE.sub(_repl_v6, cleaned)
    cleaned = _IPV6_RE.sub(_repl_v6, cleaned)
    return _IPV4_RE.sub(_repl_v4, cleaned)


def _build_evidence_snippet(text: str, marker: str, radius: int = 80) -> str:
    """Extract a single-line bounded excerpt around the matched token for report proof."""
    if not text:
        return ""
    idx = text.lower().find((marker or "").lower())
    if idx == -1:
        compact = " ".join(text[: radius * 2].split())
        snippet = f"{compact}..." if len(text) > radius * 2 else compact
        return _scrub_public_ips(snippet)
    start = max(0, idx - radius)
    end = min(len(text), idx + len(marker) + radius)
    excerpt = " ".join(text[start:end].split())
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    return _scrub_public_ips(f"{prefix}{excerpt}{suffix}")


def audit_error_disclosure(url: str, params: dict, callback=None) -> list[dict]:
    """Send benign boundary inputs with baseline differential comparison to verify verbose errors."""
    findings: list[dict] = []
    if not params:
        return findings

    baseline_ok = False
    baseline_status: int | None = None
    baseline_body = ""
    try:
        apply_roe_throttle()
        base_resp = requests.get(
            url,
            params=params,
            headers=get_headers(),
            timeout=_timeout(),
            verify=_verify_ssl(),
        )
        baseline_ok = True
        baseline_status = _safe_status(base_resp)
        baseline_body = (getattr(base_resp, "text", None) or "").lower()
    except Exception:
        pass

    for param in params:
        param_flagged = False
        for boundary in BOUNDARY_INPUTS:
            if param_flagged:
                break
            test_params = {**params, param: boundary}
            try:
                apply_roe_throttle()
                resp = requests.get(
                    url,
                    params=test_params,
                    headers=get_headers(),
                    timeout=_timeout(),
                    verify=_verify_ssl(),
                )
                raw_body = getattr(resp, "text", None) or ""
                body = raw_body.lower()
                probe_status = _safe_status(resp)
                for pattern in ERROR_PATTERNS:
                    if pattern in body:
                        if baseline_ok and pattern in baseline_body:
                            continue
                        excerpt = _build_evidence_snippet(raw_body, pattern)
                        ver_status = (
                            "Confirmed (Baseline Diff)"
                            if baseline_ok
                            else "Unconfirmed (No Baseline Response)"
                        )
                        base_s = str(baseline_status) if baseline_status is not None else "?"
                        probe_s = str(probe_status) if probe_status is not None else "?"
                        diff_summary = (
                            f"HTTP {base_s} (baseline clean) -> HTTP {probe_s} (triggered '{pattern}')"
                            if baseline_ok
                            else f"HTTP {probe_s} matched '{pattern}' (baseline unreachable)"
                        )
                        _emit(
                            {
                                "type": "Verbose Error / Stack Trace Disclosure",
                                "severity": "MEDIUM",
                                "url": _scrub_public_ips(_format_probe_url(url, test_params)),
                                "parameter": param,
                                "payload": boundary,
                                "evidence": f"Verbose error pattern disclosed: '{pattern}' ({diff_summary})",
                                "verification_status": ver_status,
                                "evidence_snippet": f"{diff_summary} | Snippet: {excerpt}",
                                "cvss": 5.3,
                            },
                            findings,
                            callback,
                        )
                        param_flagged = True
                        break
            except Exception:
                pass

    return findings


def classify_reflection_context(html: str, marker: str) -> str:
    """Classify the highest-risk HTML context in which *marker* appears."""
    if not html or not marker or marker not in html:
        return "none"

    contexts: list[str] = []
    for match in re.finditer(re.escape(marker), html):
        pos = match.start()
        if any(sc.start(1) <= pos <= sc.end(1) for sc in _SCRIPT_BLOCK_RE.finditer(html)):
            contexts.append("script_tag")
        elif any(cm.start(1) <= pos <= cm.end(1) for cm in _HTML_COMMENT_RE.finditer(html)):
            contexts.append("html_comment")
        else:
            lt = html.rfind("<", 0, pos)
            gt = html.rfind(">", 0, pos)
            contexts.append("attribute" if (lt != -1 and gt < lt) else "html_body")

    for priority in ("script_tag", "attribute", "html_body", "html_comment"):
        if priority in contexts:
            return priority
    return "html_body"


def _has_strict_inline_csp(headers: dict) -> bool:
    csp = ""
    for k, v in (headers or {}).items():
        if str(k).lower() == "content-security-policy":
            csp = str(v).lower()
            break
    if not csp:
        return False
    return ("script-src" in csp or "default-src" in csp) and "'unsafe-inline'" not in csp


def audit_input_reflection(url: str, params: dict, callback=None) -> list[dict]:
    """Check whether a strictly benign non-executable marker is reflected unencoded in HTML."""
    findings: list[dict] = []
    if not params:
        return findings

    for param in params:
        test_params = {**params, param: AUDIT_REFLECTION_MARKER}
        try:
            apply_roe_throttle()
            resp = requests.get(
                url,
                params=test_params,
                headers=get_headers(),
                timeout=_timeout(),
                verify=_verify_ssl(),
            )
            ctype = (resp.headers.get("Content-Type") or "").lower()
            is_html_or_unknown = ("json" not in ctype) and ("html" in ctype or ctype == "")
            body = resp.text or ""
            if is_html_or_unknown and AUDIT_REFLECTION_MARKER in body:
                ctx = classify_reflection_context(body, AUDIT_REFLECTION_MARKER)
                strict_csp = _has_strict_inline_csp(getattr(resp, "headers", {}) or {})
                csp_note = "CSP restricts inline scripts" if strict_csp else "No strict inline CSP detected"
                sev = "LOW" if (ctx == "html_comment" or strict_csp) else "MEDIUM"
                cvss = 3.7 if sev == "LOW" else 6.1
                probe_status = _safe_status(resp)
                excerpt = _build_evidence_snippet(body, AUDIT_REFLECTION_MARKER)
                _emit(
                    {
                        "type": "Unencoded Input Reflection",
                        "severity": sev,
                        "url": _scrub_public_ips(_format_probe_url(url, test_params)),
                        "parameter": param,
                        "payload": AUDIT_REFLECTION_MARKER,
                        "context": ctx,
                        "evidence": (
                            f"Benign marker reflected unencoded in {ctx} context ({csp_note})"
                        ),
                        "verification_status": "Verified (HTML Context Reflection)",
                        "evidence_snippet": (
                            f"HTTP {probe_status if probe_status is not None else '?'} | "
                            f"Context: {ctx} | Snippet: {excerpt}"
                        ),
                        "cvss": cvss,
                    },
                    findings,
                    callback,
                )
        except Exception:
            pass

    return findings


def audit_redirect_validation(url: str, params: dict, callback=None) -> list[dict]:
    """Verify redirect-like parameters reject untrusted destinations using RFC 2606 example.invalid."""
    findings: list[dict] = []
    if not params:
        return findings

    redirect_re = re.compile(
        r"(?:^|[_-])(?:" + "|".join(re.escape(kw) for kw in REDIRECT_PARAM_KEYWORDS) + r")(?:$|[_-])",
        re.IGNORECASE,
    )
    redirect_params = [p for p in params if redirect_re.search(p)]
    for param in redirect_params:
        test_params = {**params, param: SAFE_REDIRECT_TARGET}
        try:
            apply_roe_throttle()
            resp = requests.get(
                url,
                params=test_params,
                headers=get_headers(),
                timeout=_timeout(),
                verify=_verify_ssl(),
                allow_redirects=False,
            )
            status_code = getattr(resp, "status_code", None)
            if isinstance(status_code, int) and not (300 <= status_code < 400):
                continue
            loc = (resp.headers.get("Location", "") or "").strip()
            loc_host = (urlparse(loc).hostname or "").strip(".").lower()
            if not loc_host and loc and not loc.startswith(("/", "?", "#")) and "://" not in loc:
                loc_host = (urlparse(f"https://{loc}").hostname or "").strip(".").lower()
            if loc_host == "example.invalid" or loc_host.endswith(".example.invalid"):
                _emit(
                    {
                        "type": "Unvalidated Redirect",
                        "severity": "MEDIUM",
                        "url": _scrub_public_ips(_format_probe_url(url, test_params)),
                        "parameter": param,
                        "payload": SAFE_REDIRECT_TARGET,
                        "evidence": _scrub_public_ips(f"Redirects to: {loc}"),
                        "verification_status": "Confirmed (Location Header Redirect)",
                        "evidence_snippet": _scrub_public_ips(f"HTTP {status_code if isinstance(status_code, int) else '3xx'} Location: {loc}"),
                        "cvss": 6.1,
                    },
                    findings,
                    callback,
                )
        except Exception:
            pass

    return findings


def audit_security_rules(
    url: str,
    headers: dict,
    body: str = "",
    callback=None,
) -> list[dict]:
    """Evaluate baseline HTTP response headers and body against defensive security rules."""
    findings: list[dict] = []
    safe_url = _scrub_public_ips(url)
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    text = body or ""
    lower_body = text.lower()

    # 1. Directory listing enabled
    if "index of /" in lower_body or "directory listing for /" in lower_body:
        dir_marker = "index of /" if "index of /" in lower_body else "directory listing for /"
        _emit(
            {
                "type": "Directory Listing Enabled",
                "severity": "MEDIUM",
                "url": safe_url,
                "parameter": "",
                "payload": "",
                "evidence": "Response body exposes an automatic directory index listing.",
                "verification_status": "Verified in Baseline Response",
                "evidence_snippet": _build_evidence_snippet(text, dir_marker),
                "cvss": 5.3,
            },
            findings,
            callback,
        )

    # 2. Debug stack trace in baseline response
    for pattern in ERROR_PATTERNS:
        if pattern in lower_body:
            _emit(
                {
                    "type": "Verbose Error / Stack Trace Disclosure",
                    "severity": "MEDIUM",
                    "url": safe_url,
                    "parameter": "",
                    "payload": "",
                    "evidence": f"Baseline response contains error disclosure pattern: '{pattern}'",
                    "verification_status": "Verified in Baseline Response",
                    "evidence_snippet": _build_evidence_snippet(text, pattern),
                    "cvss": 5.3,
                },
                findings,
                callback,
            )
            break

    # 3. Missing Cache-Control: no-store on sensitive/auth URLs
    lower_url = (url or "").lower()
    if any(kw in lower_url for kw in _SENSITIVE_ENDPOINT_KEYWORDS):
        cache_control = hdrs.get("cache-control", "").lower()
        if "no-store" not in cache_control:
            _emit(
                {
                    "type": "Missing Cache-Control on Sensitive Endpoint",
                    "severity": "LOW",
                    "url": safe_url,
                    "parameter": "",
                    "payload": "",
                    "evidence": f"Sensitive endpoint lacks `Cache-Control: no-store` (got: `{_scrub_public_ips(hdrs.get('cache-control', 'absent'))}`).",
                    "verification_status": "Passive Observation (Header Verified)",
                    "evidence_snippet": f"Cache-Control: {_scrub_public_ips(hdrs.get('cache-control', '<absent>'))}",
                    "cvss": 3.1,
                },
                findings,
                callback,
            )

    # 4. Outdated server/runtime software header
    banner_parts = [hdrs.get("server", ""), hdrs.get("x-powered-by", "")]
    banner = " ".join(p for p in banner_parts if p).strip()
    if banner:
        outdated_match = None
        if re.search(r"\bphp/[57](?:\.\d+)*\b", banner, re.I):
            outdated_match = banner
        elif re.search(r"\bapache/(?:1\.\d+|2\.[02])(?:\.\d+)*\b", banner, re.I):
            outdated_match = banner
        else:
            ng = re.search(r"\bnginx/(\d+)\.(\d+)(?:\.\d+)*\b", banner, re.I)
            if ng and (int(ng.group(1)) == 0 or (int(ng.group(1)) == 1 and int(ng.group(2)) <= 22)):
                outdated_match = banner

        if outdated_match:
            safe_banner = _scrub_public_ips(outdated_match)
            _emit(
                {
                    "type": "Outdated Server Software Header",
                    "severity": "LOW",
                    "url": safe_url,
                    "parameter": "",
                    "payload": "",
                    "evidence": f"Header advertises legacy/EOL software version: `{safe_banner}`",
                    "verification_status": "Passive Observation (Header Verified)",
                    "evidence_snippet": f"Observed headers: {safe_banner}",
                    "cvss": 4.3,
                },
                findings,
                callback,
            )

    # 5. Passive client-side DOM source+sink taint pattern audit
    findings.extend(audit_dom_sinks(url, text, callback=callback))

    # 6. Exposed Source Map references (body directive or HTTP header)
    header_map = (hdrs.get("sourcemap") or hdrs.get("x-sourcemap") or "").strip()
    body_map_match = _SOURCE_MAP_RE.search(text)
    map_ref = header_map or (body_map_match.group(1).strip() if body_map_match else "")
    if map_ref and not map_ref.lower().startswith("data:"):
        snippet_raw = f"SourceMap: {header_map}" if header_map else body_map_match.group(0)
        _emit(
            {
                "type": "Exposed Source Map Reference",
                "severity": "LOW",
                "url": safe_url,
                "parameter": "",
                "payload": "",
                "evidence": f"Response advertises JS source map `{_scrub_public_ips(map_ref)}`, potentially exposing unminified source routes.",
                "verification_status": "Passive Observation (SourceMap Header/Comment)",
                "evidence_snippet": _scrub_public_ips(snippet_raw),
                "cvss": 3.1,
            },
            findings,
            callback,
        )

    # 7. Client-side credential/key patterns in baseline response (strictly redacted)
    pem_match = _PEM_PRIVATE_KEY_RE.search(text)
    tok_match = _TOKEN_RE.search(text)
    if pem_match or tok_match:
        if pem_match:
            kind_label = "PEM Private Key header"
            snippet = f"Matched private key marker `{pem_match.group(0)}` (key body omitted)"
        else:
            kind_label = "API Token/Key pattern"
            snippet = _build_evidence_snippet(text, tok_match.group(0))
        _emit(
            {
                "type": "Client-Side Secret Exposure",
                "severity": "HIGH",
                "url": safe_url,
                "parameter": "",
                "payload": "",
                "evidence": f"Client-accessible response contains potential {kind_label}; rotate and remove from public bundles.",
                "verification_status": "Passive Observation (Secret Pattern Matched)",
                "evidence_snippet": snippet,
                "cvss": 7.5,
            },
            findings,
            callback,
        )

    # 8. Insecure postMessage origin/wildcard patterns in inline scripts
    for match in _SCRIPT_BLOCK_RE.finditer(text):
        script_code = match.group(1) or ""
        has_wildcard_post = bool(_POSTMESSAGE_WILDCARD_RE.search(script_code))
        has_unchecked_listener = bool(
            _POSTMESSAGE_LISTENER_RE.search(script_code) and ".origin" not in script_code
        )
        if has_wildcard_post or has_unchecked_listener:
            reason = (
                "wildcard targetOrigin '*'"
                if has_wildcard_post
                else "message listener missing event.origin validation"
            )
            _emit(
                {
                    "type": "Insecure postMessage Pattern",
                    "severity": "MEDIUM",
                    "url": safe_url,
                    "parameter": "",
                    "payload": "",
                    "evidence": f"Inline script uses cross-window postMessage with {reason}.",
                    "verification_status": "Passive Observation (DOM Script Audit)",
                    "evidence_snippet": "postMessage pattern flagged without origin enforcement",
                    "cvss": 5.4,
                },
                findings,
                callback,
            )
            break

    return findings


def audit_reverse_proxy_headers(base_url: str, callback=None) -> list[dict]:
    """Send one benign RFC 2606 X-Forwarded-Host header probe to detect unkeyed host reflection."""
    norm_base = _normalize_base_url(base_url)
    findings: list[dict] = []
    probe_host = "example.invalid"
    headers = get_headers()
    headers["X-Forwarded-Host"] = probe_host

    try:
        apply_roe_throttle()
        resp = requests.get(
            norm_base,
            headers=headers,
            timeout=_timeout(),
            verify=_verify_ssl(),
            allow_redirects=False,
        )
        loc = str((getattr(resp, "headers", {}) or {}).get("Location", "") or "")
        body = str(getattr(resp, "text", "") or "")
        reflected_in_loc = probe_host in loc.lower()
        reflected_in_body = probe_host in body.lower()
        if reflected_in_loc or reflected_in_body:
            where = "Location redirect header" if reflected_in_loc else "HTML/response body"
            snippet = f"Location: {_scrub_public_ips(loc)}" if reflected_in_loc else _build_evidence_snippet(body, probe_host)
            _emit(
                {
                    "type": "Host Header / Cache Poisoning Reflection",
                    "severity": "MEDIUM",
                    "url": _scrub_public_ips(norm_base),
                    "parameter": "X-Forwarded-Host",
                    "payload": probe_host,
                    "evidence": f"Unvalidated X-Forwarded-Host (`{probe_host}`) reflected in {where}; verify cache keying and canonical base URL.",
                    "verification_status": "Confirmed (X-Forwarded-Host Reflection)",
                    "evidence_snippet": snippet,
                    "cvss": 5.4,
                },
                findings,
                callback,
            )
    except Exception:
        pass

    return findings


def audit_dom_sinks(url: str, body: str, callback=None) -> list[dict]:
    """Passively detect co-occurring untrusted DOM sources and unsafe sinks in inline scripts."""
    findings: list[dict] = []
    safe_url = _scrub_public_ips(url)
    for match in _SCRIPT_BLOCK_RE.finditer(body or ""):
        script_code = match.group(1) or ""
        src = _DOM_SOURCE_RE.search(script_code)
        sink = _DOM_SINK_RE.search(script_code)
        if src and sink:
            finding = {
                "type": "Potential DOM Source-to-Sink Pattern",
                "severity": "MEDIUM",
                "url": safe_url,
                "parameter": "",
                "payload": "",
                "evidence": (
                    f"Inline script references DOM source `{src.group(0)}` and sink "
                    f"`{sink.group(0).strip()}`; prefer textContent or strict sanitization."
                ),
                "cvss": 5.4,
            }
            _emit(finding, findings, callback)
            break
    return findings
