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

import os
import re
import sys
from urllib.parse import urlparse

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
    "robots.txt",
    "sitemap.xml",
    ".git/HEAD",
    ".env",
    "swagger.json",
    "openapi.json",
    "actuator/health",
    "server-status",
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

    if status == 200:
        if norm_path.endswith(".git/head") and "ref:" in lower_body:
            return {
                "type": "Sensitive File Exposure",
                "severity": "HIGH",
                "url": full_url,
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
        if norm_path.endswith("server-status") and body.strip():
            return {
                "type": "Sensitive File Exposure",
                "severity": "HIGH",
                "url": full_url,
                "parameter": "",
                "payload": path,
                "evidence": "Server diagnostic status endpoint (`server-status`) is publicly accessible.",
                "cvss": 7.5,
            }
        if any(norm_path == p or norm_path.endswith(f"/{p}") for p in _API_OR_HEALTH_PATHS):
            return {
                "type": "Sensitive File Exposure",
                "severity": "LOW",
                "url": full_url,
                "parameter": "",
                "payload": path,
                "evidence": f"Publicly accessible API specification or health endpoint (`{norm_path}`).",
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
    paths = list(COMMON_AUDIT_PATHS) + list(extra_paths or [])
    findings: list[dict] = []

    for raw_path in paths:
        rel = str(raw_path).lstrip("/")
        url = f"{norm_base}/{rel}"
        try:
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
                    "url": url,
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
                    "url": norm_base,
                    "parameter": "",
                    "payload": ", ".join(insecure),
                    "evidence": f"HTTP OPTIONS Allow header advertises {', '.join(insecure)}: {allow_hdr}",
                    "cvss": 5.3,
                },
                findings,
                callback,
            )
    except Exception:
        pass

    if not flagged:
        try:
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
                        "url": norm_base,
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


def audit_error_disclosure(url: str, params: dict, callback=None) -> list[dict]:
    """Send benign boundary inputs to detect verbose database/framework stack trace disclosure."""
    findings: list[dict] = []
    if not params:
        return findings

    for param in params:
        param_flagged = False
        for boundary in BOUNDARY_INPUTS:
            if param_flagged:
                break
            test_params = {**params, param: boundary}
            try:
                resp = requests.get(
                    url,
                    params=test_params,
                    headers=get_headers(),
                    timeout=_timeout(),
                    verify=_verify_ssl(),
                )
                body = (resp.text or "").lower()
                for pattern in ERROR_PATTERNS:
                    if pattern in body:
                        _emit(
                            {
                                "type": "Verbose Error / Stack Trace Disclosure",
                                "severity": "MEDIUM",
                                "url": url,
                                "parameter": param,
                                "payload": boundary,
                                "evidence": f"Verbose error pattern disclosed: '{pattern}'",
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


def audit_input_reflection(url: str, params: dict, callback=None) -> list[dict]:
    """Check whether a strictly benign non-executable marker is reflected unencoded in HTML."""
    findings: list[dict] = []
    if not params:
        return findings

    for param in params:
        test_params = {**params, param: AUDIT_REFLECTION_MARKER}
        try:
            resp = requests.get(
                url,
                params=test_params,
                headers=get_headers(),
                timeout=_timeout(),
                verify=_verify_ssl(),
            )
            ctype = (resp.headers.get("Content-Type") or "").lower()
            is_html_or_unknown = ("json" not in ctype) and ("html" in ctype or ctype == "")
            if is_html_or_unknown and AUDIT_REFLECTION_MARKER in (resp.text or ""):
                _emit(
                    {
                        "type": "Unencoded Input Reflection",
                        "severity": "MEDIUM",
                        "url": url,
                        "parameter": param,
                        "payload": AUDIT_REFLECTION_MARKER,
                        "evidence": "Benign marker reflected unencoded in HTML response",
                        "cvss": 6.1,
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

    redirect_params = [
        p for p in params
        if any(kw in p.lower() for kw in REDIRECT_PARAM_KEYWORDS)
    ]
    for param in redirect_params:
        test_params = {**params, param: SAFE_REDIRECT_TARGET}
        try:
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
            loc_host = (urlparse(loc).hostname or "").lower()
            if not loc_host and loc and not loc.startswith(("/", "?", "#")) and "://" not in loc:
                loc_host = (urlparse(f"https://{loc}").hostname or "").lower()
            if loc_host == "example.invalid" or loc_host.endswith(".example.invalid"):
                _emit(
                    {
                        "type": "Unvalidated Redirect",
                        "severity": "MEDIUM",
                        "url": url,
                        "parameter": param,
                        "payload": SAFE_REDIRECT_TARGET,
                        "evidence": f"Redirects to: {loc}",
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
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    text = body or ""
    lower_body = text.lower()

    # 1. Directory listing enabled
    if "index of /" in lower_body or "directory listing for /" in lower_body:
        _emit(
            {
                "type": "Directory Listing Enabled",
                "severity": "MEDIUM",
                "url": url,
                "parameter": "",
                "payload": "",
                "evidence": "Response body exposes an automatic directory index listing.",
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
                    "url": url,
                    "parameter": "",
                    "payload": "",
                    "evidence": f"Baseline response contains error disclosure pattern: '{pattern}'",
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
                    "url": url,
                    "parameter": "",
                    "payload": "",
                    "evidence": f"Sensitive endpoint lacks `Cache-Control: no-store` (got: `{hdrs.get('cache-control', 'absent')}`).",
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
            _emit(
                {
                    "type": "Outdated Server Software Header",
                    "severity": "LOW",
                    "url": url,
                    "parameter": "",
                    "payload": "",
                    "evidence": f"Header advertises legacy/EOL software version: `{outdated_match}`",
                    "cvss": 4.3,
                },
                findings,
                callback,
            )

    return findings
