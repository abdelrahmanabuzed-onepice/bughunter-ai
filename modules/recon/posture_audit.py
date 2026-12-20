"""
Defensive Security Posture Auditor (v2.0)
Performs non-intrusive, standards-based security posture checks:
- TLS/SSL certificate validity, protocol version, weak cipher, and expiration
- HTTP-to-HTTPS redirect enforcement
- HTTP security headers (HSTS max-age, CSP directive parser, XFO, XCTO, Referrer-Policy, Permissions-Policy, COOP/CORP)
- Cookie security flags (HttpOnly, Secure, SameSite, SameSite=None without Secure)
- Email authentication & certificate authority DNS posture (SPF, DMARC, MX, CAA)
- RFC 9116 security.txt & robots.txt presence
- Client-side HTML asset hygiene (Mixed Content, SRI, tabnabbing, insecure forms, outdated JS)
- Weighted 0-100 Security Score, A+..F Grade & Rating Label
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from config import config
from modules.scanner.scanner import _is_local_ip_addr, _scrub_public_ips

try:
    import dns.resolver  # type: ignore
    _HAS_DNS = True
except ImportError:
    _HAS_DNS = False

_WEAK_CIPHER_RE = re.compile(
    r"(?i)(?:^|[-_])(?:NULL|EXPORT|EXP\d*|RC[24]|3DES|DES-CBC3?|DES|MD5|ANON|ADH|AECDH)(?:$|[-_])"
)
_SPF_LOOKUP_MECH_RE = re.compile(r"(?i)(?:^|\s)(?:[+\-~?]?(?:include|a|mx|ptr|exists)(?::|\b)|redirect=)")
_SPF_IP_CIDR_RE = re.compile(r"(?i)(?:^|\s)([+\-~?]?)(ip[46]):([^\s]+)")


def _build_headers(user_agent: str | None = None) -> dict[str, str]:
    headers: dict[str, str] = {
        "User-Agent": user_agent if user_agent is not None else config.get("user_agent", "BugHunterAI/2.0")
    }
    custom = config.get("custom_headers")
    if isinstance(custom, dict):
        for k, v in custom.items():
            if user_agent is not None and str(k).lower() == "user-agent":
                continue
            headers[str(k)] = str(v)
    return headers


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def grade_to_rating_label(grade: str) -> str:
    """Return a clear, doctor-ready posture rating label for a letter grade."""
    mapping = {
        "A+": "Strong Security Posture",
        "A": "Strong Security Posture",
        "B": "Good Security Posture (Minor Hardening Recommended)",
        "C": "Fair Security Posture (Hardening Required)",
        "D": "Weak Security Posture (Prompt Remediation Required)",
        "F": "Critical Risk Posture (Immediate Remediation Required)",
        "UNREACHABLE": "Target Unreachable (Assessment Incomplete)",
        "N/A": "Target Unreachable (Assessment Incomplete)",
    }
    return mapping.get((grade or "").upper(), "Critical Risk Posture (Immediate Remediation Required)")


def _extract_tls_socket_details(ssock: ssl.SSLSocket, hostname: str, result: dict[str, Any]) -> None:
    result["reachable"] = True
    result["protocol"] = ssock.version()
    cipher_info = ssock.cipher()
    if cipher_info:
        result["cipher"] = cipher_info[0]
        if len(cipher_info) >= 3 and isinstance(cipher_info[2], int):
            result["cipher_bits"] = cipher_info[2]

    cert = ssock.getpeercert() or {}
    if cert:
        subject = dict(x[0] for x in cert.get("subject", []) if x)
        issuer = dict(x[0] for x in cert.get("issuer", []) if x)
        result["subject"] = _scrub_public_ips(str(subject.get("commonName") or hostname))
        issuer_raw = issuer.get("organizationName") or issuer.get("commonName")
        result["issuer"] = _scrub_public_ips(str(issuer_raw)) if issuer_raw else None
        san = cert.get("subjectAltName") or []
        result["san_count"] = len(san)

        not_after = cert.get("notAfter")
        if not_after:
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            result["expires_at"] = exp_dt.strftime("%Y-%m-%d")
            days_left = (exp_dt - datetime.now(timezone.utc)).days
            result["days_remaining"] = days_left
            if days_left < 0:
                result["issues"].append((
                    "HIGH",
                    "TLS Certificate Expired",
                    f"Certificate expired {abs(days_left)} days ago ({result['expires_at']}).",
                    7.5,
                ))
            elif days_left <= 14:
                result["issues"].append((
                    "MEDIUM",
                    "TLS Certificate Expiring Soon",
                    f"Certificate expires critically soon in {days_left} days ({result['expires_at']}).",
                    5.3,
                ))
            elif days_left <= 30:
                result["issues"].append((
                    "MEDIUM",
                    "TLS Certificate Expiring Soon",
                    f"Certificate expires in {days_left} days ({result['expires_at']}).",
                    4.3,
                ))


def audit_tls_certificate(hostname: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    """Inspect TLS protocol, cipher strength, and certificate expiration for hostname:port."""
    result: dict[str, Any] = {
        "hostname": _scrub_public_ips(hostname),
        "port": port,
        "reachable": False,
        "protocol": None,
        "cipher": None,
        "cipher_bits": None,
        "issuer": None,
        "subject": None,
        "san_count": 0,
        "expires_at": None,
        "days_remaining": None,
        "cert_verified": False,
        "issues": [],
    }
    if not isinstance(hostname, str) or not hostname.strip():
        result["error"] = "Invalid hostname: expected non-empty string."
        return result
    low_host = hostname.lower()
    if (
        not hostname
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in hostname)
        or "%0d" in low_host
        or "%0a" in low_host
        or "%00" in low_host
    ):
        result["error"] = "Invalid hostname: control characters rejected."
        return result
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        result["error"] = "Invalid port: expected integer between 1 and 65535."
        return result
    try:
        safe_timeout = 8.0 if isinstance(timeout, bool) else float(timeout)
    except (TypeError, ValueError):
        safe_timeout = 8.0
    if not math.isfinite(safe_timeout) or safe_timeout <= 0:
        safe_timeout = 8.0
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=safe_timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                result["cert_verified"] = True
                _extract_tls_socket_details(ssock, hostname, result)
    except ssl.SSLCertVerificationError as exc:
        result["cert_verified"] = False
        result["issues"].append((
            "HIGH",
            "TLS Certificate Verification Failed",
            f"SSL verification error: {_scrub_public_ips(str(exc))}",
            7.4,
        ))
        # Read-only secondary inspection handshake to still inspect protocol & cipher on untrusted certs
        try:
            unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            unverified_ctx.check_hostname = False
            unverified_ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, port), timeout=safe_timeout) as sock2:
                with unverified_ctx.wrap_socket(sock2, server_hostname=hostname) as ssock2:
                    _extract_tls_socket_details(ssock2, hostname, result)
        except Exception:
            pass
    except Exception as exc:
        result["error"] = _scrub_public_ips(str(exc))
        return result

    if result["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        result["issues"].append((
            "HIGH",
            f"Deprecated TLS Protocol ({result['protocol']})",
            f"Server negotiated legacy protocol {result['protocol']}. Upgrade to TLS 1.2+ / 1.3.",
            7.4,
        ))

    cipher_name = result.get("cipher") or ""
    cipher_bits = result.get("cipher_bits")
    if (cipher_name and _WEAK_CIPHER_RE.search(cipher_name)) or (
        isinstance(cipher_bits, int) and cipher_bits < 128
    ):
        result["issues"].append((
            "HIGH",
            f"Weak TLS Cipher ({cipher_name or 'unknown'})",
            f"Server negotiated a weak cipher suite ({cipher_name}, {cipher_bits or '?'} bits). Disable legacy ciphers and prefer AEAD suites (AES-GCM / ChaCha20-Poly1305).",
            7.4,
        ))

    return result


def check_https_redirect(hostname: str, timeout: float = 6.0) -> dict[str, Any]:
    """Passively verify whether plain HTTP redirects to HTTPS."""
    out: dict[str, Any] = {
        "hostname": _scrub_public_ips(hostname),
        "redirects_to_https": None,
        "status_code": None,
        "location": "",
        "issues": [],
    }
    if not isinstance(hostname, str) or not hostname.strip():
        out["error"] = "Invalid hostname: expected non-empty string."
        return out
    low_host = hostname.lower()
    if (
        not hostname
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in hostname)
        or "%0d" in low_host
        or "%0a" in low_host
        or "%00" in low_host
    ):
        out["error"] = "Invalid hostname: control characters rejected."
        return out
    try:
        safe_timeout = 6.0 if isinstance(timeout, bool) else float(timeout)
    except (TypeError, ValueError):
        safe_timeout = 6.0
    if not math.isfinite(safe_timeout) or safe_timeout <= 0:
        safe_timeout = 6.0
    host_fmt = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    try:
        resp = requests.get(
            f"http://{host_fmt}",
            timeout=safe_timeout,
            headers=_build_headers(),
            allow_redirects=False,
        )
        out["status_code"] = resp.status_code
        loc = resp.headers.get("Location", "")
        out["location"] = _scrub_public_ips(loc)
        if resp.status_code == 200:
            out["redirects_to_https"] = False
            out["issues"].append((
                "MEDIUM",
                "No HTTP-to-HTTPS Redirect",
                f"Plain HTTP on {_scrub_public_ips(hostname)} responded HTTP 200 without redirecting clients to HTTPS.",
                5.3,
            ))
        elif 300 <= resp.status_code < 400:
            if loc.lower().startswith("https://"):
                out["redirects_to_https"] = True
            else:
                out["redirects_to_https"] = False
                out["issues"].append((
                    "MEDIUM",
                    "No HTTP-to-HTTPS Redirect",
                    f"Plain HTTP on {_scrub_public_ips(hostname)} redirected to `{out['location']}` instead of an HTTPS URL.",
                    5.3,
                ))
    except Exception as exc:
        out["error"] = _scrub_public_ips(str(exc))
    return out


def _analyze_csp(csp_value: str) -> list[tuple[str, str]]:
    """Parse Content-Security-Policy directives and return (title, message) warnings."""
    directives: dict[str, list[str]] = {}
    for raw_part in csp_value.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        values = [t.lower() for t in tokens[1:]]
        directives[name] = values

    warnings: list[tuple[str, str]] = []
    seen_titles: set[str] = set()

    def _add(title: str, msg: str) -> None:
        if title not in seen_titles:
            seen_titles.add(title)
            warnings.append((title, msg))

    for d_name, tokens in directives.items():
        for tok in tokens:
            if tok == "*":
                _add(
                    "Weak CSP Directive (*)",
                    f"CSP `{d_name}` contains standalone wildcard `*`, allowing arbitrary origins.",
                )
            elif tok == "'unsafe-inline'":
                _add(
                    "Weak CSP Directive ('unsafe-inline')",
                    f"CSP `{d_name}` permits `'unsafe-inline'`, weakening inline script/style XSS protection.",
                )
            elif tok == "'unsafe-eval'":
                _add(
                    "Weak CSP Directive ('unsafe-eval')",
                    f"CSP `{d_name}` permits `'unsafe-eval'`, enabling dynamic code evaluation.",
                )

    for d_name in ("script-src", "default-src"):
        tokens = directives.get(d_name, [])
        for tok in tokens:
            if tok == "data:" or tok.startswith("data:"):
                _add(
                    f"Weak CSP Directive (data: in {d_name})",
                    f"CSP `{d_name}` allows `data:` URIs, which can permit script injection.",
                )
            elif tok == "http:" or tok.startswith("http://"):
                _add(
                    f"Weak CSP Directive (http: in {d_name})",
                    f"CSP `{d_name}` permits unencrypted `http:` sources.",
                )

    if "default-src" not in directives and "script-src" not in directives:
        _add(
            "Weak CSP Directive (Missing default-src)",
            "CSP omits both `default-src` and `script-src`, leaving script loading unrestricted.",
        )

    obj_vals = directives.get("object-src")
    if obj_vals is None or obj_vals != ["'none'"]:
        _add(
            "Weak CSP Directive (object-src)",
            "CSP should set `object-src 'none'` to block legacy plugin execution.",
        )

    if "base-uri" not in directives:
        _add(
            "Weak CSP Directive (Missing base-uri)",
            "CSP omits `base-uri`, leaving `<base>` tag injection unmitigated.",
        )

    return warnings


def audit_http_posture(
    target_url: str,
    timeout: float = 10.0,
    user_agent: str | None = None,
    verify_ssl: bool | None = None,
) -> dict[str, Any]:
    """Audit HTTP security headers, HSTS/CSP quality, isolation headers, disclosure, and cookie flags."""
    out: dict[str, Any] = {
        "url": _scrub_public_ips(target_url),
        "status_code": None,
        "html_body": "",
        "headers_present": {},
        "headers_missing": [],
        "csp_warnings": [],
        "hsts_warnings": [],
        "cookie_issues": [],
        "server_leaks": {},
        "issues": [],
    }
    orig_target = target_url or ""
    low_target = orig_target.lower()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in orig_target) or any(
        tok in low_target for tok in ("%00", "%09", "%0a", "%0d")
    ):
        out["error"] = "Target URL rejected: CR/LF/TAB/NUL control characters detected."
        return out
    try:
        raw_t = 10.0 if isinstance(timeout, bool) else float(timeout)
    except (TypeError, ValueError, OverflowError):
        raw_t = 10.0
    safe_timeout = raw_t if (math.isfinite(raw_t) and raw_t > 0) else 10.0
    eff_verify = config.get("verify_ssl", True) if verify_ssl is None else verify_ssl
    req_headers = _build_headers(user_agent)

    try:
        resp = requests.get(
            target_url,
            timeout=safe_timeout,
            headers=req_headers,
            verify=eff_verify,
            allow_redirects=True,
        )
        out["status_code"] = resp.status_code
        if "html" in (resp.headers.get("Content-Type", "")).lower():
            out["html_body"] = resp.text[:250000]
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
    except Exception as exc:
        out["error"] = _scrub_public_ips(str(exc))
        return out

    required_headers = [
        ("strict-transport-security", "Strict-Transport-Security (HSTS)", "MEDIUM", 5.3,
         "Enforce HTTPS with HSTS (e.g., max-age=31536000; includeSubDomains)."),
        ("content-security-policy", "Content-Security-Policy (CSP)", "MEDIUM", 5.4,
         "Define a strict Content-Security-Policy to mitigate XSS and data injection."),
        ("x-frame-options", "X-Frame-Options", "LOW", 3.5,
         "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors) to prevent clickjacking."),
        ("x-content-type-options", "X-Content-Type-Options", "LOW", 3.1,
         "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing."),
        ("referrer-policy", "Referrer-Policy", "LOW", 2.6,
         "Set Referrer-Policy: strict-origin-when-cross-origin to limit referrer leakage."),
        ("permissions-policy", "Permissions-Policy", "INFO", 0.0,
         "Set Permissions-Policy to restrict browser features (camera, microphone, geolocation)."),
    ]

    for key, label, sev, cvss, rec in required_headers:
        if str(hdrs.get(key) or "").strip():
            out["headers_present"][label] = _scrub_public_ips(str(hdrs[key]))
        else:
            out["headers_missing"].append(label)
            out["issues"].append((sev, f"Missing Security Header: {label}", rec, cvss))

    advisory_headers = [
        ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy",
         "Consider setting Cross-Origin-Opener-Policy: same-origin for cross-origin process isolation."),
        ("cross-origin-resource-policy", "Cross-Origin-Resource-Policy",
         "Consider setting Cross-Origin-Resource-Policy: same-origin to prevent unauthorized cross-origin reads."),
    ]
    for key, label, rec in advisory_headers:
        if str(hdrs.get(key) or "").strip():
            out["headers_present"][label] = _scrub_public_ips(str(hdrs[key]))
        else:
            out["issues"].append(("INFO", f"Missing Advisory Header: {label}", rec, 0.0))

    xfo_val = str(hdrs.get("x-frame-options") or "").strip().lower()
    if xfo_val and xfo_val not in ("deny", "sameorigin"):
        out["issues"].append((
            "LOW",
            "Weak X-Frame-Options Header",
            f"Expected `DENY` or `SAMEORIGIN`, but found `{_scrub_public_ips(xfo_val)}`.",
            3.5,
        ))
    xcto_val = str(hdrs.get("x-content-type-options") or "").strip().lower()
    if xcto_val and xcto_val != "nosniff":
        out["issues"].append((
            "LOW",
            "Weak X-Content-Type-Options Header",
            f"Expected `nosniff`, but found `{_scrub_public_ips(xcto_val)}`.",
            3.1,
        ))
    ref_val = str(hdrs.get("referrer-policy") or "").strip().lower()
    if ref_val == "unsafe-url":
        out["issues"].append((
            "LOW",
            "Weak Referrer-Policy (unsafe-url)",
            "Referrer-Policy `unsafe-url` leaks full path/query URLs across origins.",
            3.1,
        ))
    acao_val = str(hdrs.get("access-control-allow-origin") or "").strip()
    acac_val = str(hdrs.get("access-control-allow-credentials") or "").strip().lower()
    acao_lower = acao_val.lower()
    if acao_lower == "*" and acac_val == "true":
        out["issues"].append((
            "MEDIUM",
            "Permissive CORS Policy (Wildcard + Credentials)",
            "Access-Control-Allow-Origin: * combined with Allow-Credentials: true weakens cross-origin isolation.",
            6.5,
        ))
    elif acao_lower == "null":
        if acac_val == "true":
            out["issues"].append((
                "HIGH",
                "Permissive CORS Policy (Untrusted null Origin + Credentials)",
                "Access-Control-Allow-Origin: null combined with Allow-Credentials: true allows opaque/sandboxed origins to issue credentialed requests.",
                7.5,
            ))
        else:
            out["issues"].append((
                "LOW",
                "Permissive CORS Policy (null Origin)",
                "Access-Control-Allow-Origin: null trusts opaque sandboxed origins; restrict CORS to explicit HTTPS origins.",
                3.1,
            ))

    # HSTS quality checks
    hsts_val = str(hdrs.get("strict-transport-security") or "").strip()
    if hsts_val:
        m_age = re.search(r"max-age\s*=\s*(\d+)", hsts_val, re.I)
        if not m_age or int(m_age.group(1)) < 31536000:
            msg = (
                f"HSTS header `{_scrub_public_ips(hsts_val)}` has missing or short `max-age` (< 31536000 seconds / 1 year)."
            )
            out["hsts_warnings"].append(msg)
            out["issues"].append(("LOW", "Weak HSTS Configuration (max-age)", msg, 3.1))
        if "includesubdomains" not in hsts_val.lower():
            out["issues"].append((
                "INFO",
                "HSTS Missing includeSubDomains",
                "Consider adding `includeSubDomains` to Strict-Transport-Security after verifying subdomain HTTPS readiness.",
                0.0,
            ))

    # CSP directive parser
    csp_present = "content-security-policy" in hdrs
    csp = str(hdrs.get("content-security-policy") or "").strip()
    if csp:
        for title, msg in _analyze_csp(csp):
            out["csp_warnings"].append(msg)
            out["issues"].append(("LOW", title, msg, 3.7))
    elif csp_present:
        msg = "Content-Security-Policy header is present with an empty value, providing no resource or script restrictions."
        out["csp_warnings"].append(msg)
        out["issues"].append(("LOW", "Empty Content-Security-Policy Header", msg, 3.7))
    elif str(hdrs.get("content-security-policy-report-only") or "").strip():
        out["issues"].append((
            "INFO",
            "CSP in Report-Only Mode",
            "Content-Security-Policy-Report-Only is configured, but an enforcing Content-Security-Policy header is absent.",
            0.0,
        ))

    for leak_hdr in ("server", "x-powered-by", "x-aspnet-version"):
        if leak_hdr in hdrs:
            safe_val = _scrub_public_ips(str(hdrs[leak_hdr]))
            out["server_leaks"][leak_hdr] = safe_val
            out["issues"].append((
                "INFO",
                f"Technology Header Disclosure ({leak_hdr})",
                f"Header `{leak_hdr}: {safe_val}` exposes server/runtime details.",
                0.0,
            ))

    is_https = urlparse(target_url).scheme == "https"
    for cookie in resp.cookies:
        missing_flags = []
        if not cookie.secure and is_https:
            missing_flags.append("Secure")
        rest = {k.lower(): v for k, v in (cookie._rest or {}).items()}
        if "httponly" not in rest:
            missing_flags.append("HttpOnly")
        if "samesite" not in rest:
            missing_flags.append("SameSite")
        else:
            samesite_val = str(rest.get("samesite") or "").strip().lower()
            if samesite_val == "none" and not cookie.secure:
                desc = f"Cookie `{cookie.name}` sets `SameSite=None` without the `Secure` attribute."
                out["cookie_issues"].append(desc)
                out["issues"].append(("MEDIUM", f"SameSite=None Without Secure ({cookie.name})", desc, 4.3))
        if missing_flags:
            desc = f"Cookie `{cookie.name}` is missing flags: {', '.join(missing_flags)}."
            out["cookie_issues"].append(desc)
            out["issues"].append(("LOW", f"Insecure Cookie Flags ({cookie.name})", desc, 3.5))

    return out


def audit_email_security(domain: str) -> dict[str, Any]:
    """Check SPF, DMARC, MX, and CAA records for email spoofing and CA authorization resilience."""
    orig_domain = domain or ""
    if not orig_domain.strip() or any(
        ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in ("/", "\\", "?", "#", "@")
        for ch in orig_domain
    ):
        return {
            "domain": "",
            "mx": [],
            "spf": None,
            "dmarc": None,
            "caa": [],
            "issues": [],
            "error": "Invalid domain for email security audit.",
        }
    raw_host = orig_domain.strip()
    if raw_host.startswith("["):
        end_b = raw_host.find("]")
        root = (raw_host[1:end_b] if end_b != -1 else raw_host.strip("[]")).lower().rstrip(".")
    elif raw_host.count(":") == 1:
        root = raw_host.split(":")[0].lower().rstrip(".")
    else:
        root = raw_host.lower().rstrip(".")
    if root.startswith("www."):
        root = root[4:]

    out: dict[str, Any] = {
        "domain": _scrub_public_ips(root),
        "mx": [],
        "spf": None,
        "dmarc": None,
        "caa": [],
        "issues": [],
    }
    is_ip_literal = False
    try:
        ipaddress.ip_address(root)
        is_ip_literal = True
    except ValueError:
        pass
    if is_ip_literal or root == "localhost" or root.endswith(".localhost"):
        out["note"] = "IP/localhost target; DNS email security audit skipped."
        return out
    if not _HAS_DNS:
        out["note"] = "dnspython not installed; DNS email audit skipped."
        return out

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    dns_errors: list[str] = []

    def _is_missing_dns_answer(exc: Exception) -> bool:
        return isinstance(exc, (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.YXDOMAIN))

    try:
        mx_ans = resolver.resolve(root, "MX")
        out["mx"] = [str(r.exchange).rstrip(".") for r in mx_ans]
    except Exception as exc:
        if not _is_missing_dns_answer(exc) and isinstance(exc, dns.exception.DNSException):
            dns_errors.append(f"MX lookup failed: {_scrub_public_ips(str(exc))}")

    spf_records: list[str] = []
    spf_lookup_failed = False
    try:
        txt_ans = resolver.resolve(root, "TXT")
        for r in txt_ans:
            txt = "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in r.strings).strip()
            if re.match(r"^v=spf1(?:\s|$)", txt, re.IGNORECASE):
                spf_records.append(txt)
    except Exception as exc:
        if not _is_missing_dns_answer(exc) and isinstance(exc, dns.exception.DNSException):
            spf_lookup_failed = True
            dns_errors.append(f"SPF lookup failed: {_scrub_public_ips(str(exc))}")

    if spf_records:
        out["spf"] = spf_records[0]

    if not spf_records and not spf_lookup_failed:
        out["issues"].append((
            "LOW",
            "Missing SPF Record",
            f"No SPF (`v=spf1`) TXT record found for {root}, increasing email spoofing risk.",
            3.5,
        ))
    elif spf_records:
        if len(spf_records) > 1:
            out["issues"].append((
                "MEDIUM",
                "Multiple SPF Records (RFC 7208 Violation)",
                f"Found {len(spf_records)} `v=spf1` records for {root}; RFC 7208 mandates at most one SPF record (multiple records cause PermError).",
                5.0,
            ))
        spf_lower = out["spf"].lower()
        spf_broad_cidrs: list[str] = []
        spf_private_cidrs: list[str] = []
        if re.search(r"(?:^|\s)\+?all(?:\s|$)", spf_lower):
            out["issues"].append((
                "MEDIUM",
                "Permissive SPF Policy (+all)",
                f"SPF record `{out['spf']}` uses `+all` (or bare `all`), allowing any host to send mail.",
                5.0,
            ))
        elif re.search(r"(?:^|\s)\?all(?:\s|$)", spf_lower) or not re.search(r"(?:^|\s)[~\-?]all(?:\s|$)", spf_lower):
            out["issues"].append((
                "LOW",
                "Weak or Incomplete SPF Policy",
                f"SPF record `{out['spf']}` uses neutral `?all` or omits a terminal `~all`/`-all` mechanism.",
                3.1,
            ))
        if re.search(r"(?:^|\s)[+\-~?]?ptr(?::|\b)", spf_lower):
            out["issues"].append((
                "LOW",
                "Deprecated SPF ptr Mechanism",
                "SPF record uses deprecated `ptr` mechanism (RFC 7208 recommends avoiding fragile reverse DNS lookups).",
                2.6,
            ))
        for qual, proto, raw_cidr in _SPF_IP_CIDR_RE.findall(out["spf"]):
            proto_low = proto.lower()
            expected_ver = 4 if proto_low == "ip4" else 6
            try:
                net = ipaddress.ip_network(raw_cidr, strict=False)
                if net.version != expected_ver:
                    raise ValueError("IP version mismatch")
            except ValueError:
                out["issues"].append((
                    "LOW",
                    "Malformed SPF CIDR Mechanism",
                    f"SPF record contains invalid `{proto_low}:` network specification.",
                    2.6,
                ))
                continue
            if qual in ("-", "~"):
                continue
            label = f"{proto_low}:{net}"
            if net.prefixlen == 0:
                spf_broad_cidrs.append(label)
                out["issues"].append((
                    "MEDIUM",
                    "Permissive SPF Wildcard CIDR (/0)",
                    f"SPF record `{_scrub_public_ips(out['spf'])}` authorizes wildcard `{label}`, letting arbitrary internet hosts pass.",
                    5.0,
                ))
            elif (expected_ver == 4 and net.prefixlen <= 15) or (expected_ver == 6 and net.prefixlen <= 31):
                spf_broad_cidrs.append(label)
                out["issues"].append((
                    "MEDIUM",
                    "Overly Broad SPF CIDR Range",
                    f"SPF record authorizes overly broad `/{net.prefixlen}` {proto_low.upper()} prefix.",
                    4.3,
                ))
            elif _is_local_ip_addr(net.network_address) or net.is_multicast:
                spf_private_cidrs.append(label)
                out["issues"].append((
                    "LOW",
                    "Non-Routable IP Network in SPF",
                    f"SPF record authorizes non-routable/local network `{_scrub_public_ips(label)}`, ineffective for public delivery.",
                    2.6,
                ))
        out["spf_broad_cidrs"] = [_scrub_public_ips(c) for c in spf_broad_cidrs]
        out["spf_private_cidrs"] = [_scrub_public_ips(c) for c in spf_private_cidrs]
        spf_lookups = len(_SPF_LOOKUP_MECH_RE.findall(out["spf"]))
        out["spf_lookup_count"] = spf_lookups
        if spf_lookups > 10:
            out["issues"].append((
                "MEDIUM",
                "SPF Exceeds 10-Lookup Limit (RFC 7208)",
                f"SPF record `{out['spf']}` triggers {spf_lookups} DNS lookups (>10 max per RFC 7208).",
                5.0,
            ))

    dmarc_records: list[str] = []
    dmarc_lookup_failed = False
    try:
        dmarc_ans = resolver.resolve(f"_dmarc.{root}", "TXT")
        for r in dmarc_ans:
            txt = "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in r.strings).strip()
            if re.match(r"^v=dmarc1(?:\s|;|$)", txt, re.IGNORECASE):
                dmarc_records.append(txt)
    except Exception as exc:
        if not _is_missing_dns_answer(exc) and isinstance(exc, dns.exception.DNSException):
            dmarc_lookup_failed = True
            dns_errors.append(f"DMARC lookup failed: {_scrub_public_ips(str(exc))}")

    if dmarc_records:
        out["dmarc"] = dmarc_records[0]

    if not out["dmarc"] and not dmarc_lookup_failed:
        out["issues"].append((
            "LOW",
            "Missing DMARC Record",
            f"No `_dmarc.{root}` record found to enforce SPF/DKIM alignment.",
            3.5,
        ))
    elif out["dmarc"]:
        if len(dmarc_records) > 1:
            out["issues"].append((
                "MEDIUM",
                "Multiple DMARC Records (RFC 7489 Violation)",
                f"Found {len(dmarc_records)} `v=DMARC1` records for `_dmarc.{root}`; RFC 7489 specifies at most one record.",
                4.5,
            ))
        dmarc_lower = out["dmarc"].lower()
        if re.search(r"(?:^|;\s*)p\s*=\s*none\b", dmarc_lower):
            out["issues"].append((
                "INFO",
                "DMARC Policy in Monitor Mode (p=none)",
                f"DMARC record `{out['dmarc']}` uses `p=none`; consider `quarantine` or `reject`.",
                0.0,
            ))
        if re.search(r"(?:^|;\s*)sp\s*=\s*none\b", dmarc_lower):
            if re.search(r"(?:^|;\s*)p\s*=\s*(?:quarantine|reject)\b", dmarc_lower):
                out["issues"].append((
                    "LOW",
                    "Permissive DMARC Subdomain Policy (sp=none)",
                    f"DMARC record `{out['dmarc']}` uses `sp=none`, leaving subdomains unprotected despite strict root policy.",
                    3.5,
                ))
            else:
                out["issues"].append((
                    "INFO",
                    "DMARC Subdomain Policy in Monitor Mode (sp=none)",
                    f"DMARC record `{out['dmarc']}` uses `sp=none` for subdomains.",
                    0.0,
                ))
        if not re.search(r"(?:^|[;\s])rua\s*=", dmarc_lower):
            out["issues"].append((
                "INFO",
                "DMARC Missing Aggregate Reporting (rua=)",
                f"DMARC record `{out['dmarc']}` does not specify a `rua=` aggregate reporting URI.",
                0.0,
            ))
        pct_match = re.search(r"(?:^|;\s*)pct\s*=\s*([^;\s]+)", dmarc_lower)
        if pct_match:
            pct_raw = pct_match.group(1)
            try:
                pct_val: int | None = int(pct_raw)
            except ValueError:
                pct_val = None
            if pct_val is None or pct_val < 0 or pct_val > 100:
                out["issues"].append((
                    "LOW",
                    "Invalid DMARC Percentage (pct=)",
                    f"DMARC record `{_scrub_public_ips(out['dmarc'])}` sets invalid `pct={_scrub_public_ips(pct_raw)}` (expected integer 0-100).",
                    2.6,
                ))
            elif pct_val == 0 and re.search(r"(?:^|;\s*)p\s*=\s*(?:quarantine|reject)\b", dmarc_lower):
                out["issues"].append((
                    "MEDIUM",
                    "DMARC Effective Monitor Mode (pct=0)",
                    f"DMARC record `{out['dmarc']}` sets `pct=0`, nullifying enforcement so it behaves like `p=none`.",
                    4.0,
                ))
            elif pct_val < 100:
                out["issues"].append((
                    "LOW",
                    "DMARC Partial Enforcement (pct<100)",
                    f"DMARC record applies enforcement to only pct={pct_val}% of mail.",
                    2.6,
                ))

    caa_lookup_failed = False
    try:
        caa_ans = resolver.resolve(root, "CAA")
        out["caa"] = [str(r) for r in caa_ans]
    except Exception as exc:
        if not _is_missing_dns_answer(exc) and isinstance(exc, dns.exception.DNSException):
            caa_lookup_failed = True
            dns_errors.append(f"CAA lookup failed: {_scrub_public_ips(str(exc))}")

    if not out["caa"] and not caa_lookup_failed:
        out["issues"].append((
            "INFO",
            "Missing CAA DNS Record",
            f"No CAA record found for {root} to restrict which Certificate Authorities may issue TLS certificates.",
            0.0,
        ))

    if dns_errors:
        out["dns_errors"] = dns_errors
        out["error"] = "; ".join(dns_errors)

    return out


def audit_well_known(
    base_url: str,
    timeout: float = 6.0,
    verify_ssl: bool | None = None,
) -> dict[str, Any]:
    """Check presence of /.well-known/security.txt and /robots.txt."""
    out: dict[str, Any] = {"security_txt": False, "robots_txt": False, "issues": []}
    orig_base = base_url or ""
    low_base = orig_base.lower()
    if not orig_base.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in orig_base) or any(
        tok in low_base for tok in ("%00", "%09", "%0a", "%0d")
    ):
        out["error"] = "Target URL rejected: CR/LF/TAB/NUL control characters detected."
        return out
    eff_verify = config.get("verify_ssl", True) if verify_ssl is None else verify_ssl
    try:
        raw_t = 6.0 if isinstance(timeout, bool) else float(timeout)
    except (TypeError, ValueError, OverflowError):
        raw_t = 6.0
    safe_timeout = raw_t if (math.isfinite(raw_t) and raw_t > 0) else 6.0
    req_headers = _build_headers()

    for path, key in (("/.well-known/security.txt", "security_txt"), ("/robots.txt", "robots_txt")):
        try:
            r = requests.get(
                f"{base_url.rstrip('/')}{path}",
                timeout=safe_timeout,
                headers=req_headers,
                verify=eff_verify,
                allow_redirects=True,
            )
            if r.status_code == 200 and len(r.text.strip()) > 0:
                out[key] = True
        except Exception:
            pass
    if not out["security_txt"]:
        out["issues"].append((
            "INFO",
            "Missing security.txt (RFC 9116)",
            "Consider publishing `/.well-known/security.txt` with vulnerability disclosure contact info.",
            0.0,
        ))
    return out


_OUTDATED_LIB_RULES = [
    ("jQuery 1.x/2.x", re.compile(r"jquery[-.]([12]\.\d+\.\d+)(?:\.min)?\.js", re.I),
     "MEDIUM", 6.1, "Upgrade jQuery to >= 3.5.0+ to remediate known DOM XSS CVEs."),
    ("jQuery < 3.5", re.compile(r"jquery[-.](3\.[0-4]\.\d+)(?:\.min)?\.js", re.I),
     "LOW", 4.3, "Upgrade jQuery to 3.7.x+ (versions < 3.5.0 have known HTML prefilter XSS issues)."),
    ("Bootstrap 3.x", re.compile(r"bootstrap[-.](3\.\d+\.\d+)(?:\.min)?\.(?:js|css)", re.I),
     "LOW", 4.3, "Bootstrap 3.x is End-of-Life; migrate to Bootstrap 5.x."),
    ("AngularJS 1.x (EOL)", re.compile(r"angular(?:\.min)?\.js|angular[-.](1\.\d+\.\d+)", re.I),
     "MEDIUM", 5.4, "AngularJS 1.x reached End-of-Life; migrate to a supported framework."),
    ("Lodash < 4.17.21", re.compile(r"lodash[-.](4\.(?:[0-9]|1[0-6])\.\d+|4\.17\.(?:[0-9]|1\d|20))(?:\.min)?\.js", re.I),
     "MEDIUM", 5.3, "Upgrade Lodash to >= 4.17.21 to fix prototype pollution CVEs."),
    ("Moment.js (EOL)", re.compile(r"moment(?:[-.]([\d.]+))?(?:\.min)?\.js", re.I),
     "LOW", 3.7, "Moment.js is in maintenance/EOL mode; migrate to Luxon, Day.js, or date-fns."),
    ("Handlebars < 4.7.7", re.compile(r"handlebars[-.](4\.(?:[0-6]\.\d+|7\.[0-6]))(?:\.min)?\.js", re.I),
     "MEDIUM", 6.1, "Upgrade Handlebars to >= 4.7.7 to fix prototype pollution and template CVEs."),
    ("Underscore < 1.13.6", re.compile(r"underscore[-.](1\.(?:[0-9]|1[0-2])\.\d+|1\.13\.[0-5])(?:\.min)?\.js", re.I),
     "MEDIUM", 5.3, "Upgrade Underscore.js to >= 1.13.6 to address arbitrary code/template issues."),
    ("Axios < 1.6.0", re.compile(r"axios[-.](0\.\d+\.\d+|1\.[0-5]\.\d+)(?:\.min)?\.js", re.I),
     "MEDIUM", 5.3, "Upgrade Axios to >= 1.6.0+ to remediate CSRF/SSRF advisory CVEs."),
    ("jQuery UI < 1.13.0", re.compile(r"jquery-ui[-.](1\.(?:[0-9]|1[0-2])\.\d+)(?:\.min)?\.js", re.I),
     "MEDIUM", 6.1, "Upgrade jQuery UI to >= 1.13.2 to fix known XSS vulnerabilities."),
]


def audit_html_assets(html_body: str, target_url: str) -> dict[str, Any]:
    """Passive client-side defensive audit: mixed content, missing SRI, tabnabbing, insecure forms, outdated JS."""
    out: dict[str, Any] = {
        "mixed_content": [],
        "missing_sri": [],
        "tabnabbing_links": 0,
        "insecure_forms": [],
        "outdated_libs": [],
        "issues": [],
    }
    if not html_body:
        return out

    parsed = urlparse(target_url)
    target_host = (parsed.hostname or "").lower()
    is_https = parsed.scheme == "https"

    # 1. Mixed Content on HTTPS pages
    if is_https:
        mixed = re.findall(r'<(?:script|iframe|link|img)[^>]+(?:src|href)=["\'](http://[^"\']+)["\']', html_body, re.I)
        if mixed:
            safe_mixed = [_scrub_public_ips(u) for u in mixed[:10]]
            out["mixed_content"] = safe_mixed
            out["issues"].append((
                "MEDIUM",
                f"Mixed Content Detected ({len(mixed)} HTTP resource(s))",
                f"HTTPS page loads insecure http:// assets (e.g., {safe_mixed[0]}). Upgrade all subresources to HTTPS.",
                5.3,
            ))

    # 2. Missing Subresource Integrity (SRI) on external scripts
    ext_scripts = re.findall(r'<script\b([^>]*)>', html_body, re.I)
    missing_sri_urls = []
    for attrs in ext_scripts:
        src_m = re.search(r'src=["\'](https?://[^"\']+)["\']', attrs, re.I)
        if not src_m:
            continue
        src_url = src_m.group(1)
        src_host = (urlparse(src_url).hostname or "").lower()
        if src_host and src_host != target_host and "integrity=" not in attrs.lower():
            missing_sri_urls.append(src_url)
    if missing_sri_urls:
        safe_sri = [_scrub_public_ips(u) for u in missing_sri_urls[:10]]
        out["missing_sri"] = safe_sri
        out["issues"].append((
            "LOW",
            f"Missing Subresource Integrity (SRI) on {len(missing_sri_urls)} External Script(s)",
            f"External script `{safe_sri[0]}` lacks `integrity=` attribute (risk of CDN supply-chain tampering).",
            3.7,
        ))

    # 3. Unsafe target="_blank" without rel="noopener" / "noreferrer"
    blank_links = re.findall(r'<a\b([^>]*target=["\']_blank["\'][^>]*)>', html_body, re.I)
    unsafe_blank = [a for a in blank_links if "noopener" not in a.lower() and "noreferrer" not in a.lower()]
    if unsafe_blank:
        out["tabnabbing_links"] = len(unsafe_blank)
        out["issues"].append((
            "INFO",
            f"Links with target=\"_blank\" Missing rel=\"noopener\" ({len(unsafe_blank)})",
            "Add `rel=\"noopener noreferrer\"` to external `target=\"_blank\"` links to prevent reverse tabnabbing.",
            0.0,
        ))

    # 4. Insecure form actions over plain HTTP
    forms = re.findall(r'<form\b[^>]*action=["\'](http://[^"\']+)["\']', html_body, re.I)
    if forms:
        safe_forms = [_scrub_public_ips(u) for u in forms[:5]]
        out["insecure_forms"] = safe_forms
        out["issues"].append((
            "MEDIUM",
            "Insecure Form Submission Target (HTTP)",
            f"Form submits data to unencrypted endpoint `{safe_forms[0]}`. Use HTTPS.",
            5.9,
        ))

    # 5. Outdated frontend library ruleset
    for label, pattern, sev, cvss, rec in _OUTDATED_LIB_RULES:
        m = pattern.search(html_body)
        if m:
            ver = m.group(1) if m.lastindex and m.group(1) else "detected"
            out["outdated_libs"].append(f"{label} ({ver})")
            out["issues"].append((
                sev,
                f"Outdated Frontend Library: {label}",
                f"Detected `{m.group(0)}` ({ver}). {rec}",
                cvss,
            ))

    return out


def compute_security_score(
    tls: dict[str, Any],
    http_posture: dict[str, Any],
    email_posture: dict[str, Any],
    findings: list[dict[str, Any]] | None = None,
    html_assets: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute a 0-100 Security Posture Score, A+..F letter grade, and rating label."""
    if http_posture.get("error") and not tls.get("reachable"):
        return {
            "score": 0,
            "grade": "UNREACHABLE",
            "rating_label": "Target Unreachable (Assessment Incomplete)",
            "unreachable": True,
            "error": http_posture.get("error") or tls.get("error"),
            "tls_protocol": None,
            "tls_days_remaining": None,
            "headers_present_count": 0,
            "headers_missing_count": 0,
            "spf_present": bool(email_posture.get("spf")),
            "dmarc_present": bool(email_posture.get("dmarc")),
            "caa_present": bool(email_posture.get("caa")),
        }

    score = 100

    # TLS deductions
    for sev, *_ in tls.get("issues", []):
        score -= {"HIGH": 20, "MEDIUM": 10, "LOW": 5}.get(sev, 0)

    # HTTP headers, CSP, HSTS, & cookies deductions
    missing_count = len(http_posture.get("headers_missing", []))
    score -= min(24, missing_count * 4)
    score -= min(10, len(http_posture.get("csp_warnings", [])) * 4)
    score -= min(10, len(http_posture.get("cookie_issues", [])) * 3)
    score -= min(6, len(http_posture.get("hsts_warnings", [])) * 3)

    # Email posture deductions
    for sev, *_ in email_posture.get("issues", []):
        score -= {"MEDIUM": 8, "LOW": 4}.get(sev, 0)

    # Client-side HTML asset deductions (optional; None keeps 4-arg compatibility)
    if html_assets is not None:
        if html_assets.get("mixed_content"):
            score -= 6
        if html_assets.get("insecure_forms"):
            score -= 8
        if html_assets.get("missing_sri"):
            score -= 3
        outdated = html_assets.get("outdated_libs") or []
        if outdated:
            score -= min(12, len(outdated) * 4)

    # Additional scan findings deductions (avoid double-counting posture findings)
    if findings:
        for f in findings:
            if f.get("vuln_type") == "Security Posture":
                continue
            sev = (f.get("severity") or "INFO").upper()
            score -= {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}.get(sev, 0)

    score = max(0, min(100, score))
    grade = _score_to_grade(score)
    return {
        "score": score,
        "grade": grade,
        "rating_label": grade_to_rating_label(grade),
        "tls_protocol": tls.get("protocol"),
        "tls_days_remaining": tls.get("days_remaining"),
        "headers_present_count": len(http_posture.get("headers_present", {})),
        "headers_missing_count": missing_count,
        "spf_present": bool(email_posture.get("spf")),
        "dmarc_present": bool(email_posture.get("dmarc")),
        "caa_present": bool(email_posture.get("caa")),
    }


def run_posture_audit(target_url: str, timeout: float = 10.0) -> dict[str, Any]:
    """Run all defensive posture checks and return structured data + normalized findings."""
    parsed = urlparse(target_url)
    hostname = parsed.hostname or target_url
    port = parsed.port or 443
    base_url = f"{parsed.scheme or 'https'}://{parsed.netloc or hostname}"

    tls = (
        audit_tls_certificate(hostname, port=port, timeout=min(timeout, 8.0))
        if parsed.scheme == "https"
        else {"issues": []}
    )
    https_redirect = (
        check_https_redirect(hostname, timeout=min(timeout, 6.0))
        if parsed.scheme == "https"
        else {"issues": []}
    )
    http_posture = audit_http_posture(target_url, timeout=timeout)
    html_body = http_posture.pop("html_body", "")
    html_assets = audit_html_assets(html_body, target_url)
    email_posture = audit_email_security(hostname)
    if http_posture.get("error") and not tls.get("reachable"):
        well_known = {"security_txt": False, "robots_txt": False, "issues": [], "skipped": True}
    else:
        well_known = audit_well_known(base_url, timeout=min(timeout, 6.0))
    scorecard = compute_security_score(
        tls,
        http_posture,
        email_posture,
        html_assets=html_assets,
    )

    present_hdrs = sorted((http_posture.get("headers_present") or {}).keys())
    present_summary = ", ".join(present_hdrs) if present_hdrs else "none"
    http_status = http_posture.get("status_code") or "N/A"
    http_snippet = f"HTTP {http_status} | Present security headers: {present_summary}"

    safe_base_url = _scrub_public_ips(base_url)
    safe_target_url = _scrub_public_ips(target_url)
    safe_hostname = _scrub_public_ips(hostname)
    section_meta = [
        (tls, "Confirmed (TLS Handshake)", lambda t: (
            f"TLS {tls.get('protocol') or '?'} | Cipher: {(tls.get('cipher') or ['?'])[0] if isinstance(tls.get('cipher'), (list, tuple)) else tls.get('cipher') or '?'}"
        )),
        (https_redirect, "Confirmed (HTTP Redirect Probe)", lambda t: f"HTTP->HTTPS redirect audit on {safe_base_url}"),
        (http_posture, "Passive Observation (Header Verified)", lambda t: http_snippet),
        (html_assets, "Confirmed (HTML Asset Match)", lambda t: f"Matched in HTML body of {safe_target_url}"),
        (email_posture, "Passive Observation (DNS TXT/MX/CAA)", lambda t: f"DNS TXT/MX/CAA query for {safe_hostname}"),
        (well_known, "Passive Observation (Well-Known Probe)", lambda t: f"Probed .well-known / robots.txt on {safe_base_url}"),
    ]

    findings: list[dict[str, Any]] = []
    for section, ver_status, snippet_fn in section_meta:
        snippet = _scrub_public_ips(snippet_fn(""))
        for sev, title, desc, cvss in section.get("issues", []):
            safe_desc = _scrub_public_ips(str(desc))
            findings.append({
                "vuln_type": "Security Posture",
                "severity": sev,
                "title": _scrub_public_ips(str(title)),
                "description": safe_desc,
                "url": safe_target_url,
                "parameter": "",
                "payload": "",
                "verification_status": ver_status,
                "evidence_snippet": snippet if title.startswith(("Missing ", "Weak HSTS", "Empty Content-Security", "CSP in ")) else safe_desc,
                "cvss_score": cvss,
            })

    return {
        "tls": tls,
        "https_redirect": https_redirect,
        "http_posture": http_posture,
        "html_assets": html_assets,
        "email_posture": email_posture,
        "well_known": well_known,
        "scorecard": scorecard,
        "findings": findings,
        "_baseline_body": html_body or "",
    }
