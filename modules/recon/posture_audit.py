"""
Defensive Security Posture Auditor (v2.0)
Performs non-intrusive, standards-based security posture checks:
- TLS/SSL certificate validity, protocol version, and expiration
- HTTP security headers (HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy)
- Cookie security flags (HttpOnly, Secure, SameSite)
- Email authentication DNS posture (SPF, DMARC, MX)
- RFC 9116 security.txt & robots.txt presence
- Weighted 0-100 Security Score & A+..F Grade
"""

from __future__ import annotations

import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

try:
    import dns.resolver  # type: ignore
    _HAS_DNS = True
except ImportError:
    _HAS_DNS = False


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


def audit_tls_certificate(hostname: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    """Inspect TLS protocol, cipher, and certificate expiration for hostname:port."""
    result: dict[str, Any] = {
        "hostname": hostname,
        "port": port,
        "reachable": False,
        "protocol": None,
        "cipher": None,
        "issuer": None,
        "subject": None,
        "expires_at": None,
        "days_remaining": None,
        "issues": [],
    }
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                result["reachable"] = True
                result["protocol"] = ssock.version()
                cipher_info = ssock.cipher()
                result["cipher"] = cipher_info[0] if cipher_info else None
                cert = ssock.getpeercert() or {}
                subject = dict(x[0] for x in cert.get("subject", []) if x)
                issuer = dict(x[0] for x in cert.get("issuer", []) if x)
                result["subject"] = subject.get("commonName") or hostname
                result["issuer"] = issuer.get("organizationName") or issuer.get("commonName")

                not_after = cert.get("notAfter")
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    result["expires_at"] = exp_dt.strftime("%Y-%m-%d")
                    days_left = (exp_dt - datetime.now(timezone.utc)).days
                    result["days_remaining"] = days_left
                    if days_left < 0:
                        result["issues"].append(("HIGH", "TLS Certificate Expired",
                                                 f"Certificate expired {abs(days_left)} days ago ({result['expires_at']}).", 7.5))
                    elif days_left <= 30:
                        result["issues"].append(("MEDIUM", "TLS Certificate Expiring Soon",
                                                 f"Certificate expires in {days_left} days ({result['expires_at']}).", 4.3))

                if result["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    result["issues"].append(("HIGH", f"Deprecated TLS Protocol ({result['protocol']})",
                                             f"Server negotiated legacy protocol {result['protocol']}. Upgrade to TLS 1.2+ / 1.3.", 7.4))
    except ssl.SSLCertVerificationError as exc:
        result["issues"].append(("HIGH", "TLS Certificate Verification Failed",
                                 f"SSL verification error: {exc}", 7.4))
    except Exception as exc:
        result["error"] = str(exc)
    return result


def audit_http_posture(target_url: str, timeout: float = 10.0, user_agent: str = "BugHunterAI/2.0") -> dict[str, Any]:
    """Audit HTTP security headers, CSP quality, information disclosure, and cookie flags."""
    out: dict[str, Any] = {
        "url": target_url,
        "status_code": None,
        "html_body": "",
        "headers_present": {},
        "headers_missing": [],
        "csp_warnings": [],
        "cookie_issues": [],
        "server_leaks": {},
        "issues": [],
    }
    try:
        resp = requests.get(
            target_url,
            timeout=timeout,
            headers={"User-Agent": user_agent},
            allow_redirects=True,
        )
        out["status_code"] = resp.status_code
        if "html" in (resp.headers.get("Content-Type", "")).lower():
            out["html_body"] = resp.text[:250000]
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
    except Exception as exc:
        out["error"] = str(exc)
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
        if key in hdrs:
            out["headers_present"][label] = hdrs[key]
        else:
            out["headers_missing"].append(label)
            out["issues"].append((sev, f"Missing Security Header: {label}", rec, cvss))

    csp = hdrs.get("content-security-policy", "")
    if csp:
        lower_csp = csp.lower()
        for token in ("'unsafe-inline'", "'unsafe-eval'", "*"):
            if token in lower_csp:
                msg = f"CSP contains permissive directive `{token}`, weakening XSS protection."
                out["csp_warnings"].append(msg)
                out["issues"].append(("LOW", f"Weak CSP Directive ({token})", msg, 3.7))

    for leak_hdr in ("server", "x-powered-by", "x-aspnet-version"):
        if leak_hdr in hdrs:
            out["server_leaks"][leak_hdr] = hdrs[leak_hdr]
            out["issues"].append((
                "INFO",
                f"Technology Header Disclosure ({leak_hdr})",
                f"Header `{leak_hdr}: {hdrs[leak_hdr]}` exposes server/runtime details.",
                0.0,
            ))

    for cookie in resp.cookies:
        missing_flags = []
        if not cookie.secure and urlparse(target_url).scheme == "https":
            missing_flags.append("Secure")
        rest = {k.lower(): v for k, v in (cookie._rest or {}).items()}
        if "httponly" not in rest:
            missing_flags.append("HttpOnly")
        if "samesite" not in rest:
            missing_flags.append("SameSite")
        if missing_flags:
            desc = f"Cookie `{cookie.name}` is missing flags: {', '.join(missing_flags)}."
            out["cookie_issues"].append(desc)
            out["issues"].append(("LOW", f"Insecure Cookie Flags ({cookie.name})", desc, 3.5))

    return out


def audit_email_security(domain: str) -> dict[str, Any]:
    """Check SPF, DMARC, and MX records for email spoofing resilience."""
    root = domain.split(":")[0].lower()
    if root.startswith("www."):
        root = root[4:]

    out: dict[str, Any] = {
        "domain": root,
        "mx": [],
        "spf": None,
        "dmarc": None,
        "issues": [],
    }
    if not _HAS_DNS:
        out["note"] = "dnspython not installed; DNS email audit skipped."
        return out

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0

    try:
        mx_ans = resolver.resolve(root, "MX")
        out["mx"] = [str(r.exchange).rstrip(".") for r in mx_ans]
    except Exception:
        pass

    try:
        txt_ans = resolver.resolve(root, "TXT")
        for r in txt_ans:
            txt = "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in r.strings)
            if txt.lower().startswith("v=spf1"):
                out["spf"] = txt
                break
    except Exception:
        pass

    if not out["spf"]:
        out["issues"].append(("LOW", "Missing SPF Record",
                             f"No SPF (`v=spf1`) TXT record found for {root}, increasing email spoofing risk.", 3.5))
    elif "+all" in out["spf"].lower():
        out["issues"].append(("MEDIUM", "Permissive SPF Policy (+all)",
                             f"SPF record `{out['spf']}` uses `+all`, allowing any host to send mail.", 5.0))

    try:
        dmarc_ans = resolver.resolve(f"_dmarc.{root}", "TXT")
        for r in dmarc_ans:
            txt = "".join(s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in r.strings)
            if txt.lower().startswith("v=dmarc1"):
                out["dmarc"] = txt
                break
    except Exception:
        pass

    if not out["dmarc"]:
        out["issues"].append(("LOW", "Missing DMARC Record",
                             f"No `_dmarc.{root}` record found to enforce SPF/DKIM alignment.", 3.5))
    elif "p=none" in out["dmarc"].lower():
        out["issues"].append(("INFO", "DMARC Policy in Monitor Mode (p=none)",
                             f"DMARC record `{out['dmarc']}` uses `p=none`; consider `quarantine` or `reject`.", 0.0))

    return out


def audit_well_known(base_url: str, timeout: float = 6.0) -> dict[str, Any]:
    """Check presence of /.well-known/security.txt and /robots.txt."""
    out: dict[str, Any] = {"security_txt": False, "robots_txt": False, "issues": []}
    for path, key in (("/.well-known/security.txt", "security_txt"), ("/robots.txt", "robots_txt")):
        try:
            r = requests.get(f"{base_url.rstrip('/')}{path}", timeout=timeout, allow_redirects=True)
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
            out["mixed_content"] = mixed[:10]
            out["issues"].append((
                "MEDIUM",
                f"Mixed Content Detected ({len(mixed)} HTTP resource(s))",
                f"HTTPS page loads insecure http:// assets (e.g., {mixed[0]}). Upgrade all subresources to HTTPS.",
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
        out["missing_sri"] = missing_sri_urls[:10]
        out["issues"].append((
            "LOW",
            f"Missing Subresource Integrity (SRI) on {len(missing_sri_urls)} External Script(s)",
            f"External script `{missing_sri_urls[0]}` lacks `integrity=` attribute (risk of CDN supply-chain tampering).",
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
        out["insecure_forms"] = forms[:5]
        out["issues"].append((
            "MEDIUM",
            "Insecure Form Submission Target (HTTP)",
            f"Form submits data to unencrypted endpoint `{forms[0]}`. Use HTTPS.",
            5.9,
        ))

    # 5. Outdated frontend library ruleset
    for label, pattern, sev, cvss, rec in _OUTDATED_LIB_RULES:
        m = pattern.search(html_body)
        if m:
            ver = m.group(1) if m.lastindex else "detected"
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
) -> dict[str, Any]:
    """Compute a 0-100 Security Posture Score and A+..F letter grade."""
    score = 100

    # TLS deductions
    for sev, *_ in tls.get("issues", []):
        score -= {"HIGH": 20, "MEDIUM": 10, "LOW": 5}.get(sev, 0)

    # HTTP headers & cookies deductions
    missing_count = len(http_posture.get("headers_missing", []))
    score -= min(24, missing_count * 4)
    score -= min(10, len(http_posture.get("csp_warnings", [])) * 4)
    score -= min(10, len(http_posture.get("cookie_issues", [])) * 3)

    # Email posture deductions
    for sev, *_ in email_posture.get("issues", []):
        score -= {"MEDIUM": 8, "LOW": 4}.get(sev, 0)

    # Active scan findings deductions (avoid double-counting posture findings)
    if findings:
        for f in findings:
            if f.get("vuln_type") == "Security Posture":
                continue
            sev = (f.get("severity") or "INFO").upper()
            score -= {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}.get(sev, 0)

    score = max(0, min(100, score))
    return {
        "score": score,
        "grade": _score_to_grade(score),
        "tls_protocol": tls.get("protocol"),
        "tls_days_remaining": tls.get("days_remaining"),
        "headers_present_count": len(http_posture.get("headers_present", {})),
        "headers_missing_count": missing_count,
        "spf_present": bool(email_posture.get("spf")),
        "dmarc_present": bool(email_posture.get("dmarc")),
    }


def run_posture_audit(target_url: str, timeout: float = 10.0) -> dict[str, Any]:
    """Run all defensive posture checks and return structured data + normalized findings."""
    parsed = urlparse(target_url)
    hostname = parsed.hostname or target_url
    port = parsed.port or 443
    base_url = f"{parsed.scheme or 'https'}://{parsed.netloc or hostname}"

    tls = audit_tls_certificate(hostname, port=port, timeout=min(timeout, 8.0)) if parsed.scheme == "https" else {"issues": []}
    http_posture = audit_http_posture(target_url, timeout=timeout)
    html_assets = audit_html_assets(http_posture.pop("html_body", ""), target_url)
    email_posture = audit_email_security(hostname)
    well_known = audit_well_known(base_url, timeout=min(timeout, 6.0))
    scorecard = compute_security_score(tls, http_posture, email_posture)

    findings: list[dict[str, Any]] = []
    for section in (tls, http_posture, html_assets, email_posture, well_known):
        for sev, title, desc, cvss in section.get("issues", []):
            findings.append({
                "vuln_type": "Security Posture",
                "severity": sev,
                "title": title,
                "description": desc,
                "url": target_url,
                "parameter": "",
                "payload": "",
                "cvss_score": cvss,
            })

    return {
        "tls": tls,
        "http_posture": http_posture,
        "html_assets": html_assets,
        "email_posture": email_posture,
        "well_known": well_known,
        "scorecard": scorecard,
        "findings": findings,
    }
