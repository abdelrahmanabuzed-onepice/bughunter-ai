"""
Defensive Security Rules & Audit Recommendations Catalog (v2.0)
Strictly defensive — provides audit rule definitions, remediation checklists,
tech-stack-aware audit category prioritization, and safe text normalization helpers.
"""

from __future__ import annotations

import base64
import html
import urllib.parse


DEFENSIVE_RULES: dict[str, list[dict[str, str]]] = {
    "tls_hardening": [
        {
            "id": "TLS-01",
            "title": "Enforce TLS 1.2 / TLS 1.3 Only",
            "severity": "HIGH",
            "owasp_cwe": "A02:2021 Cryptographic Failures / CWE-326",
            "check": "Verify server rejects SSLv3, TLS 1.0, and TLS 1.1 during handshake.",
            "remediation": "Disable legacy TLS protocols in web server/load balancer configuration and prefer TLS 1.3 with TLS 1.2 fallback.",
        },
        {
            "id": "TLS-02",
            "title": "Disable Weak Cipher Suites",
            "severity": "HIGH",
            "owasp_cwe": "A02:2021 Cryptographic Failures / CWE-327",
            "check": "Verify negotiated cipher excludes RC4, DES, 3DES, NULL, EXPORT, MD5, and <128-bit keys.",
            "remediation": "Restrict cipher suites to AEAD algorithms (AES-GCM, ChaCha20-Poly1305) with forward secrecy (ECDHE).",
        },
        {
            "id": "TLS-03",
            "title": "Enforce HTTP-to-HTTPS Redirection & HSTS",
            "severity": "MEDIUM",
            "owasp_cwe": "A02:2021 Cryptographic Failures / CWE-319",
            "check": "Confirm plain HTTP redirects (301/308) to HTTPS and Strict-Transport-Security sets max-age >= 31536000.",
            "remediation": "Configure permanent HTTPS redirect and emit `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
        },
    ],
    "csp_headers": [
        {
            "id": "CSP-01",
            "title": "Enforce Strict Content-Security-Policy",
            "severity": "MEDIUM",
            "owasp_cwe": "A05:2021 Security Misconfiguration / CWE-693",
            "check": "Inspect Content-Security-Policy for missing default-src/object-src/base-uri or permissive wildcards, unsafe-inline, unsafe-eval, or data:/http: sources.",
            "remediation": "Deploy an enforcing CSP with `default-src 'self'`, `object-src 'none'`, `base-uri 'self'`, and nonces/hashes instead of `'unsafe-inline'`.",
        },
        {
            "id": "CSP-02",
            "title": "Configure Clickjacking, MIME-Sniffing & Isolation Headers",
            "severity": "LOW",
            "owasp_cwe": "A05:2021 Security Misconfiguration / CWE-1021",
            "check": "Verify presence of X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy, COOP, and CORP.",
            "remediation": "Set `X-Frame-Options: DENY` (or CSP `frame-ancestors`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and explicit `Permissions-Policy`.",
        },
    ],
    "email_auth": [
        {
            "id": "MAIL-01",
            "title": "Publish Single Strict SPF Record",
            "severity": "MEDIUM",
            "owasp_cwe": "A05:2021 Security Misconfiguration / CWE-290",
            "check": "Verify exactly one `v=spf1` DNS TXT record exists and ends with `-all` or `~all` (never `+all` or `?all`).",
            "remediation": "Consolidate authorized senders into a single `v=spf1` record ending with `-all`.",
        },
        {
            "id": "MAIL-02",
            "title": "Enforce DMARC Alignment & Reporting",
            "severity": "LOW",
            "owasp_cwe": "A05:2021 Security Misconfiguration / CWE-290",
            "check": "Check `_dmarc.<domain>` TXT record for `v=DMARC1`, enforcement policy (`quarantine`/`reject`), `sp=`, and `rua=` reporting.",
            "remediation": "Publish `_dmarc.<domain>` with `p=quarantine` or `p=reject` and configure `rua=` telemetry.",
        },
        {
            "id": "MAIL-03",
            "title": "Restrict Certificate Issuance via DNS CAA",
            "severity": "INFO",
            "owasp_cwe": "A05:2021 Security Misconfiguration / CWE-295",
            "check": "Check DNS CAA records to ensure only authorized Certificate Authorities can issue certificates.",
            "remediation": "Add DNS `CAA` `issue` and `issuewild` records naming approved Certificate Authorities.",
        },
    ],
    "input_validation": [
        {
            "id": "INP-01",
            "title": "Context-Aware Output Encoding",
            "severity": "MEDIUM",
            "owasp_cwe": "A03:2021 Injection / CWE-79",
            "check": "Confirm user-controlled query parameters are HTML-escaped when rendered in HTML responses.",
            "remediation": "Use auto-escaping templates and context-appropriate encoding for HTML, attribute, URL, and JS contexts.",
        },
        {
            "id": "INP-02",
            "title": "Parameterized Queries & Suppress Verbose Errors",
            "severity": "MEDIUM",
            "owasp_cwe": "A03:2021 Injection / CWE-89",
            "check": "Verify boundary characters do not trigger database syntax errors or framework stack traces in HTTP responses.",
            "remediation": "Use prepared statements/parameterized ORM queries, disable debug tracebacks in production, and return generic error pages.",
        },
    ],
    "access_control": [
        {
            "id": "ACC-01",
            "title": "Protect Sensitive Files & Admin Endpoints",
            "severity": "HIGH",
            "owasp_cwe": "A01:2021 Broken Access Control / CWE-200",
            "check": "Verify `.git/HEAD`, `.env`, `server-status`, and internal API specs are blocked, and administrative panels enforce strict authentication/allowlisting.",
            "remediation": "Deny web access to dotfiles and diagnostics in server/reverse-proxy rules and enforce MFA + IP allowlisting on admin interfaces.",
        },
        {
            "id": "ACC-02",
            "title": "Disable Legacy HTTP Methods (TRACE/TRACK)",
            "severity": "MEDIUM",
            "owasp_cwe": "A05:2021 Security Misconfiguration / CWE-693",
            "check": "Inspect HTTP OPTIONS `Allow` header and TRACE responses to verify TRACE/TRACK are disabled.",
            "remediation": "Disable `TRACE` and `TRACK` methods in the web server (`TraceEnable off` in Apache, or block in reverse proxy).",
        },
        {
            "id": "ACC-03",
            "title": "Validate CORS Origin Policies",
            "severity": "HIGH",
            "owasp_cwe": "A01:2021 Broken Access Control / CWE-942",
            "check": "Verify `Access-Control-Allow-Origin` does not combine `*` or `null` or arbitrary reflected origins with `Access-Control-Allow-Credentials: true`.",
            "remediation": "Match `Origin` strictly against an explicit allowlist of trusted origins.",
        },
        {
            "id": "ACC-04",
            "title": "Lock Origin Server Firewall to Cloudflare Edge IPs",
            "severity": "HIGH",
            "owasp_cwe": "A05:2021 Security Misconfiguration / CWE-284",
            "check": "Audit apex A/AAAA, MX, SPF TXT, and unproxied subdomains (direct, cpanel, mail, dev) for direct origin-IP disclosure behind Cloudflare CDN.",
            "remediation": "Allowlist only official Cloudflare IP ranges (or use Cloudflare Tunnel / mTLS Authenticated Origin Pulls) on origin ports 80/443 and isolate mail/admin hosts from web origin IPs.",
        },
    ],
    "dependency_hygiene": [
        {
            "id": "DEP-01",
            "title": "Upgrade Outdated Frontend Libraries & Server Runtimes",
            "severity": "MEDIUM",
            "owasp_cwe": "A06:2021 Vulnerable and Outdated Components / CWE-1104",
            "check": "Audit HTML script references and Server/X-Powered-By headers for EOL or CVE-affected software versions.",
            "remediation": "Upgrade frontend libraries (jQuery, Lodash, Handlebars, Axios, etc.) and backend runtimes to supported patched releases, and suppress version banners.",
        },
        {
            "id": "DEP-02",
            "title": "Enforce Subresource Integrity (SRI) on External Scripts",
            "severity": "LOW",
            "owasp_cwe": "A08:2021 Software and Data Integrity Failures / CWE-353",
            "check": "Verify third-party `<script>` tags include cryptographic `integrity=` and `crossorigin=` attributes.",
            "remediation": "Add SHA-384/SHA-512 SRI hashes to all external CDN scripts or self-host verified bundles.",
        },
    ],
    "data_protection": [
        {
            "id": "DATA-01",
            "title": "Harden Session Cookies & Sensitive Endpoint Caching",
            "severity": "LOW",
            "owasp_cwe": "A02:2021 Cryptographic Failures / CWE-614",
            "check": "Verify cookies set `Secure`, `HttpOnly`, and `SameSite` (`SameSite=None` requires `Secure`), and auth pages emit `Cache-Control: no-store`.",
            "remediation": "Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on session cookies and `Cache-Control: no-store` on authenticated/login responses.",
        },
        {
            "id": "DATA-02",
            "title": "Eliminate Mixed Content & Insecure HTTP Forms",
            "severity": "MEDIUM",
            "owasp_cwe": "A02:2021 Cryptographic Failures / CWE-319",
            "check": "Ensure HTTPS pages do not load `http://` subresources or submit `<form>` data to `http://` endpoints.",
            "remediation": "Serve all assets and form targets exclusively over HTTPS.",
        },
    ],
    "redirect_safety": [
        {
            "id": "RED-01",
            "title": "Validate Redirect Destinations Against Allowlist",
            "severity": "MEDIUM",
            "owasp_cwe": "A01:2021 Broken Access Control / CWE-601",
            "check": "Verify redirect parameters (`next`, `redirect`, `url`, `goto`, `return`) reject untrusted external domains.",
            "remediation": "Restrict redirects to relative paths or an explicit allowlist of trusted hostnames.",
        },
    ],
}


def get_all_categories() -> list[str]:
    """Return all defensive rule category names."""
    return list(DEFENSIVE_RULES.keys())


def get_rules_for_category(category: str) -> list[dict[str, str]]:
    """Return defensive audit rules for the given category name."""
    return list(DEFENSIVE_RULES.get((category or "").strip().lower(), []))


def context_suggest(tech_stack: list[str]) -> list[str]:
    """Map detected technologies to prioritized defensive audit category names."""
    suggestions: list[str] = []
    tech_lower = [str(t).strip().lower() for t in (tech_stack or []) if t]

    def _add(*cats: str) -> None:
        for c in cats:
            if c in DEFENSIVE_RULES and c not in suggestions:
                suggestions.append(c)

    for tech in tech_lower:
        if any(k in tech for k in ("nginx", "apache", "iis", "cloudflare", "aws", "azure")):
            _add("tls_hardening", "csp_headers", "access_control")
        if any(k in tech for k in ("php", "mysql", "postgres", "laravel", "drupal")):
            _add("input_validation", "dependency_hygiene", "access_control")
        if any(k in tech for k in ("wordpress", "joomla")):
            _add("dependency_hygiene", "access_control", "input_validation")
        if any(k in tech for k in ("django", "flask", "rails", "asp.net")):
            _add("input_validation", "data_protection", "csp_headers")
        if any(k in tech for k in ("express", "node", "react", "angular", "vue")):
            _add("csp_headers", "dependency_hygiene", "redirect_safety", "input_validation")
        if any(k in tech for k in ("mail", "smtp", "mx")):
            _add("email_auth")

    if not suggestions:
        _add("tls_hardening", "csp_headers", "input_validation", "access_control")

    return suggestions


def normalize_audit_vector(text: str, mode: str = "url_decode") -> str:
    """Safely encode or decode audit strings for inspection without generating bypass payloads."""
    value = "" if text is None else str(text)
    op = (mode or "url_decode").strip().lower()
    if op == "url_encode":
        return urllib.parse.quote(value)
    if op == "url_decode":
        return urllib.parse.unquote(value)
    if op == "html_escape":
        return html.escape(value, quote=True)
    if op == "base64_encode":
        return base64.b64encode(value.encode("utf-8")).decode("ascii")
    return value


from modules.scenario_catalog import (  # noqa: E402,F401
    SCENARIO_CATALOG,
    get_all_scenarios,
    get_scenario_stats,
    search_scenarios,
    suggest_scenarios_for_target,
)
