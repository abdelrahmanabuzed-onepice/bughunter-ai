"""Comprehensive black-box acceptance & integration tests for BugHunter AI v2.0 (zero-network)."""

from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config as app_config
from db import database
from modules import defensive_rules, reporter
from modules.ai_engine import engine as ai_engine
from modules.intel import free_apis, github_search, nvd_cve
from modules.pipeline import HuntPipeline
from modules.recon import posture_audit, recon
from modules.scanner import scanner


# ── R1: Defensive Rules Catalog & Removal of Offensive Modules ────────────────


def test_offensive_modules_removed_and_defensive_rules_clean():
    assert not (ROOT / "modules" / "payload_generator.py").exists()
    assert not (ROOT / "modules" / "intel" / "exploitdb.py").exists()

    cats = defensive_rules.get_all_categories()
    assert len(cats) == 8
    for cat in cats:
        rules = defensive_rules.get_rules_for_category(cat)
        assert len(rules) >= 1
        for rule in rules:
            assert {"id", "title", "severity", "owasp_cwe", "check", "remediation"}.issubset(rule)

    rules_src = (ROOT / "modules" / "defensive_rules.py").read_text(encoding="utf-8")
    for forbidden in (
        "xp_cmdshell",
        "DROP TABLE",
        "os.popen",
        "registerUndefinedFilterCallback",
        "169.254.169.254",
    ):
        assert forbidden not in rules_src

    wp_cats = defensive_rules.context_suggest(["WordPress", "PHP", "Cloudflare"])
    assert wp_cats[0] == "dependency_hygiene"
    assert "input_validation" in wp_cats
    assert "tls_hardening" in wp_cats
    assert defensive_rules.normalize_audit_vector("<a&b>", "html_escape") == "&lt;a&amp;b&gt;"
    assert defensive_rules.normalize_audit_vector("hello world", "url_encode") == "hello%20world"
    assert defensive_rules.normalize_audit_vector("hello%20world", "url_decode") == "hello world"
    assert defensive_rules.normalize_audit_vector("v2", "base64_encode") == "djI="


# ── R1: Posture Audit — TLS Untrusted Secondary Inspection, Ciphers & Redirect ─


def test_tls_untrusted_expired_cert_secondary_inspection_and_weak_cipher(monkeypatch):
    class _FakeSSLSocket:
        def __init__(self, verified: bool):
            self._verified = verified

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def version(self):
            return "TLSv1"

        def cipher(self):
            return ("DES-CBC3-SHA", "TLSv1", 112)

        def getpeercert(self):
            return {
                "subject": ((("commonName", "expired.example.com"),),),
                "issuer": ((("organizationName", "Test CA"),),),
                "subjectAltName": (("DNS", "expired.example.com"),),
                "notAfter": "Jan 01 00:00:00 2020 GMT",
            }

    class _FakeStrictCtx:
        def wrap_socket(self, sock, server_hostname=None):
            raise ssl.SSLCertVerificationError("certificate verify failed: certificate has expired")

    class _FakeUnverifiedCtx:
        def __init__(self, *args, **kwargs):
            self.check_hostname = True
            self.verify_mode = ssl.CERT_REQUIRED

        def wrap_socket(self, sock, server_hostname=None):
            assert self.check_hostname is False
            assert self.verify_mode == ssl.CERT_NONE
            return _FakeSSLSocket(verified=False)

    class _FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(posture_audit.ssl, "create_default_context", lambda: _FakeStrictCtx())
    monkeypatch.setattr(posture_audit.ssl, "SSLContext", _FakeUnverifiedCtx)
    monkeypatch.setattr(posture_audit.socket, "create_connection", lambda *a, **kw: _FakeConn())

    res = posture_audit.audit_tls_certificate("expired.example.com")
    assert res["cert_verified"] is False
    assert res["reachable"] is True
    assert res["protocol"] == "TLSv1"
    assert res["cipher"] == "DES-CBC3-SHA"
    assert res["cipher_bits"] == 112

    titles = [title for _, title, _, _ in res["issues"]]
    assert "TLS Certificate Verification Failed" in titles
    assert "TLS Certificate Expired" in titles
    assert "Deprecated TLS Protocol (TLSv1)" in titles
    assert any(t.startswith("Weak TLS Cipher") for t in titles)


def test_check_https_redirect_cases(monkeypatch):
    # 1. Plain HTTP 200 without redirect
    monkeypatch.setattr(
        posture_audit.requests,
        "get",
        lambda *a, **kw: MagicMock(status_code=200, headers={}),
    )
    no_redir = posture_audit.check_https_redirect("example.com")
    assert no_redir["redirects_to_https"] is False
    assert no_redir["issues"][0][0] == "MEDIUM"
    assert no_redir["issues"][0][1] == "No HTTP-to-HTTPS Redirect"

    # 2. Proper 301 -> https://
    monkeypatch.setattr(
        posture_audit.requests,
        "get",
        lambda *a, **kw: MagicMock(status_code=301, headers={"Location": "https://example.com/"}),
    )
    ok_redir = posture_audit.check_https_redirect("example.com")
    assert ok_redir["redirects_to_https"] is True
    assert ok_redir["issues"] == []

    # 3. 302 -> non-HTTPS location
    monkeypatch.setattr(
        posture_audit.requests,
        "get",
        lambda *a, **kw: MagicMock(status_code=302, headers={"Location": "http://www.example.com/"}),
    )
    bad_redir = posture_audit.check_https_redirect("example.com")
    assert bad_redir["redirects_to_https"] is False
    assert len(bad_redir["issues"]) == 1


# ── R1: HSTS, CSP Parser, Report-Only, Cookies & Dynamic Config ──────────────


def test_hsts_max_age_vs_info_includesubdomains_and_dynamic_config(monkeypatch):
    monkeypatch.setitem(posture_audit.config, "verify_ssl", False)
    monkeypatch.setitem(posture_audit.config, "user_agent", "AuditAgent/2.0")
    monkeypatch.setitem(posture_audit.config, "custom_headers", {"X-Authorized-Audit": "TeamA"})

    seen = {}

    def _make_resp(hsts_header: str):
        resp = MagicMock()
        resp.status_code = 200
        resp.text = "<html></html>"
        resp.cookies = []
        resp.headers = {
            "Content-Type": "text/html",
            "Strict-Transport-Security": hsts_header,
            "Content-Security-Policy": "default-src 'self' https://*.example.com; object-src 'none'; base-uri 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
        }
        return resp

    # Short max-age (< 31536000) without includeSubDomains
    def fake_get_short(url, **kw):
        seen["verify"] = kw.get("verify")
        seen["headers"] = kw.get("headers")
        return _make_resp("max-age=3600")

    monkeypatch.setattr(posture_audit.requests, "get", fake_get_short)
    short_res = posture_audit.audit_http_posture("https://example.com")
    assert seen["verify"] is False
    assert seen["headers"]["User-Agent"] == "AuditAgent/2.0"
    assert seen["headers"]["X-Authorized-Audit"] == "TeamA"
    assert len(short_res["hsts_warnings"]) == 1
    assert short_res["csp_warnings"] == []  # *.example.com is NOT flagged!
    assert any(sev == "LOW" and "max-age" in title for sev, title, *_ in short_res["issues"])
    assert any(sev == "INFO" and "includeSubDomains" in title for sev, title, *_ in short_res["issues"])

    # Valid max-age=31536000 without includeSubDomains -> NO hsts_warnings penalty
    monkeypatch.setattr(
        posture_audit.requests,
        "get",
        lambda url, **kw: _make_resp("max-age=31536000"),
    )
    valid_res = posture_audit.audit_http_posture("https://example.com")
    assert valid_res["hsts_warnings"] == []
    assert any(sev == "INFO" and "includeSubDomains" in title for sev, title, *_ in valid_res["issues"])
    sc = posture_audit.compute_security_score({"issues": []}, valid_res, {"issues": []})
    assert sc["score"] == 100
    assert sc["grade"] == "A+"


def test_csp_analyzer_and_report_only_and_samesite_none(monkeypatch):
    # Subdomain wildcard is valid; standalone *, unsafe-inline, unsafe-eval, data:/http:, missing base-uri/object-src are flagged
    clean_warnings = posture_audit._analyze_csp(
        "default-src 'self' https://*.example.com; script-src 'self'; object-src 'none'; base-uri 'self'"
    )
    assert clean_warnings == []

    bad_warnings = posture_audit._analyze_csp(
        "img-src *; script-src 'unsafe-inline' 'unsafe-eval' data: http://cdn.example.com"
    )
    titles = [t for t, _ in bad_warnings]
    assert "Weak CSP Directive (*)" in titles
    assert "Weak CSP Directive ('unsafe-inline')" in titles
    assert "Weak CSP Directive ('unsafe-eval')" in titles
    assert "Weak CSP Directive (data: in script-src)" in titles
    assert "Weak CSP Directive (http: in script-src)" in titles
    assert "Weak CSP Directive (object-src)" in titles
    assert "Weak CSP Directive (Missing base-uri)" in titles

    missing_default = posture_audit._analyze_csp("img-src 'self'; object-src 'none'; base-uri 'self'")
    assert any("Missing default-src" in t for t, _ in missing_default)

    # Report-Only header & SameSite=None without Secure cookie
    fake_cookie = MagicMock()
    fake_cookie.name = "sid"
    fake_cookie.secure = False
    fake_cookie._rest = {"SameSite": "None"}

    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.text = "<html></html>"
    fake_resp.cookies = [fake_cookie]
    fake_resp.headers = {
        "Content-Type": "text/html",
        "Content-Security-Policy-Report-Only": "default-src 'self'",
    }
    monkeypatch.setattr(posture_audit.requests, "get", lambda *a, **kw: fake_resp)
    res = posture_audit.audit_http_posture("https://example.com")
    issue_titles = {t: sev for sev, t, *_ in res["issues"]}
    assert issue_titles["CSP in Report-Only Mode"] == "INFO"
    assert issue_titles["SameSite=None Without Secure (sid)"] == "MEDIUM"


# ── R1: Email Auth (Multiple SPF, ?all, sp=none, rua=, CAA) ───────────────────


def test_audit_email_security_spf_dmarc_and_caa_rules(monkeypatch):
    monkeypatch.setattr(posture_audit, "_HAS_DNS", True)

    class _FakeRecord:
        def __init__(self, text: str = "", exchange: str = ""):
            self.strings = [text.encode("utf-8")]
            self._text = text
            self.exchange = exchange

        def __str__(self):
            return self._text

    class _FakeResolver:
        def __init__(self):
            self.lifetime = 5.0

        def resolve(self, qname: str, rtype: str):
            if rtype == "MX":
                return [_FakeRecord(exchange="mail.example.com.")]
            if rtype == "TXT" and qname == "example.com":
                return [
                    _FakeRecord("v=spf1 include:_spf.example.com ?all"),
                    _FakeRecord("v=spf1 ip4:198.51.100.0/24 -all"),
                ]
            if rtype == "TXT" and qname == "_dmarc.example.com":
                return [_FakeRecord("v=DMARC1; p=none; sp=none")]
            if rtype == "CAA":
                raise RuntimeError("No CAA")
            return []

    monkeypatch.setattr(posture_audit.dns.resolver, "Resolver", _FakeResolver)
    res = posture_audit.audit_email_security("https://www.example.com" if False else "www.example.com:443")
    assert res["domain"] == "example.com"
    assert res["mx"] == ["mail.example.com"]
    titles = {title: sev for sev, title, *_ in res["issues"]}
    assert titles["Multiple SPF Records (RFC 7208 Violation)"] == "MEDIUM"
    assert titles["Weak or Incomplete SPF Policy"] == "LOW"
    assert titles["DMARC Policy in Monitor Mode (p=none)"] == "INFO"
    assert titles["DMARC Subdomain Policy in Monitor Mode (sp=none)"] == "INFO"
    assert titles["DMARC Missing Aggregate Reporting (rua=)"] == "INFO"
    assert titles["Missing CAA DNS Record"] == "INFO"


# ── R1: Expanded Outdated Libs, html_assets Scoring & Rating Labels ──────────


def test_expanded_outdated_libs_score_integration_and_rating_labels():
    html_body = """
    <html><head>
      <script src="https://cdn.example.net/moment-2.29.4.min.js"></script>
      <script src="https://cdn.example.net/handlebars-4.7.6.min.js"></script>
      <script src="https://cdn.example.net/underscore-1.13.1.min.js"></script>
      <script src="https://cdn.example.net/axios-1.5.0.min.js"></script>
      <script src="https://cdn.example.net/jquery-ui-1.12.1.min.js"></script>
      <script src="http://cdn.example.net/legacy.js"></script>
    </head><body>
      <form action="http://example.com/submit"></form>
    </body></html>
    """
    assets = posture_audit.audit_html_assets(html_body, "https://example.com")
    joined = " | ".join(assets["outdated_libs"])
    for expected in ("Moment.js", "Handlebars", "Underscore", "Axios", "jQuery UI"):
        assert expected in joined

    sc = posture_audit.compute_security_score(
        {"issues": []},
        {"headers_missing": [], "csp_warnings": [], "cookie_issues": [], "hsts_warnings": []},
        {"issues": []},
        findings=[],
        html_assets=assets,
    )
    # Deductions: mixed_content (-6) + insecure_forms (-8) + missing_sri (-3) + outdated_libs (-min(12, 5*4)=-12) = -29 -> 71 (C)
    assert sc["score"] == 71
    assert sc["grade"] == "C"
    assert sc["rating_label"] == posture_audit.grade_to_rating_label("C")
    assert "Hardening Required" in sc["rating_label"]
    assert posture_audit.grade_to_rating_label("A+") == "Strong Security Posture"
    assert "Immediate" in posture_audit.grade_to_rating_label("F")


# ── R1: Defensive Scanner Contract & verify_ssl Honor ────────────────────────


def test_scanner_honors_verify_ssl_and_rejects_false_positives(monkeypatch):
    seen_verify = []

    def fake_get(url, **kwargs):
        seen_verify.append(kwargs.get("verify"))
        resp = MagicMock()
        params = kwargs.get("params") or {}
        if "q" in params:
            # Properly HTML-encoded reflection must NOT trigger Unencoded Input Reflection
            resp.headers = {"Content-Type": "text/html; charset=utf-8"}
            resp.text = "<p>BUGHUNTER_AUDIT_&lt;&gt;_7391</p>"
            return resp
        if "next" in params:
            resp.headers = {"Location": "https://example.com/safe"}
            resp.text = ""
            return resp
        resp.status_code = 404
        resp.headers = {}
        resp.text = "Not Found"
        resp.content = b"Not Found"
        return resp

    monkeypatch.setattr(scanner.requests, "get", fake_get)
    monkeypatch.setitem(scanner.config, "verify_ssl", False)

    assert scanner.audit_input_reflection("https://example.com/search", {"q": "test"}) == []
    assert scanner.audit_redirect_validation("https://example.com/login", {"next": "/home"}) == []
    assert len(seen_verify) == 2 and all(v is False for v in seen_verify)

    monkeypatch.setitem(scanner.config, "verify_ssl", True)
    assert scanner.audit_input_reflection("https://example.com/search", {"q": "test"}) == []
    assert seen_verify[-1] is True

    # Check outdated Nginx <= 1.22 in audit_security_rules
    outdated = scanner.audit_security_rules(
        "https://example.com/account",
        headers={"Server": "nginx/1.20.1"},
        body="<html>ok</html>",
    )
    types = {f["type"] for f in outdated}
    assert "Outdated Server Software Header" in types
    assert "Missing Cache-Control on Sensitive Endpoint" in types


# ── R1: Private/Internal Target Classification & Pipeline Privacy Guard ──────


def test_private_target_privacy_guard_blocks_external_osint_and_free_apis(tmp_path, monkeypatch):
    assert recon.is_private_or_internal_target("169.254.169.254") is True
    assert recon.is_private_or_internal_target("intranet.corp") is True
    assert recon.is_private_or_internal_target("http://10.20.30.40:8080/api") is True

    db_file = tmp_path / "priv_guard.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()

    external_calls = []
    monkeypatch.setattr(recon, "enumerate_subdomains_crtsh", lambda d: external_calls.append("crtsh") or [])
    monkeypatch.setattr(recon, "enumerate_subdomains_dns", lambda d, callback=None: [])
    monkeypatch.setattr(recon, "fingerprint_headers", lambda u: {"error": "offline"})
    monkeypatch.setattr(recon, "get_dns_records", lambda d: {})
    monkeypatch.setattr(recon, "wayback_interesting_urls", lambda d: external_calls.append("wayback") or {})
    monkeypatch.setattr(recon, "whois_lookup", lambda d: external_calls.append("whois") or {})
    monkeypatch.setattr(recon, "get_robots_txt", lambda u: {"disallowed": []})
    monkeypatch.setattr(
        posture_audit,
        "run_posture_audit",
        lambda u: {"tls": {}, "http_posture": {}, "email_posture": {}, "well_known": {}, "scorecard": {"score": 85, "grade": "A"}, "findings": []},
    )
    monkeypatch.setattr(nvd_cve, "get_kev_catalog", lambda force_refresh=False: {})
    monkeypatch.setattr(nvd_cve, "search_cves", lambda *a, **kw: [])
    monkeypatch.setattr(github_search, "search_secrets_patterns", lambda d: external_calls.append("github") or [])
    monkeypatch.setattr(free_apis, "run_free_intel_apis", lambda d, cfg: external_calls.append("free_apis") or {})
    monkeypatch.setattr(scanner, "audit_exposed_paths", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_http_methods", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_reverse_proxy_headers", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_security_rules", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_error_disclosure", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_input_reflection", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_redirect_validation", lambda *a, **kw: [])

    for target in ("http://app.internal:8080", "http://10.0.0.5", "http://192.168.1.25"):
        logs = []
        pipe = HuntPipeline(
            target=target,
            output_dir=str(tmp_path / "reports"),
            on_log=lambda m, l="info": logs.append(m),
            skip_ai=True,
            use_free_apis=True,
        )
        pipe.start()
        assert external_calls == []
        assert any("Private/internal target detected" in msg for msg in logs)


# ── R2: GreyNoise, All 4 Free APIs, GitHub Token Guard, NVD KEV & Gemini ──────


def test_greynoise_and_run_free_intel_apis_all_providers(monkeypatch):
    # 1. Missing key
    no_key = free_apis.query_greynoise("example.com", "")
    assert no_key == {"enabled": False, "reason": "No GreyNoise API key configured"}

    # Mock DNS resolution to RFC 5737 documentation IP
    monkeypatch.setattr(free_apis.socket, "gethostbyname", lambda host: "198.51.100.10")

    # 2. HTTP 200 malicious
    seen_headers = {}

    def fake_gn_200(url, headers=None, timeout=8.0, **kw):
        seen_headers.update(headers or {})
        resp = MagicMock(status_code=200)
        resp.json.return_value = {
            "noise": True,
            "riot": False,
            "classification": "malicious",
            "name": "ScannerBot",
            "link": "https://viz.greynoise.io/ip/198.51.100.10",
            "last_seen": "2026-12-01",
            "message": "Observed scanning",
        }
        return resp

    monkeypatch.setattr(free_apis.requests, "get", fake_gn_200)
    gn_mal = free_apis.query_greynoise("example.com", "gn_test_key")
    assert seen_headers.get("key") == "gn_test_key"
    assert gn_mal["enabled"] is True
    assert gn_mal["ip"] == "198.51.100.10"
    assert gn_mal["noise"] is True
    assert gn_mal["classification"] == "malicious"

    # 3. HTTP 404 unknown
    monkeypatch.setattr(free_apis.requests, "get", lambda *a, **kw: MagicMock(status_code=404))
    gn_404 = free_apis.query_greynoise("example.com", "gn_test_key")
    assert gn_404["enabled"] is True
    assert gn_404["classification"] == "unknown"
    assert "not observed" in gn_404["message"].lower()

    # 4. Error handling (non-200/404 and exception)
    monkeypatch.setattr(free_apis.requests, "get", lambda *a, **kw: MagicMock(status_code=503))
    gn_503 = free_apis.query_greynoise("example.com", "gn_test_key")
    assert gn_503["enabled"] is True and "HTTP 503" in gn_503["error"]

    monkeypatch.setattr(free_apis.requests, "get", MagicMock(side_effect=RuntimeError("timeout")))
    gn_err = free_apis.query_greynoise("example.com", "gn_test_key")
    assert gn_err["enabled"] is True and "timeout" in gn_err["error"]

    # 5. Full run_free_intel_apis with all 4 providers active
    def fake_multi_get(url, **kw):
        if "urlscan.io" in url:
            r = MagicMock(status_code=200)
            r.json.return_value = {"results": [{"task": {"time": "2026-12-01"}, "page": {"server": "nginx", "ip": "198.51.100.10"}, "verdicts": {"overall": {"malicious": False, "score": 0}}}]}
            return r
        if "virustotal.com" in url:
            r = MagicMock(status_code=200)
            r.json.return_value = {"data": {"attributes": {"reputation": -10, "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 60}, "categories": {"a": "malware"}}}}
            return r
        if "abuseipdb.com" in url:
            r = MagicMock(status_code=200)
            r.json.return_value = {"data": {"abuseConfidenceScore": 55, "totalReports": 7, "isp": "TestISP", "countryCode": "US"}}
            return r
        if "greynoise.io" in url:
            return fake_gn_200(url, **kw)
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(free_apis.requests, "get", fake_multi_get)
    all_out = free_apis.run_free_intel_apis(
        "example.com",
        {
            "urlscan_key": "us_k",
            "virustotal_key": "vt_k",
            "abuseipdb_key": "ab_k",
            "greynoise_key": "gn_k",
        },
    )
    assert set(all_out.keys()) == {"urlscan", "virustotal", "abuseipdb", "greynoise", "findings"}
    assert all_out["urlscan"]["total_scans"] == 1
    assert all_out["virustotal"]["malicious"] == 2
    assert all_out["abuseipdb"]["abuse_confidence_score"] == 55
    assert all_out["greynoise"]["classification"] == "malicious"
    assert len(all_out["findings"]) == 3


def test_github_empty_token_guard_and_nvd_kev_auto_wiring(monkeypatch):
    assert not hasattr(github_search, "search_cve_poc")
    monkeypatch.setitem(github_search.config, "github_token", "")
    called = []
    monkeypatch.setattr(github_search.requests, "get", lambda *a, **kw: called.append(a) or MagicMock())
    assert github_search.search_secrets_patterns("example.com") == []
    assert called == []

    # NVD lookup_cve & search_cves automatically wire get_kev_catalog()
    monkeypatch.setattr(nvd_cve, "_NVD_CACHE", {})
    monkeypatch.setattr(nvd_cve, "_KEV_CACHE", {"ts": 0.0, "map": {}})

    kev_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2025-1111",
                "vendorProject": "Demo",
                "product": "Web",
                "dateAdded": "2025-01-10",
                "dueDate": "2025-02-01",
                "knownRansomwareCampaignUse": "Known",
            }
        ]
    }
    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2025-1111",
                    "descriptions": [{"lang": "en", "value": "Demo flaw"}],
                    "published": "2025-01-01T00:00:00.000",
                    "lastModified": "2025-01-05T00:00:00.000",
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "HIGH"}}]},
                    "references": [],
                    "configurations": [],
                }
            }
        ]
    }

    def fake_nvd_get(url, **kw):
        resp = MagicMock(status_code=200)
        resp.json.return_value = kev_payload if "cisa.gov" in url else nvd_payload
        return resp

    monkeypatch.setattr(nvd_cve.requests, "get", fake_nvd_get)
    one = nvd_cve.lookup_cve("CVE-2025-1111")
    assert one["in_cisa_kev"] is True
    assert one["kev_due_date"] == "2025-02-01"

    many = nvd_cve.search_cves("demo", results_per_page=5)
    assert len(many) == 1 and many[0]["in_cisa_kev"] is True


def test_gemini_uses_header_auth_and_auto_fallback_in_pipeline(tmp_path, monkeypatch):
    monkeypatch.setitem(ai_engine.config, "ai_provider", "gemini")
    monkeypatch.setitem(ai_engine.config, "gemini_api_key", "AIza_header_secret")

    captured = {}

    def fake_post(url, headers=None, json=None, timeout=60):
        captured["url"] = url
        captured["headers"] = headers or {}
        resp = MagicMock(status_code=200)
        resp.json.return_value = {"candidates": [{"content": {"parts": [{"text": "remediation-plan-ok"}]}}]}
        return resp

    monkeypatch.setattr(ai_engine.requests, "post", fake_post)
    out = ai_engine.chat("summarize remediation")
    assert out == "remediation-plan-ok"
    assert "AIza_header_secret" not in captured["url"]
    assert captured["headers"].get("x-goog-api-key") == "AIza_header_secret"

    # Pipeline auto Gemini fallback when Ollama offline & use_free_apis=False
    db_file = tmp_path / "pipe_ai.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()

    monkeypatch.setitem(app_config.config, "ai_provider", "ollama")
    monkeypatch.setitem(app_config.config, "gemini_api_key", "AIza_header_secret")
    monkeypatch.setattr(ai_engine, "check_ollama_status", lambda: {"running": False, "models": []})
    monkeypatch.setattr(recon, "enumerate_subdomains_crtsh", lambda d: [])
    monkeypatch.setattr(recon, "enumerate_subdomains_dns", lambda d, callback=None: [])
    monkeypatch.setattr(recon, "fingerprint_headers", lambda u: {"error": "offline"})
    monkeypatch.setattr(recon, "get_dns_records", lambda d: {})
    monkeypatch.setattr(recon, "wayback_interesting_urls", lambda d: {})
    monkeypatch.setattr(recon, "whois_lookup", lambda d: {})
    monkeypatch.setattr(recon, "get_robots_txt", lambda u: {"disallowed": []})
    monkeypatch.setattr(
        posture_audit,
        "run_posture_audit",
        lambda u: {"tls": {}, "http_posture": {}, "email_posture": {}, "well_known": {}, "scorecard": {"score": 90, "grade": "A"}, "findings": []},
    )

    done = []
    pipe = HuntPipeline(
        target="https://example.com",
        output_dir=str(tmp_path / "reports"),
        on_done=done.append,
        skip_ai=False,
        posture_only=True,
        use_free_apis=False,
        ai_provider="auto",
    )
    pipe.start()
    assert len(done) == 1
    assert (Path(done[0]["dir"]) / "ai_analysis.txt").read_text(encoding="utf-8") == "remediation-plan-ok"


# ── R3: Doctor-Ready HTML, JSON & Markdown Reports ────────────────────────────


def test_doctor_ready_reports_non_mutating_grade_and_print_css():
    raw_findings = [
        {
            "vuln_type": "TLS Certificate Expired",
            "severity": "HIGH",
            "title": "TLS Certificate Expired",
            "url": "https://example.com",
            "cvss_score": 7.5,
        },
        {
            "vuln_type": "Security Posture",
            "severity": "MEDIUM",
            "title": "Weak CSP Directive ('unsafe-inline')",
            "url": "https://example.com",
            "cvss_score": 5.4,
        },
        {
            "vuln_type": "Threat Intelligence",
            "severity": "LOW",
            "title": "GreyNoise Classified Hosting IP as Malicious (Scanner)",
            "url": "https://example.com",
            "cvss_score": 3.5,
        },
    ]
    snapshot = [dict(f) for f in raw_findings]

    # Without posture_report -> fallback grade computed
    grade_no_posture = reporter.resolve_defensive_grade(raw_findings)
    assert grade_no_posture["grade"] in {"A+", "A", "B", "C", "D", "F"}
    assert 0 <= grade_no_posture["score"] <= 100

    # With posture_report -> uses scorecard and passes html_assets through JSON
    posture = {
        "scorecard": {"score": 72, "grade": "C"},
        "tls": {"protocol": "TLSv1.3", "expires_at": "2027-01-01", "days_remaining": 200},
        "email_posture": {"spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject"},
        "well_known": {"security_txt": True, "robots_txt": True},
        "html_assets": {"mixed_content": [], "missing_sri": ["https://cdn.example.net/a.js"], "tabnabbing_links": 0, "insecure_forms": [], "outdated_libs": []},
    }
    grade_with_posture = reporter.resolve_defensive_grade(raw_findings, posture_report=posture)
    assert grade_with_posture["grade"] == "C"
    assert grade_with_posture["score"] == 72

    json_rep = reporter.generate_json_report(raw_findings, target="https://example.com", posture_report=posture)
    # Non-mutating enrichment check
    assert raw_findings == snapshot
    assert json_rep["defensive_grade"]["grade"] == "C"
    assert json_rep["executive_summary"]
    assert len(json_rep["remediation_plan"]) == 3
    assert [r["priority"] for r in json_rep["remediation_plan"]] == ["Immediate", "Short-Term", "Hardening"]
    assert json_rep["html_assets"]["missing_sri"] == ["https://cdn.example.net/a.js"]
    assert all({"owasp_cwe", "impact", "remediation"}.issubset(f) for f in json_rep["findings"])

    html_rep = reporter.generate_html(raw_findings, target="https://example.com", posture_report=posture)
    assert "Defensive Security Assessment Report" in html_rep
    assert "Overall Defensive Grade: C (72/100)" in html_rep
    assert "Executive Summary" in html_rep
    assert "Prioritized Remediation Plan" in html_rep
    assert "OWASP / CWE" in html_rep
    assert "@media print" in html_rep
    assert "Verification Vector / Audit Detail" in html_rep
    assert "Payload Used" not in html_rep
    assert "Bug Bounty Report" not in html_rep

    md_rep = reporter.generate_markdown(raw_findings, target="https://example.com", posture_report=posture)
    assert "# Defensive Security Assessment Report — https://example.com" in md_rep
    assert "**Defensive Security Grade:** C (72/100)" in md_rep
    assert "## Executive Summary" in md_rep
    assert "## Prioritized Remediation Plan" in md_rep
    assert "**Verification Vector / Evidence:**" in md_rep
    assert "**Payload Used:**" not in md_rep
    assert "to the payload above" not in md_rep


# ── R4: Config Malformed Fallback, WAL Mode, CLI & GUI Safety ────────────────


def test_config_malformed_json_fallback_and_sqlite_wal(tmp_path, monkeypatch):
    bad_cfg = tmp_path / "bad_config.json"
    bad_cfg.write_text("{broken json!!!", encoding="utf-8")
    monkeypatch.setattr(app_config, "CONFIG_FILE", str(bad_cfg))
    loaded = app_config.load_config()
    assert loaded["verify_ssl"] is True
    assert loaded["ollama_model"] == "qwen2.5:7b"

    db_file = tmp_path / "wal_check.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()
    conn = database.get_conn()
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"
    finally:
        conn.close()


def test_main_import_safe_and_cli_help(capsys):
    orig_stdout = sys.stdout
    import main as app_main

    assert sys.stdout is orig_stdout
    print("capture-ok")
    captured = capsys.readouterr()
    assert "capture-ok" in captured.out

    proc = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0
    assert "--posture-only" in proc.stdout
    assert "--free-apis" in proc.stdout
    assert "GreyNoise" in proc.stdout
    assert "--ai-provider" in proc.stdout
    assert "openai" in proc.stdout


def test_gui_imports_and_headless_tk_smoke(tmp_path, monkeypatch):
    pytest.importorskip("customtkinter")
    import gui.app as full_gui
    import gui.simple_app as simple_gui

    assert hasattr(simple_gui, "BugHunterSimple")
    assert hasattr(full_gui, "BugHunterApp")

    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "gui_smoke.db"))
    database.init_db()
    monkeypatch.setattr(simple_gui, "check_ollama_status", lambda: {"running": False, "models": []})
    monkeypatch.setattr(full_gui, "check_ollama_status", lambda: {"running": False, "models": []})

    try:
        app = simple_gui.BugHunterSimple()
        app.withdraw()
        app.update_idletasks()
        assert "Defensive Security Auditing Workstation" in app.title()
        app.destroy()
    except tk.TclError as exc:
        pytest.skip(f"Headless environment without Tk display: {exc}")


# ── Regression Tests (Gate 2 Confirmed Bugs) ─────────────────────────────────


def test_empty_csp_header_penalized_not_grade_a_plus(monkeypatch):
    resp = MagicMock()
    resp.status_code = 200
    resp.text = "<html></html>"
    resp.cookies = []
    resp.headers = {
        "Content-Type": "text/html",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }
    monkeypatch.setattr(posture_audit.requests, "get", lambda *a, **kw: resp)

    hp = posture_audit.audit_http_posture("https://example.invalid")
    sc = posture_audit.compute_security_score({"issues": []}, hp, {"issues": []})
    assert len(hp["csp_warnings"]) >= 1
    assert sc["score"] < 100
    assert sc["grade"] != "A+"


def test_redirect_validation_ignores_safe_same_origin_query_echo(monkeypatch):
    resp = MagicMock()
    resp.status_code = 302
    resp.headers = {"Location": "https://example.com/login?next=https://example.invalid"}
    resp.text = ""
    monkeypatch.setattr(scanner.requests, "get", lambda *a, **kw: resp)

    assert scanner.audit_redirect_validation("https://example.com/go", {"next": "/home"}) == []


def test_generate_sarif_report_and_export(tmp_path):
    from modules import reporter

    findings = [
        {
            "vuln_type": "Missing Security Headers",
            "severity": "HIGH",
            "title": "Missing Content-Security-Policy",
            "description": "CSP header is not set.",
            "url": "https://example.invalid/",
            "cvss_score": 6.5,
        },
        {
            "vuln_type": "Weak Cookie Flag",
            "severity": "MEDIUM",
            "title": "Cookie missing HttpOnly",
            "description": "Session cookie lacks HttpOnly.",
            "url": "https://example.invalid/login",
            "cvss_score": 4.3,
        },
    ]
    sarif = reporter.generate_sarif_report(findings, "https://example.invalid", defensive_grade={"grade": "B", "score": 78})
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "BugHunter AI"
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert run["results"][0]["level"] == "error"
    assert run["results"][1]["level"] == "warning"
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "https://example.invalid/"

    paths = reporter.export_report(findings, "https://example.invalid", str(tmp_path))
    assert "sarif" in paths and Path(paths["sarif"]).is_file()
    written = json.loads(Path(paths["sarif"]).read_text(encoding="utf-8"))
    assert written["version"] == "2.1.0"
    assert len(written["runs"][0]["results"]) == 2


def test_scanner_context_aware_reflection_csp_and_dom_sinks(monkeypatch):
    # Verify multi-occurrence context priority & CSP-aware severity adjustment
    html = (
        f'<input value="{scanner.AUDIT_REFLECTION_MARKER}">'
        f"<script>var q = '{scanner.AUDIT_REFLECTION_MARKER}'; "
        "document.getElementById('out').innerHTML = location.search;</script>"
    )
    assert scanner.classify_reflection_context(html, scanner.AUDIT_REFLECTION_MARKER) == "script_tag"

    resp = MagicMock()
    resp.status_code = 200
    resp.headers = {
        "Content-Type": "text/html",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'",
    }
    resp.text = html
    monkeypatch.setattr(scanner.requests, "get", lambda *a, **kw: resp)

    refl = scanner.audit_input_reflection("https://example.invalid/search", {"q": "1"})
    assert len(refl) == 1
    assert refl[0]["context"] == "script_tag"
    assert refl[0]["severity"] == "LOW"  # mitigated by strict CSP
    assert "CSP restricts inline scripts" in refl[0]["evidence"]

    rules = scanner.audit_security_rules("https://example.invalid/search", headers={}, body=html)
    dom_findings = [f for f in rules if f["type"] == "Potential DOM Source-to-Sink Pattern"]
    assert len(dom_findings) == 1
    assert "location.search" in dom_findings[0]["evidence"]
    assert "innerHTML" in dom_findings[0]["evidence"]


def test_nvd_cve_validation_cwe_extraction_and_kev_priority(monkeypatch):
    monkeypatch.setattr(nvd_cve, "_NVD_CACHE", {})
    monkeypatch.setattr(nvd_cve, "_KEV_CACHE", {"ts": 0.0, "map": {}})

    # Bad CVE ID must be rejected locally without hitting NVD API
    monkeypatch.setattr(nvd_cve.requests, "get", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not fetch")))
    bad = nvd_cve.lookup_cve("not-a-cve")
    assert "Invalid CVE ID format" in bad["error"]
    assert nvd_cve.search_cves("   ") == []

    # Valid search prioritizes CISA KEV + extracts CWE + forwards optional API key header
    seen_headers = {}

    def fake_search_get(url, params=None, headers=None, **kw):
        seen_headers.update(headers or {})
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2026-1001",
                        "descriptions": [{"lang": "en", "value": "Higher score non-KEV"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.8, "baseSeverity": "HIGH", "vectorString": "AV:N/AC:L"}}]},
                        "weaknesses": [{"description": [{"value": "CWE-79"}]}],
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2026-1002",
                        "descriptions": [{"lang": "en", "value": "Lower score CISA KEV"}],
                        "metrics": {"cvssMetricV40": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "AV:N/AC:L"}}]},
                        "weaknesses": [{"description": [{"value": "CWE-89"}]}],
                    }
                },
            ]
        }
        return resp

    monkeypatch.setenv("NVD_API_KEY", "test-nvd-key-123")
    monkeypatch.setattr(nvd_cve, "get_kev_catalog", lambda force_refresh=False: {"CVE-2026-1002": {"due_date": "2026-06-01", "ransomware": "Known"}})
    monkeypatch.setattr(nvd_cve.requests, "get", fake_search_get)

    results = nvd_cve.search_cves("nginx", results_per_page=5)
    assert seen_headers.get("apiKey") == "test-nvd-key-123"
    assert results[0]["id"] == "CVE-2026-1002"
    assert results[0]["in_cisa_kev"] is True
    assert results[0]["kev_ransomware"] == "Known"
    assert results[0]["cwes"] == ["CWE-89"]
    assert results[1]["cwes"] == ["CWE-79"]


def test_free_apis_private_target_guard_url_parsing_and_urlscan_verdict(monkeypatch):
    monkeypatch.setattr(free_apis, "_INTEL_CACHE", {})

    # Direct calls with internal/private hosts must block without network requests
    monkeypatch.setattr(free_apis.requests, "get", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("network forbidden")))
    for priv in ("127.0.0.1", "http://192.168.1.50:8080/api", "intranet.local"):
        out = free_apis.run_free_intel_apis(priv, {"virustotal_key": "vt_k", "abuseipdb_key": "ab_k"})
        assert out["findings"] == []
        assert out["urlscan"]["enabled"] is False

    # URL normalization + urlscan malicious verdict finding + TTL cache reuse
    assert free_apis._extract_clean_host("HTTPS://Sub.Example.ORG:8443/login") == "sub.example.org"
    resp = MagicMock(status_code=200)
    resp.json.return_value = {
        "results": [
            {
                "task": {"time": "2026-12-06"},
                "page": {"server": "nginx", "ip": "198.51.100.20"},
                "verdicts": {"overall": {"malicious": True, "score": 90}},
            }
        ]
    }
    calls = []
    monkeypatch.setattr(free_apis.requests, "get", lambda *a, **kw: calls.append(a[0]) or resp)
    res = free_apis.run_free_intel_apis("https://sub.example.org:8443/login", {}, use_cache=True)
    res_cached = free_apis.run_free_intel_apis("sub.example.org", {}, use_cache=True)
    assert len(calls) == 1
    assert res_cached == res
    assert res["urlscan"]["malicious"] is True
    assert len(res["findings"]) == 1
    assert "urlscan.io" in res["findings"][0]["title"]


def test_github_search_private_guard_dedupe_and_error_redaction(monkeypatch):
    monkeypatch.setitem(github_search.config, "github_token", "ghp_ValidTestToken1234567890")

    # Internal/private hosts must be blocked even when token is configured
    monkeypatch.setattr(github_search.requests, "get", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("network call forbidden")))
    for priv in ("127.0.0.1", "http://192.168.1.25:8080", "corp.internal"):
        assert github_search.search_secrets_patterns(priv) == []

    # URL normalization + deduplication across multiple queries
    seen_q = []

    def fake_gh_get(url, headers=None, params=None, timeout=10):
        q = (params or {}).get("q", "")
        seen_q.append(q)
        resp = MagicMock(status_code=200)
        resp.json.return_value = {
            "items": [
                {
                    "path": ".env.prod",
                    "html_url": "https://github.com/org/repo/blob/main/.env.prod",
                    "repository": {"full_name": "org/repo", "html_url": "https://github.com/org/repo"},
                }
            ]
        }
        return resp

    monkeypatch.setattr(github_search.requests, "get", fake_gh_get)
    hits = github_search.search_secrets_patterns("HTTPS://Api.Example.COM:8443/v1", max_queries=3)
    assert len(seen_q) == 3
    assert all('"api.example.com"' in q for q in seen_q)
    assert len(hits) == 1
    assert hits[0]["matched_patterns"] == ["password", "api_key", "secret"]

    # Error scrubbing must redact tokens, userinfo, and public IPs (preserving LAN IPs)
    def fake_boom(*a, **kw):
        raise RuntimeError("Proxy http://alice:pw@203.0.113.99:8080 failed with ghp_SecretLeak12345678 from 10.0.0.5")

    monkeypatch.setattr(github_search.requests, "get", fake_boom)
    err = github_search.search_secrets_patterns("example.com", max_queries=2)
    assert len(err) == 1 and "error" in err[0]
    msg = err[0]["error"]
    assert "pw@" not in msg
    assert "ghp_SecretLeak" not in msg
    assert "203.0.113.99" not in msg
    assert "[REDACTED-IP]" in msg
    assert "[REDACTED-TOKEN]" in msg
    assert "10.0.0.5" in msg


def test_pipeline_skips_unversioned_cve_banner_and_matches_versioned(tmp_path, monkeypatch):
    from modules.intel import github_search
    from modules.pipeline import _extract_tech_version

    assert _extract_tech_version("Apache") is None
    assert _extract_tech_version("Nginx") is None
    assert _extract_tech_version("Apache/2.4.49") == "2.4.49"
    assert _extract_tech_version("nginx 1.26.0") == "1.26.0"

    db_file = tmp_path / "cve_guard.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()

    def _run_with_tech(tech_list, cve_fn):
        monkeypatch.setattr(recon, "enumerate_subdomains_crtsh", lambda d: [])
        monkeypatch.setattr(recon, "enumerate_subdomains_dns", lambda d, callback=None: [])
        monkeypatch.setattr(recon, "get_dns_records", lambda d: {})
        monkeypatch.setattr(recon, "wayback_interesting_urls", lambda d: {"params": [], "php_asp": []})
        monkeypatch.setattr(recon, "whois_lookup", lambda d: {})
        monkeypatch.setattr(recon, "get_robots_txt", lambda u: {"disallowed": []})
        monkeypatch.setattr(
            recon,
            "fingerprint_headers",
            lambda u: {
                "status_code": 200,
                "final_url": u,
                "headers": {"Server": tech_list[0]},
                "tech_stack": tech_list,
                "security_headers": {"grade": "A", "score": 100, "present": [], "missing": [], "summary": ""},
                "cors": {"vulnerable": False},
                "server": tech_list[0],
                "cookies": [],
            },
        )
        from modules.recon import posture_audit
        monkeypatch.setattr(
            posture_audit,
            "run_posture_audit",
            lambda u: {"tls": {}, "http_posture": {}, "email_posture": {}, "well_known": {}, "scorecard": {"score": 95, "grade": "A"}, "findings": []},
        )
        monkeypatch.setattr(nvd_cve, "get_kev_catalog", lambda force_refresh=False: {})
        monkeypatch.setattr(nvd_cve, "search_cves", cve_fn)
        monkeypatch.setattr(github_search, "search_secrets_patterns", lambda d: [])
        monkeypatch.setattr(ai_engine, "check_ollama_status", lambda: {"running": False, "models": []})

        out_dir = tmp_path / f"out_{len(tech_list)}_{tech_list[0].replace('/', '_')}"
        pipe = HuntPipeline(
            target="https://example.com",
            output_dir=str(out_dir),
            skip_ai=True,
            posture_only=False,
        )
        # Re-run _phase_intel even in posture_only by forcing start through intel check
        pipe._phase_setup()
        pipe._phase_recon()
        pipe._phase_intel()
        pipe._phase_report()
        return pipe, Path(pipe.out_dir)

    # Unversioned banner MUST NOT trigger NVD search or CVE-1999 false positives
    pipe_unver, out_unver = _run_with_tech(
        ["Apache"],
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("NVD query forbidden for unversioned Apache")),
    )
    assert [f for f in pipe_unver.findings if f.get("vuln_type") == "Known CVE"] == []
    intel_unver = json.loads((out_unver / "intel.json").read_text(encoding="utf-8"))
    assert intel_unver.get("skipped_unversioned_tech") == ["Apache"]

    # Versioned banner MUST query NVD and include banner version proof
    pipe_ver, _ = _run_with_tech(
        ["Apache/2.4.49"],
        lambda tech, results_per_page=5: [{
            "id": "CVE-2021-41773",
            "cvss_score": 9.8,
            "in_cisa_kev": True,
            "description": "Path traversal in Apache HTTP Server 2.4.49.",
        }],
    )
    cve_findings = [f for f in pipe_ver.findings if f.get("vuln_type") == "Known CVE"]
    assert len(cve_findings) == 1
    assert "CVE-2021-41773" in cve_findings[0]["title"]
    assert "Apache/2.4.49" in cve_findings[0]["verification_status"]
    assert "Apache/2.4.49" in cve_findings[0]["evidence_snippet"]


def test_scanner_baseline_diff_loopback_server_eliminates_baseline_false_positives():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread
    from urllib.parse import parse_qs as _parse_qs, urlparse as _urlparse

    class _LoopbackHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = _urlparse(self.path)
            qs = _parse_qs(parsed.query)
            if parsed.path == "/noisy":
                body = b"<html><body>Fatal error: static notice in footer</body></html>"
            elif parsed.path == "/index.php":
                deptid = (qs.get("deptid") or [""])[0]
                if deptid in ("'", '"', "[]"):
                    body = b"<b>Warning</b>: mysql_fetch_array() expects parameter 1 to be resource in /var/www/index.php on line 42"
                else:
                    body = f"<html><body>Department {deptid} OK</body></html>".encode("utf-8")
            else:
                body = b"OK"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _LoopbackHandler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        noisy_findings = scanner.audit_error_disclosure(f"http://127.0.0.1:{port}/noisy", {"id": "10"})
        assert noisy_findings == []

        real_findings = scanner.audit_error_disclosure(
            f"http://127.0.0.1:{port}/index.php",
            {"route": "department/department/patents", "deptid": "48"},
        )
        assert len(real_findings) == 1
        f = real_findings[0]
        assert f["parameter"] == "deptid"
        assert f["verification_status"] == "Confirmed (Baseline Diff)"
        assert "mysql_fetch" in f["evidence_snippet"]
        assert "HTTP 200 (baseline clean) -> HTTP 200" in f["evidence_snippet"]
        assert "route=department" in f["url"]
        assert "deptid=%27" in f["url"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_reporter_renders_verification_badge_and_snippet_in_html_and_md():
    findings = [
        {
            "vuln_type": "Verbose Error / Stack Trace Disclosure",
            "severity": "MEDIUM",
            "title": "Verbose Error / Stack Trace Disclosure (/index.php)",
            "description": "Error newly triggered by boundary input.",
            "url": "https://example.invalid/index.php?deptid=%27",
            "parameter": "deptid",
            "payload": "'",
            "verification_status": "Confirmed (Baseline Diff)",
            "evidence_snippet": "HTTP 200 (baseline clean) -> HTTP 200 | Snippet: <script>alert(1)</script> mysql_fetch_array()",
            "cvss_score": 5.3,
        },
        {
            "vuln_type": "Verbose Error / Stack Trace Disclosure",
            "severity": "LOW",
            "title": "Unconfirmed Boundary Probe",
            "description": "Baseline unreachable.",
            "url": "https://example.invalid/item?id=%27",
            "parameter": "id",
            "payload": "'",
            "verification_status": "Unconfirmed (No Baseline Response)",
            "evidence_snippet": "HTTP 500 matched 'sql syntax'",
            "cvss_score": 3.1,
        },
    ]

    html_doc = reporter.generate_html(findings, "https://example.invalid")
    assert "script-src 'none'" in html_doc
    assert "verify-confirmed" in html_doc
    assert "verify-unconfirmed" in html_doc
    assert "Confirmed (Baseline Diff)" in html_doc
    assert "Captured Proof / Response Snippet" in html_doc
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc

    md_doc = reporter.generate_markdown(findings, "https://example.invalid")
    assert "| **Verification** | Confirmed (Baseline Diff) |" in md_doc
    assert "**Captured Proof / Response Snippet:**" in md_doc


def test_scanner_privacy_idempotency_and_free_apis_metadata_error_redaction(monkeypatch):
    raw = (
        "10:12:45 Proxy-Authorization: Basic dXNlcjpwYXNz "
        "password=\"qSec!\" client_secret='cSec' "
        "github_pat_1234567890ab [2001:db8::1] ::ffff:198.51.100.77 "
        "127.0.0.1 C:/Users/abdelrahman/rep.html C:/Users/Public/ok.txt "
        "Basic docs stay intact"
    )
    once = scanner._scrub_public_ips(raw)
    assert scanner._scrub_public_ips(once) == once
    assert "10:12:45" in once
    assert "dXNlcjpwYXNz" not in once
    assert "qSec!" not in once
    assert "cSec" not in once
    assert "github_pat_1234567890ab" not in once
    assert "2001:db8::1" not in once
    assert "198.51.100.77" not in once
    assert "127.0.0.1" in once
    assert "C:/Users/[REDACTED-USER]/rep.html" in once
    assert "C:/Users/Public/ok.txt" in once
    assert "Basic docs stay intact" in once

    # Cloud metadata hostnames & DNS-rebinding blocked before external API calls
    for meta_host in ("metadata.goog", "instance-data", "metadata.google.internal."):
        res_meta = free_apis.query_urlscan(meta_host)
        assert res_meta["enabled"] is False
        assert "blocked" in res_meta["reason"].lower()

    monkeypatch.setattr(free_apis.socket, "gethostbyname", lambda host: "169.254.169.254")
    vt_rebind = free_apis.query_virustotal_domain("rebind.example.test", "vt_secret_999")
    assert vt_rebind["enabled"] is False

    # Exception error text must scrub leaked keys, IPs, and user paths
    monkeypatch.setattr(free_apis.socket, "gethostbyname", lambda host: "198.51.100.10")
    monkeypatch.setattr(
        free_apis.requests,
        "get",
        lambda *a, **kw: (_ for _ in ()).throw(
            RuntimeError(r"request vt_secret_999 failed via 203.0.113.5 C:\Users\sampleuser\k.txt")
        ),
    )
    vt_err = free_apis.query_virustotal_domain("example.com", "vt_secret_999")
    assert vt_err["enabled"] is True
    assert "vt_secret_999" not in vt_err["error"]
    assert "203.0.113.5" not in vt_err["error"]
    assert "sampleuser" not in vt_err["error"]
    assert "[REDACTED-IP]" in vt_err["error"]
    assert "[REDACTED-USER]" in vt_err["error"]


def test_scanner_prose_linux_home_and_intel_ipv6_dns_rebinding_guards(monkeypatch):
    from modules.intel import github_search

    raw = (
        "Token bucket ok; Basic docs ready; bind=0.0.0.0:8080; home=/home/abdelrahman/bin; "
        "--password=\"qSec!\" {\"client_secret\": \"sec_12345\", \"Proxy-Authorization\": \"Basic dXNlcjpwYXNz\"} "
        "x-goog-api-key: raw_goog_1 Authorization: raw_hdr_2 "
        "ci=ghs_serviceToken1234 pat=github_pat_1234567890abcd hf=hf_abcdef123456"
    )
    once = scanner._scrub_public_ips(raw)
    assert scanner._scrub_public_ips(once) == once
    assert "Token bucket ok" in once
    assert "Basic docs ready" in once
    assert "bind=0.0.0.0:8080" in once
    assert "/home/[REDACTED-USER]/bin" in once
    assert "abdelrahman" not in once
    for leaked in ("qSec!", "sec_12345", "dXNlcjpwYXNz", "raw_goog_1", "raw_hdr_2", "ghs_serviceToken1234", "github_pat_1234567890abcd", "hf_abcdef123456"):
        assert leaked not in once

    # Mapped IPv6 & dual-stack getaddrinfo rebinding (AAAA -> fd00:ec2::254 / ::1) blocked before lookup
    assert free_apis._is_private_or_internal("::ffff:169.254.169.254") is True
    assert free_apis._is_private_or_internal("::ffff:100.64.0.1") is True

    monkeypatch.setattr(free_apis.socket, "gethostbyname", lambda host: "93.184.216.34")
    monkeypatch.setattr(
        free_apis.socket,
        "getaddrinfo",
        lambda *a, **kw: [(free_apis.socket.AF_INET6, free_apis.socket.SOCK_STREAM, 0, "", ("fd00:ec2::254", 0, 0, 0))],
    )
    assert free_apis.query_abuseipdb("rebind6.example.test", "ab_key") == {
        "enabled": False,
        "reason": "Private or internal target blocked from external lookup",
    }
    monkeypatch.setitem(github_search.config, "github_token", "ghp_TestToken123456")
    assert github_search.search_secrets_patterns("rebind6.example.test") == []

    gh_err = github_search._scrub_error("2001:db8::1 Bearer ghs_serviceToken1234 C:\\Users\\abdelrahman\\k.log")
    assert "2001:db8::1" not in gh_err
    assert "ghs_serviceToken1234" not in gh_err
    assert "abdelrahman" not in gh_err
    assert "[REDACTED-IP]" in gh_err
    assert "[REDACTED-TOKEN]" in gh_err
    assert "[REDACTED-USER]" in gh_err


def test_posture_audit_cors_xcto_referrer_crlf_privacy_and_rfc7208(monkeypatch):
    # 1. CRLF / NUL control characters rejected in check_https_redirect, audit_tls_certificate, audit_http_posture
    bad_redir = posture_audit.check_https_redirect("example.com\r\nX-Injected: 1")
    assert "control characters" in bad_redir["error"]
    bad_tls = posture_audit.audit_tls_certificate("example.com\n")
    assert "control characters" in bad_tls["error"]
    bad_http = posture_audit.audit_http_posture("https://example.com/ok%0d%0aSet-Cookie:a=1")
    assert "control characters" in bad_http["error"]

    # 2. HTTP posture flags permissive CORS (* + credentials), wrong XCTO, unsafe-url referrer, and scrubs public IPs
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.text = "<html></html>"
    fake_resp.cookies = []
    fake_resp.headers = {
        "Content-Type": "text/html",
        "X-Content-Type-Options": "allow",
        "Referrer-Policy": "unsafe-url",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
        "Server": "nginx/203.0.113.44",
    }
    monkeypatch.setattr(posture_audit.requests, "get", lambda *a, **kw: fake_resp)
    res = posture_audit.audit_http_posture("https://ghp_1234567890abcdef@203.0.113.44/app")
    titles = {t: sev for sev, t, *_ in res["issues"]}
    assert titles["Permissive CORS Policy (Wildcard + Credentials)"] == "MEDIUM"
    assert titles["Weak X-Content-Type-Options Header"] == "LOW"
    assert titles["Weak Referrer-Policy (unsafe-url)"] == "LOW"
    assert "203.0.113.44" not in res["url"]
    assert "ghp_1234567890abcdef" not in res["url"]
    assert "203.0.113.44" not in res["server_leaks"]["server"]
    assert "[REDACTED-IP]" in res["server_leaks"]["server"]

    # 3. RFC 7208 >10-lookup SPF and DMARC pct<100 flagged in audit_email_security
    monkeypatch.setattr(posture_audit, "_HAS_DNS", True)

    class _Rec:
        def __init__(self, text: str = "", exchange: str = ""):
            self.strings = [text.encode("utf-8")]
            self.exchange = exchange

    class _ResolverOver:
        lifetime = 5.0

        def resolve(self, qname: str, rtype: str):
            if rtype == "MX":
                return [_Rec(exchange="mx.example.org.")]
            if rtype == "TXT" and qname == "example.org":
                inc = " ".join(f"include:s{i}.example.net" for i in range(11))
                return [_Rec(f"v=spf1 {inc} -all")]
            if rtype == "TXT" and qname == "_dmarc.example.org":
                return [_Rec("v=DMARC1; p=quarantine; pct=25; rua=mailto:sec@example.org")]
            return []

    monkeypatch.setattr(posture_audit.dns.resolver, "Resolver", _ResolverOver)
    em = posture_audit.audit_email_security("example.org")
    em_titles = {t: sev for sev, t, *_ in em["issues"]}
    assert em["spf_lookup_count"] == 11
    assert em_titles["SPF Exceeds 10-Lookup Limit (RFC 7208)"] == "MEDIUM"
    assert em_titles["DMARC Partial Enforcement (pct<100)"] == "LOW"


def test_cycle222_recon_ssrf_redirects_nvd_privacy_and_reporter_md_sarif_guards(monkeypatch):
    import socket
    from modules.intel import nvd_cve
    from modules.recon import recon
    from modules import reporter

    # 1. recon: SSRF / IMDS / .onion / .localdomain / scheme bypass & 302 redirect hop blocker + crt.sh spoof guard
    for blocked in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data",
        "https://metadata.google.internal/",
        "node.onion",
        "internal.localdomain",
        "example.com\r\nX: 1",
    ):
        assert recon.is_private_or_internal_target(blocked) is True
        fp = recon.fingerprint_headers(blocked)
        assert "error" in fp
        rb = recon.get_robots_txt(blocked)
        assert "error" in rb

    # DNS rebinding check in recon.is_private_or_internal_target
    monkeypatch.setattr(
        recon.socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))],
    )
    assert recon.is_private_or_internal_target("rebind.example.org") is True
    assert "error" in recon.fingerprint_headers("rebind.example.org")
    monkeypatch.undo()

    # 302 redirect to IMDS blocked by _safe_recon_get
    redir_resp = MagicMock()
    redir_resp.status_code = 302
    redir_resp.headers = {"Location": "http://169.254.169.254/latest/meta-data/"}
    monkeypatch.setattr(recon.requests, "get", lambda *a, **kw: redir_resp)
    redir_err = recon.fingerprint_headers("https://public.example.org")
    assert "Blocked HTTP redirect" in redir_err["error"]

    # crt.sh ownership filter ignores sibling evil-example.com substring match
    crt_resp = MagicMock()
    crt_resp.status_code = 200
    crt_resp.json.return_value = [
        {"name_value": "*.api.example.org\nevil-example.org", "issuer_name": "CA", "entry_timestamp": "2026-12-01"}
    ]
    monkeypatch.setattr(recon.requests, "get", lambda *a, **kw: crt_resp)
    subs = recon.enumerate_subdomains_crtsh("example.org")
    assert [s["subdomain"] for s in subs] == ["api.example.org"]

    # 2. nvd_cve: verify=True, allow_redirects=False, and API key / IP / path error scrubbing
    captured_kw = {}

    def _boom_nvd(*_a, **kw):
        captured_kw.update(kw)
        raise RuntimeError(r"Connect failed to 203.0.113.55 using C:\Users\abdelrahman\nvd.key with secret_nvd_999")

    monkeypatch.setenv("NVD_API_KEY", "secret_nvd_999")
    monkeypatch.setattr(nvd_cve.requests, "get", _boom_nvd)
    cve_err = nvd_cve.lookup_cve("CVE-2026-0001")
    assert captured_kw.get("allow_redirects") is False
    assert "verify" in captured_kw
    assert "203.0.113.55" not in cve_err["error"]
    assert "abdelrahman" not in cve_err["error"]
    assert "secret_nvd_999" not in cve_err["error"]
    assert "[REDACTED-IP]" in cve_err["error"]
    assert "[REDACTED-USER]" in cve_err["error"]
    assert "[REDACTED-TOKEN]" in cve_err["error"]

    # 3. reporter: _split_target_url handles [REDACTED-IP] safely, Markdown blocks table/fence breakout, SARIF scrubs secrets
    netloc, pq = reporter._split_target_url("https://[REDACTED-IP]/login?next=1")
    assert netloc == "[REDACTED-IP]"
    assert pq == "/login?next=1"

    findings = [{
        "vuln_type": "Reflected XSS",
        "severity": "HIGH",
        "title": "XSS | Heading\n# FakeH1",
        "url": r"https://203.0.113.44/search|q=`x`",
        "parameter": "q|bad",
        "payload": "x\n```\n<img src=x>",
        "evidence": r"leaked C:\Users\abdelrahman\app.log sk-live-AbCdEf123456 203.0.113.44",
        "evidence_snippet": "body\n```\nInjected",
    }]
    md = reporter.generate_markdown(findings, "https://203.0.113.44\n# H1Target")
    assert "\n# H1Target" not in md
    assert "\n# FakeH1" not in md
    assert "'''\n<img" in md
    assert "'''\nInjected" in md
    assert "203.0.113.44" not in md
    assert "abdelrahman" not in md
    assert "sk-live-AbCdEf123456" not in md
    assert "[REDACTED-IP]" in md

    sarif = reporter.generate_sarif_report(
        [{
            "vuln_type": "Info Leak",
            "severity": "MEDIUM",
            "title": "Leak on 203.0.113.44",
            "description": r"File C:\Users\abdelrahman\.env token=sk-live-AbCdEf123456",
            "url": "https://203.0.113.44/api",
        }],
        "https://203.0.113.44",
    )
    sarif_str = str(sarif)
    sarif_msg = sarif["runs"][0]["results"][0]["message"]["text"]
    assert "203.0.113.44" not in sarif_str
    assert "abdelrahman" not in sarif_msg
    assert "sk-live-AbCdEf123456" not in sarif_str
    assert "[REDACTED-IP]" in sarif_str
    assert "[REDACTED-USER]" in sarif_msg


def test_cycle255_oid_dotted_ipv4_alt_ssrf_doctor_brief_hackerone_and_utf8_json_export(tmp_path):
    raw = (
        "Alert 203.0.113.5. File scan_198.51.100.7.log oid=1.2.3.4.5 snmp=1.3.6.1.4.1 "
        "--api-key cliSec99 --private-key privSec88 AQ.Abcdef123456 SG.Abcdef123456 "
        r"[C:\Users\abdelrahman;cmd=ok] [/home/abdelrahman;id] {Authorization: Bearer tok99}"
    )
    once = scanner._scrub_public_ips(raw)
    assert scanner._scrub_public_ips(once) == once
    assert "Alert [REDACTED-IP]." in once
    assert "scan_[REDACTED-IP].log" in once
    assert "oid=1.2.3.4.5" in once
    assert "snmp=1.3.6.1.4.1" in once
    for leaked in ("203.0.113.5", "198.51.100.7", "cliSec99", "privSec88", "AQ.Abcdef123456", "SG.Abcdef123456", "abdelrahman", "tok99"):
        assert leaked not in once
    assert "[C:\\Users\\[REDACTED-USER];cmd=ok]" in once
    assert "[/home/[REDACTED-USER];id]" in once

    for alt_meta in ("0xa9fea9fe", "2852039166", "0251.0376.0251.0376"):
        assert free_apis._is_private_or_internal(alt_meta) is True

    finding = {
        "vuln_type": "Reflected XSS",
        "severity": "HIGH",
        "title": "نقطة خطرة عند token=sk-live-AbCdEf123456 على 203.0.113.44",
        "url": "https://admin:TopPw@203.0.113.44/search?q=1",
        "parameter": "q",
        "payload": "```\n<img src=x>",
        "evidence": "Leak from C:\\Users\\abdelrahman\\secret.log",
    }
    brief = reporter.generate_doctor_brief([finding], "https://admin:TopPw@203.0.113.44", {"grade": "D", "score": 52})
    h1 = reporter.generate_hackerone(finding, "https://admin:TopPw@203.0.113.44")
    for doc in (brief, h1):
        for leaked in ("TopPw", "203.0.113.44", "sk-live-AbCdEf123456"):
            assert leaked not in doc
    assert "abdelrahman" not in h1
    assert "'''\n<img" in h1

    exported = reporter.export_report([finding], "https://admin:TopPw@203.0.113.44", str(tmp_path))
    from pathlib import Path

    json_path = Path(exported["json"])
    sarif_path = Path(exported["sarif"])
    assert "TopPw" not in json_path.name
    assert "203_0_113_44" not in json_path.name
    json_raw = json_path.read_text(encoding="utf-8")
    sarif_raw = sarif_path.read_text(encoding="utf-8")
    assert "نقطة خطرة" in json_raw
    assert "نقطة خطرة" in sarif_raw
    assert "TopPw" not in sarif_raw
    assert "203.0.113.44" not in json_raw
    assert "TopPw" not in json_raw
    assert "sk-live-AbCdEf123456" not in json_raw
    assert "[REDACTED-IP]" in json_raw


def test_cycle275_recon_alt_ipv4_json_privacy_tls_bounds_and_proof_url_hardening(monkeypatch):
    import json
    import socket
    import ssl
    import pytest
    from modules.recon import recon
    from modules.scanner import xss_hunter

    # 1. recon.is_private_or_internal_target deterministically blocks alt-IPv4 IMDS & loopback
    for bad in (
        "0xa9fea9fe",
        "http://2852039166/latest/meta-data",
        "http://0251.0376.0251.0376/",
        "0x00000000",
        "0x7f000001",
        "224.0.0.1",
        "evil host.example",
    ):
        assert recon.is_private_or_internal_target(bad) is True

    # 2. scanner._scrub_public_ips preserves valid JSON, handles Bearer+auth & standalone 12-char sk-
    raw_json = json.dumps(
        {
            "win": r"C:\Users\abdelrahman\hunt.db",
            "nix": "/home/abdelrahman/reports",
            "sg": "SG.PrefixToken123456.s4",
            "sk": "sk-live-AbCdEf123456",
            "auth": "Bearer brSecret888",
            "tok": "api_key=secVal999",
            "peer": "203.0.113.55",
        }
    )
    once = scanner._scrub_public_ips(raw_json)
    assert scanner._scrub_public_ips(once) == once
    parsed = json.loads(once)
    assert parsed["win"] == r"C:\Users\[REDACTED-USER]\hunt.db"
    assert parsed["nix"] == "/home/[REDACTED-USER]/reports"
    assert parsed["sg"] == "[REDACTED]"
    assert parsed["sk"] == "[REDACTED]"
    assert parsed["auth"] == "Bearer [REDACTED]"
    assert parsed["tok"] == "api_key=[REDACTED]"
    assert parsed["peer"] == "[REDACTED-IP]"

    # 3. posture_audit validates TLS port/timeout bounds and scrubs verification error IP/paths
    assert "Invalid port" in posture_audit.audit_tls_certificate("example.com", port=99999)["error"]
    assert "Invalid port" in posture_audit.audit_tls_certificate("example.com", port=True)["error"]
    assert "Invalid hostname" in posture_audit.audit_tls_certificate("bad%0d.example.com")["error"]

    class _MockSock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(posture_audit.socket, "create_connection", lambda *a, **kw: _MockSock())

    class _VerFailCtx:
        def wrap_socket(self, sock, server_hostname=None):
            raise ssl.SSLCertVerificationError(r"cert mismatch on 203.0.113.9 at C:\Users\abdelrahman\cert.pem")

    monkeypatch.setattr(posture_audit.ssl, "create_default_context", lambda: _VerFailCtx())

    class _NoopCtx:
        check_hostname = True
        verify_mode = ssl.CERT_REQUIRED

        def wrap_socket(self, sock, server_hostname=None):
            raise OSError("closed")

    monkeypatch.setattr(posture_audit.ssl, "SSLContext", lambda *_a: _NoopCtx())
    tls_res = posture_audit.audit_tls_certificate("example.com", timeout=float("nan"))
    assert tls_res["cert_verified"] is False
    tls_msg = tls_res["issues"][0][2]
    assert "203.0.113.9" not in tls_msg
    assert "abdelrahman" not in tls_msg
    assert "[REDACTED-IP]" in tls_msg

    # 4. xss_hunter.normalize_proof_url blocks semicolons, CRLF/NUL, and out-of-range ports
    for bad_proof in (
        "https://proof.example/?x=1;alert(1)",
        "https://proof.example/%0d%0aalert(1)",
        "https://proof.example:99999/cb",
        "https://proof.example:0/cb",
    ):
        with pytest.raises(ValueError):
            xss_hunter.normalize_proof_url(bad_proof)






def test_cycle296_privacy_parens_dom_sinks_free_apis_ssrf_and_dmarc_pct0(monkeypatch):
    from unittest.mock import MagicMock

    # 1. Privacy ')' boundaries, 8-char 2-part SG., and URL/banner IP redaction in audit_security_rules / reflection
    sample = (
        r"(C:\Users\abdelrahman\hunt.db) (/home/abdelrahman/logs) "
        "(api_key=sec999) (Bearer brSecret888) SG.abcdefgh.ijkl"
    )
    cleaned = scanner._scrub_public_ips(sample)
    assert r"(C:\Users\[REDACTED-USER]\hunt.db)" in cleaned
    assert "(/home/[REDACTED-USER]/logs)" in cleaned
    assert "(api_key=[REDACTED])" in cleaned
    assert "(Bearer [REDACTED])" in cleaned
    assert "SG.abcdefgh.ijkl" not in cleaned

    html_dom = "<html><body><script>el.insertAdjacentHTML('beforeend', location.search);</script></body></html>"
    sec_findings = scanner.audit_security_rules(
        "https://203.0.113.44/login",
        {"Server": "Apache/2.2.15 (203.0.113.44)"},
        body=html_dom,
    )
    types = {f["type"] for f in sec_findings}
    assert "Potential DOM Source-to-Sink Pattern" in types
    assert "Outdated Server Software Header" in types
    assert "Missing Cache-Control on Sensitive Endpoint" in types
    for f in sec_findings:
        assert "203.0.113.44" not in json.dumps(f)

    frag_findings = scanner.audit_dom_sinks(
        "https://example.org",
        "<script>document.createRange().createContextualFragment(window.name);</script>",
    )
    assert len(frag_findings) == 1

    refl_resp = MagicMock()
    refl_resp.status_code = 200
    refl_resp.headers = {"Content-Type": "text/html"}
    refl_resp.text = f"<p>{scanner.AUDIT_REFLECTION_MARKER}</p>"
    monkeypatch.setattr(scanner.requests, "get", lambda *a, **kw: refl_resp)
    refl_findings = scanner.audit_input_reflection("https://203.0.113.44/search", {"q": "a"})
    assert len(refl_findings) == 1
    assert "203.0.113.44" not in refl_findings[0]["url"]
    assert "[REDACTED-IP]" in refl_findings[0]["url"]

    # 2. free_apis SSRF suffix/whitespace/control guards & timeout sanitization
    for bad_host in (
        "nas.home.arpa",
        "router.localdomain",
        "hidden.onion",
        "1.168.192.in-addr.arpa",
        "example.com\r\n",
        "127.0.0.1%09",
        "example.com extra",
    ):
        assert free_apis._is_private_or_internal(bad_host) is True

    assert free_apis._clamp_intel_timeout(True) == 8.0
    assert free_apis._clamp_intel_timeout(float("nan")) == 8.0
    assert free_apis._clamp_intel_timeout(999.0) == 30.0
    seen_timeouts = []

    def _fake_us_get(*args, **kwargs):
        seen_timeouts.append(kwargs.get("timeout"))
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"results": []}
        return resp

    monkeypatch.setattr(free_apis, "_resolves_to_private", lambda _h: False)
    monkeypatch.setattr(free_apis.requests, "get", _fake_us_get)
    free_apis.query_urlscan("example.org", timeout=float("inf"))
    assert seen_timeouts == [8.0]

    # 3. posture_audit DMARC pct=0 override & audit_well_known finite timeout guard
    class _Rec:
        def __init__(self, txt):
            self.strings = [txt.encode("utf-8")]

    class _FakeResolver:
        lifetime = 5.0

        def resolve(self, name, rtype):
            if rtype == "MX":
                return []
            if name.startswith("_dmarc.") and rtype == "TXT":
                return [_Rec("v=DMARC1; p=reject; pct=0; rua=mailto:sec@example.org")]
            if rtype == "TXT":
                return [_Rec("v=spf1 -all")]
            return []

    monkeypatch.setattr(posture_audit, "_HAS_DNS", True)
    monkeypatch.setattr(posture_audit.dns.resolver, "Resolver", lambda: _FakeResolver(), raising=False)
    mail_audit = posture_audit.audit_email_security("example.org")
    assert any(t == "DMARC Effective Monitor Mode (pct=0)" and sev == "MEDIUM" for sev, t, _, _ in mail_audit["issues"])

    wk_timeouts = []

    def _fake_wk_get(*args, **kwargs):
        wk_timeouts.append(kwargs.get("timeout"))
        resp = MagicMock()
        resp.status_code = 404
        resp.text = ""
        return resp

    monkeypatch.setattr(posture_audit.requests, "get", _fake_wk_get)
    posture_audit.audit_well_known("https://example.org", timeout=float("nan"))
    assert wk_timeouts == [6.0, 6.0]


def test_cycle317_privacy_0_8_exposed_path_scrub_recon_tabs_intel_traversal_posture_timeout_and_atomic_io(
    monkeypatch, tmp_path
):
    from unittest.mock import MagicMock
    import os
    import config as app_config
    from modules.scanner import scanner
    from modules.recon import recon, posture_audit
    from modules.intel import free_apis
    from modules import reporter

    # 1. 0.0.0.0/8 preserved as local while public IPs are masked
    assert scanner._scrub_public_ips("bind 0.0.0.1 vs 203.0.113.77") == "bind 0.0.0.1 vs [REDACTED-IP]"

    # 2. Scanner findings scrub public IPs in _classify_exposed_path, dir_fuzz, audit_http_methods, audit_error_disclosure
    exposed = scanner._classify_exposed_path("/.env", "https://203.0.113.77/.env", 200, "APP_KEY=secret123")
    assert exposed is not None
    assert "203.0.113.77" not in exposed["url"]
    assert "[REDACTED-IP]" in exposed["url"]

    fuzz_resp = MagicMock()
    fuzz_resp.status_code = 200
    fuzz_resp.text = "DB_PASSWORD=topsecret"
    fuzz_resp.content = b"DB_PASSWORD=topsecret"
    monkeypatch.setattr(scanner, "COMMON_AUDIT_PATHS", [".env"])
    monkeypatch.setattr(scanner.requests, "get", lambda *a, **kw: fuzz_resp)
    fuzz_res = scanner.dir_fuzz("https://203.0.113.77")
    assert len(fuzz_res) == 1
    assert "203.0.113.77" not in fuzz_res[0]["url"]
    assert "[REDACTED-IP]" in fuzz_res[0]["url"]

    err_calls = [0]

    def _fake_err_get(*a, **kw):
        err_calls[0] += 1
        r = MagicMock()
        r.status_code = 200 if err_calls[0] == 1 else 500
        r.text = "ok" if err_calls[0] == 1 else "Traceback (most recent call last): File app.py"
        return r

    monkeypatch.setattr(scanner.requests, "get", _fake_err_get)
    err_findings = scanner.audit_error_disclosure("https://203.0.113.77/item", params={"id": "1"})
    assert len(err_findings) == 1
    assert "203.0.113.77" not in err_findings[0]["url"]
    assert "[REDACTED-IP]" in err_findings[0]["url"]

    opt_resp = MagicMock()
    opt_resp.headers = {"Allow": "GET, OPTIONS, TRACE, X-Peer 203.0.113.77"}
    monkeypatch.setattr(scanner.requests, "options", lambda *a, **kw: opt_resp)
    method_findings = scanner.audit_http_methods("https://203.0.113.77")
    assert len(method_findings) == 1
    assert "203.0.113.77" not in method_findings[0]["url"]
    assert "203.0.113.77" not in method_findings[0]["evidence"]

    # 3. recon.is_private_or_internal_target rejects pre-strip tab, DEL, and %09
    assert recon.is_private_or_internal_target("\texample.org") is True
    assert recon.is_private_or_internal_target("example.org\x7f") is True
    assert recon.is_private_or_internal_target("https://example.org/%09a") is True
    assert recon._is_disallowed_ip_obj(recon.ipaddress.ip_address("0.0.0.1")) is True

    # 4. free_apis blocks traversal/delimiter injection, 0.0.0.0/8, DEL, and scrubs finding IPs
    assert free_apis._is_private_or_internal("evil.com/../x") is True
    assert free_apis._is_private_or_internal("evil.com?x=1") is True
    assert free_apis._is_private_or_internal("0.0.0.1") is True
    assert free_apis._extract_clean_host("example.org\x7f") == ""
    monkeypatch.setattr(free_apis, "_is_private_or_internal", lambda h: False)
    monkeypatch.setattr(
        free_apis,
        "query_urlscan",
        lambda h, **kw: {"enabled": True, "malicious": True, "score": 90, "last_scan": "2026-12-01"},
    )
    monkeypatch.setattr(free_apis, "query_virustotal_domain", lambda h, **kw: {"enabled": False})
    monkeypatch.setattr(free_apis, "query_abuseipdb", lambda h, **kw: {"enabled": False})
    monkeypatch.setattr(free_apis, "query_greynoise", lambda h, **kw: {"enabled": False})
    intel_res = free_apis.run_free_intel_apis("203.0.113.77", {}, use_cache=False)
    assert intel_res["findings"]
    assert "203.0.113.77" not in intel_res["findings"][0]["url"]
    assert "203.0.113.77" not in intel_res["findings"][0]["description"]

    # 5. posture_audit: control/tab rejection, finite timeout clamp, domain guard, HTML asset IP scrub
    tab_posture = posture_audit.audit_http_posture("https://example.org/%09hdr")
    assert "error" in tab_posture
    bad_wk = posture_audit.audit_well_known("https://example.org/\x07")
    assert "error" in bad_wk
    bad_mail = posture_audit.audit_email_security("bad domain.org/path")
    assert "error" in bad_mail

    seen_timeouts = []

    def _fake_posture_get(*args, **kwargs):
        seen_timeouts.append(kwargs.get("timeout"))
        r = MagicMock()
        r.status_code = 200
        r.headers = {"Strict-Transport-Security": "max-age=60; 203.0.113.77", "Content-Type": "text/html"}
        r.text = '<img src="http://203.0.113.77/logo.png"><form action="http://203.0.113.77/post"></form>'
        return r

    monkeypatch.setattr(posture_audit.requests, "get", _fake_posture_get)
    hp = posture_audit.audit_http_posture("https://203.0.113.77", timeout=float("nan"))
    assert seen_timeouts == [10.0]
    assert all("203.0.113.77" not in w for w in hp["hsts_warnings"])

    assets = posture_audit.audit_html_assets(hp["html_body"], "https://203.0.113.77")
    assert assets["mixed_content"] == ["http://[REDACTED-IP]/logo.png"]
    assert assets["insecure_forms"] == ["http://[REDACTED-IP]/post"]

    # 6. Atomic save_config + symlink/reparse guard in reporter.export_report
    cfg_file = tmp_path / "cfg.json"
    monkeypatch.setattr(app_config, "CONFIG_FILE", str(cfg_file))
    app_config.save_config({"timeout": 7})
    assert cfg_file.exists() and '"timeout": 7' in cfg_file.read_text(encoding="utf-8")
    assert not list(tmp_path.glob(".cfg_*.tmp"))

    blocked_dir = tmp_path / "blocked_reparse"
    blocked_dir.mkdir()
    monkeypatch.setattr(reporter.os.path, "islink", lambda p: str(p) == str(blocked_dir))
    try:
        reporter.export_report([], "https://example.org", str(blocked_dir))
        assert False, "Expected ValueError on symlink/reparse output_dir"
    except ValueError:
        pass
    monkeypatch.setattr(reporter.os.path, "islink", lambda p: False)
    ok_dir = tmp_path / "ok_out"
    exported = reporter.export_report([], "https://203.0.113.77", str(ok_dir))
    assert os.path.isfile(exported["html"])
    assert not list(ok_dir.glob(".rep_*.tmp"))


def test_cycle345_nonnumeric_port_reparse_tag_precision_config_bounds_and_intel_guards(tmp_path, monkeypatch):
    # 1. _scrub_public_ips masks http.client nonnumeric port passwords, new KV secrets & non-str safely
    raw = (
        "nonnumeric port: 'mailPass99@smtp.example.org' "
        "x-auth-token: xaSec11 session_token=stSec22 id_token=idSec33 csrf_token=csSec44 "
        "proxy_password=pxSec55 smtp_pass=smSec66 db_password=dbSec77"
    )
    cleaned = scanner._scrub_public_ips(raw)
    assert cleaned == scanner._scrub_public_ips(cleaned)
    for leaked in ("mailPass99", "xaSec11", "stSec22", "idSec33", "csSec44", "pxSec55", "smSec66", "dbSec77"):
        assert leaked not in cleaned
    assert "nonnumeric port: '[REDACTED]@smtp.example.org'" in cleaned
    assert scanner._scrub_public_ips(None) == ""
    assert scanner._scrub_public_ips(404) == "404"

    # 2. NTFS reparse tag precision: OneDrive tag 0x9000101A allowed; mount point 0xA0000003 blocked
    import stat

    class _FakeStat:
        def __init__(self, attrs, tag):
            self.st_mode = stat.S_IFDIR | 0o755
            self.st_file_attributes = attrs
            self.st_reparse_tag = tag

    with monkeypatch.context() as m:
        onedrive_dir = tmp_path / "OneDriveSync"
        onedrive_dir.mkdir()
        m.setattr(reporter.os, "lstat", lambda p: _FakeStat(0x400, 0x9000101A))
        assert reporter._is_symlink_or_reparse(str(onedrive_dir)) is False

        mount_dir = tmp_path / "JunctionDir"
        mount_dir.mkdir()
        m.setattr(reporter.os, "lstat", lambda p: _FakeStat(0x400, 0xA0000003))
        assert reporter._is_symlink_or_reparse(str(mount_dir)) is True

    # 3. config load/save validates finite timeouts/threads and skips symlinked config
    cfg_file = tmp_path / "hardened_cfg.json"
    cfg_file.write_text('{"threads": 999, "timeout": "NaN", "font_size": 2}', encoding="utf-8")
    monkeypatch.setattr(app_config, "CONFIG_FILE", str(cfg_file))
    loaded = app_config.load_config()
    assert loaded["threads"] == 64
    assert loaded["timeout"] == float(app_config.DEFAULTS["timeout"])
    assert loaded["font_size"] == 8

    # 4. free_apis enforces allow_redirects=False, strict boolean `is True`, and handles non-dict JSON safely
    seen_calls = []

    def _fake_get(url, **kwargs):
        seen_calls.append(kwargs.get("allow_redirects"))
        resp = MagicMock()
        resp.status_code = 200
        if "greynoise" in url:
            resp.json.return_value = {"noise": "Unknown", "riot": "false", "classification": "benign"}
        else:
            resp.json.return_value = {"results": [{"verdicts": {"overall": {"malicious": "Unknown", "score": 0}}}]}
        return resp

    monkeypatch.setattr(free_apis, "_resolves_to_private", lambda _h: False)
    monkeypatch.setattr(free_apis.socket, "gethostbyname", lambda _h: "93.184.216.34")
    monkeypatch.setattr(free_apis.requests, "get", _fake_get)
    us = free_apis.query_urlscan("example.org")
    gn = free_apis.query_greynoise("example.org", "gn_k")
    assert us["malicious"] is False
    assert gn["noise"] is False
    assert gn["riot"] is False
    assert seen_calls == [False, False]

    # 5. nvd_cve _safe_nvd_timeout rejects NaN/bool and malformed non-dict NVD responses return clean error
    monkeypatch.setitem(nvd_cve.config, "timeout", float("nan"))
    assert nvd_cve._safe_nvd_timeout(10.0) == 10.0
    monkeypatch.setitem(nvd_cve.config, "timeout", 10)
    monkeypatch.setattr(nvd_cve.requests, "get", lambda *a, **kw: MagicMock(status_code=200, json=lambda: ["bad-shape"]))
    res_cve = nvd_cve.lookup_cve("CVE-2026-9999")
    assert "error" in res_cve


def test_cycle_371_imds_expansion_csrf_redaction_and_ancestor_junction_guards(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Azure/Oracle IMDS SSRF blocking, non-str target guards, X-CSRF redaction, and reporter ancestor junctions."""
    from types import SimpleNamespace
    import pytest
    from modules.intel import free_apis
    from modules.recon import recon
    from modules import reporter
    from modules.scanner import scanner

    scrubbed = scanner._scrub_public_ips("X-CSRF-Token: csrf_bh1 | x_csrf_token=csrf_kv2 | 198.51.100.66")
    assert "csrf_bh1" not in scrubbed
    assert "csrf_kv2" not in scrubbed
    assert "198.51.100.66" not in scrubbed

    for target in (
        "168.63.129.16",
        "192.0.0.192",
        "http://168.63.129.16/metadata",
        "https://metadata.azure.internal/",
        "https://metadata.tencentyun.com/",
    ):
        assert recon.is_private_or_internal_target(target) is True
        assert free_apis._is_private_or_internal(free_apis._extract_clean_host(target) or target) is True
    assert recon.is_private_or_internal_target(123) is True  # type: ignore[arg-type]
    assert free_apis._extract_clean_host(123) == ""  # type: ignore[arg-type]
    assert free_apis._is_private_or_internal(123) is True  # type: ignore[arg-type]

    junc_dir = tmp_path / "junc_rep"
    junc_dir.mkdir()
    nested = junc_dir / "nested"
    nested.mkdir()
    orig_lstat = os.lstat

    def _fake_lstat(p: object):
        if Path(p) == junc_dir:
            return SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return orig_lstat(p)

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(os, "lstat", _fake_lstat)
        assert reporter._has_symlink_or_reparse_ancestor(str(nested / "out.html")) is True
        with pytest.raises(ValueError, match=r"(?i)symlink"):
            reporter._atomic_write_text(str(nested / "atomic.txt"), "payload")
        with pytest.raises(ValueError, match=r"(?i)symlink"):
            reporter.export_report([], "example.com", str(nested))


def test_cycle_398_zone_ipv6_xsrf_apikey_tls_non_str_stat_symlink_and_sarif_scrub(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify bracketed/%zone/mapped IPv6 + XSRF/ApiKey scrubbing, non-str TLS host guard, S_ISLNK fallback, and SARIF grade scrubbing."""
    import stat as py_stat
    from types import SimpleNamespace
    from modules import reporter
    from modules.recon import posture_audit
    from modules.scanner import scanner

    # 1. Bracketed/%zone/IPv4-mapped IPv6 + X-XSRF-Token + Authorization: ApiKey
    raw = (
        "peer=[2001:4860:4860::8888%eth0] bare=2001:4860:4860::8844%wlan0 mapped=::ffff:203.0.113.5%eth0 "
        "local=[fe80::1%eth0] X-XSRF-Token: xsrf_bh1 csrftoken=csrf_bh2 Authorization: ApiKey keySecret991"
    )
    cleaned = scanner._scrub_public_ips(raw)
    assert scanner._scrub_public_ips(cleaned) == cleaned
    for leak in ("2001:4860:4860::8888", "2001:4860:4860::8844", "203.0.113.5", "xsrf_bh1", "csrf_bh2", "keySecret991", "[[REDACTED-IP]]", "%wlan0", "::ffff:"):
        assert leak not in cleaned
    assert "peer=[REDACTED-IP]" in cleaned
    assert "bare=[REDACTED-IP]" in cleaned
    assert "mapped=[REDACTED-IP]" in cleaned
    assert "local=[fe80::1%eth0]" in cleaned

    # 2. audit_tls_certificate handles non-str hostnames cleanly without AttributeError
    tls_err = posture_audit.audit_tls_certificate(123)  # type: ignore[arg-type]
    assert tls_err["reachable"] is False
    assert "non-empty string" in (tls_err["error"] or "")

    # 3. reporter._is_symlink_or_reparse checks stat.S_ISLNK + generate_sarif_report scrubs defensive_grade
    stub = tmp_path / "stub.html"
    stub.write_text("<html/>", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(reporter.os.path, "islink", lambda _p: False)
        mp.setattr(reporter.os, "lstat", lambda _p: SimpleNamespace(st_mode=py_stat.S_IFLNK, st_file_attributes=0))
        assert reporter._is_symlink_or_reparse(str(stub)) is True
        mp.setattr(reporter.os, "lstat", lambda _p: SimpleNamespace(st_file_attributes=0))
        assert reporter._is_symlink_or_reparse(str(stub)) is False

    sarif = reporter.generate_sarif_report(
        [],
        "example.com",
        defensive_grade={"grade": "B", "note": "checked 203.0.113.88 Bearer tokSarif1"},
    )
    grade_props = sarif["runs"][0]["properties"]["defensive_grade"]
    assert "203.0.113.88" not in grade_props["note"]
    assert "tokSarif1" not in grade_props["note"]
    assert "[REDACTED-IP]" in grade_props["note"]


def test_cycle_422_apikey_fail_closed_atomic_toctou_pipeline_xss_config_and_bounded_reads(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify standalone ApiKey/Api-Key scrubbing, fail-closed ancestors, atomic/config TOCTOU, pipeline/XSS atomic outputs, and bounded reads."""
    import json
    import os
    import stat as py_stat
    from types import SimpleNamespace
    import config as app_config
    from modules import pipeline, reporter
    from modules.scanner import scanner, xss_hunter, xss_report

    # 1. Standalone ApiKey/Api-Key + prose safety + --api-key separation + idempotence
    raw = (
        "standalone ApiKey standAlone~Key12345 "
        "hdr Api-Key Proxy~Secret_99 "
        "token=ApiKey Secret~Key_1234 "
        "--api-key cliSecret99 "
        "note=the apikey is missing"
    )
    cleaned = scanner._scrub_public_ips(raw)
    assert scanner._scrub_public_ips(cleaned) == cleaned
    for leak in ("standAlone~Key12345", "Proxy~Secret_99", "Secret~Key_1234", "cliSecret99"):
        assert leak not in cleaned
    assert "token=ApiKey [REDACTED]" in cleaned
    assert "--api-key [REDACTED]" in cleaned
    assert "the apikey is missing" in cleaned

    # 2. Fail-closed ancestor checks + reporter._atomic_write_text & config.save_config pre-os.replace TOCTOU
    assert reporter._has_symlink_or_reparse_ancestor(None) is True  # type: ignore[arg-type]
    assert reporter._has_symlink_or_reparse_ancestor("") is True
    assert reporter._has_symlink_or_reparse_ancestor("bad\x00path") is True
    assert app_config._has_symlink_or_reparse_ancestor("bad\x00cfg") is True

    out_rep = tmp_path / "toctou.md"
    calls = {"n": 0}
    real_rep_anc = reporter._has_symlink_or_reparse_ancestor

    def _rep_toctou(p):
        calls["n"] += 1
        if str(p).endswith("toctou.md") and calls["n"] >= 3:
            return True
        return real_rep_anc(p)

    with monkeypatch.context() as mp:
        mp.setattr(reporter, "_has_symlink_or_reparse_ancestor", _rep_toctou)
        with pytest.raises(ValueError, match=r"(?i)symlink"):
            reporter._atomic_write_text(str(out_rep), "data")
    assert not out_rep.exists()

    cfg_file = tmp_path / "toctou_cfg.json"
    cfg_calls = {"n": 0}
    real_cfg_anc = app_config._has_symlink_or_reparse_ancestor

    def _cfg_toctou(p):
        cfg_calls["n"] += 1
        if str(p) == str(cfg_file) and cfg_calls["n"] >= 3:
            return True
        return real_cfg_anc(p)

    with monkeypatch.context() as mp:
        mp.setattr(app_config, "CONFIG_FILE", str(cfg_file))
        mp.setattr(app_config, "_has_symlink_or_reparse_ancestor", _cfg_toctou)
        with pytest.raises(ValueError, match=r"(?i)symlink"):
            app_config.save_config({"timeout": 5})
    assert not cfg_file.exists()

    # 3. HuntPipeline & XSSHunter/xss_report reject symlinked output_dir and write atomic scrubbed JSON
    sym_out = tmp_path / "sym_reports"
    sym_out.mkdir()
    with monkeypatch.context() as mp:
        mp.setattr(reporter, "_is_symlink_or_reparse", lambda p: str(p) == str(sym_out))
        with pytest.raises(ValueError, match=r"(?i)symlink"):
            pipeline.HuntPipeline("https://example.com", str(sym_out))
        with pytest.raises(ValueError, match=r"(?i)symlink"):
            xss_hunter.XSSHunter(["https://example.com"], str(sym_out))
        with pytest.raises(ValueError, match=r"(?i)symlink"):
            xss_report.generate_xss_report(str(sym_out), {"targets": [], "results": []})

    pipe_root = tmp_path / "pipe_reports"
    pipe = pipeline.HuntPipeline("https://example.com", str(pipe_root))
    pipe._save_json("meta.json", {"host": "203.0.113.5", "auth": "Bearer topSecret99"})
    saved_meta = json.loads((Path(pipe.out_dir) / "meta.json").read_text(encoding="utf-8"))
    assert saved_meta["host"] == "[REDACTED-IP]"
    assert "topSecret99" not in json.dumps(saved_meta)
    assert not list(Path(pipe.out_dir).glob(".rep_*.tmp"))

    # 4. Bounded read_safe_text_file catches FIFO & TOCTOU file growth cleanly
    good_file = tmp_path / "list.txt"
    good_file.write_text("example.com\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(reporter.os, "fstat", lambda _fd: SimpleNamespace(st_mode=py_stat.S_IFIFO | 0o600))
        with pytest.raises(ValueError, match="regular file"):
            reporter.read_safe_text_file(str(good_file))

    real_open = open

    class _GrowingFile:
        def fileno(self) -> int:
            return -1

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n: int = -1) -> bytes:
            return b"x" * 128

    with monkeypatch.context() as mp:
        mp.setattr(reporter.os, "fstat", lambda _fd: SimpleNamespace(st_mode=py_stat.S_IFREG | 0o644))
        mp.setattr("builtins.open", lambda *a, **k: _GrowingFile() if str(a[0]) == str(good_file) else real_open(*a, **k))
        with pytest.raises(ValueError, match="maximum allowed size"):
            reporter.read_safe_text_file(str(good_file), max_bytes=64)


def test_cycle_443_hyphen_prose_cli_flags_fail_closed_lstat_and_toctou_inode_parity(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify hyphenated prose preservation, single/double CLI flag redaction, fail-closed lstat, and lstat/fstat S_ISREG + dev/ino parity in reporter and config."""
    import os
    import stat as py_stat
    from types import SimpleNamespace
    import pytest
    import config as app_config
    from modules import reporter
    from modules.scanner import scanner

    sample = (
        "prose: non-bearer header, non-basic item, non-token value, non-api-key header, non-secret value | "
        "-api-key cliTok1 -token=cliTok2 --secret cliTok3 token=ApiKey Secret~Auth99"
    )
    once = scanner._scrub_public_ips(sample)
    assert once == scanner._scrub_public_ips(once)
    for kept in ("non-bearer header", "non-basic item", "non-token value", "non-api-key header", "non-secret value", "token=ApiKey [REDACTED]"):
        assert kept in once
    for leak in ("cliTok1", "cliTok2", "cliTok3", "Secret~Auth99"):
        assert leak not in once

    assert reporter._is_symlink_or_reparse(None) is True  # type: ignore[arg-type]
    assert reporter._is_symlink_or_reparse("   ") is True
    assert reporter._is_symlink_or_reparse("bad\x00path") is True
    assert reporter._is_symlink_or_reparse(str(tmp_path / "missing_file.txt")) is False
    assert app_config._is_symlink_or_reparse("   ") is True
    assert app_config._is_symlink_or_reparse(str(tmp_path / "missing_cfg.json")) is False

    good_file = tmp_path / "targets.txt"
    good_file.write_text("example.com\n", encoding="utf-8")

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
        assert reporter._is_symlink_or_reparse(str(good_file)) is True
        assert app_config._is_symlink_or_reparse(str(good_file)) is True

    reg_stub = SimpleNamespace(st_mode=py_stat.S_IFREG | 0o644, st_file_attributes=0, st_ino=101, st_dev=1, st_size=12)
    with monkeypatch.context() as mp:
        mp.setattr(reporter, "_is_symlink_or_reparse", lambda _p: False)
        mp.setattr(reporter, "_has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(reporter.os, "lstat", lambda _p: reg_stub)
        mp.setattr(reporter.os, "fstat", lambda _fd: SimpleNamespace(st_mode=py_stat.S_IFREG | 0o644, st_ino=999, st_dev=1, st_size=12))
        with pytest.raises(ValueError, match="concurrently"):
            reporter.read_safe_text_file(str(good_file))

    cfg_path = tmp_path / "swapped_cfg.json"
    cfg_path.write_text('{"timeout": 77.0}', encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(app_config, "CONFIG_FILE", str(cfg_path))
        mp.setattr(app_config, "_is_symlink_or_reparse", lambda _p: False)
        mp.setattr(app_config, "_has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(app_config.os, "lstat", lambda _p: reg_stub)
        mp.setattr(app_config.os, "fstat", lambda _fd: SimpleNamespace(st_mode=py_stat.S_IFREG | 0o644, st_ino=999, st_dev=1, st_size=17))
        loaded = app_config.load_config()
        assert loaded["timeout"] == app_config.DEFAULTS["timeout"]


def test_cycle_474_hyphen_prose_kv_dmarc_pct_and_cors_null(monkeypatch) -> None:
    """Verify basic check-up/non-secret=keepme preservation, out-of-range/non-int DMARC pct validation, and CORS null-origin advisories."""
    from types import SimpleNamespace
    from modules.recon import posture_audit
    from modules.scanner import scanner

    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=keep "
        "basic check-up complete token pre-flight passed api-key read-only mode "
        "node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 "
        "app-token=\"HyphenTok88\" helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    cleaned = scanner._scrub_public_ips(sample)
    assert scanner._scrub_public_ips(cleaned) == cleaned
    for kept in (
        "non-secret=keepme",
        "non-token=safe",
        "non-password=keep",
        "non-auth=keep",
        "basic check-up complete",
        "token pre-flight passed",
        "api-key read-only mode",
    ):
        assert kept in cleaned
    for leak in ("tokNode88", "Secret-Auth99", "ab_cd12", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
        assert leak not in cleaned
    assert "node[foo-Bearer [REDACTED]]" in cleaned
    assert 'app-token="[REDACTED]"' in cleaned
    assert "helper-[REDACTED-IP]-token=[REDACTED]" in cleaned
    assert "secret=[REDACTED]" in cleaned

    monkeypatch.setattr(posture_audit, "_HAS_DNS", True)

    class _TxtRec:
        def __init__(self, text: str = "", exchange: str = ""):
            self.strings = [text.encode("utf-8")]
            self.exchange = exchange

    def _make_resolver(dmarc_txt: str):
        class _Resolver:
            lifetime = 5.0

            def resolve(self, qname: str, rtype: str):
                if rtype == "MX":
                    return [_TxtRec(exchange="mx.example.org.")]
                if rtype == "TXT" and qname == "example.org":
                    return [_TxtRec("v=spf1 -all")]
                if rtype == "TXT" and qname == "_dmarc.example.org":
                    return [_TxtRec(dmarc_txt)]
                return []

        return _Resolver

    monkeypatch.setattr(posture_audit.dns.resolver, "Resolver", _make_resolver("v=DMARC1; p=reject; pct=150; rua=mailto:sec@example.org"))
    em_over = posture_audit.audit_email_security("example.org")
    assert any(t == "Invalid DMARC Percentage (pct=)" and sev == "LOW" and "pct=150" in desc for sev, t, desc, _ in em_over["issues"])

    monkeypatch.setattr(posture_audit.dns.resolver, "Resolver", _make_resolver("v=DMARC1; p=reject; pct=oops; rua=mailto:sec@example.org"))
    em_nan = posture_audit.audit_email_security("example.org")
    assert any(t == "Invalid DMARC Percentage (pct=)" and sev == "LOW" and "pct=oops" in desc for sev, t, desc, _ in em_nan["issues"])

    fake_resp = SimpleNamespace(
        status_code=200,
        text="<html></html>",
        cookies=[],
        headers={
            "Content-Type": "text/html",
            "Access-Control-Allow-Origin": "null",
            "Access-Control-Allow-Credentials": "true",
        },
    )
    monkeypatch.setattr(posture_audit.requests, "get", lambda *a, **kw: fake_resp)
    res_null = posture_audit.audit_http_posture("https://example.com/")
    assert any(t == "Permissive CORS Policy (Untrusted null Origin + Credentials)" and sev == "HIGH" for sev, t, *_ in res_null["issues"])

    fake_resp.headers = {
        "Content-Type": "text/html",
        "Access-Control-Allow-Origin": "NULL",
    }
    res_null_low = posture_audit.audit_http_posture("https://example.com/")
    assert any(t == "Permissive CORS Policy (null Origin)" and sev == "LOW" for sev, t, *_ in res_null_low["issues"])


def test_cycle_497_https_redirect_nameerror_spf_cidrs_dmarc_sp_none_and_exp_ciphers(monkeypatch) -> None:
    from modules.recon import posture_audit

    # 1. check_https_redirect handles empty/whitespace/non-str hostnames cleanly without NameError
    for bad in ("", "   ", None):
        res = posture_audit.check_https_redirect(bad)  # type: ignore[arg-type]
        assert res["error"] == "Invalid hostname: expected non-empty string."
        assert res["redirects_to_https"] is None

    # 2. _WEAK_CIPHER_RE detects EXP-*, ADH-*, AECDH-*, RC2-*, DES-CBC3-* while allowing ECDHE/TLS 1.3
    for weak_c in ("EXP-EDH-RSA-DES-CBC-SHA", "ADH-AES256-SHA", "AECDH-NULL-SHA", "RC2-CBC-MD5", "DES-CBC3-SHA"):
        assert posture_audit._WEAK_CIPHER_RE.search(weak_c) is not None
    for strong_c in ("TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES128-GCM-SHA256"):
        assert posture_audit._WEAK_CIPHER_RE.search(strong_c) is None

    # 3. audit_email_security flags wildcard /0, broad /8, local/RFC1918 CIDRs, ptr, + sp=none bypass under p=reject
    class _Rec:
        def __init__(self, txt: str):
            self.strings = [txt.encode("utf-8")]
            self.exchange = txt

        def __str__(self) -> str:
            return self.exchange

    def _mock_dns(spf_txt: str, dmarc_txt: str):
        class _R:
            lifetime = 5.0

            def resolve(self, _domain: str, rdtype: str):
                if rdtype == "TXT" and _domain.startswith("_dmarc."):
                    return [_Rec(dmarc_txt)]
                if rdtype == "TXT":
                    return [_Rec(spf_txt)]
                if rdtype == "MX":
                    return [_Rec("mx.example.org.")]
                return []

        return _R

    monkeypatch.setattr(
        posture_audit.dns.resolver,
        "Resolver",
        _mock_dns("v=spf1 ip4:0.0.0.0/0 ip4:10.0.0.0/24 ptr -all", "v=DMARC1; p=reject; sp=none; rua=mailto:sec@example.org"),
    )
    audited = posture_audit.audit_email_security("example.org")
    titles = {t: sev for sev, t, *_ in audited["issues"]}
    assert titles["Permissive SPF Wildcard CIDR (/0)"] == "MEDIUM"
    assert titles["Non-Routable IP Network in SPF"] == "LOW"
    assert titles["Deprecated SPF ptr Mechanism"] == "LOW"
    assert titles["Permissive DMARC Subdomain Policy (sp=none)"] == "LOW"
    assert audited["spf_broad_cidrs"] == ["ip4:0.0.0.0/0"]
    assert len(audited["spf_private_cidrs"]) == 1

    # Confirm valid include:test+all and -ip4:0.0.0.0/0 do not trigger +all or wildcard false positives
    monkeypatch.setattr(
        posture_audit.dns.resolver,
        "Resolver",
        _mock_dns("v=spf1 include:test+all.example.org -ip4:0.0.0.0/0 -all", "v=DMARC1; p=reject; sp=reject; rua=mailto:sec@example.org"),
    )
    clean_em = posture_audit.audit_email_security("example.org")
    clean_titles = {t for _, t, *_ in clean_em["issues"]}
    assert "Permissive SPF Policy (+all)" not in clean_titles
    assert "Permissive SPF Wildcard CIDR (/0)" not in clean_titles


def test_cycle_519_query_amp_bare_all_xfo_dmarc_multi_and_tls_cn_scrub(monkeypatch) -> None:
    from modules.recon import posture_audit
    from modules.scanner.scanner import _scrub_public_ips

    # 1. URL query secret scrubbing stops at '&' across both _AUTH_HEADER_RE and _SECRET_KV_RE
    scrubbed = _scrub_public_ips("https://example.org/cb?token=secVal99&next=dashboard&mode=ro")
    assert "secVal99" not in scrubbed
    assert "token=[REDACTED]&next=dashboard&mode=ro" in scrubbed
    assert "Bearer [REDACTED]&keep=1" in _scrub_public_ips("Bearer tokBearer99&keep=1")

    # 2. Weak X-Frame-Options (ALLOWALL / invalid) flagged in audit_http_posture
    class _FakeResp:
        status_code = 200
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "ALLOWALL",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
        }
        cookies = []
        text = "<html><body>ok</body></html>"

    monkeypatch.setattr(posture_audit.requests, "get", lambda *a, **kw: _FakeResp())
    http_res = posture_audit.audit_http_posture("https://example.org/")
    assert any(t == "Weak X-Frame-Options Header" and sev == "LOW" for sev, t, *_ in http_res["issues"])

    # 3. Bare SPF 'all', multiple DMARC records, and boundary-safe rua= validation
    class _Rec:
        def __init__(self, txt: str):
            self.strings = [txt.encode("utf-8")]
            self.exchange = txt

        def __str__(self) -> str:
            return self.exchange

    class _MultiR:
        lifetime = 5.0

        def resolve(self, domain: str, rdtype: str):
            if rdtype == "TXT" and domain.startswith("_dmarc."):
                return [_Rec("v=DMARC1; p=reject; x-rua=mailto:fake@example.org"), _Rec("v=DMARC1; p=none")]
            if rdtype == "TXT":
                return [_Rec("v=spf1 ip4:198.51.100.10 all")]
            if rdtype == "MX":
                return [_Rec("mx.example.org.")]
            return []

    monkeypatch.setattr(posture_audit.dns.resolver, "Resolver", _MultiR)
    em_res = posture_audit.audit_email_security("example.org")
    em_titles = {t: sev for sev, t, *_ in em_res["issues"]}
    assert em_titles["Permissive SPF Policy (+all)"] == "MEDIUM"
    assert em_titles["Multiple DMARC Records (RFC 7489 Violation)"] == "MEDIUM"
    assert em_titles["DMARC Missing Aggregate Reporting (rua=)"] == "INFO"

    # 4. TLS cert CN/Issuer containing public IP is scrubbed via _scrub_public_ips
    class _FakeTLS:
        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def getpeercert(self):
            return {
                "subject": ((("commonName", "198.51.100.44"),),),
                "issuer": ((("organizationName", "Issuer 203.0.113.9 CA"),),),
                "subjectAltName": (("DNS", "example.org"),),
            }

    tls_out: dict = {"issues": []}
    posture_audit._extract_tls_socket_details(_FakeTLS(), "example.org", tls_out)  # type: ignore[arg-type]
    assert "198.51.100.44" not in (tls_out.get("subject") or "")
    assert "203.0.113.9" not in (tls_out.get("issuer") or "")
    assert "[REDACTED-IP]" in (tls_out.get("subject") or "")
    assert "[REDACTED-IP]" in (tls_out.get("issuer") or "")





