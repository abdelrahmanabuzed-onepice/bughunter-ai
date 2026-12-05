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

