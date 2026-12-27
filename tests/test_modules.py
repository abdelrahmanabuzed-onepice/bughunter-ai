"""Focused zero-network unit tests for BugHunter AI v2.0 defensive modules."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from db import database
from modules import defensive_rules, reporter
from modules.ai_engine import engine as ai_engine
from modules.intel import free_apis, nvd_cve
from modules.pipeline import PHASES, HuntPipeline, normalize_target
from modules.recon import recon
from modules.scanner import scanner


# ── SQLite Persistence ─────────────────────────────────────────────────────────


def test_sqlite_session_findings_log_and_exploit_cache(tmp_path, monkeypatch):
    db_file = tmp_path / "unit_bughunter.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()

    sid = database.new_session("https://example.com", notes="authorized scope")
    assert sid >= 1

    database.add_finding(
        sid,
        vuln_type="Unvalidated Redirect",
        severity="MEDIUM",
        title="Redirect on /login",
        description="Unvalidated next param",
        url="https://example.com/login",
        parameter="next",
        payload="https://example.invalid",
        cvss_score=6.1,
    )
    database.add_finding(
        sid,
        vuln_type="Known CVE",
        severity="CRITICAL",
        title="CVE-2024-0001 on server",
        description="Critical unpatched component",
        url="https://example.com/",
        parameter="",
        payload="",
        cvss_score=9.8,
    )

    findings = database.get_findings(sid)
    assert len(findings) == 2
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["cvss_score"] == 9.8

    sessions = database.get_sessions()
    assert len(sessions) == 1
    assert sessions[0]["finding_count"] == 2

    database.log_scan(sid, "recon", "example.com", {"subdomains": ["api.example.com"]})
    database.cache_exploit("nginx 1.24", "nvd", {"cves": ["CVE-2024-0001"]})
    cached = database.get_cached_exploit("nginx 1.24", "nvd")
    assert cached == {"cves": ["CVE-2024-0001"]}
    assert database.get_cached_exploit("missing", "nvd") is None


# ── Target Normalization & Private Target Detection ────────────────────────────


def test_normalize_target_canonical_and_edge_cases():
    d = normalize_target("  Example.COM  ")
    assert d["target_url"] == "https://example.com"
    assert d["base_url"] == "https://example.com"
    assert d["domain"] == "example.com"
    assert d["scheme"] == "https"
    assert d["slug"] == "example_com"

    u = normalize_target("HTTP://App.Example.COM:8080/api/v1?debug=1")
    assert u["scheme"] == "http"
    assert u["domain"] == "app.example.com:8080"
    assert u["hostname"] == "app.example.com"
    assert u["base_url"] == "http://app.example.com:8080"
    assert u["target_url"] == "http://app.example.com:8080/api/v1?debug=1"
    assert u["slug"] == "app_example_com_8080"


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "http://",
        "https://:8080",
        "example.com:abc",
        "https://user:pass@example.com/login",
        "ftp://example.com",
        "https://bad host.com",
    ],
)
def test_normalize_target_rejects_empty_and_invalid_inputs(bad_target):
    with pytest.raises(ValueError):
        normalize_target(bad_target)


def test_is_private_or_internal_target_classification():
    for target in (
        "",
        "localhost",
        "api.localhost",
        "svc.internal",
        "printer.local",
        "127.0.0.1",
        "10.2.3.4",
        "192.168.1.50",
        "[::1]:8080",
        "http://172.16.0.1/admin",
    ):
        assert recon.is_private_or_internal_target(target) is True

    for target in ("example.com", "93.184.216.34", "https://app.example.com:8443/v1"):
        assert recon.is_private_or_internal_target(target) is False


# ── Security Header Grading, CORS & Fingerprinting ─────────────────────────────


def test_security_header_grading_scores_and_letters():
    full_headers = {
        "x-frame-options": "DENY",
        "X-XSS-Protection": "1; mode=block",
        "X-Content-Type-Options": "nosniff",
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }
    full = recon.grade_security_headers(full_headers)
    assert full["grade"] == "A+"
    assert full["score"] == 100
    assert full["missing"] == []

    partial = recon.grade_security_headers({
        "X-Frame-Options": "SAMEORIGIN",
        "X-Content-Type-Options": "nosniff",
        "Strict-Transport-Security": "max-age=31536000",
    })
    assert partial["grade"] == "C"
    assert len(partial["present"]) == 3
    assert len(partial["missing"]) == 4

    empty = recon.grade_security_headers({})
    assert empty["grade"] == "F"
    assert empty["score"] == 0


def test_cors_analysis_detects_wildcard_credentials_and_reflected_origin():
    wildcard_creds = recon.analyze_cors_headers({
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    })
    assert wildcard_creds["vulnerable"] is True
    assert wildcard_creds["severity"] == "HIGH"

    reflected = recon.analyze_cors_headers(
        {
            "access-control-allow-origin": "https://evil.example",
            "access-control-allow-credentials": "true",
        },
        request_origin="https://Evil.Example",
    )
    assert reflected["vulnerable"] is True
    assert reflected["severity"] == "HIGH"

    null_origin = recon.analyze_cors_headers({
        "Access-Control-Allow-Origin": "null",
        "Access-Control-Allow-Credentials": "true",
    })
    assert null_origin["vulnerable"] is True
    assert null_origin["severity"] == "HIGH"

    safe = recon.analyze_cors_headers({"Content-Type": "text/html"})
    assert safe["vulnerable"] is False


def test_fingerprint_headers_mocked_http_zero_network(monkeypatch):
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.url = "https://example.com/"
    fake_resp.headers = {
        "Server": "nginx/1.24",
        "X-Frame-Options": "DENY",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    }
    fake_resp.text = "<html>Powered by WordPress wp-content</html>"
    fake_resp.cookies = []

    monkeypatch.setattr(recon.requests, "get", lambda *a, **kw: fake_resp)
    res = recon.fingerprint_headers("example.com")

    assert res["status_code"] == 200
    assert "Nginx" in res["tech_stack"]
    assert "WordPress" in res["tech_stack"]
    assert res["security_headers"]["grade"] == "D"
    assert res["cors"]["vulnerable"] is True


# ── Defensive Rules Catalog ────────────────────────────────────────────────────


def test_defensive_rules_catalog_and_lookup():
    cats = defensive_rules.get_all_categories()
    assert set(cats) == {
        "tls_hardening",
        "csp_headers",
        "email_auth",
        "input_validation",
        "access_control",
        "dependency_hygiene",
        "data_protection",
        "redirect_safety",
    }
    for cat in cats:
        rules = defensive_rules.get_rules_for_category(cat)
        assert len(rules) >= 1
        for rule in rules:
            assert {"id", "title", "severity", "owasp_cwe", "check", "remediation"}.issubset(rule.keys())
            assert all(str(rule[k]).strip() for k in ("id", "title", "severity", "owasp_cwe", "check", "remediation"))

    assert defensive_rules.get_rules_for_category("  TLS_Hardening ") == defensive_rules.DEFENSIVE_RULES["tls_hardening"]
    assert defensive_rules.get_rules_for_category("unknown_cat") == []
    assert defensive_rules.get_rules_for_category("") == []


def test_defensive_rules_context_suggest_and_normalize_vector():
    suggested = defensive_rules.context_suggest(["Nginx", "PHP", "MySQL"])
    assert "tls_hardening" in suggested
    assert "input_validation" in suggested
    assert "dependency_hygiene" in suggested
    assert len(suggested) == len(set(suggested))

    assert "email_auth" in defensive_rules.context_suggest(["SMTP"])
    assert defensive_rules.context_suggest([]) == [
        "tls_hardening",
        "csp_headers",
        "input_validation",
        "access_control",
    ]

    assert defensive_rules.normalize_audit_vector("a b<>", "url_encode") == "a%20b%3C%3E"
    assert defensive_rules.normalize_audit_vector("a%20b%3C%3E", "url_decode") == "a b<>"
    assert defensive_rules.normalize_audit_vector('<script>"x"', "html_escape") == "&lt;script&gt;&quot;x&quot;"
    assert defensive_rules.normalize_audit_vector("audit", "base64_encode") == "YXVkaXQ="
    assert defensive_rules.normalize_audit_vector(None, "url_decode") == ""
    assert defensive_rules.normalize_audit_vector("keep", "unknown_mode") == "keep"


# ── Defensive Scanner (Zero-Network Mocked) ────────────────────────────────────


def test_scanner_exposed_paths_and_dir_fuzz_mocked(monkeypatch):
    def fake_get(url, **kwargs):
        resp = MagicMock()
        if url.endswith("/.git/HEAD"):
            resp.status_code = 200
            resp.text = "ref: refs/heads/main\n"
        elif url.endswith("/soft404/.env"):
            resp.status_code = 200
            resp.text = "<html><body>Page not found (a=b)</body></html>"
        elif url.endswith("/.env"):
            resp.status_code = 200
            resp.text = "APP_KEY=secret_value\n"
        elif url.endswith("/swagger.json"):
            resp.status_code = 200
            resp.text = '{"openapi": "3.0.0"}'
        elif url.endswith("/admin/"):
            resp.status_code = 403
            resp.text = "Forbidden"
        else:
            resp.status_code = 404
            resp.text = "Not Found"
        resp.content = resp.text.encode("utf-8")
        return resp

    monkeypatch.setattr(scanner.requests, "get", fake_get)

    findings = scanner.audit_exposed_paths("example.com", extra_paths=["soft404/.env"])
    by_payload = {f["payload"]: f for f in findings}
    assert by_payload[".git/HEAD"]["type"] == "Sensitive File Exposure"
    assert by_payload[".git/HEAD"]["severity"] == "HIGH"
    assert by_payload[".env"]["severity"] == "HIGH"
    assert by_payload["swagger.json"]["severity"] == "LOW"
    assert by_payload["admin/"]["type"] == "Restricted Admin Interface"
    assert by_payload["admin/"]["severity"] == "INFO"
    assert "soft404/.env" not in by_payload

    fuzzed = scanner.dir_fuzz("https://example.com")
    assert len(fuzzed) == 4
    assert all({"url", "status", "size", "interesting", "finding"}.issubset(item.keys()) for item in fuzzed)


def test_scanner_http_methods_error_reflection_and_redirect_mocked(monkeypatch):
    # 1. HTTP OPTIONS advertising TRACE
    monkeypatch.setattr(
        scanner.requests,
        "options",
        lambda *a, **kw: MagicMock(headers={"Allow": "GET, POST, TRACE"}),
    )
    trace_findings = scanner.audit_http_methods("https://example.com")
    assert len(trace_findings) == 1
    assert trace_findings[0]["type"] == "Insecure HTTP Method (TRACE)"
    assert trace_findings[0]["severity"] == "MEDIUM"

    # 2. HTTP OPTIONS clean, fallback TRACE echoes 200
    monkeypatch.setattr(
        scanner.requests,
        "options",
        lambda *a, **kw: MagicMock(headers={"Allow": "GET, POST"}),
    )
    monkeypatch.setattr(
        scanner.requests,
        "request",
        lambda method, *a, **kw: MagicMock(status_code=200, text="TRACE / HTTP/1.1\nUser-Agent: BugHunterAI"),
    )
    fallback_trace = scanner.audit_http_methods("https://example.com")
    assert len(fallback_trace) == 1
    assert fallback_trace[0]["payload"] == "TRACE"

    # 3. Safe HTTP OPTIONS and 405 TRACE
    monkeypatch.setattr(
        scanner.requests,
        "request",
        lambda method, *a, **kw: MagicMock(status_code=405, text="Method Not Allowed"),
    )
    assert scanner.audit_http_methods("https://example.com") == []

    # 4. Redirect validation, input reflection, error disclosure
    def fake_get(url, params=None, **kwargs):
        resp = MagicMock()
        p = params or {}
        if kwargs.get("allow_redirects") is False:
            val = p.get("next", "")
            resp.headers = {"Location": f"{val}/landing"} if "example.invalid" in val else {}
            resp.text = ""
            return resp
        if "err" in p and p["err"] in scanner.BOUNDARY_INPUTS:
            resp.headers = {"Content-Type": "text/html"}
            resp.text = "You have an error in your SQL syntax near ''"
            return resp
        if "q" in p:
            resp.headers = {"Content-Type": "text/html"}
            resp.text = f"<p>Search: {p['q']}</p>"
            return resp
        if "api" in p:
            resp.headers = {"Content-Type": "application/json"}
            resp.text = json.dumps({"echo": p["api"]})
            return resp
        resp.headers = {"Content-Type": "text/html"}
        resp.text = "OK"
        return resp

    monkeypatch.setattr(scanner.requests, "get", fake_get)

    redirects = scanner.audit_redirect_validation("https://example.com/login", {"next": "/home"})
    assert len(redirects) == 1
    assert redirects[0]["type"] == "Unvalidated Redirect"
    assert redirects[0]["payload"] == scanner.SAFE_REDIRECT_TARGET
    assert scanner.audit_redirect_validation("https://example.com/search", {"q": "hello"}) == []

    reflections = scanner.audit_input_reflection("https://example.com/search", {"q": "hello"})
    assert len(reflections) == 1
    assert reflections[0]["type"] == "Unencoded Input Reflection"
    assert reflections[0]["payload"] == scanner.AUDIT_REFLECTION_MARKER
    assert scanner.audit_input_reflection("https://example.com/api", {"api": "hello"}) == []

    errors = scanner.audit_error_disclosure("https://example.com/item", {"err": "1"})
    assert len(errors) == 1
    assert errors[0]["type"] == "Verbose Error / Stack Trace Disclosure"
    assert scanner.audit_error_disclosure("https://example.com/item", {}) == []


def test_scanner_audit_security_rules():
    findings = scanner.audit_security_rules(
        "https://example.com/login",
        headers={"Server": "Apache/2.2.15", "X-Powered-By": "PHP/7.4.3"},
        body="<html><title>Index of /</title>Traceback (most recent call last): error</html>",
    )
    types = {f["type"] for f in findings}
    assert types == {
        "Directory Listing Enabled",
        "Verbose Error / Stack Trace Disclosure",
        "Missing Cache-Control on Sensitive Endpoint",
        "Outdated Server Software Header",
    }

    clean = scanner.audit_security_rules(
        "https://example.com/login",
        headers={"Server": "nginx/1.26.0", "Cache-Control": "no-store"},
        body="<html><body>Welcome</body></html>",
    )
    assert clean == []


# ── Reporter (HTML Escaping, Defensive Grade, Remediation Plan & Exports) ──────


def test_reporter_html_escapes_xss_and_includes_header_grade():
    findings = [
        {
            "vuln_type": "Cross-Site Scripting (XSS)",
            "severity": "HIGH",
            "title": "Reflected XSS <script>alert(1)</script>",
            "url": "https://example.com/search?q=1",
            "parameter": "q",
            "payload": '"><script>alert(1)</script>',
            "evidence": "Reflected <img src=x onerror=alert(1)>",
            "cvss_score": 7.4,
        },
        # Duplicate key (same vuln_type + parameter + base url) should be deduplicated
        {
            "vuln_type": "Cross-Site Scripting (XSS)",
            "severity": "HIGH",
            "title": "Duplicate XSS",
            "url": "https://example.com/search?q=2",
            "parameter": "q",
            "payload": "<svg onload=alert(1)>",
            "cvss_score": 7.4,
        },
        {
            "vuln_type": "SQL Injection",
            "severity": "CRITICAL",
            "title": "Critical SQLi",
            "url": "https://example.com/item",
            "parameter": "id",
            "payload": "' OR 1=1--",
            "cvss_score": 9.8,
        },
    ]
    sec_hdrs = recon.grade_security_headers({"X-Frame-Options": "DENY"})
    html_out = reporter.generate_html(
        findings,
        target="https://example.com",
        session_notes="<script>evil()</script>",
        security_headers=sec_hdrs,
    )

    assert "script-src 'none'" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "<script>evil()</script>" not in html_out
    assert "Security Header Grade &mdash; D (14%)" in html_out
    assert "2 Findings (deduplicated)" in html_out
    assert "Overall Defensive Grade:" in html_out
    assert "Prioritized Remediation Plan" in html_out
    # Critical finding appears before High finding (#1)
    assert html_out.index("Critical SQLi") < html_out.index("Reflected XSS")


def test_reporter_defensive_grade_remediation_plan_and_markdown():
    findings = [
        {
            "vuln_type": "Security Posture",
            "severity": "MEDIUM",
            "title": "Missing HSTS",
            "url": "https://example.com",
            "cvss_score": 5.3,
        },
        {
            "vuln_type": "Security Posture",
            "severity": "LOW",
            "title": "Missing SPF Record",
            "url": "https://example.com",
            "cvss_score": 3.5,
        },
        {
            "vuln_type": "Sensitive File Exposure",
            "severity": "HIGH",
            "title": "Exposed .env",
            "url": "https://example.com/.env",
            "cvss_score": 7.5,
        },
    ]
    deduped = reporter.deduplicate_findings(findings)
    assert len(deduped) == 3  # Distinct Security Posture titles preserved

    plan = reporter.build_remediation_plan(findings)
    assert [item["priority"] for item in plan] == ["Immediate", "Short-Term", "Hardening"]
    assert plan[0]["title"] == "Exposed .env"

    grade_fallback = reporter.resolve_defensive_grade(
        findings,
        security_headers=recon.grade_security_headers({"X-Frame-Options": "DENY"}),
    )
    assert grade_fallback["grade"] in {"A+", "A", "B", "C", "D", "F"}
    assert 0 <= grade_fallback["score"] <= 100

    md_out = reporter.generate_markdown(findings, target="https://example.com")
    assert "# Defensive Security Assessment Report — https://example.com" in md_out
    assert "**Defensive Security Grade:**" in md_out
    assert "## Executive Summary" in md_out
    assert "## Prioritized Remediation Plan" in md_out
    assert "### Immediate" in md_out

    json_out = reporter.generate_json_report(findings, target="https://example.com")
    assert json_out["total_findings"] == 3
    assert "defensive_grade" in json_out
    assert len(json_out["remediation_plan"]) == 3
    assert all("owasp_cwe" in f and "remediation" in f for f in json_out["findings"])


def test_reporter_export_writes_html_md_json_and_platform_templates(tmp_path):
    findings = [
        {
            "vuln_type": "Unvalidated Redirect",
            "severity": "MEDIUM",
            "title": "Open Redirect in next param",
            "url": "https://example.com/auth?next=/",
            "parameter": "next",
            "payload": "https://example.invalid",
            "evidence": "Location: https://example.invalid",
            "cvss_score": 6.1,
        }
    ]
    sec_hdrs = recon.grade_security_headers({"Strict-Transport-Security": "max-age=31536000"})
    paths = reporter.export_report(
        findings,
        target="http://localhost:8000/api?x=1",
        output_dir=str(tmp_path),
        session_notes="Verified scope",
        security_headers=sec_hdrs,
    )

    assert Path(paths["html"]).is_file()
    assert Path(paths["html"]).name.startswith("report_localhost_8000_api_x_1_")
    assert Path(paths["html"]).stat().st_size > 0
    assert Path(paths["markdown"]).is_file()
    assert Path(paths["json"]).is_file()
    assert (Path(paths["hackerone"]) / "finding_01_medium.md").is_file()
    assert (Path(paths["bugcrowd"]) / "finding_01_medium.md").is_file()
    assert (Path(paths["intigriti"]) / "finding_01_medium.md").is_file()

    data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert data["total_findings"] == 1
    assert data["severity_counts"] == {"MEDIUM": 1}
    assert data["security_headers"]["grade"] == "D"


def test_reporter_generate_hackerone_parses_full_url_and_edge_cases():
    full_finding = {
        "vuln_type": "Cross-Site Scripting (XSS)",
        "severity": "HIGH",
        "title": "Reflected XSS in search",
        "url": "https://app.example.com:8443/api/v1/search?q=test&sort=asc#top",
        "parameter": "q",
        "payload": "<script>alert(1)</script>",
        "evidence": "Payload reflected unescaped",
        "cvss_score": 7.4,
    }
    report = reporter.generate_hackerone(full_finding, target="https://app.example.com:8443")
    assert "GET /api/v1/search?q=test&sort=asc HTTP/1.1" in report
    assert "Host: app.example.com:8443" in report
    assert "GET app.example.com" not in report
    assert "//app.example.com:8443" not in report.split("User-Agent:")[0].split("```http")[1]

    root_no_path = reporter.generate_hackerone(
        {"vuln_type": "Missing Security Headers", "url": "http://localhost:8000"},
        target="http://localhost:8000",
    )
    assert "GET / HTTP/1.1" in root_no_path
    assert "Host: localhost:8000" in root_no_path

    root_with_query = reporter.generate_hackerone(
        {"vuln_type": "Open Redirect", "url": "https://example.com?next=https://example.invalid"},
        target="https://example.com",
    )
    assert "GET /?next=https://example.invalid HTTP/1.1" in root_with_query
    assert "Host: example.com" in root_with_query

    relative_url = reporter.generate_hackerone(
        {"vuln_type": "SQL Injection", "url": "/items?id=42"},
        target="https://shop.example.com:9443",
    )
    assert "GET /items?id=42 HTTP/1.1" in relative_url
    assert "Host: shop.example.com:9443" in relative_url

    fallback_target = reporter.generate_hackerone(
        {"vuln_type": "SQL Injection"},
        target="http://api.example.com:9000/v2?k=v",
    )
    assert "GET /v2?k=v HTTP/1.1" in fallback_target
    assert "Host: api.example.com:9000" in fallback_target

    proto_relative = reporter.generate_hackerone(
        {"vuln_type": "Cross-Site Scripting (XSS)", "url": "//cdn.example.com/app.js?v=1"},
        target="https://example.com",
    )
    assert "GET /app.js?v=1 HTTP/1.1" in proto_relative
    assert "Host: cdn.example.com" in proto_relative

    schemeless_with_url_query = reporter.generate_hackerone(
        {"vuln_type": "Open Redirect", "url": "example.com/search?next=https://example.invalid"},
        target="https://example.com",
    )
    assert "GET /search?next=https://example.invalid HTTP/1.1" in schemeless_with_url_query
    assert "Host: example.com" in schemeless_with_url_query

    query_only = reporter.generate_hackerone(
        {"vuln_type": "Open Redirect", "url": "?next=https://example.invalid"},
        target="https://example.com:8443",
    )
    assert "GET /?next=https://example.invalid HTTP/1.1" in query_only
    assert "Host: example.com:8443" in query_only

    whitespace_url = reporter.generate_hackerone(
        {"vuln_type": "SQL Injection", "url": "   "},
        target="https://example.com:8443/home?a=1",
    )
    assert "GET /home?a=1 HTTP/1.1" in whitespace_url
    assert "Host: example.com:8443" in whitespace_url

    ipv6_url = reporter.generate_hackerone(
        {"vuln_type": "SSRF", "url": "https://[::1]:8080/api?x=1"},
        target="https://[::1]:8080",
    )
    assert "GET /api?x=1 HTTP/1.1" in ipv6_url
    assert "Host: [::1]:8080" in ipv6_url


# ── AI Engine Routing & Defensive Helpers (Mocked) ─────────────────────────────


def test_ai_engine_routing_ollama_gemini_openai_mocked(monkeypatch):
    # Ollama
    monkeypatch.setitem(ai_engine.config, "ai_provider", "ollama")
    ollama_resp = MagicMock()
    ollama_resp.json.return_value = {"message": {"content": "ollama-triage-ok"}}
    monkeypatch.setattr(ai_engine.requests, "post", lambda *a, **kw: ollama_resp)
    assert ai_engine.chat("analyze") == "ollama-triage-ok"

    # Gemini missing key vs valid response
    monkeypatch.setitem(ai_engine.config, "ai_provider", "gemini")
    monkeypatch.setitem(ai_engine.config, "gemini_api_key", "")
    assert "No Gemini API key" in ai_engine.chat("analyze")

    monkeypatch.setitem(ai_engine.config, "gemini_api_key", "AIza_mock")
    gem_resp = MagicMock(status_code=200)
    gem_resp.json.return_value = {"candidates": [{"content": {"parts": [{"text": "gemini-ok"}]}}]}
    monkeypatch.setattr(ai_engine.requests, "post", lambda *a, **kw: gem_resp)
    assert ai_engine.chat("analyze") == "gemini-ok"

    # OpenAI missing key vs valid response
    monkeypatch.setitem(ai_engine.config, "ai_provider", "openai")
    monkeypatch.setitem(ai_engine.config, "openai_api_key", "")
    assert "No OpenAI API key" in ai_engine.chat("analyze")

    monkeypatch.setitem(ai_engine.config, "openai_api_key", "sk-mock")
    oai_resp = MagicMock(status_code=200)
    oai_resp.json.return_value = {"choices": [{"message": {"content": "openai-ok"}}]}
    monkeypatch.setattr(ai_engine.requests, "post", lambda *a, **kw: oai_resp)
    assert ai_engine.chat("analyze") == "openai-ok"


def test_ai_engine_defensive_helpers_and_gemini_fallback_mocked(monkeypatch):
    assert "defensive" in ai_engine.SYSTEM_PROMPT.lower()
    assert "never generate offensive attack payloads" in ai_engine.SYSTEM_PROMPT.lower()

    calls = []
    monkeypatch.setitem(ai_engine.config, "ai_provider", "gemini")
    monkeypatch.setitem(ai_engine.config, "gemini_api_key", "AIza_mock")

    def fake_post(url, **kw):
        calls.append(url)
        if "gemini-2.5-flash" in url:
            return MagicMock(status_code=404, text="not found")
        resp = MagicMock(status_code=200)
        resp.json.return_value = {"candidates": [{"content": {"parts": [{"text": "fallback-ok"}]}}]}
        return resp

    monkeypatch.setattr(ai_engine.requests, "post", fake_post)
    assert ai_engine.chat("check posture") == "fallback-ok"
    assert len(calls) == 2 and "gemini-2.0-flash" in calls[1]

    captured = []
    monkeypatch.setattr(ai_engine, "chat", lambda prompt, **kw: captured.append(prompt) or "remediation-ok")
    assert ai_engine.analyze_http("GET / HTTP/1.1", "HTTP/1.1 200 OK") == "remediation-ok"
    assert ai_engine.explain_vulnerability("Missing HSTS", "Absent", "https://example.com") == "remediation-ok"
    assert ai_engine.generate_report_text([{"vuln_type": "CORS", "severity": "HIGH"}], "example.com") == "remediation-ok"
    assert len(captured) == 3
    assert "defensive" in captured[0].lower()


def test_ollama_status_online_and_offline_mocked(monkeypatch):
    ok_resp = MagicMock(status_code=200)
    ok_resp.json.return_value = {"models": [{"name": "qwen2.5:7b"}]}
    monkeypatch.setattr(ai_engine.requests, "get", lambda *a, **kw: ok_resp)
    assert ai_engine.check_ollama_status() == {"running": True, "models": ["qwen2.5:7b"]}

    def raise_conn(*a, **kw):
        raise ai_engine.requests.ConnectionError("refused")

    monkeypatch.setattr(ai_engine.requests, "get", raise_conn)
    assert ai_engine.check_ollama_status() == {"running": False, "models": []}


# ── NVD CVE Parsing & Defensive Pipeline ───────────────────────────────────────


def test_nvd_cve_parsing_and_lookup_mocked(monkeypatch):
    monkeypatch.setattr(nvd_cve, "_NVD_CACHE", {})
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-9999",
                    "descriptions": [{"lang": "en", "value": "Remote code execution in demo server"}],
                    "published": "2024-05-01T00:00:00.000",
                    "lastModified": "2024-05-02T00:00:00.000",
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 9.8,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    "baseSeverity": "CRITICAL",
                                }
                            }
                        ]
                    },
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-9999"}],
                    "configurations": [],
                }
            }
        ]
    }
    resp = MagicMock(status_code=200)
    resp.json.return_value = payload
    monkeypatch.setattr(nvd_cve.requests, "get", lambda *a, **kw: resp)

    parsed = nvd_cve.lookup_cve("cve-2024-9999")
    assert parsed["id"] == "CVE-2024-9999"
    assert parsed["cvss_score"] == 9.8
    assert parsed["severity"] == "CRITICAL"
    assert "High" in parsed["exploitability"]


def _patch_defensive_pipeline_deps(monkeypatch, *, posture_fn=None, scan_mocks=None):
    from modules.intel import github_search
    from modules.recon import posture_audit

    monkeypatch.setattr(recon, "enumerate_subdomains_crtsh", lambda d: [])
    monkeypatch.setattr(recon, "enumerate_subdomains_dns", lambda d, callback=None: [])
    monkeypatch.setattr(
        recon,
        "fingerprint_headers",
        lambda u: {
            "status_code": 200,
            "final_url": u,
            "headers": {"Server": "nginx", "X-Frame-Options": "DENY"},
            "tech_stack": ["Nginx"],
            "security_headers": recon.grade_security_headers({"X-Frame-Options": "DENY"}),
            "cors": recon.analyze_cors_headers({
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            }),
            "server": "nginx",
            "cookies": [],
        },
    )
    monkeypatch.setattr(recon, "get_dns_records", lambda d: {"A": ["93.184.216.34"]})
    monkeypatch.setattr(recon, "wayback_interesting_urls", lambda d: {"params": [], "php_asp": []})
    monkeypatch.setattr(recon, "whois_lookup", lambda d: {"registrar": "Example"})
    monkeypatch.setattr(recon, "get_robots_txt", lambda u: {"disallowed": []})
    monkeypatch.setattr(
        posture_audit,
        "run_posture_audit",
        posture_fn
        or (lambda u: {
            "tls": {},
            "http_posture": {},
            "email_posture": {},
            "well_known": {},
            "scorecard": {"score": 90, "grade": "A"},
            "findings": [],
        }),
    )

    monkeypatch.setattr(nvd_cve, "get_kev_catalog", lambda force_refresh=False: {})
    monkeypatch.setattr(nvd_cve, "search_cves", lambda t, results_per_page=5: [])
    monkeypatch.setattr(github_search, "search_secrets_patterns", lambda d: [])

    defaults = {
        "audit_exposed_paths": lambda u, callback=None, extra_paths=None: [],
        "audit_http_methods": lambda u, callback=None: [],
        "audit_reverse_proxy_headers": lambda u, callback=None: [],
        "audit_security_rules": lambda u, headers, body="", callback=None: [],
        "audit_error_disclosure": lambda *a, **kw: [],
        "audit_input_reflection": lambda *a, **kw: [],
        "audit_redirect_validation": lambda *a, **kw: [],
    }
    if scan_mocks:
        defaults.update(scan_mocks)
    for name, fn in defaults.items():
        monkeypatch.setattr(scanner, name, fn)

    monkeypatch.setattr(ai_engine, "check_ollama_status", lambda: {"running": False, "models": []})


def test_hunt_pipeline_end_to_end_mocked(tmp_path, monkeypatch):
    assert [p["id"] for p in PHASES] == ["setup", "recon", "intel", "scan", "ai", "report"]

    db_file = tmp_path / "pipe.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()

    _patch_defensive_pipeline_deps(monkeypatch)

    done_payloads = []
    pipe = HuntPipeline(
        target="Example.COM",
        output_dir=str(tmp_path / "reports"),
        on_done=done_payloads.append,
    )
    pipe.start()

    assert len(done_payloads) == 1
    out = done_payloads[0]
    assert Path(out["html"]).is_file()
    assert Path(out["md"]).is_file()
    assert Path(out["json"]).is_file()

    summary = json.loads((Path(out["dir"]) / "summary.json").read_text(encoding="utf-8"))
    assert summary["domain"] == "example.com"
    assert summary["security_headers"]["grade"] == "D"
    assert summary["defensive_grade"]["grade"] == "A"
    # Missing Security Headers + CORS Misconfiguration
    assert summary["total_findings"] == 2


def test_hunt_pipeline_port_target_uses_hostname_for_dns_and_crtsh(tmp_path, monkeypatch):
    from modules.intel import github_search
    from modules.recon import posture_audit

    db_file = tmp_path / "pipe_port.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()

    seen_hosts = []
    monkeypatch.setattr(recon, "enumerate_subdomains_crtsh", lambda d: (seen_hosts.append(("crtsh", d)) or []))
    monkeypatch.setattr(recon, "enumerate_subdomains_dns", lambda d, callback=None: (seen_hosts.append(("dns_sub", d)) or []))
    monkeypatch.setattr(recon, "fingerprint_headers", lambda u: {"error": "mocked offline"})
    monkeypatch.setattr(recon, "get_dns_records", lambda d: (seen_hosts.append(("dns", d)) or {}))
    monkeypatch.setattr(recon, "wayback_interesting_urls", lambda d: (seen_hosts.append(("wayback", d)) or {}))
    monkeypatch.setattr(recon, "whois_lookup", lambda d: (seen_hosts.append(("whois", d)) or {}))
    monkeypatch.setattr(recon, "get_robots_txt", lambda u: {"disallowed": []})
    monkeypatch.setattr(
        posture_audit,
        "run_posture_audit",
        lambda u: {"tls": {}, "http_posture": {}, "email_posture": {}, "well_known": {}, "scorecard": {"score": 90, "grade": "A"}, "findings": []},
    )
    monkeypatch.setattr(nvd_cve, "get_kev_catalog", lambda force_refresh=False: {})
    monkeypatch.setattr(nvd_cve, "search_cves", lambda *a, **kw: [])
    monkeypatch.setattr(github_search, "search_secrets_patterns", lambda d: (seen_hosts.append(("github", d)) or []))
    monkeypatch.setattr(scanner, "audit_exposed_paths", lambda u, callback=None, extra_paths=None: [])
    monkeypatch.setattr(scanner, "audit_http_methods", lambda u, callback=None: [])
    monkeypatch.setattr(scanner, "audit_security_rules", lambda u, headers, body="", callback=None: [])
    monkeypatch.setattr(scanner, "audit_error_disclosure", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_input_reflection", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_redirect_validation", lambda *a, **kw: [])
    monkeypatch.setattr(ai_engine, "check_ollama_status", lambda: {"running": False, "models": []})

    pipe = HuntPipeline(target="https://app.example.com:8443/v1", output_dir=str(tmp_path / "reports"))
    pipe.start()

    assert len(seen_hosts) == 6
    assert all(host == "app.example.com" for _, host in seen_hosts)


def test_hunt_pipeline_private_target_and_posture_only_modes(tmp_path, monkeypatch):
    from modules.intel import github_search

    db_file = tmp_path / "pipe_modes.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()

    # 1. Private target skips external OSINT & free APIs
    _patch_defensive_pipeline_deps(monkeypatch)
    ext_calls = []
    monkeypatch.setattr(recon, "enumerate_subdomains_crtsh", lambda d: ext_calls.append("crtsh") or [])
    monkeypatch.setattr(recon, "wayback_interesting_urls", lambda d: ext_calls.append("wayback") or {})
    monkeypatch.setattr(recon, "whois_lookup", lambda d: ext_calls.append("whois") or {})
    monkeypatch.setattr(github_search, "search_secrets_patterns", lambda d: ext_calls.append("github") or [])
    monkeypatch.setattr(free_apis, "run_free_intel_apis", lambda d, cfg: ext_calls.append("free_apis") or {})

    priv_pipe = HuntPipeline(
        target="http://127.0.0.1:8080",
        output_dir=str(tmp_path / "priv_reports"),
        skip_ai=True,
        use_free_apis=True,
    )
    priv_pipe.start()
    assert ext_calls == []

    # 2. Public target with posture_only=True + use_free_apis=True skips scanner & NVD, deduplicates headers
    _patch_defensive_pipeline_deps(
        monkeypatch,
        posture_fn=lambda u: {
            "tls": {},
            "http_posture": {"headers_missing": ["Content-Security-Policy (CSP)"], "cookie_issues": []},
            "email_posture": {},
            "well_known": {},
            "scorecard": {"score": 78, "grade": "B"},
            "findings": [
                {
                    "vuln_type": "Security Posture",
                    "severity": "MEDIUM",
                    "title": "Missing Security Header: Content-Security-Policy (CSP)",
                    "description": "Define CSP",
                    "url": u,
                    "cvss_score": 5.4,
                }
            ],
        },
        scan_mocks={
            "audit_exposed_paths": lambda *a, **kw: (_ for _ in ()).throw(AssertionError("scan should be skipped"))
        },
    )
    monkeypatch.setattr(
        free_apis,
        "run_free_intel_apis",
        lambda d, cfg: {
            "urlscan": {"total_scans": 1},
            "greynoise": {"enabled": False},
            "findings": [
                {
                    "vuln_type": "Threat Intelligence",
                    "severity": "LOW",
                    "title": "AbuseIPDB Confidence 30% (2 reports)",
                    "description": "Prior abuse reports",
                    "url": f"https://{d}",
                    "cvss_score": 3.5,
                }
            ],
        },
    )

    done = []
    posture_pipe = HuntPipeline(
        target="https://example.com",
        output_dir=str(tmp_path / "posture_reports"),
        skip_ai=True,
        posture_only=True,
        use_free_apis=True,
        on_done=done.append,
    )
    posture_pipe.start()
    assert len(done) == 1
    vuln_types = [f["vuln_type"] for f in posture_pipe.findings]
    assert "Missing Security Headers" not in vuln_types
    assert "Security Posture" in vuln_types
    assert "Threat Intelligence" in vuln_types


def test_python39_annotation_compatibility():
    import ast

    bad_annotations = []
    for py_file in sorted(ROOT.rglob("*.py")):
        if ".git" in py_file.parts or "__pycache__" in py_file.parts:
            continue
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(py_file))
        has_future = any(
            isinstance(node, ast.ImportFrom)
            and node.module == "__future__"
            and any(alias.name == "annotations" for alias in node.names)
            for node in tree.body
        )
        if has_future:
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                anns = [
                    arg.annotation
                    for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs
                    if arg.annotation is not None
                ]
                if node.returns is not None:
                    anns.append(node.returns)
                for ann in anns:
                    if any(
                        isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitOr)
                        for sub in ast.walk(ann)
                    ):
                        bad_annotations.append(f"{py_file.relative_to(ROOT)}:{node.lineno}")
            elif isinstance(node, ast.AnnAssign) and node.annotation is not None:
                if any(
                    isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.BitOr)
                    for sub in ast.walk(node.annotation)
                ):
                    bad_annotations.append(f"{py_file.relative_to(ROOT)}:{node.lineno}")

    assert bad_annotations == []
    assert "from __future__ import annotations" in (ROOT / "modules" / "ai_engine" / "engine.py").read_text(encoding="utf-8")
    assert "from __future__ import annotations" in (ROOT / "gui" / "simple_app.py").read_text(encoding="utf-8")
