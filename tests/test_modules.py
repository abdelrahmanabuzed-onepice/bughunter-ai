"""Focused zero-network unit tests for BugHunter AI core modules."""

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
from modules import payload_generator, reporter
from modules.ai_engine import engine as ai_engine
from modules.intel import nvd_cve
from modules.pipeline import normalize_target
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
        vuln_type="Open Redirect",
        severity="MEDIUM",
        title="Redirect on /login",
        description="Unvalidated next param",
        url="https://example.com/login",
        parameter="next",
        payload="https://evil.com",
        cvss_score=6.1,
    )
    database.add_finding(
        sid,
        vuln_type="SQL Injection",
        severity="CRITICAL",
        title="SQLi on /search",
        description="Error-based SQLi",
        url="https://example.com/search",
        parameter="q",
        payload="' OR 1=1--",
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


# ── Target Normalization ───────────────────────────────────────────────────────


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


# ── Scanner (XSS & Open Redirect, Mocked) ──────────────────────────────────────


def test_scanner_open_redirect_and_xss_mocked(monkeypatch):
    def fake_get(url, params=None, **kwargs):
        resp = MagicMock()
        if kwargs.get("allow_redirects") is False:
            val = (params or {}).get("next", "")
            resp.headers = {"Location": val} if "evil.com" in val else {}
            resp.text = ""
        else:
            q_val = (params or {}).get("q", "")
            resp.headers = {}
            resp.text = f"Search result: {q_val}"
        return resp

    monkeypatch.setattr(scanner.requests, "get", fake_get)

    redirects = scanner.test_open_redirect("https://example.com/login", {"next": "/home"})
    assert len(redirects) >= 1
    assert redirects[0]["type"] == "Open Redirect"
    assert redirects[0]["parameter"] == "next"

    xss = scanner.test_xss("https://example.com/search", {"q": "hello"})
    assert len(xss) == 1
    assert xss[0]["type"] == "Cross-Site Scripting (XSS)"
    assert xss[0]["severity"] == "HIGH"

    safe_redirects = scanner.test_open_redirect("https://example.com/search", {"q": "hello"})
    assert safe_redirects == []


# ── Reporter (HTML Escaping, Security Grade & JSON Export) ─────────────────────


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
    # Critical finding appears before High finding (#1)
    assert html_out.index("Critical SQLi") < html_out.index("Reflected XSS")


def test_reporter_export_writes_html_md_json_and_platform_templates(tmp_path):
    findings = [
        {
            "vuln_type": "Open Redirect",
            "severity": "MEDIUM",
            "title": "Open Redirect in next param",
            "url": "https://example.com/auth?next=/",
            "parameter": "next",
            "payload": "https://evil.com",
            "evidence": "Location: https://evil.com",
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
        {"vuln_type": "Open Redirect", "url": "https://example.com?next=https://evil.com"},
        target="https://example.com",
    )
    assert "GET /?next=https://evil.com HTTP/1.1" in root_with_query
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
        {"vuln_type": "Open Redirect", "url": "example.com/search?next=https://evil.com"},
        target="https://example.com",
    )
    assert "GET /search?next=https://evil.com HTTP/1.1" in schemeless_with_url_query
    assert "Host: example.com" in schemeless_with_url_query

    query_only = reporter.generate_hackerone(
        {"vuln_type": "Open Redirect", "url": "?next=https://evil.com"},
        target="https://example.com:8443",
    )
    assert "GET /?next=https://evil.com HTTP/1.1" in query_only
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


# ── AI Engine Routing & Ollama Status (Mocked) ─────────────────────────────────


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


def test_ollama_status_online_and_offline_mocked(monkeypatch):
    ok_resp = MagicMock(status_code=200)
    ok_resp.json.return_value = {"models": [{"name": "qwen2.5:7b"}]}
    monkeypatch.setattr(ai_engine.requests, "get", lambda *a, **kw: ok_resp)
    assert ai_engine.check_ollama_status() == {"running": True, "models": ["qwen2.5:7b"]}

    def raise_conn(*a, **kw):
        raise ai_engine.requests.ConnectionError("refused")

    monkeypatch.setattr(ai_engine.requests, "get", raise_conn)
    assert ai_engine.check_ollama_status() == {"running": False, "models": []}


# ── NVD CVE Parsing & Payload Generator ────────────────────────────────────────


def test_nvd_cve_parsing_and_lookup_mocked(monkeypatch):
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


def test_payload_generator_context_suggest_and_encoding():
    suggested = payload_generator.context_suggest(["Nginx", "PHP", "MySQL"])
    assert "sqli" in suggested
    assert "lfi" in suggested

    assert payload_generator.encode_payload("<script>", "base64") == "PHNjcmlwdD4="
    assert payload_generator.encode_payload("a b", "url") == "a%20b"
    assert "%2520" in payload_generator.encode_payload("a b", "double_url")


def test_hunt_pipeline_end_to_end_mocked(tmp_path, monkeypatch):
    from modules.pipeline import HuntPipeline
    from modules.intel import exploitdb, github_search
    from modules.recon import posture_audit

    db_file = tmp_path / "pipe.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()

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
    monkeypatch.setattr(posture_audit, "run_posture_audit", lambda u: {"tls": {}, "http_posture": {}, "email_posture": {}, "well_known": {}, "scorecard": {"score": 90, "grade": "A"}, "findings": []})

    monkeypatch.setattr(nvd_cve, "search_cves", lambda t, results_per_page=5: [])
    monkeypatch.setattr(exploitdb, "search_exploits", lambda t: [])
    monkeypatch.setattr(github_search, "search_secrets_patterns", lambda d: [])

    monkeypatch.setattr(scanner, "dir_fuzz", lambda u, callback=None: [])
    monkeypatch.setattr(scanner, "test_sqli", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_xss", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_ssrf", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_lfi", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_open_redirect", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_ssti", lambda *a, **kw: [])

    monkeypatch.setattr(ai_engine, "check_ollama_status", lambda: {"running": False, "models": []})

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
    # Missing Security Headers + CORS Misconfiguration
    assert summary["total_findings"] == 2


def test_hunt_pipeline_port_target_uses_hostname_for_dns_and_crtsh(tmp_path, monkeypatch):
    from modules.pipeline import HuntPipeline
    from modules.intel import exploitdb, github_search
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
    monkeypatch.setattr(posture_audit, "run_posture_audit", lambda u: {"tls": {}, "http_posture": {}, "email_posture": {}, "well_known": {}, "scorecard": {"score": 90, "grade": "A"}, "findings": []})
    monkeypatch.setattr(nvd_cve, "search_cves", lambda *a, **kw: [])
    monkeypatch.setattr(exploitdb, "search_exploits", lambda *a, **kw: [])
    monkeypatch.setattr(github_search, "search_secrets_patterns", lambda d: (seen_hosts.append(("github", d)) or []))
    monkeypatch.setattr(scanner, "dir_fuzz", lambda u, callback=None: [])
    monkeypatch.setattr(scanner, "test_sqli", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_xss", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_ssrf", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_lfi", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_open_redirect", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "test_ssti", lambda *a, **kw: [])
    monkeypatch.setattr(ai_engine, "check_ollama_status", lambda: {"running": False, "models": []})

    pipe = HuntPipeline(target="https://app.example.com:8443/v1", output_dir=str(tmp_path / "reports"))
    pipe.start()

    assert len(seen_hosts) == 6
    assert all(host == "app.example.com" for _, host in seen_hosts)

