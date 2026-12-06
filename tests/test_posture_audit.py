"""Unit tests for v2.0 Defensive Security Posture Auditor & Reporter integration."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from modules.recon.posture_audit import compute_security_score, _score_to_grade, audit_html_assets
from modules.intel.nvd_cve import _parse_cve
from modules.intel.free_apis import query_virustotal_domain, query_abuseipdb, run_free_intel_apis
from modules.reporter import generate_html, generate_json_report, _get_owasp_cwe, generate_doctor_brief


def test_score_to_grade_boundaries():
    assert _score_to_grade(100) == "A+"
    assert _score_to_grade(95) == "A+"
    assert _score_to_grade(88) == "A"
    assert _score_to_grade(78) == "B"
    assert _score_to_grade(65) == "C"
    assert _score_to_grade(50) == "D"
    assert _score_to_grade(20) == "F"


def test_compute_security_score_deductions():
    tls = {"protocol": "TLSv1.3", "days_remaining": 90, "issues": []}
    http_p = {"headers_present": {"HSTS": "max-age=31536000"}, "headers_missing": ["CSP", "XFO"], "csp_warnings": [], "cookie_issues": []}
    email_p = {"spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject", "issues": []}
    findings = [
        {"vuln_type": "CORS", "severity": "HIGH"},
        {"vuln_type": "Security Posture", "severity": "MEDIUM"},  # not double-counted
    ]
    sc = compute_security_score(tls, http_p, email_p, findings)
    # 100 - (2*4 = 8) - (12 for HIGH) = 80 -> Grade B
    assert sc["score"] == 80
    assert sc["grade"] == "B"
    assert sc["spf_present"] is True
    assert sc["dmarc_present"] is True


def test_reporter_includes_posture_scorecard():
    posture = {
        "scorecard": {"score": 88, "grade": "A"},
        "tls": {"protocol": "TLSv1.3", "expires_at": "2027-01-01", "days_remaining": 300},
        "email_posture": {"spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject"},
        "well_known": {"security_txt": True, "robots_txt": True},
    }
    html_out = generate_html([], "https://example.com", posture_report=posture)
    assert "Defensive Posture Scorecard (v2.0)" in html_out
    assert "Grade A (88/100)" in html_out
    assert "TLSv1.3" in html_out

    json_out = generate_json_report([], "https://example.com", posture_report=posture)
    assert json_out["posture_scorecard"]["grade"] == "A"
    assert json_out["posture_scorecard"]["score"] == 88


def test_audit_html_assets_rules():
    sample_html = """
    <html><head>
      <script src="http://cdn.example.net/legacy.js"></script>
      <script src="https://cdn.jsdelivr.net/npm/jquery-3.4.1.min.js"></script>
    </head><body>
      <a href="https://other.com" target="_blank">Link</a>
      <form action="http://example.com/login"></form>
    </body></html>
    """
    res = audit_html_assets(sample_html, "https://example.com")
    assert len(res["mixed_content"]) == 1
    assert len(res["missing_sri"]) == 2
    assert res["tabnabbing_links"] == 1
    assert len(res["insecure_forms"]) == 1
    assert any("jQuery" in lib for lib in res["outdated_libs"])


def test_nvd_cvss4_and_cisa_kev_parsing():
    raw_cve = {
        "id": "CVE-2025-99999",
        "descriptions": [{"lang": "en", "value": "Test CVSS 4.0 vuln"}],
        "metrics": {
            "cvssMetricV40": [{"cvssData": {"baseScore": 9.3, "vectorString": "CVSS:4.0/AV:N/AC:L", "baseSeverity": "CRITICAL"}}]
        },
        "references": [],
        "configurations": [],
        "published": "2025-05-01T00:00:00.000",
        "lastModified": "2025-05-02T00:00:00.000",
    }
    kev_map = {"CVE-2025-99999": {"due_date": "2025-06-01"}}
    parsed = _parse_cve(raw_cve, kev_map=kev_map)
    assert parsed["cvss_score"] == 9.3
    assert parsed["severity"] == "CRITICAL"
    assert parsed["in_cisa_kev"] is True
    assert parsed["kev_due_date"] == "2025-06-01"


def test_owasp_cwe_mapping():
    assert "CWE-89" in _get_owasp_cwe("SQL Injection")
    assert "CWE-353" in _get_owasp_cwe("Security Posture", "Missing Subresource Integrity (SRI)")
    assert "CWE-319" in _get_owasp_cwe("Security Posture", "Mixed Content Detected")


def test_free_apis_disabled_without_keys(monkeypatch):
    import modules.intel.free_apis as free_apis
    monkeypatch.setattr(free_apis, "query_urlscan", lambda d, api_key="": {"enabled": True, "total_scans": 2})
    res = run_free_intel_apis("example.com", {})
    assert res["urlscan"]["total_scans"] == 2
    assert res["virustotal"]["enabled"] is False
    assert res["abuseipdb"]["enabled"] is False
    assert query_virustotal_domain("example.com", "")["enabled"] is False
    assert query_abuseipdb("example.com", "")["enabled"] is False


def test_generate_doctor_brief_bilingual():
    findings = [{"vuln_type": "Security Posture", "severity": "HIGH", "title": "Expired TLS Certificate"}]
    brief = generate_doctor_brief(findings, "https://example.com", {"grade": "B", "score": 78})
    assert "Security Grade: B (78/100)" in brief
    assert "Expired TLS Certificate" in brief
    assert "ملخص سريع للعرض على الدكتور:" in brief
