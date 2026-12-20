"""Regression tests for the configurable XSS execution-proof URL.

Covers:
- normalize_proof_url validation and JS builder
- XSSFinder payload building with a custom proof URL
- open-redirect host-aware confirmation (incl. the old substring-bug regression)
- XSSHunter fallback for an invalid proof URL
- report text reflects the configured proof host
"""

import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.scanner.xss_hunter import (  # noqa: E402
    GOOGLE_PROOF_URL,
    XSSFinder,
    XSSHunter,
    _build_canary_probe,
    _landed_target,
    _pick_payloads,
    _raw_reflection_check,
    detect_dom_xss_sinks,
    evaluate_csp_xss_protection,
    find_contexts,
    normalize_proof_url,
)
from modules.scanner.xss_report import generate_md  # noqa: E402


def test_normalize_proof_url_valid_and_invalid():
    url, js = normalize_proof_url(" https://example.net/path ")
    assert url == "https://example.net/path"
    assert js == "location='https://example.net/path'"
    for bad in ("", "not a url", "ftp://x.com", "https://", "https://a.com?q='x'"):
        with pytest.raises(ValueError):
            normalize_proof_url(bad)


def test_landed_target_is_host_aware():
    assert _landed_target("https://www.google.com/", "google.com")
    assert _landed_target("//google.com/x", "google.com")
    assert _landed_target("https://sub.example.net/", "example.net")
    # A Location that merely *contains* the proof host must NOT match
    # (regression: old "google.com in loc" substring check).
    assert not _landed_target("https://evil.com/?q=https://www.google.com", "google.com")
    assert not _landed_target("/relative/path", "google.com")
    assert not _landed_target("https://evil.com", "")


def _fake_response(status, location):
    return SimpleNamespace(status_code=status, headers={"Location": location})


def test_open_redirect_confirmed_with_custom_proof(monkeypatch):
    finder = XSSFinder(None, {"proof_url": "https://example.net", "delay": 0})
    monkeypatch.setattr(
        finder, "_get",
        lambda url: _fake_response(302, "https://example.net/next"))
    added = finder.test_open_redirect("https://target.local/page?next=/home")
    assert added == 1
    f = finder.findings[0]
    assert f["vuln_type"] == "Open Redirect"
    assert f["confirmed"] is True
    assert f["payload"] == "https://example.net"
    assert "example.net" in f["poc_url"]


def test_open_redirect_substring_trap_not_confirmed(monkeypatch):
    """Location that merely CONTAINS the proof host must not be confirmed."""
    finder = XSSFinder(None, {"proof_url": "https://www.google.com", "delay": 0})
    monkeypatch.setattr(
        finder, "_get",
        lambda url: _fake_response(302, "https://evil.example.com/?q=google.com"))
    assert finder.test_open_redirect("https://target.local/page?next=/home") == 0
    assert finder.findings == []


def test_xssfinder_builds_payload_with_custom_proof():
    finder = XSSFinder(None, {"proof_url": "https://example.net", "delay": 0})
    assert finder.js_exec == "location='https://example.net'"
    assert finder.proof_host == "example.net"


def test_xssfinder_default_proof_is_google():
    finder = XSSFinder(None, {"delay": 0})
    assert finder.proof_url == GOOGLE_PROOF_URL
    assert finder.js_exec == "location='https://www.google.com'"


def test_xsshunter_invalid_proof_falls_back(tmp_path):
    logs = []
    XSSHunter(
        ["127.0.0.1"], str(tmp_path),
        cfg={"proof_url": "javascript:alert(1)"},
        on_log=lambda m, lvl="info": logs.append((lvl, m)),
    )
    assert any("proof URL" in m for _, m in logs)


def test_report_md_uses_configured_proof_host():
    agg = {
        "started": "s", "finished": "f",
        "targets": ["t"], "proof_url": "https://example.net",
        "results": [{
            "target": "t", "findings": [{
                "severity": "MEDIUM", "title": "t", "url": "u",
                "parameter": "p", "context": "redirect", "confirmed": True,
                "vuln_type": "Open Redirect", "host": "h",
                "payload": "https://example.net", "poc_url": "pu",
                "evidence": "e",
            }],
        }],
    }
    md = generate_md(agg)
    assert "redirect to example.net" in md
    assert "google.com" not in md


def test_open_redirect_skips_non_redirect_param_names(monkeypatch):
    """Non-redirect params containing 'r' or 'u' (query, user, sort, page) must not trigger probes."""
    finder = XSSFinder(None, {"proof_url": "https://example.net", "delay": 0})
    probed_urls = []

    def _fake_get(u):
        probed_urls.append(u)
        return _fake_response(302, "https://example.net/next")

    monkeypatch.setattr(finder, "_get", _fake_get)
    added = finder.test_open_redirect(
        "https://target.local/items?page=1&query=abc&user=bob&sort=asc"
    )
    assert added == 0
    assert probed_urls == []
    assert finder.findings == []

    # Actual redirect parameter names still match cleanly
    added_real = finder.test_open_redirect(
        "https://target.local/go?url=/home&redirect=/x&next=/y"
    )
    assert added_real == 3
    assert len(finder.findings) == 3


def test_xss_lab_loopback_end_to_end(tmp_path, monkeypatch):
    """Spin up tests/xss_lab.py on ephemeral 127.0.0.1 port and run XSSHunter offline."""
    import threading
    from http.server import HTTPServer
    from db import database
    from tests.xss_lab import LabHandler

    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "xss_lab.db"))
    database.init_db()

    server = HTTPServer(("127.0.0.1", 0), LabHandler)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        hunter = XSSHunter(
            [f"http://127.0.0.1:{port}"],
            str(tmp_path),
            cfg={"delay": 0.0, "confirm": False, "max_pages": 20, "max_params": 20},
        )
        agg = hunter.run()
        findings = agg["results"][0]["findings"]
        vuln_params = {(f["vuln_type"], f["parameter"]) for f in findings}
        assert vuln_params == {
            ("Cross-Site Scripting (XSS)", "q"),
            ("Cross-Site Scripting (XSS)", "name"),
            ("Cross-Site Scripting (XSS)", "text"),
            ("Cross-Site Scripting (XSS)", "message"),
            ("Open Redirect", "url"),
        }
        # Control endpoint (/safe?q=...) and unread GET form field 'display' must NOT raise findings
        assert not any("/safe" in (f.get("url") or "") for f in findings)
        assert not any("??" in (f.get("poc_url") or "") for f in findings)
    finally:
        server.shutdown()
        server.server_close()


def test_independent_canary_probe_and_attr_url_and_dom_sinks():
    mk = "bxtest123"
    probe = _build_canary_probe(mk)
    # Simulate server escaping single quotes only while leaving double quotes & '<' raw
    server_out = probe.replace("'", "&#x27;")
    chars = _raw_reflection_check(server_out, mk)
    assert chars["reflected"] is True
    assert chars["raw_sq"] is False
    assert chars["raw_dq"] is True
    assert chars["raw_lt"] is True

    # URL attribute context vs nested path reflection
    ctxs_url = find_contexts(f'<a href="{mk}">go</a>', mk)
    assert ctxs_url[0]["context"] == "attr_url"
    ctxs_nested = find_contexts(f'<a href="/search?q={mk}">go</a>', mk)
    assert ctxs_nested[0]["context"] == "attr_dq"

    # Passive DOM source-to-sink indicator
    sinks = detect_dom_xss_sinks(
        "<script>var q = location.search; document.getElementById('out').innerHTML = q;</script>"
    )
    assert len(sinks) == 1
    assert sinks[0]["source"] == "location.search"
    assert "innerHTML" in sinks[0]["sink"]


def test_multi_param_preservation_and_escaped_first_context_fallback(monkeypatch):
    finder = XSSFinder(None, {"proof_url": "https://example.net", "delay": 0, "confirm": False})
    seen_urls = []

    def _fake_get(url):
        seen_urls.append(url)
        # First reflection in <title> is escaped; second in <body> is unencoded!
        import html
        from urllib.parse import parse_qs, urlparse
        qs = parse_qs(urlparse(url).query)
        q_val = qs.get("q", [""])[0]
        body = f"<title>{html.escape(q_val)}</title><div>{q_val}</div>"
        return SimpleNamespace(status_code=200, text=body, headers={})

    monkeypatch.setattr(finder, "_get", _fake_get)
    added = finder.test_param_url("https://target.local/items?tab=products&q=hello&lang=ar")
    assert added == 1
    # Requests probing parameter 'q' must keep sibling parameters 'tab=products' and 'lang=ar' intact
    q_urls = [u for u in seen_urls if "tab=products" in u and "lang=ar" in u]
    assert len(q_urls) >= 2
    assert "tab=products" in finder.findings[0]["poc_url"]
    assert "lang=ar" in finder.findings[0]["poc_url"]
    assert finder.verify_ssl is True


def test_smart_xss_template_literal_comment_event_attr_and_csp_bypass():
    mk = "bxsmart99"

    # 1. JS template literal context + ${...} payload selection
    tpl_html = f"<script>const greeting = `Hi {mk}!`;</script>"
    tpl_ctxs = find_contexts(tpl_html, mk)
    assert tpl_ctxs[0]["context"] == "js_template"
    tpl_chars = _raw_reflection_check(f"{mk}$", mk)
    tpl_payloads = _pick_payloads("js_template", tpl_chars, mk, "location='https://example.net'")
    assert tpl_payloads[0][0] == "${location='https://example.net'}"

    # 2. HTML comment breakout & inline event handler attr contexts
    cmt_ctxs = find_contexts(f"<!-- debug: {mk} -->", mk)
    assert cmt_ctxs[0]["context"] == "html_comment"
    assert _pick_payloads("html_comment", {}, mk, "location='https://example.net'")[0][0].startswith("-->")

    evt_ctxs = find_contexts(f'<button onclick="track(\'{mk}\')">Go</button>', mk)
    assert evt_ctxs[0]["context"] == "attr_event"
    closed_evt_ctxs = find_contexts(f'<button onclick="track(1)" title="{mk}">Go</button>', mk)
    assert closed_evt_ctxs[0]["context"] == "attr_dq"

    # 3. Expanded modern DOM sinks & sources
    dom_hits = detect_dom_xss_sinks(
        "<script>const p = new URLSearchParams(location.search); setTimeout(p.get('cb'));</script>"
    )
    assert len(dom_hits) == 1
    assert dom_hits[0]["source"] == "URLSearchParams"

    # 4. CSP protection evaluation
    weak_csp = evaluate_csp_xss_protection({"Content-Security-Policy": "script-src 'self' 'unsafe-inline' cdnjs.cloudflare.com"})
    assert weak_csp["bypassable"] is True
    assert "unsafe-inline" in weak_csp["reasons"]
    assert "cdn-gadget:cdnjs.cloudflare.com" in weak_csp["reasons"]

    strict_csp = evaluate_csp_xss_protection({"Content-Security-Policy": "script-src 'nonce-abc123' 'strict-dynamic'"})
    assert strict_csp["bypassable"] is False
