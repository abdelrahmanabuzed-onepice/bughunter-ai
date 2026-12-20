"""Regression tests for P0/P1/P2 remediation fixes in BugHunter AI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from db import database  # noqa: E402
from modules import reporter  # noqa: E402
from modules.ai_engine import engine as ai_engine  # noqa: E402
from modules.pipeline import HuntPipeline  # noqa: E402
from modules.recon import posture_audit, recon  # noqa: E402
from modules.scanner import xss_hunter, xss_report  # noqa: E402


def test_p0_unreachable_target_fails_closed_score_reports_and_cli(tmp_path):
    # 1. compute_security_score must fail closed when HTTP errors and TLS is unreachable
    sc = posture_audit.compute_security_score(
        {"reachable": False, "error": "Connection refused", "issues": []},
        {"error": "Connection refused", "headers_present": {}, "headers_missing": [], "issues": []},
        {"issues": [("LOW", "Missing SPF Record", "missing", 3.5)]},
    )
    assert sc["grade"] == "UNREACHABLE"
    assert sc["score"] == 0
    assert sc["unreachable"] is True

    # 2. Reporter must preserve UNREACHABLE across grade, HTML, JSON, and SARIF
    posture = {"scorecard": sc, "tls": {}, "http_posture": {}, "email_posture": {}, "well_known": {}}
    dg = reporter.resolve_defensive_grade([], posture_report=posture)
    assert dg["grade"] == "UNREACHABLE"
    assert dg["score"] == 0
    assert dg["unreachable"] is True

    html_out = reporter.generate_html([], "https://127.0.0.1:1", posture_report=posture)
    assert "UNREACHABLE" in html_out
    assert "Strong Security Posture" not in html_out

    sarif = reporter.generate_sarif_report([], "https://127.0.0.1:1", defensive_grade=dg)
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False
    assert sarif["runs"][0]["tool"]["driver"]["informationUri"] == (
        "https://github.com/abdelrahmanabuzed-onepice/bughunter-ai"
    )

    # 3. Real CLI against closed port 127.0.0.1:1 exits non-zero and writes bughunter.db into --out
    out_dir = tmp_path / "dead_audit"
    repo_db = ROOT / "bughunter.db"
    existed_before = repo_db.exists()
    env = os.environ.copy()
    env.pop("BUGHUNTER_DB_PATH", None)
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "main.py"),
            "--target",
            "https://127.0.0.1:1",
            "--posture-only",
            "--no-ai",
            "--out",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
    )
    assert proc.returncode == 2
    assert "UNREACHABLE" in proc.stdout
    assert (out_dir / "bughunter.db").is_file()
    if not existed_before:
        assert not repo_db.exists()


def test_p0_xss_get_form_merges_existing_query_without_double_question_mark(monkeypatch):
    finder = xss_hunter.XSSFinder(None, {"delay": 0, "confirm": False})
    finder.scope = xss_hunter._Scope("127.0.0.1")
    requested_urls: list[str] = []

    def _fake_get(url: str):
        requested_urls.append(url)
        from urllib.parse import parse_qs, urlsplit
        qs = parse_qs(urlsplit(url).query)
        name_val = qs.get("name", [""])[0]
        return SimpleNamespace(status_code=200, text=f"<input value=\"{name_val}\">", headers={})

    monkeypatch.setattr(finder, "_get", _fake_get)
    added = finder.test_form({
        "page": "http://127.0.0.1:18901/profile?name=guest",
        "action": "http://127.0.0.1:18901/profile?name=guest",
        "method": "get",
        "inputs": [{"name": "display", "type": "text"}],
    })
    assert added == 0
    assert requested_urls
    assert all(u.count("?") == 1 for u in requested_urls)
    assert all("name=guest" in u and "display=" in u for u in requested_urls)


def test_p1_recon_allows_explicit_internal_non_imds_targets_while_blocking_imds(monkeypatch):
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def do_GET(self):
            if self.path == "/robots.txt":
                body = b"User-agent: *\nDisallow: /internal-admin\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"<html><body>internal-ok</body></html>"
            self.send_response(200)
            self.send_header("Server", "nginx/1.24.0")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        # Default allow_private=False stays SSRF-safe
        assert "error" in recon.fingerprint_headers(base)
        assert "error" in recon.get_robots_txt(base)

        # Explicit allow_private=True succeeds on non-IMDS authorized internal target
        fp = recon.fingerprint_headers(base, allow_private=True)
        assert "error" not in fp
        assert "Nginx" in fp["tech_stack"]
        assert fp["security_headers"]["score"] >= 0

        rb = recon.get_robots_txt(base, allow_private=True)
        assert rb["disallowed"] == ["/internal-admin"]

        # Cloud IMDS remains unconditionally blocked even with allow_private=True
        assert "error" in recon.fingerprint_headers("http://169.254.169.254/latest/meta-data/", allow_private=True)
        assert "error" in recon.fingerprint_headers("https://metadata.google.internal/", allow_private=True)
    finally:
        srv.shutdown()
        srv.server_close()


def test_p2_email_audit_skips_ip_and_handles_dns_timeouts_without_false_penalties(monkeypatch):
    # IP literals and localhost must not lose SPF/DMARC score
    for local_target in ("127.0.0.1", "localhost", "[::1]:8443"):
        em = posture_audit.audit_email_security(local_target)
        assert em["issues"] == []
        assert recon.enumerate_subdomains_dns(local_target) == []

    # DNS Timeout must NOT fabricate Missing SPF / Missing DMARC
    import dns.exception
    monkeypatch.setattr(posture_audit, "_HAS_DNS", True)

    class _TimeoutResolver:
        lifetime = 5.0

        def resolve(self, _domain: str, _rtype: str):
            raise dns.exception.Timeout("resolver timed out")

    monkeypatch.setattr(posture_audit.dns.resolver, "Resolver", _TimeoutResolver)
    timed_out = posture_audit.audit_email_security("example.org")
    titles = {t for _, t, *_ in timed_out["issues"]}
    assert "Missing SPF Record" not in titles
    assert "Missing DMARC Record" not in titles
    assert timed_out.get("dns_errors")


def test_p2_pipeline_ai_errors_not_promoted_and_reports_scrubbed(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "ai_err.db"))
    database.init_db()

    monkeypatch.setattr(ai_engine, "check_ollama_status", lambda: {"running": True, "models": ["qwen2.5:7b"]})
    monkeypatch.setattr(ai_engine, "chat", lambda *a, **kw: "❌ Ollama error: model not found")

    pipe = HuntPipeline(target="https://127.0.0.1:1", output_dir=str(tmp_path), skip_ai=False, ai_provider="ollama")
    pipe._phase_setup()
    pipe._phase_ai()
    assert not (Path(pipe.out_dir) / "ai_analysis.txt").exists()
    assert not any(f.get("vuln_type") == "AI Analysis" for f in pipe.findings)

    # Bugcrowd, Intigriti, and XSS report templates scrub IPs, secrets & user paths
    finding = {
        "vuln_type": "XSS",
        "severity": "HIGH",
        "title": "XSS at 203.0.113.44",
        "url": r"https://203.0.113.44/search?token=sk-live-Secret1234567890",
        "parameter": "q|bad",
        "payload": "<svg>",
        "evidence": r"Path C:\Users\alice\secret.txt on 203.0.113.44",
        "host": "203.0.113.44",
        "context": "body",
        "confirmed": False,
        "poc_url": "https://203.0.113.44/?q=1",
    }
    bc = reporter.generate_bugcrowd(finding, "https://203.0.113.44")
    ig = reporter.generate_intigriti(finding, "https://203.0.113.44")
    for text in (bc, ig):
        assert "203.0.113.44" not in text
        assert "alice" not in text
        assert "sk-live-Secret1234567890" not in text
        assert "[REDACTED-IP]" in text

    agg = {"started": "s", "finished": "f", "targets": ["203.0.113.44"], "results": [{"target": "203.0.113.44", "findings": [finding]}]}
    x_html = xss_report.generate_html(agg)
    x_md = xss_report.generate_md(agg)
    for text in (x_html, x_md):
        assert "203.0.113.44" not in text
        assert "alice" not in text
        assert "sk-live-Secret1234567890" not in text
    assert "q\\|bad" in x_md


def test_p1_workbench_ai_history_no_duplicate_and_browser_verify_ssl(monkeypatch):
    # 1. BugHunterApp._do_ai_chat passes prior history without duplicating user prompt
    gui_app = pytest.importorskip("gui.app")
    seen_histories: list[list[dict]] = []
    monkeypatch.setattr(gui_app, "chat", lambda msg, hist, stream_callback=None: seen_histories.append(list(hist)) or "ok")

    dummy = SimpleNamespace(
        ai_history=[{"role": "user", "content": "hi"}],
        _safe_after=lambda _delay, fn: None,
        _ai_chat_append=lambda _txt: None,
    )
    gui_app.BugHunterApp._do_ai_chat(dummy, "hi", [])
    assert seen_histories == [[]]

    # 2. browser_confirm_redirect honors verify_ssl when Playwright context opens
    seen_ctx_kwargs: list[dict] = []

    class _FakePage:
        url = "https://www.google.com/"
        def goto(self, *_a, **_kw): pass
        def wait_for_timeout(self, *_a): pass

    class _FakeBrowser:
        def new_context(self, **kw):
            seen_ctx_kwargs.append(kw)
            return SimpleNamespace(new_page=lambda: _FakePage())
        def close(self): pass

    class _FakeSyncPlaywright:
        def __enter__(self):
            return SimpleNamespace(chromium=SimpleNamespace(launch=lambda **_kw: _FakeBrowser()))
        def __exit__(self, *_a): pass

    import types
    fake_pw = types.ModuleType("playwright")
    fake_sync = types.ModuleType("playwright.sync_api")
    fake_sync.sync_playwright = lambda: _FakeSyncPlaywright()
    monkeypatch.setitem(sys.modules, "playwright", fake_pw)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync)

    res = xss_hunter.browser_confirm_redirect("https://target.local/?q=1", verify_ssl=True)
    assert res["confirmed"] is True
    assert seen_ctx_kwargs == [{"ignore_https_errors": False}]
