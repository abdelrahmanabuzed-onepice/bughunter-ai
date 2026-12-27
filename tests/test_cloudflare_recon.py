"""Zero-network tests for Cloudflare CDN detection and passive origin-exposure recon."""

from __future__ import annotations

import json
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from db import database
from modules import defensive_rules
from modules.ai_engine import engine as ai_engine
from modules.intel import github_search, nvd_cve
from modules.pipeline import HuntPipeline
from modules.recon import posture_audit, recon
from modules.scanner import scanner


class _DnsAnswer:
    def __init__(self, text: str):
        self._text = text

    def __str__(self) -> str:
        return self._text


def _mock_dns_resolver(monkeypatch, table: dict[tuple[str, str], list[str]]):
    def fake_resolve(qname: str, rtype: str):
        key = (str(qname).strip().rstrip(".").lower(), str(rtype).upper())
        if key in table:
            return [_DnsAnswer(v) for v in table[key]]
        raise ValueError(f"NXDOMAIN {key}")

    fake_dns = SimpleNamespace(resolver=SimpleNamespace(resolve=fake_resolve))
    monkeypatch.setattr(recon, "dns", fake_dns)


def test_is_cloudflare_ip_v4_v6_and_mapped():
    for cf_ip in (
        "104.21.10.5",
        "172.67.150.20",
        "173.245.48.10",
        "162.158.10.1",
        "2606:4700:3030::6815:a05",
        "[2400:cb00:2048:1::c629:d7a2]",
        "::ffff:104.21.10.5",
    ):
        assert recon.is_cloudflare_ip(cf_ip) is True

    for non_cf in (
        "93.184.216.34",
        "8.8.8.8",
        "151.101.1.69",
        "2001:4860:4860::8888",
        "127.0.0.1",
        "not-an-ip",
        "",
    ):
        assert recon.is_cloudflare_ip(non_cf) is False


def test_enumerate_subdomains_dns_tags_cf_vs_direct(monkeypatch):
    _mock_dns_resolver(
        monkeypatch,
        {
            ("www.example.com", "A"): ["104.21.10.5", "172.67.150.20"],
            ("direct.example.com", "A"): ["93.184.216.34"],
            ("mail.example.com", "A"): ["93.184.216.35"],
        },
    )

    hits = recon.enumerate_subdomains_dns("Example.COM")
    by_host = {h["subdomain"]: h for h in hits}

    assert set(by_host.keys()) == {"www.example.com", "direct.example.com", "mail.example.com"}
    assert by_host["www.example.com"]["cloudflare_proxied"] is True
    assert by_host["www.example.com"]["direct_ips"] == []
    assert by_host["direct.example.com"]["cloudflare_proxied"] is False
    assert by_host["direct.example.com"]["direct_ips"] == ["93.184.216.34"]
    assert by_host["mail.example.com"]["direct_ips"] == ["93.184.216.35"]


def test_analyze_dns_records_cloudflare_mx_spf_and_third_party_filtering(monkeypatch):
    monkeypatch.setattr(recon.socket, "getaddrinfo", lambda *a, **kw: [])
    _mock_dns_resolver(
        monkeypatch,
        {
            ("example.com", "A"): ["104.21.10.5"],
            ("example.com", "NS"): ["ada.ns.cloudflare.com.", "bob.ns.cloudflare.com."],
            ("example.com", "MX"): ["10 mail.example.com.", "20 aspmx.l.google.com."],
            ("example.com", "TXT"): [
                '"v=spf1 ip4:93.184.216.34 ip4:104.21.10.0/24 ip4:10.0.0.5 include:_spf.google.com ~all"'
            ],
            ("mail.example.com", "A"): ["93.184.216.34"],
        },
    )

    records = recon.get_dns_records("example.com")
    audit = recon.analyze_dns_records_cloudflare("example.com", records=records, resolve_hosts=True)

    assert audit["cloudflare_detected"] is True
    assert audit["apex_cloudflare_ips"] == ["104.21.10.5"]
    assert audit["apex_direct_ips"] == []
    assert "ada.ns.cloudflare.com" in audit["nameservers"]

    mx_by_host = {m["host"]: m for m in audit["mx_records"]}
    assert mx_by_host["aspmx.l.google.com"]["third_party_mail"] is True
    assert mx_by_host["aspmx.l.google.com"]["ips"] == []
    assert mx_by_host["mail.example.com"]["third_party_mail"] is False
    assert mx_by_host["mail.example.com"]["ips"] == ["93.184.216.34"]

    sources = {item["source"] for item in audit["exposed_records"]}
    assert sources == {"mx_record", "spf_ip"}
    exposed_ips = {ip for item in audit["exposed_records"] for ip in item["ips"]}
    assert exposed_ips == {"93.184.216.34"}


def test_audit_cloudflare_origin_exposure_correlates_sources_and_skips_wildcards(monkeypatch):
    monkeypatch.setattr(recon.socket, "getaddrinfo", lambda *a, **kw: [])

    def fake_resolve(qname: str, rtype: str):
        host = str(qname).strip().rstrip(".").lower()
        rt = str(rtype).upper()
        table = {
            ("example.com", "A"): ["104.21.10.5"],
            ("example.com", "NS"): ["ada.ns.cloudflare.com."],
            ("example.com", "MX"): ["10 mail.example.com."],
            ("example.com", "TXT"): ['"v=spf1 ip4:93.184.216.34 -all"'],
            ("www.example.com", "A"): ["104.21.10.5"],
            ("direct.example.com", "A"): ["93.184.216.34"],
            ("mail.example.com", "A"): ["93.184.216.34"],
            ("origin-node.example.com", "A"): ["93.184.216.34"],
            ("wild1.example.com", "A"): ["93.184.216.99"],
        }
        if host.startswith("_cf-wc-") and rt == "A":
            return [_DnsAnswer("93.184.216.99")]
        if (host, rt) in table:
            return [_DnsAnswer(v) for v in table[(host, rt)]]
        raise ValueError("NXDOMAIN")

    monkeypatch.setattr(recon, "dns", SimpleNamespace(resolver=SimpleNamespace(resolve=fake_resolve)))

    fake_crt_resp = MagicMock()
    fake_crt_resp.status_code = 200
    fake_crt_resp.json.return_value = [
        {"name_value": "origin-node.example.com\nwild1.example.com", "issuer_name": "LE", "entry_timestamp": "2026-12-01"}
    ]
    fake_hdr_resp = MagicMock()
    fake_hdr_resp.status_code = 200
    fake_hdr_resp.url = "https://example.com/"
    fake_hdr_resp.headers = {"Server": "cloudflare", "CF-RAY": "12345-CAI"}
    fake_hdr_resp.text = "<html></html>"
    fake_hdr_resp.cookies = []

    def fake_get(url, **kw):
        if "crt.sh" in url:
            return fake_crt_resp
        return fake_hdr_resp

    monkeypatch.setattr(recon.requests, "get", fake_get)

    res = recon.audit_cloudflare_origin_exposure("example.com")
    assert res["cloudflare_detected"] is True
    assert res["status"] == "ORIGIN_EXPOSED"
    assert len(res["origin_candidates"]) == 1
    top = res["origin_candidates"][0]
    assert top["ip"] == "93.184.216.34"
    assert top["confidence"] == "HIGH"
    assert {"mx_record", "spf_ip", "subdomain_dns", "crtsh_dns"}.issubset(set(top["sources"]))
    assert "origin-node.example.com" in top["hostnames"]
    assert "93.184.216.99" not in {c["ip"] for c in res["origin_candidates"]}
    assert len(res["remediation"]) >= 3


def test_audit_cloudflare_protected_not_cf_and_private_targets(monkeypatch):
    monkeypatch.setattr(recon.socket, "getaddrinfo", lambda *a, **kw: [])
    _mock_dns_resolver(
        monkeypatch,
        {
            ("protected.example.com", "A"): ["104.21.10.5"],
            ("protected.example.com", "NS"): ["ns1.cloudflare.com."],
            ("protected.example.com", "MX"): ["10 aspmx.l.google.com."],
            ("www.protected.example.com", "A"): ["104.21.10.5"],
            ("plain.example.com", "A"): ["93.184.216.34"],
        },
    )

    prot = recon.audit_cloudflare_origin_exposure(
        "protected.example.com", include_crtsh=False, include_headers=False
    )
    assert prot["cloudflare_detected"] is True
    assert prot["status"] == "CLOUDFLARE_PROTECTED"
    assert prot["origin_candidates"] == []
    assert prot["remediation"] == []

    plain = recon.audit_cloudflare_origin_exposure(
        "plain.example.com", include_crtsh=False, include_headers=False
    )
    assert plain["cloudflare_detected"] is False
    assert plain["status"] == "NOT_CLOUDFLARE"

    priv = recon.audit_cloudflare_origin_exposure("http://127.0.0.1:8080")
    assert priv["skipped_private"] is True
    assert priv["status"] == "SKIPPED_PRIVATE"


def test_pipeline_emits_cloudflare_origin_exposure_and_scrubs_exports(tmp_path, monkeypatch):
    db_file = tmp_path / "cf_pipe.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()
    monkeypatch.setattr(recon.socket, "getaddrinfo", lambda *a, **kw: [])

    _mock_dns_resolver(
        monkeypatch,
        {
            ("mail.example.com", "A"): ["93.184.216.34"],
        },
    )
    monkeypatch.setattr(recon, "enumerate_subdomains_crtsh", lambda d: [])
    monkeypatch.setattr(
        recon,
        "enumerate_subdomains_dns",
        lambda d, callback=None: [
            {
                "subdomain": f"direct.{d}",
                "ips": ["93.184.216.34"],
                "source": "dns_brute",
                "cloudflare_proxied": False,
                "cloudflare_ips": [],
                "direct_ips": ["93.184.216.34"],
            }
        ],
    )
    monkeypatch.setattr(
        recon,
        "fingerprint_headers",
        lambda u: {
            "status_code": 200,
            "final_url": u,
            "headers": {"Server": "cloudflare", "CF-RAY": "999-CAI"},
            "tech_stack": ["Cloudflare"],
            "security_headers": recon.grade_security_headers({}),
            "cors": recon.analyze_cors_headers({}),
            "server": "cloudflare",
            "cookies": [],
        },
    )
    monkeypatch.setattr(
        recon,
        "get_dns_records",
        lambda d: {
            "A": ["104.21.10.5"],
            "AAAA": [],
            "MX": [f"10 mail.{d}."],
            "NS": ["ada.ns.cloudflare.com."],
            "TXT": ['"v=spf1 ip4:93.184.216.34 -all"'],
            "CNAME": [],
            "SOA": [],
        },
    )
    monkeypatch.setattr(recon, "wayback_interesting_urls", lambda d: {"params": [], "php_asp": []})
    monkeypatch.setattr(recon, "whois_lookup", lambda d: {"registrar": "Example"})
    monkeypatch.setattr(recon, "get_robots_txt", lambda u: {"disallowed": []})
    monkeypatch.setattr(
        posture_audit,
        "run_posture_audit",
        lambda u: {"tls": {}, "http_posture": {}, "email_posture": {}, "well_known": {}, "scorecard": {"score": 90, "grade": "A"}, "findings": []},
    )
    monkeypatch.setattr(nvd_cve, "get_kev_catalog", lambda force_refresh=False: {})
    monkeypatch.setattr(nvd_cve, "search_cves", lambda *a, **kw: [])
    monkeypatch.setattr(github_search, "search_secrets_patterns", lambda d: [])
    monkeypatch.setattr(recon, "check_subdomain_takeover", lambda subs, **kw: [])
    monkeypatch.setattr(scanner, "audit_exposed_paths", lambda u, callback=None, extra_paths=None: [])
    monkeypatch.setattr(scanner, "audit_http_methods", lambda u, callback=None: [])
    monkeypatch.setattr(scanner, "audit_reverse_proxy_headers", lambda u, callback=None: [])
    monkeypatch.setattr(scanner, "audit_security_rules", lambda u, headers, body="", callback=None: [])
    monkeypatch.setattr(scanner, "audit_error_disclosure", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_input_reflection", lambda *a, **kw: [])
    monkeypatch.setattr(scanner, "audit_redirect_validation", lambda *a, **kw: [])
    monkeypatch.setattr(ai_engine, "check_ollama_status", lambda: {"running": False, "models": []})

    done = []
    pipe = HuntPipeline(
        target="https://example.com",
        output_dir=str(tmp_path / "reports"),
        skip_ai=True,
        on_done=done.append,
    )
    pipe.start()

    assert len(done) == 1
    cf_findings = [f for f in pipe.findings if f["vuln_type"] == "Cloudflare Origin IP Exposure"]
    assert len(cf_findings) == 1
    assert cf_findings[0]["severity"] == "HIGH"

    report_txt = Path(done[0]["json"]).read_text(encoding="utf-8")
    recon_txt = (Path(done[0]["dir"]) / "recon.json").read_text(encoding="utf-8")
    assert "93.184.216.34" not in report_txt
    assert "93.184.216.34" not in recon_txt
    assert "Cloudflare Origin IP Exposure" in report_txt

    acc_ids = {r["id"] for r in defensive_rules.get_rules_for_category("access_control")}
    assert "ACC-04" in acc_ids


def test_main_workbench_flag_and_gui_recon_tab_cloudflare(tmp_path, monkeypatch):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0
    assert "--workbench" in proc.stdout

    pytest.importorskip("customtkinter")
    import gui.app as full_gui

    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "app_recon.db"))
    database.init_db()
    monkeypatch.setattr(full_gui, "check_ollama_status", lambda: {"running": False, "models": []})
    monkeypatch.setattr(full_gui, "is_private_or_internal_target", lambda d: False)
    monkeypatch.setattr(
        full_gui,
        "enumerate_subdomains_dns",
        lambda d, callback=None: [
            item
            for item in (
                {
                    "subdomain": f"www.{d}",
                    "ips": ["104.21.10.5"],
                    "source": "dns_brute",
                    "cloudflare_proxied": True,
                    "cloudflare_ips": ["104.21.10.5"],
                    "direct_ips": [],
                },
                {
                    "subdomain": f"direct.{d}",
                    "ips": ["93.184.216.34"],
                    "source": "dns_brute",
                    "cloudflare_proxied": False,
                    "cloudflare_ips": [],
                    "direct_ips": ["93.184.216.34"],
                },
            )
            if (callback(item) or True)
        ],
    )
    monkeypatch.setattr(
        full_gui,
        "get_dns_records",
        lambda d: {
            "A": ["104.21.10.5"],
            "AAAA": [],
            "MX": [f"10 mail.{d}."],
            "NS": ["ada.ns.cloudflare.com."],
            "TXT": ['"v=spf1 ip4:93.184.216.34 -all"'],
            "CNAME": [],
            "SOA": [],
        },
    )
    monkeypatch.setattr(
        full_gui,
        "analyze_dns_records_cloudflare",
        lambda d, records=None, resolve_hosts=True: {
            "domain": d,
            "cloudflare_detected": True,
            "signals": ["Authoritative NS uses Cloudflare: ada.ns.cloudflare.com"],
            "mx_records": [
                {
                    "priority": "10",
                    "host": f"mail.{d}",
                    "ips": ["93.184.216.34"],
                    "cloudflare_proxied": False,
                    "third_party_mail": False,
                }
            ],
            "exposed_records": [
                {
                    "source": "spf_ip",
                    "record": "TXT (SPF)",
                    "host": d,
                    "ips": ["93.184.216.34"],
                    "note": "SPF leaks direct origin IP",
                }
            ],
        },
    )
    monkeypatch.setattr(
        full_gui,
        "audit_cloudflare_origin_exposure",
        lambda d, **kw: {
            "domain": d,
            "skipped_private": False,
            "cloudflare_detected": True,
            "status": "ORIGIN_EXPOSED",
            "signals": ["Apex A/AAAA resolves to Cloudflare edge IP(s): 104.21.10.5"],
            "apex_cloudflare_ips": ["104.21.10.5"],
            "apex_direct_ips": [],
            "unproxied_subdomains": [
                {"subdomain": f"direct.{d}", "source": "dns_brute", "direct_ips": ["93.184.216.34"]}
            ],
            "origin_candidates": [
                {
                    "ip": "93.184.216.34",
                    "confidence": "HIGH",
                    "sources": ["subdomain_dns", "spf_ip"],
                    "hostnames": [f"direct.{d}"],
                    "reasons": [f"Unproxied subdomain `direct.{d}` resolves directly."],
                }
            ],
            "remediation": ["Restrict origin firewall ingress to Cloudflare IP ranges."],
        },
    )

    try:
        app = full_gui.BugHunterApp()
        app.withdraw()
    except tk.TclError as exc:
        pytest.skip(f"Headless environment without Tk display: {exc}")

    try:
        # Execute scheduled UI callbacks inline during test verification
        app._safe_after = lambda _delay, fn: fn()

        app._do_recon("dns", "example.com", "https://example.com")
        dns_text = app.recon_output.get("1.0", "end")
        assert "[CF Proxied]" in dns_text
        assert "[DIRECT / Unproxied]" in dns_text
        assert "ORIGIN_EXPOSED" in dns_text

        app._do_recon("dns_records", "example.com", "https://example.com")
        rec_text = app.recon_output.get("1.0", "end")
        assert "104.21.10.5 [CF]" in rec_text
        assert "[Cloudflare Record Audit] Fronting: YES" in rec_text
        assert "[DIRECT NON-CF]" in rec_text

        app._do_recon("cloudflare", "example.com", "https://example.com")
        cf_text = app.recon_output.get("1.0", "end")
        assert "[Potential Origin IP Candidates (1)]" in cf_text
        assert "[HIGH] 93.184.216.34" in cf_text
    finally:
        app.destroy()


def test_analyze_dns_records_cloudflare_bare_mx_and_cidr_spf_mechanisms(monkeypatch):
    monkeypatch.setattr(recon.socket, "getaddrinfo", lambda *a, **kw: [])
    _mock_dns_resolver(
        monkeypatch,
        {
            ("example.com", "A"): ["93.184.216.34"],
            ("origin-mx.example.com", "A"): ["93.184.216.35"],
            ("mail-domain.example.net", "MX"): ["10 smtp.mail-domain.example.net."],
            ("smtp.mail-domain.example.net", "A"): ["93.184.216.36"],
        },
    )

    # Override resolver map cleanly so apex keeps Cloudflare edge IP while SPF `a/24` tests explicit non-CF apex fallback
    records = {
        "A": ["104.21.10.5"],
        "AAAA": [],
        "NS": ["ada.ns.cloudflare.com."],
        "MX": ["10 origin-mx.example.com."],
        "TXT": ['"v=spf1 mx/24 mx:mail-domain.example.net -all"'],
        "CNAME": [],
        "SOA": [],
    }
    audit = recon.analyze_dns_records_cloudflare("example.com", records=records, resolve_hosts=True)
    spf_hosts = {item["host"]: item["ips"] for item in audit["exposed_records"] if item["source"] == "spf_host"}
    assert spf_hosts["origin-mx.example.com"] == ["93.184.216.35"]
    assert spf_hosts["smtp.mail-domain.example.net"] == ["93.184.216.36"]

    records_a_cidr = {
        "A": ["104.21.10.5"],
        "AAAA": [],
        "NS": ["ada.ns.cloudflare.com."],
        "MX": [],
        "TXT": ['"v=spf1 a/24 -all"'],
        "CNAME": [],
        "SOA": [],
    }
    audit_a = recon.analyze_dns_records_cloudflare("example.com", records=records_a_cidr, resolve_hosts=True)
    spf_a_hosts = {item["host"]: item["ips"] for item in audit_a["exposed_records"] if item["source"] == "spf_host"}
    assert spf_a_hosts["example.com"] == ["93.184.216.34"]


def test_reporter_maps_cloudflare_origin_exposure_specifically():
    from modules import reporter

    vtype = "Cloudflare Origin IP Exposure"
    title = "Cloudflare Origin Exposure (2 unproxied DNS/subdomain candidate(s))"
    assert reporter._get_owasp_cwe(vtype, title) == "A05:2021 Security Misconfiguration | CWE-200"
    assert "Cloudflare" in reporter._get_impact(vtype, title)
    assert "Authenticated Origin Pulls" in reporter._get_remediation(vtype, title)

    plan = reporter.build_remediation_plan([
        {"vuln_type": vtype, "severity": "HIGH", "title": title, "url": "https://example.com"}
    ])
    assert len(plan) == 1
    assert plan[0]["owasp_cwe"] == "A05:2021 Security Misconfiguration | CWE-200"
    assert "Cloudflare IP ranges" in plan[0]["action"]
