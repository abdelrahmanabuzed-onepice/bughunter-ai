"""Zero-network tests for Bug Bounty ROE pacing, rare scenario catalog, and new defensive checks."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config as app_config
import main as cli_main
from modules import defensive_rules, reporter, scenario_catalog
from modules.recon import recon
from modules.scanner import scanner


def test_scenario_catalog_coverage_search_and_stack_suggestions():
    stats = defensive_rules.get_scenario_stats()
    assert stats["total"] >= 120
    assert stats["by_rarity"]["common"] >= 10
    assert stats["by_rarity"]["uncommon"] >= 20
    assert stats["by_rarity"]["rare"] >= 10
    assert stats["by_rarity"]["edge"] >= 15

    # Ensure no offensive test-string regressions in scenario_catalog.py either
    src = (ROOT / "modules" / "scenario_catalog.py").read_text(encoding="utf-8")
    for forbidden in ("xp_cmdshell", "DROP TABLE", "os.popen", "169.254.169.254"):
        assert forbidden not in src

    kong_hits = scenario_catalog.search_scenarios(tech="kong")
    assert any(s["id"] == "API-06" for s in kong_hits)

    edge_hits = scenario_catalog.search_scenarios(rarity="edge")
    assert len(edge_hits) >= 15

    suggested = scenario_catalog.suggest_scenarios_for_target(
        tech_stack=["Kong", "WordPress", "Cloudflare"],
        findings=[{"vuln_type": "Cloudflare Origin IP Exposure", "title": "SPF leak"}],
        limit=10,
    )
    assert len(suggested) == 10
    ids = {s["id"] for s in suggested}
    assert any(sid.startswith(("API-", "WP-", "CLOUD-")) for sid in ids)


def test_config_max_rps_and_cli_roe_headers_and_scenarios_flag(monkeypatch):
    norm_zero = app_config._normalize_config({"max_rps": 0})
    assert norm_zero["max_rps"] == 0.0

    norm_fast = app_config._normalize_config({"max_rps": 3.5})
    assert norm_fast["max_rps"] == 3.5

    norm_bad = app_config._normalize_config({"max_rps": True})
    assert norm_bad["max_rps"] == 0.0

    monkeypatch.setitem(app_config.config, "custom_headers", {})
    monkeypatch.setitem(app_config.config, "max_rps", 0.0)
    args = SimpleNamespace(header=["X-Bug-Bounty: h1-madxmax", "X-Scope: auth"], max_rps=2.5)
    cli_main._apply_cli_roe_overrides(args)
    assert app_config.config["custom_headers"]["X-Bug-Bounty"] == "h1-madxmax"
    assert app_config.config["custom_headers"]["X-Scope"] == "auth"
    assert app_config.config["max_rps"] == 2.5

    bad_args = SimpleNamespace(header=["X-Evil: foo\r\nInjected: bar"], max_rps=None)
    with pytest.raises(SystemExit):
        cli_main._apply_cli_roe_overrides(bad_args)

    proc = subprocess.run(
        [sys.executable, "main.py", "--scenarios", "kong"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[Scenario Catalog]" in proc.stdout
    assert "API-06" in proc.stdout


def test_roe_throttle_enforces_spacing(monkeypatch):
    monkeypatch.setattr(scanner, "_LAST_ROE_REQUEST_TS", 0.0)
    monkeypatch.setitem(app_config.config, "max_rps", 20.0)  # 0.05s min interval
    t0 = time.monotonic()
    scanner.apply_roe_throttle()
    scanner.apply_roe_throttle()
    elapsed = time.monotonic() - t0
    assert elapsed >= 0.04


def test_audit_exposed_paths_extended_and_reverse_proxy_reflection(monkeypatch):
    responses = {
        ".well-known/openid-configuration": (
            200,
            '{"issuer":"https://example.com","authorization_endpoint":"https://example.com/auth","registration_endpoint":"https://example.com/reg"}',
        ),
        "graphql": (200, '{"errors":[{"message":"Must provide query string."}]}'),
        "wp-json/wp/v2/users": (200, '[{"id":1,"slug":"admin","name":"Admin"}]'),
        "xmlrpc.php": (200, "XML-RPC server accepts POST requests only."),
        ".DS_Store": (200, "\x00\x00\x00\x01Bud1\x00\x00"),
    }

    def fake_get(url, headers=None, timeout=None, verify=None, allow_redirects=None):
        if headers and headers.get("X-Forwarded-Host") == "example.invalid":
            return MagicMock(status_code=302, headers={"Location": "https://example.invalid/login"}, text="")
        for path, (code, body) in responses.items():
            if url.endswith("/" + path):
                return MagicMock(status_code=code, headers={}, text=body)
        return MagicMock(status_code=404, headers={}, text="not found")

    monkeypatch.setattr(scanner.requests, "get", fake_get)
    monkeypatch.setattr(
        scanner,
        "COMMON_AUDIT_PATHS",
        list(responses.keys()) + ["v3/api-docs"],
    )

    exposed = scanner.audit_exposed_paths("https://example.com")
    types = {f["type"] for f in exposed}
    assert "OIDC / JWKS Metadata Exposed" in types
    assert "GraphQL Endpoint Exposed" in types
    assert "WordPress User Enumeration" in types
    assert "WordPress XML-RPC Enabled" in types
    assert "Sensitive File Exposure" in types

    proxy_hits = scanner.audit_reverse_proxy_headers("https://example.com")
    assert len(proxy_hits) == 1
    assert proxy_hits[0]["type"] == "Host Header / Cache Poisoning Reflection"
    assert proxy_hits[0]["parameter"] == "X-Forwarded-Host"


def test_audit_security_rules_sourcemap_secrets_and_postmessage():
    html_body = """
    <html>
      <script>
        window.addEventListener("message", function(evt) {
          document.body.innerHTML = evt.data;
        });
        const stripe = "sk_live_TESTONLY999999999999";
        //# sourceMappingURL=/static/app.js.map
      </script>
    </html>
    """
    findings = scanner.audit_security_rules("https://example.com/app", {}, html_body)
    by_type = {f["type"]: f for f in findings}
    assert "Exposed Source Map Reference" in by_type
    assert "Client-Side Secret Exposure" in by_type
    assert "Insecure postMessage Pattern" in by_type
    # Ensure secret token was redacted inside snippet
    assert "sk_live_TESTONLY999999999999" not in by_type["Client-Side Secret Exposure"]["evidence_snippet"]
    assert "[REDACTED]" in by_type["Client-Side Secret Exposure"]["evidence_snippet"]

    pem_body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEASECRETKEYMATERIAL\n-----END RSA PRIVATE KEY-----"
    pem_findings = scanner.audit_security_rules("https://example.com/key", {}, pem_body)
    pem_sec = [f for f in pem_findings if f["type"] == "Client-Side Secret Exposure"]
    assert len(pem_sec) == 1
    assert "SECRETKEYMATERIAL" not in pem_sec[0]["evidence_snippet"]

    safe_pm = "<script>window.addEventListener('message', (e) => { if (e.origin === 'https://example.com') {} });</script>"
    safe_findings = scanner.audit_security_rules("https://example.com/safe", {}, safe_pm)
    assert not any(f["type"] == "Insecure postMessage Pattern" for f in safe_findings)


def test_subdomain_takeover_and_detect_tech_and_reporter_mapping(monkeypatch):
    def fake_resolve(host, rtype):
        if host == "legacy.example.com" and rtype == "CNAME":
            return [SimpleNamespace(target="unclaimed-app-999.herokuapp.com.")]
        if host == "active.example.com" and rtype == "CNAME":
            return [SimpleNamespace(target="ok-app.herokuapp.com.")]
        if host == "ok-app.herokuapp.com" and rtype == "A":
            return ["93.184.216.34"]
        raise Exception("NXDOMAIN")

    monkeypatch.setattr(recon.dns.resolver, "resolve", fake_resolve)
    monkeypatch.setattr(recon.socket, "getaddrinfo", lambda *a, **kw: (_ for _ in ()).throw(OSError("NXDOMAIN")))

    def fake_safe_get(url, headers, max_redirects=2):
        if "legacy.example.com" in url:
            return MagicMock(status_code=404, text="<html>There's nothing here, yet. No such app</html>")
        return MagicMock(status_code=200, text="<html>Healthy App</html>")

    monkeypatch.setattr(recon, "_safe_recon_get", fake_safe_get)

    takeovers = recon.check_subdomain_takeover(["legacy.example.com", "active.example.com", "127.0.0.1"])
    assert len(takeovers) == 1
    assert takeovers[0]["subdomain"] == "legacy.example.com"
    assert takeovers[0]["provider"] == "Heroku"
    assert takeovers[0]["confidence"] == "HIGH"

    tech = recon._detect_tech({"Via": "kong/3.4.0", "CF-RAY": "123-CAI"}, '{"wp-json":{}}')
    assert "Kong" in tech
    assert "Cloudflare" in tech
    assert "WordPress" in tech

    assert reporter._get_owasp_cwe("Subdomain Takeover Candidate") == "A05:2021 Security Misconfiguration | CWE-284"
    assert reporter._get_owasp_cwe("Host Header / Cache Poisoning Reflection") == "A05:2021 Security Misconfiguration | CWE-349"
    assert reporter._get_owasp_cwe("Insecure postMessage Pattern") == "A01:2021 Broken Access Control | CWE-346"

    sc = scenario_catalog.suggest_scenarios_for_target(["Kong", "WordPress"], limit=3)
    md = reporter.generate_markdown([], "https://example.com", scenarios=sc)
    html = reporter.generate_html([], "https://example.com", scenarios=sc)
    js = reporter.generate_json_report([], "https://example.com", scenarios=sc)
    assert "Tailored Edge-Case & Defensive Verification Scenarios" in md
    assert "Tailored Edge-Case &amp; Defensive Verification Scenarios" in html
    assert len(js["recommended_scenarios"]) == 3


def test_spa_html_catchall_does_not_false_positive_openapi_or_health(monkeypatch):
    spa_html = (
        '<!DOCTYPE html><html><head><title>App</title></head>'
        '<body><script>const k = \'"openapi" "swagger" "paths" "status"\';</script></body></html>'
    )

    def fake_get(url, headers=None, timeout=None, verify=None, allow_redirects=None):
        if "spa.example.com" in url and (
            url.endswith("/swagger.json") or url.endswith("/openapi.json") or url.endswith("/actuator/health")
        ):
            return MagicMock(status_code=200, text=spa_html, headers={"Content-Type": "text/html"}, url=url)
        if "api.example.com" in url and url.endswith("/swagger.json"):
            return MagicMock(
                status_code=200,
                text='{"openapi":"3.0.1","paths":{}}',
                headers={"Content-Type": "application/json"},
                url=url,
            )
        if "api.example.com" in url and url.endswith("/actuator/health"):
            return MagicMock(
                status_code=200,
                text='{"status":"UP"}',
                headers={"Content-Type": "application/json"},
                url=url,
            )
        return MagicMock(status_code=404, text="Not Found", headers={"Content-Type": "text/plain"}, url=url)

    monkeypatch.setattr(scanner, "apply_roe_throttle", lambda: None)
    monkeypatch.setattr(scanner.requests, "get", fake_get)

    spa_findings = scanner.audit_exposed_paths("https://spa.example.com")
    assert not any(f.get("type") == "Sensitive File Exposure" for f in spa_findings)

    api_findings = scanner.audit_exposed_paths("https://api.example.com")
    exposed_payloads = {f.get("payload") for f in api_findings if f.get("type") == "Sensitive File Exposure"}
    assert "swagger.json" in exposed_payloads
    assert "actuator/health" in exposed_payloads


def test_server_status_and_graphql_html_false_positive_and_dedup(monkeypatch):
    def fake_get(url, headers=None, timeout=None, verify=None, allow_redirects=None):
        if "spa.example.com" in url and (url.endswith("/server-status") or url.endswith("/graphql")):
            return MagicMock(
                status_code=200,
                text='<!DOCTYPE html><html><body><div>"errors"</div></body></html>',
                headers={"Content-Type": "text/html"},
                url=url,
            )
        if "real.example.com" in url and url.endswith("/server-status"):
            return MagicMock(
                status_code=200,
                text="<html><title>Apache Status</title><body><h1>Apache Server Status for localhost</h1><dt>Total accesses: 5</dt></body></html>",
                headers={"Content-Type": "text/html"},
                url=url,
            )
        if "real.example.com" in url and url.endswith("/graphql"):
            return MagicMock(
                status_code=200,
                text='{"errors":[{"message":"Must provide query string."}]}',
                headers={"Content-Type": "application/json"},
                url=url,
            )
        return MagicMock(status_code=404, text="Not Found", headers={"Content-Type": "text/plain"}, url=url)

    monkeypatch.setattr(scanner, "apply_roe_throttle", lambda: None)
    monkeypatch.setattr(scanner.requests, "get", fake_get)

    spa_findings = scanner.audit_exposed_paths("https://spa.example.com", extra_paths=["graphql"])
    assert spa_findings == []

    real_findings = scanner.audit_exposed_paths("https://real.example.com", extra_paths=["graphql"])
    gql_hits = [f for f in real_findings if f.get("type") == "GraphQL Endpoint Exposed"]
    status_hits = [f for f in real_findings if f.get("payload") == "server-status"]
    assert len(gql_hits) == 1
    assert len(status_hits) == 1


def test_scope_planner_and_burp_config_generation(tmp_path):
    import json
    import subprocess
    import sys
    from pathlib import Path
    from modules import scope_planner

    plan = scope_planner.map_scope_to_bug_matrix(
        program_name="ripio",
        in_scope=[
            {"asset": "https://platform.ripio.com/", "bounty": True},
            {"asset": "http://auth.ripio.com", "bounty": True},
            {"asset": "*ripiotrade.co", "bounty": True},
            {"asset": "*ripio.com", "bounty": False},
            {"asset": "com.ripio.android", "bounty": True},
            {"asset": "https://etherscan.io/address/0x465e642387d3d73a57CDc1368fFA53A800bA5D47", "bounty": True},
        ],
        out_of_scope=["mail.google.com"],
        excluded_vuln_types=["headers", "xss"],
        program_hints=["crypto", "wallet"],
        roe_headers={"X-H1-traffic": "madxmax"},
    )
    assert plan["total_in_scope"] == 6
    assert plan["total_paid_in_scope"] == 5
    assert plan["reputation_only_assets"] == ["*ripio.com"]

    burp = scope_planner.build_burp_project_config(plan)
    inc_hosts = [r["host"] for r in burp["target"]["scope"]["include"]]
    assert r"^platform\.ripio\.com$" in inc_hosts
    assert r"^auth\.ripio\.com$" in inc_hosts
    assert r"^(?:.+\.)?ripiotrade\.co$" in inc_hosts
    assert r"^(?:.+\.)?ripio\.com$" not in inc_hosts
    assert not any("etherscan" in h or "com\\.ripio" in h for h in inc_hosts)
    auth_rule = next(r for r in burp["target"]["scope"]["include"] if r["host"] == r"^auth\.ripio\.com$")
    assert auth_rule["protocol"] == "any"
    assert burp["proxy"]["match_replace_disable_out_of_scope"] is True
    assert burp["proxy"]["match_replace_rules"][0]["category"] == "regex"
    assert burp["proxy"]["match_replace_rules"][0]["string_replace"] == "X-H1-traffic: madxmax"
    assert "js" not in burp["proxy"]["http_history_display_filter"]["by_file_extension"]["hide_items"]

    spec_file = tmp_path / "spec.json"
    spec_file.write_text(
        json.dumps({"program": "demo", "in_scope": ["api.demo.com", "auth.demo.com"], "roe_headers": {"X-Bug-Bounty": "h1-test"}}),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    repo_root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, "main.py", "--plan-scope", str(spec_file), "--out", str(out_dir)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert (out_dir / "scope_plan_demo.md").is_file()
    assert (out_dir / "scope_plan_demo.json").is_file()
    assert (out_dir / "burp_demo.json").is_file()


def test_reporter_fallback_impact_remediation_and_burp_header_sanitization():
    from modules import scope_planner

    # Fallback title matching in _get_impact / _get_remediation must return prose, never OWASP/CWE labels
    for title in (
        "Potential Subdomain Takeover",
        "Cloudflare Origin Exposure Check",
        "Client-Side Secret in JS",
        "Exposed Source Map Comment",
        "GraphQL Playground",
        "Insecure postMessage Handler",
        "Host Header Cache Poisoning",
        "WordPress XML-RPC Surface",
    ):
        impact = reporter._get_impact("Custom Audit Finding", title)
        remed = reporter._get_remediation("Custom Audit Finding", title)
        assert "CWE-" not in impact
        assert "A0" not in impact
        assert len(impact) > 30
        assert len(remed) > 30

    # Control characters in JSON-supplied roe_headers must be stripped before Burp rule generation
    dirty_plan = scope_planner.map_scope_to_bug_matrix(
        program_name="roe-test",
        in_scope=["https://api.example.com"],
        roe_headers={"X-Bug-Bounty\r\nEvil": "h1-researcher\r\nInjected: 1"},
    )
    burp = scope_planner.build_burp_project_config(dirty_plan)
    rule_val = burp["proxy"]["match_replace_rules"][0]["string_replace"]
    assert "\r" not in rule_val and "\n" not in rule_val
    assert rule_val == "X-Bug-BountyEvil: h1-researcherInjected: 1"

