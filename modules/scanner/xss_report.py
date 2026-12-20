"""
XSS Hunter Report Generator — BugHunter AI v2.1
Generates a standalone XSS assessment report:
    xss_report.html  (CSP-hardened: script-src 'none', print/PDF ready)
    xss_report.md    (Markdown summary)
    xss_results.json (raw, written by xss_hunter)
All untrusted content (URLs, payloads, reflections) is strictly HTML-escaped.
"""

from __future__ import annotations

import html
import json
import os
from datetime import datetime
from urllib.parse import urlparse

SEVERITY_COLORS = {
    "CRITICAL": "#EF4444",
    "HIGH": "#F97316",
    "MEDIUM": "#EAB308",
    "LOW": "#10B981",
    "INFO": "#3B82F6",
}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def esc(text) -> str:
    return html.escape(_scrub(text), quote=True)


def _scrub(text) -> str:
    raw = str(text if text is not None else "")
    if not raw:
        return ""
    try:
        from modules.reporter import _scrub_report_text
        return _scrub_report_text(raw)
    except Exception:
        return raw


def _md_cell(text) -> str:
    return _scrub(text).replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'").strip()


def _md_fence(text) -> str:
    return _scrub(text).replace("`", "'")


def _sort_key(f: dict):
    return (SEVERITY_ORDER.get(str(f.get("severity", "INFO")).upper(), 9),
            str(f.get("host", "")), str(f.get("parameter", "")))


def _proof_from_agg(agg: dict) -> tuple[str, str]:
    """(proof_url, proof_host) for this run; falls back to the default."""
    url = str(agg.get("proof_url") or "https://www.google.com")
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        host = ""
    return url, (host or "www.google.com")


def _summary(results: list[dict]) -> dict:
    all_f = [f for r in results for f in r.get("findings", [])]
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in all_f:
        sev = str(f.get("severity", "INFO")).upper()
        by_sev[sev] = by_sev.get(sev, 0) + 1
    return {
        "targets": len(results),
        "subdomains": sum(len(r.get("subdomains", [])) for r in results),
        "live_hosts": sum(len(r.get("live_hosts", [])) for r in results),
        "crawled": sum(len(r.get("crawled_urls", [])) for r in results),
        "findings": len(all_f),
        "confirmed": sum(1 for f in all_f if f.get("confirmed")),
        "marked": sum(1 for f in all_f if (f.get("exploit") or {}).get("marker")),
        "by_severity": by_sev,
        "all_findings": sorted(all_f, key=_sort_key),
    }


_CSS = """
:root{color-scheme:light}
*{box-sizing:border-box}
body{font-family:'Segoe UI',Roboto,Arial,sans-serif;margin:0;background:#F8FAFC;color:#0F172A}
header{background:linear-gradient(135deg,#0F172A,#1E3A5F);color:#fff;padding:28px 36px}
header h1{margin:0 0 4px;font-size:24px}
header .sub{opacity:.75;font-size:13px}
main{max-width:1100px;margin:0 auto;padding:24px 36px 60px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0 26px}
.card{flex:1 1 130px;background:#fff;border:1px solid #E2E8F0;border-radius:12px;padding:14px 18px;box-shadow:0 1px 3px rgba(15,23,42,.06)}
.card .num{font-size:30px;font-weight:700}
.card .lbl{font-size:12px;color:#64748B;text-transform:uppercase;letter-spacing:.05em}
h2{font-size:18px;margin:34px 0 10px;padding-bottom:6px;border-bottom:2px solid #E2E8F0}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #E2E8F0;border-radius:10px;overflow:hidden;font-size:13.5px}
th{background:#F1F5F9;text-align:left;padding:10px 12px;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#475569}
td{padding:9px 12px;border-top:1px solid #F1F5F9;vertical-align:top;word-break:break-word}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;color:#fff;font-weight:600;font-size:11.5px}
.detail{background:#fff;border:1px solid #E2E8F0;border-left:5px solid #94A3B8;border-radius:10px;padding:16px 20px;margin:14px 0}
.detail.sev-CRITICAL{border-left-color:#EF4444}
.detail.sev-HIGH{border-left-color:#F97316}
.detail.sev-MEDIUM{border-left-color:#EAB308}
.detail.sev-LOW{border-left-color:#10B981}
.detail h3{margin:0 0 8px;font-size:15.5px}
.kv{display:grid;grid-template-columns:130px 1fr;gap:4px 12px;font-size:13px;margin:8px 0}
.kv b{color:#475569;font-weight:600}
pre{background:#0F172A;color:#E2E8F0;padding:10px 14px;border-radius:8px;font-size:12px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.conf{color:#16A34A;font-weight:700}
.unconf{color:#B45309;font-weight:600}
footer{color:#94A3B8;font-size:12px;text-align:center;margin:30px 0 10px}
@media print{header{-webkit-print-color-adjust:exact}main{max-width:none}}
"""


def _finding_html(f: dict, proof_host: str = "www.google.com") -> str:
    sev = str(f.get("severity", "INFO")).upper()
    color = SEVERITY_COLORS.get(sev, "#3B82F6")
    if f.get("confirmed"):
        if str(f.get("context", "")).lower() == "redirect":
            conf = f'<span class="conf">✓ confirmed (HTTP 3xx redirect to {esc(proof_host)})</span>'
        else:
            conf = f'<span class="conf">✓ browser-confirmed (redirected to {esc(proof_host)})</span>'
    else:
        conf = '<span class="unconf">⚠ reflected — browser confirmation not run</span>'
    exp = f.get("exploit") or {}
    exp_rows = ""
    if exp.get("marker"):
        exp_state = "browser-verified" if exp.get("verified") else "fired — not browser-verified"
        exp_rows = (
            f'<b>Exploit marker</b><div>{esc(exp.get("marker"))} → '
            f'{esc(exp.get("marked_proof_url"))} ({esc(exp_state)})</div>'
        )
    return f"""
<div class="detail sev-{esc(sev)}">
  <h3>{esc(f.get("title"))} &nbsp;<span class="badge" style="background:{color}">{esc(sev)}</span></h3>
  <div class="kv">
    <b>Host</b><span>{esc(f.get("host"))}</span>
    <b>URL</b><span>{esc(f.get("url"))}</span>
    <b>Parameter</b><span>{esc(f.get("parameter"))}</span>
    <b>Context</b><span>{esc(f.get("context"))}</span>
    <b>CVSS</b><span>{esc(f.get("cvss"))}</span>
    <b>Proof</b><div>{conf}</div>
    {exp_rows}
  </div>
  <p style="font-size:13.5px">{esc(f.get("description"))}</p>
  <b style="font-size:12.5px">Payload</b>
  <pre>{esc(f.get("payload"))}</pre>
  {('<b style="font-size:12.5px">PoC URL</b><pre>' + esc(f.get("poc_url")) + "</pre>") if f.get("poc_url") else ""}
  {('<b style="font-size:12.5px">Marked PoC (exploit)</b><pre>' + esc(exp.get("poc_url")) + "</pre>") if exp.get("poc_url") else ""}
  <b style="font-size:12.5px">Evidence</b>
  <pre>{esc(f.get("evidence"))}</pre>
</div>"""


def generate_html(agg: dict) -> str:
    s = _summary(agg.get("results", []))
    proof_url, proof_host = _proof_from_agg(agg)
    rows = "".join(
        f"""<tr>
<td><span class="badge" style="background:{SEVERITY_COLORS.get(esc(str(f.get('severity')).upper()), '#3B82F6')}">{esc(str(f.get('severity')).upper())}</span></td>
<td>{esc(f.get("host"))}</td>
<td>{esc(f.get("vuln_type"))}</td>
<td>{esc(f.get("parameter"))}</td>
<td>{esc(f.get("context"))}</td>
<td>{'<span class="conf">✓</span>' if f.get('confirmed') else '—'}</td>
<td>{esc(f.get("url"))}</td>
</tr>"""
        for f in s["all_findings"]
    )
    per_target = ""
    for r in agg.get("results", []):
        subs = r.get("subdomains", [])
        live = r.get("live_hosts", [])
        per_target += f"""
<h2>Target: {esc(r.get("target"))}</h2>
<div class="kv">
  <b>Subdomains ({len(subs)})</b><span>{esc(", ".join(subs[:40]) or "—")}</span>
  <b>Live hosts ({len(live)})</b><span>{esc(" · ".join(f"{h['host']} [{h['status']}] {h['title']}" for h in live) or "—")}</span>
  <b>Pages crawled</b><span>{len(r.get("crawled_urls", []))}</span>
  <b>Findings</b><span>{len(r.get("findings", []))}</span>
</div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="script-src 'none'">
<title>XSS Hunter Report — {esc(", ".join(agg.get("targets", [])))}</title>
<style>{_CSS}</style>
</head>
<body>
<header>
  <h1>🛡️ XSS Hunter — BugHunter AI (v2.1)</h1>
  <div class="sub">Authorized internal XSS assessment · {esc(agg.get("started", ""))} → {esc(agg.get("finished", ""))}</div>
</header>
<main>
<div class="cards">
  <div class="card"><div class="num">{s["targets"]}</div><div class="lbl">Targets</div></div>
  <div class="card"><div class="num">{s["subdomains"]}</div><div class="lbl">Subdomains</div></div>
  <div class="card"><div class="num">{s["live_hosts"]}</div><div class="lbl">Live hosts</div></div>
  <div class="card"><div class="num">{s["crawled"]}</div><div class="lbl">Pages crawled</div></div>
  <div class="card"><div class="num" style="color:{SEVERITY_COLORS['CRITICAL'] if s['by_severity']['CRITICAL'] else '#0F172A'}">{s["findings"]}</div><div class="lbl">Findings</div></div>
  <div class="card"><div class="num" style="color:#16A34A">{s["confirmed"]}</div><div class="lbl">Confirmed</div></div>
</div>

<h2>Severity breakdown</h2>
<table>
<tr><th>Severity</th><th>Count</th></tr>
{''.join(f'<tr><td><span class="badge" style="background:{SEVERITY_COLORS[k]}">{k}</span></td><td>{v}</td></tr>' for k, v in s["by_severity"].items())}
</table>

<h2>Findings overview</h2>
<table>
<tr><th>Severity</th><th>Host</th><th>Type</th><th>Parameter</th><th>Context</th><th>Confirmed</th><th>URL</th></tr>
{rows if rows else '<tr><td colspan="7">No XSS findings.</td></tr>'}
</table>

<h2>Finding details</h2>
{''.join(_finding_html(f, proof_host) for f in s["all_findings"]) or "<p>No findings.</p>"}

{per_target}

<h2>Methodology</h2>
<p style="font-size:13.5px;line-height:1.7">
Subdomains were enumerated via crt.sh certificate-transparency logs and DNS brute-force
of a curated wordlist. Each live host was crawled to a bounded depth collecting links and
forms. Every parameter was probed with a unique canary marker; reflected markers were
classified (body / attribute / JS-string / textarea / title) and tested with benign,
auto-firing payloads whose sole effect is a client-side redirect to
<b>{esc(proof_url)}</b> — a harmless, visible proof of JavaScript execution.
When Playwright + Chromium are available, the bot re-visits the PoC URL in a headless
browser and marks the finding <b>browser-confirmed</b> only if the redirect actually lands
on {esc(proof_host)}. No data was exfiltrated and no destructive action was performed.
</p>
<h2>Remediation (OWASP)</h2>
<ul style="font-size:13.5px;line-height:1.7">
<li>Apply context-aware output encoding (HTML body, attributes, JS, URLs) on every reflection.</li>
<li>Prefer template engines with auto-escaping; never build HTML by string concatenation.</li>
<li>Deploy a strict Content-Security-Policy (no <code>unsafe-inline</code>, nonces where needed).</li>
<li>Validate/allow-list redirect parameters; never redirect to absolute user-supplied URLs.</li>
<li>Set cookies <code>HttpOnly</code>, <code>Secure</code>, <code>SameSite</code> to blunt residual XSS impact.</li>
</ul>
<footer>Generated by XSS Hunter (BugHunter AI v2.1) on {esc(datetime.now().isoformat())} — authorized use only</footer>
</main>
</body>
</html>"""


def generate_md(agg: dict) -> str:
    s = _summary(agg.get("results", []))
    proof_url, proof_host = _proof_from_agg(agg)
    safe_targets = ", ".join(_md_cell(t) for t in agg.get("targets", []))
    safe_proof_host = _md_cell(proof_host)
    lines = [
        "# XSS Hunter Report (BugHunter AI v2.1)",
        "",
        f"- **Run:** {_md_cell(agg.get('started'))} → {_md_cell(agg.get('finished'))}",
        f"- **Targets:** {safe_targets}",
        f"- **Subdomains:** {s['subdomains']} · **Live hosts:** {s['live_hosts']} · "
        f"**Pages crawled:** {s['crawled']}",
        f"- **Findings:** {s['findings']} "
        f"({', '.join(f'{k}:{v}' for k, v in s['by_severity'].items())}) · "
        f"**Confirmed:** {s['confirmed']}",
        "",
        "| Severity | Host | Type | Parameter | Context | Confirmed | URL |",
        "|---|---|---|---|---|---|---|",
    ]
    for f in s["all_findings"]:
        lines.append(
            f"| {_md_cell(f.get('severity'))} | {_md_cell(f.get('host'))} | {_md_cell(f.get('vuln_type'))} | "
            f"{_md_cell(f.get('parameter'))} | {_md_cell(f.get('context'))} | "
            f"{'✓' if f.get('confirmed') else '—'} | {_md_cell(f.get('url'))} |"
        )
    lines += ["", "## Details", ""]
    for f in s["all_findings"]:
        lines += [
            f"### [{_md_cell(f.get('severity'))}] {_md_cell(f.get('title'))}",
            f"- **URL:** {_md_cell(f.get('url'))}",
            f"- **Parameter:** `{_md_fence(f.get('parameter'))}` · **Context:** {_md_cell(f.get('context'))}",
            f"- **Confirmed:** {('yes — HTTP 3xx redirect to ' + safe_proof_host if str(f.get('context', '')).lower() == 'redirect' else 'yes — browser redirected to ' + safe_proof_host) if f.get('confirmed') else 'no (reflection only)'}",
            f"- **Payload:** `{_md_fence(f.get('payload'))}`",
            f"- **PoC:** `{_md_fence(f.get('poc_url'))}`",
            f"- **Evidence:** {_scrub(f.get('evidence'))}",
        ]
        exp = f.get("exploit") or {}
        if exp.get("marker"):
            state = "browser-verified" if exp.get("verified") else "fired, not browser-verified"
            lines += [
                f"- **Exploit marker:** `{_md_fence(exp.get('marker'))}` → `{_md_fence(exp.get('marked_proof_url'))}` ({state})",
                f"- **Marked PoC:** `{_md_fence(exp.get('poc_url'))}`",
            ]
        lines.append("")
    return "\n".join(lines)


def generate_xss_report(output_dir: str, agg: dict) -> dict:
    from modules.reporter import (
        _atomic_write_text,
        _has_symlink_or_reparse_ancestor,
        _is_symlink_or_reparse,
        _scrub_report_text,
        read_safe_text_file,
    )

    if _is_symlink_or_reparse(output_dir) or _has_symlink_or_reparse_ancestor(output_dir):
        raise ValueError(f"Refusing to write XSS report into symlink/reparse directory: {_scrub_report_text(output_dir)}")
    os.makedirs(output_dir, exist_ok=True)
    if _is_symlink_or_reparse(output_dir) or _has_symlink_or_reparse_ancestor(output_dir):
        raise ValueError(f"Refusing to write XSS report into symlink/reparse directory: {_scrub_report_text(output_dir)}")
    html_path = os.path.join(output_dir, "xss_report.html")
    md_path = os.path.join(output_dir, "xss_report.md")
    _atomic_write_text(html_path, generate_html(agg))
    _atomic_write_text(md_path, generate_md(agg))
    # refresh json with report paths
    json_path = os.path.join(output_dir, "xss_results.json")
    try:
        raw_json = read_safe_text_file(json_path, max_bytes=16 * 1024 * 1024, encoding="utf-8", label="XSS results JSON")
        data = json.loads(raw_json)
        data["report_paths"] = {"html": html_path, "md": md_path, "json": json_path}
        _atomic_write_text(json_path, json.dumps(data, indent=2, ensure_ascii=False))
    except Exception:
        pass
    return {"html": html_path, "md": md_path, "json": json_path}
