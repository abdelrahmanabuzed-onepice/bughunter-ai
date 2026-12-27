"""
Report Generator — BugHunter AI v2.0 Defensive Security Assessment Reports
Generates doctor-ready HTML (with print/PDF CSS), structured JSON, Markdown,
and platform-specific templates. All untrusted content is strictly HTML-escaped
and protected by a strict Content Security Policy (script-src 'none').
"""

from __future__ import annotations

import html
import inspect
import json
import os
import re
import stat
from datetime import datetime
from urllib.parse import urlsplit

SEVERITY_COLORS = {
    "CRITICAL": "#EF4444",
    "HIGH":     "#F97316",
    "MEDIUM":   "#EAB308",
    "LOW":      "#10B981",
    "INFO":     "#3B82F6",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
PRIORITY_ORDER = {"Immediate": 0, "Short-Term": 1, "Hardening": 2}

GRADE_COLORS = {
    "A+":          "#10B981",
    "A":           "#10B981",
    "B":           "#3B82F6",
    "C":           "#EAB308",
    "D":           "#F97316",
    "F":           "#EF4444",
    "UNREACHABLE": "#64748B",
    "N/A":         "#64748B",
}

_MULTI_TITLE_TYPES = {"Security Posture", "Threat Intelligence", "Known CVE"}


def _finding_type(finding: dict) -> str:
    return str(finding.get("vuln_type") or finding.get("type") or "").strip()


def _finding_title(finding: dict) -> str:
    vtype = _finding_type(finding)
    return str(finding.get("title") or vtype or "Security Finding").strip()


# ── Deduplication & Sorting ────────────────────────────────────────────────────

def deduplicate_findings(findings: list[dict]) -> list[dict]:
    """Remove duplicate findings while preserving distinct posture/intel/CVE items."""
    seen = set()
    unique = []
    for f in findings or []:
        vtype = _finding_type(f)
        param = str(f.get("parameter", "") or "")
        base_url = str(f.get("url", "") or "").split("?")[0]
        if vtype in _MULTI_TITLE_TYPES or (not param and vtype == ""):
            key = (vtype, param, base_url, _finding_title(f))
        else:
            key = (vtype, param, base_url)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(
        findings or [],
        key=lambda f: SEVERITY_ORDER.get(str(f.get("severity", "INFO")).upper(), 5),
    )


# ── Safe HTML escaping ─────────────────────────────────────────────────────────

def esc(text) -> str:
    """Escape text for safe HTML embedding — prevents injected scripts from executing."""
    return html.escape(str(text or ""), quote=True)


def _scrub_report_text(text: object) -> str:
    """Redact public IPs, tokens, and local user paths inside exported security reports."""
    raw = str(text if text is not None else "")
    if not raw:
        return ""
    try:
        from modules.scanner.scanner import _scrub_public_ips
        return _scrub_public_ips(raw)
    except Exception:
        return raw


def _scrub_report_obj(obj: object) -> object:
    """Recursively scrub strings in dicts, lists, and tuples before JSON serialization."""
    if isinstance(obj, str):
        return _scrub_report_text(obj)
    if isinstance(obj, list):
        return [_scrub_report_obj(item) for item in obj]
    if isinstance(obj, tuple):
        return [_scrub_report_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {
            _scrub_report_text(k) if isinstance(k, str) else k: _scrub_report_obj(v)
            for k, v in obj.items()
        }
    return obj


def _md_cell(text: object) -> str:
    """Sanitize and escape text for safe inline/table Markdown cells (blocks CRLF/table/backtick injection)."""
    cleaned = _scrub_report_text(text)
    return cleaned.replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'").strip()


def _md_fence(text: object) -> str:
    """Scrub secrets/IPs and escape triple-backtick code fences inside Markdown evidence blocks."""
    return _scrub_report_text(text).replace("```", "'''")


# ── Deterministic Grade & Remediation Plan ─────────────────────────────────────

def _fallback_score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def _grade_to_rating_label(grade: str) -> str:
    labels = {
        "A+": "Strong Security Posture",
        "A":  "Strong Security Posture",
        "B":  "Good Security Posture (Minor Hardening Recommended)",
        "C":  "Fair Security Posture (Hardening Required)",
        "D":  "Weak Security Posture (Prompt Remediation Required)",
        "F":  "Critical Risk Posture (Immediate Remediation Required)",
        "UNREACHABLE": "Target Unreachable (Assessment Incomplete)",
        "N/A": "Target Unreachable (Assessment Incomplete)",
    }
    return labels.get(str(grade or "").upper(), "Security Posture Assessment")


def _build_grade_summary(grade: str, score: int, rating_label: str, findings: list[dict]) -> str:
    if str(grade or "").upper() in ("UNREACHABLE", "N/A"):
        return f"Assessment incomplete ({grade}, {score}/100) — {rating_label}. Target did not respond to live HTTP/TLS checks."
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        sev = str(f.get("severity", "INFO")).upper()
        if sev in counts:
            counts[sev] += 1
    total = len(findings)
    if total == 0:
        return (
            f"Overall defensive posture is Grade {grade} ({score}/100) — {rating_label}. "
            "No automated security findings were identified during this assessment."
        )
    return (
        f"Overall defensive posture is Grade {grade} ({score}/100) — {rating_label}. "
        f"{total} deduplicated finding(s) recorded "
        f"({counts['CRITICAL']} Critical, {counts['HIGH']} High, "
        f"{counts['MEDIUM']} Medium, {counts['LOW']} Low, {counts['INFO']} Info)."
    )


def resolve_defensive_grade(
    findings: list[dict],
    security_headers: dict | None = None,
    posture_report: dict | None = None,
) -> dict:
    """Resolve deterministic A+..F defensive grade, numeric score, rating_label, and summary."""
    clean_findings = deduplicate_findings(sort_findings(findings or []))

    if isinstance(posture_report, dict):
        sc = posture_report.get("scorecard")
        if isinstance(sc, dict) and sc.get("grade") and sc.get("score") is not None and not isinstance(sc.get("score"), bool):
            try:
                score = max(0, min(100, int(round(float(sc["score"])))))
                grade = str(sc["grade"]).strip()
                is_unreachable = bool(sc.get("unreachable")) or grade.upper() == "UNREACHABLE"
                if grade and (grade.upper() != "N/A" or is_unreachable):
                    if is_unreachable and grade.upper() == "N/A":
                        grade = "UNREACHABLE"
                    rating_label = str(sc.get("rating_label") or _grade_to_rating_label(grade))
                    res = {
                        "grade": grade,
                        "score": score,
                        "rating_label": rating_label,
                        "summary": _build_grade_summary(grade, score, rating_label, clean_findings),
                    }
                    if is_unreachable:
                        res["unreachable"] = True
                        if sc.get("error"):
                            res["error"] = _scrub_report_text(sc["error"])
                    return res
            except (TypeError, ValueError):
                pass

    # Fallback deterministic computation using posture_audit.compute_security_score when available
    tls = (posture_report or {}).get("tls") or {"issues": []}
    email_posture = (posture_report or {}).get("email_posture") or {"issues": []}
    html_assets = (posture_report or {}).get("html_assets") if isinstance(posture_report, dict) else None

    if isinstance(posture_report, dict) and posture_report.get("http_posture"):
        http_posture = posture_report["http_posture"]
        score_findings = clean_findings
    else:
        missing_hdrs = list((security_headers or {}).get("missing", []))
        present_hdrs = {h: "" for h in (security_headers or {}).get("present", [])}
        http_posture = {
            "headers_present": present_hdrs,
            "headers_missing": missing_hdrs,
            "csp_warnings": [],
            "cookie_issues": [],
            "hsts_warnings": [],
        }
        # When posture_report is absent, score Security Posture findings directly
        # (avoiding double-counting Missing Security Headers if security_headers already counted them).
        score_findings = []
        for f in clean_findings:
            vtype = _finding_type(f)
            if missing_hdrs and vtype == "Missing Security Headers":
                continue
            if vtype == "Security Posture":
                score_findings.append({**f, "vuln_type": "Posture Finding"})
            else:
                score_findings.append(f)

    score = None
    grade = None
    rating_label = None
    try:
        from modules.recon.posture_audit import compute_security_score

        sig = inspect.signature(compute_security_score)
        if "html_assets" in sig.parameters:
            sc_out = compute_security_score(
                tls, http_posture, email_posture, score_findings, html_assets=html_assets
            )
        else:
            sc_out = compute_security_score(tls, http_posture, email_posture, score_findings)
        score = max(0, min(100, int(sc_out["score"])))
        grade = str(sc_out["grade"])
        rating_label = sc_out.get("rating_label") or _grade_to_rating_label(grade)
    except Exception:
        score = 100
        for sev, *_ in tls.get("issues", []):
            score -= {"HIGH": 20, "MEDIUM": 10, "LOW": 5}.get(str(sev).upper(), 0)
        missing_count = len(http_posture.get("headers_missing", []))
        score -= min(24, missing_count * 4)
        score -= min(10, len(http_posture.get("csp_warnings", [])) * 4)
        score -= min(10, len(http_posture.get("cookie_issues", [])) * 3)
        score -= min(6, len(http_posture.get("hsts_warnings", [])) * 3)
        for sev, *_ in email_posture.get("issues", []):
            score -= {"MEDIUM": 8, "LOW": 4}.get(str(sev).upper(), 0)
        for f in score_findings:
            if _finding_type(f) == "Security Posture":
                continue
            sev = str(f.get("severity") or "INFO").upper()
            score -= {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}.get(sev, 0)
        score = max(0, min(100, score))
        grade = _fallback_score_to_grade(score)
        rating_label = _grade_to_rating_label(grade)

    return {
        "grade": grade,
        "score": score,
        "rating_label": rating_label,
        "summary": _build_grade_summary(grade, score, rating_label, clean_findings),
    }


def _severity_to_priority(severity: str) -> str:
    sev = str(severity or "INFO").upper()
    if sev in ("CRITICAL", "HIGH"):
        return "Immediate"
    if sev == "MEDIUM":
        return "Short-Term"
    return "Hardening"


def build_remediation_plan(
    findings: list[dict],
    posture_report: dict | None = None,
) -> list[dict]:
    """Deduplicate and sort remediation recommendations into Immediate, Short-Term, and Hardening."""
    clean_findings = deduplicate_findings(sort_findings(findings or []))
    plan: list[dict] = []
    seen_entries: set[tuple[str, str]] = set()

    def _add_item(sev: str, vtype: str, title: str) -> None:
        sev_u = str(sev or "INFO").upper()
        priority = _severity_to_priority(sev_u)
        owasp_cwe = _get_owasp_cwe(vtype, title)
        action = _get_remediation(vtype, title)
        key = (title.lower().strip(), action.lower().strip())
        if key in seen_entries:
            return
        seen_entries.add(key)
        plan.append({
            "priority": priority,
            "severity": sev_u,
            "title": title,
            "owasp_cwe": owasp_cwe,
            "action": action,
        })

    for f in clean_findings:
        _add_item(f.get("severity", "INFO"), _finding_type(f), _finding_title(f))

    if isinstance(posture_report, dict):
        for pf in posture_report.get("findings", []) or []:
            _add_item(pf.get("severity", "INFO"), _finding_type(pf) or "Security Posture", _finding_title(pf))
        for section_name in ("tls", "http_posture", "html_assets", "email_posture", "well_known"):
            section = posture_report.get(section_name)
            if isinstance(section, dict):
                for issue in section.get("issues", []) or []:
                    if isinstance(issue, (tuple, list)) and len(issue) >= 2:
                        _add_item(str(issue[0]), "Security Posture", str(issue[1]))

    plan.sort(
        key=lambda item: (
            PRIORITY_ORDER.get(item["priority"], 9),
            SEVERITY_ORDER.get(item["severity"], 9),
        )
    )
    return plan


def _build_executive_summary(
    findings: list[dict],
    target: str,
    grade_info: dict,
    security_headers: dict | None = None,
    posture_report: dict | None = None,
) -> str:
    clean = deduplicate_findings(sort_findings(findings or []))
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in clean:
        sev = str(f.get("severity", "INFO")).upper()
        if sev in counts:
            counts[sev] += 1

    safe_exec_target = _scrub_report_text(target).replace("\r", " ").replace("\n", " ").strip()
    if grade_info.get("unreachable") or str(grade_info.get("grade", "")).upper() == "UNREACHABLE":
        err_detail = _scrub_report_text(grade_info.get("error") or "connection or TLS handshake failed")
        return (
            f"The defensive security assessment of {safe_exec_target} could not reach the target "
            f"({grade_info['grade']}, {grade_info['score']}/100 — {grade_info['rating_label']}; "
            f"reason: {err_detail}). Live HTTP/TLS posture checks were incomplete; verify host availability, "
            "port, firewall rules, and network connectivity before re-running."
        )
    parts = [
        f"This defensive security assessment of {safe_exec_target} resulted in an overall grade of "
        f"{grade_info['grade']} ({grade_info['score']}/100 — {grade_info['rating_label']})."
    ]

    if clean:
        parts.append(
            f"A total of {len(clean)} unique finding(s) were observed: "
            f"{counts['CRITICAL']} Critical, {counts['HIGH']} High, {counts['MEDIUM']} Medium, "
            f"{counts['LOW']} Low, and {counts['INFO']} Informational."
        )
        urgent = counts["CRITICAL"] + counts["HIGH"]
        if urgent:
            parts.append(
                f"Immediate remediation is recommended for the {urgent} Critical/High-severity "
                "item(s) before focusing on medium-term hardening controls."
            )
        elif counts["MEDIUM"]:
            parts.append(
                f"No Critical or High-severity risks were detected; addressing the {counts['MEDIUM']} "
                "Medium-severity item(s) on a short-term schedule will further strengthen resilience."
            )
        else:
            parts.append(
                "Only Low/Informational hardening opportunities were observed, indicating a solid defensive baseline."
            )
    else:
        parts.append(
            "No security findings were recorded during this automated defensive check; "
            "continue routine patching and periodic posture reviews."
        )

    extras = []
    if security_headers:
        extras.append(f"HTTP Security Headers scored {security_headers.get('grade', 'N/A')} ({security_headers.get('score', 0)}%)")
    if isinstance(posture_report, dict):
        tls = posture_report.get("tls") or {}
        if tls.get("protocol"):
            extras.append(f"TLS negotiated {tls['protocol']}")
        email_p = posture_report.get("email_posture") or {}
        if email_p and not email_p.get("note") and not email_p.get("error"):
            spf_txt = "SPF configured" if email_p.get("spf") else "SPF missing"
            dmarc_txt = "DMARC configured" if email_p.get("dmarc") else "DMARC missing"
            extras.append(f"Email authentication: {spf_txt}, {dmarc_txt}")
    if extras:
        parts.append("Posture highlights: " + "; ".join(extras) + ".")

    return " ".join(parts)


# ── Markdown Generator ─────────────────────────────────────────────────────────

def generate_markdown(
    findings: list[dict],
    target: str,
    session_notes: str = "",
    security_headers: dict | None = None,
    posture_report: dict | None = None,
    scenarios: list[dict] | None = None,
) -> str:
    clean_findings = deduplicate_findings(sort_findings(findings or []))
    grade_info = resolve_defensive_grade(
        clean_findings, security_headers=security_headers, posture_report=posture_report
    )
    safe_target = _md_cell(target)
    exec_summary = _build_executive_summary(
        clean_findings, safe_target, grade_info, security_headers=security_headers, posture_report=posture_report
    )
    remediation_plan = build_remediation_plan(clean_findings, posture_report=posture_report)

    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    counts = {}
    for f in clean_findings:
        s = str(f.get("severity", "INFO")).upper()
        counts[s] = counts.get(s, 0) + 1

    lines = [
        f"# Defensive Security Assessment Report — {safe_target}",
        f"**Date:** {now}  ",
        f"**Target:** `{safe_target}`  ",
        f"**Defensive Security Grade:** {grade_info['grade']} ({grade_info['score']}/100) — {_md_cell(grade_info['rating_label'])}  ",
        f"**Total Findings (deduplicated):** {len(clean_findings)}  ",
        "",
        "---",
        "## Executive Summary",
        "",
        _scrub_report_text(exec_summary),
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if sev in counts:
            lines.append(f"| {sev} | {counts[sev]} |")
    if not counts:
        lines.append("| NONE | 0 |")

    if security_headers:
        lines += [
            "",
            f"**Security Header Grade:** {security_headers.get('grade', 'N/A')} ({security_headers.get('score', 0)}%)  ",
            f"{security_headers.get('summary', '')}",
        ]

    if isinstance(posture_report, dict) and posture_report.get("scorecard"):
        sc = posture_report["scorecard"]
        lines += [
            "",
            f"**Defensive Posture Scorecard (v2.0):** Grade {sc.get('grade', 'N/A')} ({sc.get('score', 0)}/100)",
        ]

    if session_notes:
        lines += ["", f"**Assessment Notes:** {_md_cell(session_notes)}"]

    lines += ["", "---", "## Prioritized Remediation Plan", ""]
    if remediation_plan:
        for priority in ("Immediate", "Short-Term", "Hardening"):
            group = [item for item in remediation_plan if item["priority"] == priority]
            if not group:
                continue
            lines.append(f"### {priority}")
            for item in group:
                lines.append(
                    f"- **[{_md_cell(item['severity'])}] {_md_cell(item['title'])}** (`{_md_cell(item['owasp_cwe'])}`): {_md_cell(item['action'])}"
                )
            lines.append("")
    else:
        lines += ["No immediate remediation actions are required based on the current scan results.", ""]

    lines += ["---", "## Detailed Findings", ""]
    if not clean_findings:
        lines.append("No findings were identified during this assessment.")
    for i, f in enumerate(clean_findings, 1):
        sev = str(f.get("severity", "INFO")).upper()
        vtype = _finding_type(f)
        title = _finding_title(f)
        owasp_cwe = _get_owasp_cwe(vtype, title)
        impact = _get_impact(vtype, title)
        remediation = _get_remediation(vtype, title)
        vector = f.get("payload") or "Passive / Configuration Check"
        observation = f.get("evidence") or f.get("description") or "Defensive condition verified during audit."
        ver_status = f.get("verification_status") or "Passive / Configuration Check"
        snippet = f.get("evidence_snippet") or ""

        lines += [
            f"### {i}. {_md_cell(title)}",
            "",
            "| Field | Value |",
            "|-------|-------|",
            f"| **Severity** | {_md_cell(sev)} |",
            f"| **Verification** | {_md_cell(ver_status)} |",
            f"| **Type** | {_md_cell(vtype)} |",
            f"| **OWASP / CWE** | {_md_cell(owasp_cwe)} |",
            f"| **CVSS Score** | {_md_cell(f.get('cvss_score', f.get('cvss', 'N/A')))} |",
            f"| **URL** | `{_md_cell(f.get('url', ''))}` |",
            f"| **Parameter** | `{_md_cell(f.get('parameter', '') or 'N/A')}` |",
            "",
            "**Description:**  ",
            f"{_scrub_report_text(f.get('description', 'Defensive security issue identified during automated auditing.'))}",
            "",
            "**Verification Vector / Evidence:**  ",
            f"```\n{_md_fence(vector)}\n```",
            "",
            "**Audit Observation:**  ",
            f"{_scrub_report_text(observation)}",
            "",
        ]
        if snippet:
            lines += [
                "**Captured Proof / Response Snippet:**  ",
                f"```\n{_md_fence(snippet)}\n```",
                "",
            ]
        lines += [
            "**Impact:**  ",
            impact,
            "",
            "**Remediation:**  ",
            remediation,
            "",
            "---", "",
        ]

    scenario_list = scenarios if scenarios is not None else (
        (posture_report or {}).get("recommended_scenarios") if isinstance(posture_report, dict) else None
    )
    if scenario_list:
        lines += ["## Tailored Edge-Case & Defensive Verification Scenarios", ""]
        for sc in scenario_list:
            lines.append(
                f"- **[{_md_cell(sc.get('rarity', 'common').upper())}] {_md_cell(sc.get('id', ''))} — {_md_cell(sc.get('title', ''))}** "
                f"(`{_md_cell(sc.get('owasp_cwe', ''))}`): {_md_cell(sc.get('signal', ''))}"
            )
        lines.append("")

    return "\n".join(lines)


# ── HackerOne Format ───────────────────────────────────────────────────────────

def _split_target_url(raw_url: str) -> tuple[str, str]:
    """Parse a URL or host/path string into (netloc, path_and_query), safely handling [REDACTED*] tokens."""
    s = str(raw_url or "").strip()
    if not s:
        return "", "/"
    tokens: list[tuple[str, str]] = []

    def _swap_tok(match: re.Match) -> str:
        ph = f"redactedtok{len(tokens)}.invalid"
        tokens.append((ph, match.group(0)))
        return ph

    parse_in = re.sub(r"\[REDACTED(?:-[A-Z0-9]+)?\]", _swap_tok, s)
    try:
        if parse_in.startswith("//"):
            parsed = urlsplit(f"https:{parse_in}")
        elif re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", parse_in):
            parsed = urlsplit(parse_in)
        elif parse_in.startswith(("/", "?", "#")):
            parsed = urlsplit(parse_in)
        else:
            parsed = urlsplit(f"https://{parse_in}")
        path = parsed.path or "/"
        if not path.startswith("/"):
            path = f"/{path}"
        path_and_query = path + (f"?{parsed.query}" if parsed.query else "")
        netloc = parsed.netloc.rsplit("@", 1)[-1]
    except ValueError:
        return _scrub_report_text(s), "/"

    for ph, orig in tokens:
        netloc = netloc.replace(ph, orig)
        path_and_query = path_and_query.replace(ph, orig)
    return _scrub_report_text(netloc), _scrub_report_text(path_and_query)


def generate_hackerone(finding: dict, target: str) -> str:
    """Generate a single HackerOne-style report for one finding."""
    cvss = finding.get("cvss_score", finding.get("cvss", "N/A"))
    vuln_type = _scrub_report_text(_finding_type(finding) or "Vulnerability")
    title = _scrub_report_text(_finding_title(finding))
    safe_target = _scrub_report_text(target)
    url = _scrub_report_text(str(finding.get("url") or "").strip()) or safe_target
    param = _scrub_report_text(finding.get("parameter") or "N/A")
    payload = _md_fence(finding.get("payload") or "N/A")
    evidence = _md_fence(finding.get("evidence") or finding.get("description") or "")

    host, path_and_query = _split_target_url(url)
    if not host and safe_target:
        host, _ = _split_target_url(safe_target)

    return f"""# {title}

## Summary
{_get_impact(vuln_type, title)}

A {vuln_type} finding was observed at `{url}` in the `{param}` parameter. This could allow an unauthorized party to {_get_attacker_action(vuln_type)}.

## Severity
**{finding.get('severity', 'MEDIUM')}** (CVSS {cvss})

## Steps To Reproduce
1. Open the following URL in a browser or HTTP client:
   ```
   {url}
   ```
2. Inspect parameter `{param}` with audit input:
   ```
   {payload}
   ```
3. Observe that {evidence or 'the application exhibits the reported defensive issue'}.

## Proof of Concept
**Request:**
```http
GET {path_and_query} HTTP/1.1
Host: {host}
User-Agent: Mozilla/5.0

```

**Audit Input:**
```
{payload}
```

**Evidence:**
{evidence}

## Impact
{_get_impact(vuln_type, title)}

Potential security impact:
- {_get_attacker_action(vuln_type).capitalize()}
- Potentially increase exposure of sensitive application data or controls

## Remediation
{_get_remediation(vuln_type, title)}

## References
- https://owasp.org/Top10/
- https://cwe.mitre.org/
"""


# ── Bugcrowd Format ────────────────────────────────────────────────────────────

def generate_bugcrowd(finding: dict, target: str) -> str:
    """Generate a Bugcrowd-style assessment summary."""
    vuln_type = _scrub_report_text(_finding_type(finding) or "Vulnerability")
    title = _scrub_report_text(_finding_title(finding))
    url = _scrub_report_text(finding.get("url", target))
    param = _scrub_report_text(finding.get("parameter", "N/A"))
    payload = _md_fence(finding.get("payload", "N/A"))
    evidence = _scrub_report_text(
        finding.get("evidence") or finding.get("description") or "The application exhibits the reported security misconfiguration."
    )

    return f"""**Title:** {title}

**VRT Category:** {_get_vrt_category(vuln_type, title)}

**Severity:** {_scrub_report_text(finding.get('severity', 'MEDIUM'))} (CVSS {finding.get('cvss_score', finding.get('cvss', 'N/A'))})

---

**Description:**
{_get_impact(vuln_type, title)}

This issue was observed at `{_md_cell(url)}` via parameter `{_md_cell(param)}`.

---

**Verification Details:**
1. Inspect the following endpoint:
```
GET {url}
Parameter: {param}={payload}
```
2. Observe the response contains evidence of the condition.

**Expected Result:**
The application should enforce proper validation, encoding, or security controls.

**Actual Result:**
{evidence}

---

**Evidence Summary:**
Parameter: `{_md_cell(param)}`
Verification Vector: `{_md_cell(payload)}`
Evidence: {evidence}

---

**Remediation:**
{_get_remediation(vuln_type, title)}
"""


# ── Intigriti Format ───────────────────────────────────────────────────────────

def generate_intigriti(finding: dict, target: str) -> str:
    """Generate an Intigriti-style assessment summary."""
    vuln_type = _scrub_report_text(_finding_type(finding) or "Vulnerability")
    title = _scrub_report_text(_finding_title(finding))
    url = _scrub_report_text(finding.get("url", target))
    param = _scrub_report_text(finding.get("parameter", "N/A"))
    payload = _md_fence(finding.get("payload", "N/A"))
    evidence = _scrub_report_text(finding.get("evidence") or finding.get("description") or "Condition confirmed")

    return f"""## Security Finding Report

**Title:** {title}
**Type:** {vuln_type}
**Severity:** {_scrub_report_text(finding.get('severity', 'MEDIUM'))}
**CVSS Score:** {finding.get('cvss_score', finding.get('cvss', 'N/A'))}

---

### Description
{_get_impact(vuln_type, title)}

### Affected Endpoint
- **URL:** `{_md_cell(url)}`
- **Parameter:** `{_md_cell(param)}`
- **Method:** GET

### Verification Summary

**Audit Input:**
```
{payload}
```

**Observation Steps:**
1. Navigate to `{_md_cell(url)}`
2. Evaluate parameter `{_md_cell(param)}` with `{_md_cell(payload)}`
3. Result: {evidence}

### Impact
{_get_impact(vuln_type, title)}

### Suggested Fix
{_get_remediation(vuln_type, title)}

### References
- OWASP: https://owasp.org
"""


# ── JSON Generator ─────────────────────────────────────────────────────────────

def generate_json_report(
    findings: list[dict],
    target: str,
    session_notes: str = "",
    security_headers: dict | None = None,
    posture_report: dict | None = None,
    scenarios: list[dict] | None = None,
) -> dict:
    """Build a structured JSON-serializable defensive assessment report."""
    clean_findings = deduplicate_findings(sort_findings(findings or []))
    severity_counts = {}
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = sum(1 for f in clean_findings if str(f.get("severity", "INFO")).upper() == sev)
        if count:
            severity_counts[sev] = count

    defensive_grade = resolve_defensive_grade(
        clean_findings, security_headers=security_headers, posture_report=posture_report
    )
    executive_summary = _build_executive_summary(
        clean_findings, target, defensive_grade, security_headers=security_headers, posture_report=posture_report
    )
    remediation_plan = build_remediation_plan(clean_findings, posture_report=posture_report)

    enriched_findings = []
    for f in clean_findings:
        vtype = _finding_type(f)
        title = _finding_title(f)
        enriched = dict(f)
        enriched["owasp_cwe"] = _get_owasp_cwe(vtype, title)
        enriched["impact"] = _get_impact(vtype, title)
        enriched["remediation"] = _get_remediation(vtype, title)
        enriched["verification_status"] = f.get("verification_status") or "Passive / Configuration Check"
        if f.get("evidence_snippet"):
            enriched["evidence_snippet"] = f["evidence_snippet"]
        enriched_findings.append(enriched)

    report = {
        "target": target,
        "generated_at": datetime.now().isoformat(),
        "defensive_grade": defensive_grade,
        "executive_summary": executive_summary,
        "total_findings": len(clean_findings),
        "severity_counts": severity_counts,
        "remediation_plan": remediation_plan,
        "findings": enriched_findings,
    }
    if session_notes:
        report["session_notes"] = session_notes
    if security_headers:
        report["security_headers"] = {
            "grade": security_headers.get("grade", "N/A"),
            "score": security_headers.get("score", 0),
            "present": security_headers.get("present", []),
            "missing": security_headers.get("missing", []),
            "summary": security_headers.get("summary", ""),
        }
    if posture_report:
        report["posture_scorecard"] = posture_report.get("scorecard", {})
        report["tls"] = posture_report.get("tls", {})
        report["email_posture"] = posture_report.get("email_posture", {})
        report["well_known"] = posture_report.get("well_known", {})
        report["html_assets"] = posture_report.get("html_assets", {})
    scenario_list = scenarios if scenarios is not None else (
        (posture_report or {}).get("recommended_scenarios") if isinstance(posture_report, dict) else None
    )
    if scenario_list:
        report["recommended_scenarios"] = scenario_list
    return _scrub_report_obj(report)


# ── Full HTML Report ───────────────────────────────────────────────────────────

def generate_html(
    findings: list[dict],
    target: str,
    session_notes: str = "",
    security_headers: dict | None = None,
    posture_report: dict | None = None,
    scenarios: list[dict] | None = None,
) -> str:
    """Generate a doctor-ready defensive assessment HTML report. All untrusted values are HTML-escaped."""
    clean_findings = deduplicate_findings(sort_findings(findings or []))
    grade_info = resolve_defensive_grade(
        clean_findings, security_headers=security_headers, posture_report=posture_report
    )
    exec_summary = _build_executive_summary(
        clean_findings, target, grade_info, security_headers=security_headers, posture_report=posture_report
    )
    remediation_plan = build_remediation_plan(clean_findings, posture_report=posture_report)

    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    counts = {}
    for f in clean_findings:
        s = str(f.get("severity", "INFO")).upper()
        counts[s] = counts.get(s, 0) + 1

    # Build findings HTML — ALL user/target content is HTML-escaped
    findings_html = ""
    if not clean_findings:
        findings_html = (
            '<div class="panel"><p class="evidence-text">'
            "No security findings were detected during this defensive assessment."
            "</p></div>"
        )
    for i, f in enumerate(clean_findings, 1):
        sev = str(f.get("severity", "INFO")).upper()
        color = SEVERITY_COLORS.get(sev, "#888")
        cvss = f.get("cvss_score", f.get("cvss", "N/A"))
        raw_type = _finding_type(f)
        raw_title = _finding_title(f)

        # CRITICAL: escape all content that came from targets, inputs, or findings
        safe_title     = esc(raw_title)
        safe_url       = esc(f.get("url", ""))
        safe_param     = esc(f.get("parameter", "") or "N/A")
        safe_vector    = esc(f.get("payload", "") or "Passive / Configuration Check")
        safe_evidence  = esc(f.get("evidence") or f.get("description") or "Verified during defensive audit.")
        raw_ver_status = str(f.get("verification_status") or "Passive / Configuration Check")
        safe_ver_status = esc(raw_ver_status)
        ver_lower = raw_ver_status.lower()
        ver_cls = (
            "verify-unconfirmed"
            if ("unconfirmed" in ver_lower or "unverified" in ver_lower)
            else ("verify-confirmed" if ("confirmed" in ver_lower or "verified" in ver_lower) else "verify-passive")
        )
        raw_snippet    = str(f.get("evidence_snippet") or "").strip()
        snippet_block  = (
            f'<div class="finding-section"><label>Captured Proof / Response Snippet</label>'
            f'<div class="code-block vector-block">{esc(raw_snippet)}</div></div>'
            if raw_snippet
            else ""
        )
        safe_type      = esc(raw_type)
        safe_owasp_cwe = esc(_get_owasp_cwe(raw_type, raw_title))
        safe_impact    = esc(_get_impact(raw_type, raw_title))
        safe_remed     = esc(_get_remediation(raw_type, raw_title))

        findings_html += f"""
        <div class="finding-card" id="finding-{i}">
            <div class="finding-header">
                <span class="finding-num">#{i}</span>
                <span class="finding-title">{safe_title}</span>
                <span class="verify-badge {ver_cls}">{safe_ver_status}</span>
                <span class="severity-badge" style="background:{color}">{esc(sev)}</span>
            </div>
            <div class="finding-body">
                <div class="finding-meta">
                    <div class="meta-item"><label>Type</label><span>{safe_type}</span></div>
                    <div class="meta-item"><label>OWASP / CWE</label><span>{safe_owasp_cwe}</span></div>
                    <div class="meta-item"><label>CVSS</label><span>{esc(str(cvss))}</span></div>
                    <div class="meta-item"><label>Parameter</label><code>{safe_param}</code></div>
                </div>
                <div class="finding-section">
                    <label>Affected URL</label>
                    <div class="code-block url-block">{safe_url}</div>
                </div>
                <div class="finding-section">
                    <label>Verification Vector / Audit Detail (escaped &mdash; safe to view)</label>
                    <div class="code-block vector-block">{safe_vector}</div>
                </div>
                {snippet_block}
                <div class="finding-section">
                    <label>Evidence / Observation</label>
                    <p class="evidence-text">{safe_evidence}</p>
                </div>
                <div class="finding-grid-2">
                    <div class="finding-section">
                        <label>Impact</label>
                        <p>{safe_impact}</p>
                    </div>
                    <div class="finding-section">
                        <label>Remediation</label>
                        <p>{safe_remed}</p>
                    </div>
                </div>
            </div>
        </div>"""

    # Summary bars
    summary_html = ""
    total = len(clean_findings) or 1
    for sev, color in SEVERITY_COLORS.items():
        count = counts.get(sev, 0)
        if count:
            pct = (count / total) * 100
            summary_html += f"""
            <div class="sev-row">
                <span class="sev-label">{sev}</span>
                <div class="sev-bar-wrap">
                    <div class="sev-bar" style="width:{pct:.0f}%;background:{color}"></div>
                </div>
                <span class="sev-count" style="color:{color}">{count}</span>
            </div>"""
    if not summary_html:
        summary_html = '<p class="muted-note">No findings recorded across severity tiers.</p>'

    stat_cards = "".join(
        f'<div class="stat-card"><div class="stat-num" style="color:{SEVERITY_COLORS.get(s,"#888")}">'
        f'{counts.get(s,0)}</div><div class="stat-label">{s}</div></div>'
        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    )

    grade_letter = esc(grade_info["grade"])
    grade_score = esc(str(grade_info["score"]))
    grade_label = esc(grade_info["rating_label"])
    grade_summary = esc(grade_info["summary"])
    grade_color = GRADE_COLORS.get(grade_info["grade"], "#3B82F6")

    grade_banner = f"""
<div class="grade-banner" style="border-left:4px solid {grade_color}">
  <div class="grade-badge" style="background:{grade_color}">{grade_letter}</div>
  <div class="grade-details">
    <div class="grade-headline">Overall Defensive Grade: {grade_letter} ({grade_score}/100) &mdash; {grade_label}</div>
    <p class="evidence-text">{grade_summary}</p>
  </div>
</div>"""

    exec_panel = f"""
<div class="panel">
  <div class="panel-title">Executive Summary</div>
  <p class="exec-text">{esc(exec_summary)}</p>
</div>"""

    rem_rows = ""
    for item in remediation_plan:
        prio = item["priority"]
        prio_cls = (
            "prio-immediate" if prio == "Immediate"
            else ("prio-short" if prio == "Short-Term" else "prio-hardening")
        )
        sev_col = SEVERITY_COLORS.get(item["severity"], "#64748B")
        rem_rows += f"""
        <div class="rem-item">
          <div class="rem-head">
            <span class="prio-badge {prio_cls}">{esc(prio)}</span>
            <span class="severity-badge" style="background:{sev_col}">{esc(item['severity'])}</span>
            <span class="rem-title">{esc(item['title'])}</span>
            <span class="rem-cwe">{esc(item['owasp_cwe'])}</span>
          </div>
          <p class="rem-action">{esc(item['action'])}</p>
        </div>"""
    if not rem_rows:
        rem_rows = '<p class="muted-note">No corrective actions required at this time.</p>'

    remediation_panel = f"""
<div class="panel">
  <div class="panel-title">Prioritized Remediation Plan</div>
  {rem_rows}
</div>"""

    scenario_list = scenarios if scenarios is not None else (
        (posture_report or {}).get("recommended_scenarios") if isinstance(posture_report, dict) else None
    )
    scenario_panel = ""
    if scenario_list:
        sc_items = "".join(
            f'<div class="rem-item">'
            f'<span class="prio-badge prio-short">{esc(str(sc.get("rarity", "")).upper())}</span> '
            f'<strong>{esc(str(sc.get("id", "")))} &mdash; {esc(str(sc.get("title", "")))}</strong> '
            f'<span class="rem-cwe">({esc(str(sc.get("owasp_cwe", "")))})</span>'
            f'<div class="evidence-text" style="margin-top:.35rem">{esc(str(sc.get("signal", "")))}</div>'
            f'</div>'
            for sc in scenario_list
        )
        scenario_panel = f"""
<div class="panel">
  <div class="panel-title">Tailored Edge-Case &amp; Defensive Verification Scenarios</div>
  {sc_items}
</div>"""

    sec_header_panel = ""
    if security_headers:
        grade = esc(security_headers.get("grade", "N/A"))
        score = esc(str(security_headers.get("score", 0)))
        summary_text = esc(security_headers.get("summary", ""))
        present_badges = "".join(
            f'<span class="hdr-badge hdr-present">✓ {esc(h)}</span>'
            for h in security_headers.get("present", [])
        ) or '<span class="muted-note">None detected</span>'
        missing_badges = "".join(
            f'<span class="hdr-badge hdr-missing">✗ {esc(h)}</span>'
            for h in security_headers.get("missing", [])
        ) or '<span class="muted-note">None missing</span>'
        sec_header_panel = f"""
<div class="panel">
  <div class="panel-title">Security Header Grade &mdash; {grade} ({score}%)</div>
  <p class="evidence-text" style="margin-bottom:.9rem">{summary_text}</p>
  <div class="finding-grid-2">
    <div><div class="panel-title" style="margin-bottom:.5rem">Present</div><div class="hdr-list">{present_badges}</div></div>
    <div><div class="panel-title" style="margin-bottom:.5rem">Missing</div><div class="hdr-list">{missing_badges}</div></div>
  </div>
</div>"""

    notes_panel = ""
    if session_notes:
        notes_panel = f"""
<div class="panel">
  <div class="panel-title">Assessment Notes</div>
  <p class="evidence-text">{esc(session_notes)}</p>
</div>"""

    posture_panel = ""
    if posture_report:
        sc = posture_report.get("scorecard", {})
        tls = posture_report.get("tls", {})
        email_p = posture_report.get("email_posture", {})
        wk = posture_report.get("well_known", {})
        p_grade = esc(sc.get("grade", "N/A"))
        p_score = esc(str(sc.get("score", 0)))
        tls_proto = esc(tls.get("protocol") or "N/A")
        tls_days = tls.get("days_remaining")
        tls_exp = esc(f"{tls.get('expires_at')} ({tls_days}d left)" if tls.get("expires_at") else "N/A")
        spf_badge = '<span class="hdr-badge hdr-present">✓ SPF</span>' if email_p.get("spf") else '<span class="hdr-badge hdr-missing">✗ SPF</span>'
        dmarc_badge = '<span class="hdr-badge hdr-present">✓ DMARC</span>' if email_p.get("dmarc") else '<span class="hdr-badge hdr-missing">✗ DMARC</span>'
        sec_txt_badge = '<span class="hdr-badge hdr-present">✓ security.txt</span>' if wk.get("security_txt") else '<span class="hdr-badge hdr-missing">✗ security.txt</span>'
        robots_badge = '<span class="hdr-badge hdr-present">✓ robots.txt</span>' if wk.get("robots_txt") else '<span class="hdr-badge hdr-missing">✗ robots.txt</span>'
        posture_panel = f"""
<div class="panel">
  <div class="panel-title">Defensive Posture Scorecard (v2.0) &mdash; Grade {p_grade} ({p_score}/100)</div>
  <div class="finding-grid-2">
    <div>
      <p class="evidence-text"><strong>TLS Protocol:</strong> {tls_proto} &nbsp;|&nbsp; <strong>Expires:</strong> {tls_exp}</p>
    </div>
    <div class="hdr-list">{spf_badge}{dmarc_badge}{sec_txt_badge}{robots_badge}</div>
  </div>
</div>"""

    toc_html = "".join(
        f'<a href="#finding-{i+1}">{esc(_finding_type(f) or "Finding")} #{i+1}</a>'
        for i, f in enumerate(clean_findings[:30])
    ) or '<span class="muted-note">No findings to index</span>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Defensive Security Assessment Report — {esc(target)}</title>
<!-- Content Security Policy: blocks any injected scripts -->
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'none'; style-src 'unsafe-inline'; font-src https://fonts.googleapis.com https://fonts.gstatic.com;">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
<style>
  :root {{
    --bg:#0f172a; --surface:#1e293b; --surface2:#162032;
    --border:#2d3b4e; --text:#e2e8f0; --muted:#94a3b8;
    --accent:#3B82F6; --green:#10B981; --red:#EF4444;
    --orange:#F97316; --yellow:#EAB308;
  }}
  *{{margin:0;padding:0;box-sizing:border-box}}
  body{{font-family:'Inter',sans-serif;background:var(--bg);color:var(--text);padding:2rem;min-height:100vh;line-height:1.55;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}}
  a{{color:var(--accent)}}

  .report-header{{
    background:linear-gradient(135deg,#1e293b,#0f172a);
    border:1px solid var(--border);border-radius:16px;
    padding:2rem;margin-bottom:1.5rem;position:relative;overflow:hidden;
    box-shadow:0 8px 28px rgba(2,6,23,.42),inset 0 1px 0 rgba(255,255,255,.04);
  }}
  .report-header::before{{
    content:'';position:absolute;top:0;left:0;right:0;height:3px;
    background:linear-gradient(90deg,#10B981,#3B82F6,#EAB308,#EF4444);
  }}
  .report-header h1{{font-size:1.8rem;margin-bottom:.5rem;text-wrap:balance}}
  .report-meta{{color:var(--muted);font-size:.9rem;margin-top:.5rem}}
  .report-meta span{{margin-right:1.5rem}}

  .grade-banner{{
    display:flex;align-items:center;gap:1.25rem;
    background:var(--surface);border:1px solid var(--border);border-radius:12px;
    padding:1.25rem 1.5rem;margin-bottom:1.5rem;
  }}
  .grade-badge{{
    min-width:64px;height:64px;border-radius:12px;
    display:flex;align-items:center;justify-content:center;
    font-size:1.8rem;font-weight:800;color:#fff;flex-shrink:0;
  }}
  .grade-headline{{font-size:1.05rem;font-weight:700;margin-bottom:.3rem}}
  .exec-text{{color:var(--text);line-height:1.65}}

  .stats-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem;margin-bottom:1.5rem}}
  .stat-card{{background:var(--surface);border:1px solid var(--border);border-radius:12px;
    padding:1.2rem;text-align:center;box-shadow:0 4px 14px rgba(2,6,23,.28),inset 0 1px 0 rgba(255,255,255,.03)}}
  .stat-num{{font-size:2.2rem;font-weight:700;font-variant-numeric:tabular-nums}}
  .stat-label{{color:var(--muted);font-size:.8rem;margin-top:.3rem;font-weight:600;letter-spacing:.05em}}

  .panel{{background:var(--surface);border:1px solid var(--border);border-radius:14px;
    padding:1.5rem;margin-bottom:1.5rem;box-shadow:0 4px 16px rgba(2,6,23,.32),inset 0 1px 0 rgba(255,255,255,.04)}}
  .panel-title{{font-size:.85rem;font-weight:700;color:var(--muted);
    text-transform:uppercase;letter-spacing:.1em;margin-bottom:1rem}}

  .rem-item{{padding:.85rem 1rem;border:1px solid var(--border);border-radius:8px;
    background:var(--surface2);margin-bottom:.75rem}}
  .rem-item:last-child{{margin-bottom:0}}
  .rem-head{{display:flex;flex-wrap:wrap;align-items:center;gap:.6rem;margin-bottom:.4rem}}
  .rem-title{{font-weight:600;font-size:.95rem;flex:1}}
  .rem-cwe{{font-family:'JetBrains Mono',monospace;font-size:.75rem;color:var(--muted)}}
  .rem-action{{color:var(--text);font-size:.9rem;line-height:1.55}}
  .prio-badge{{padding:.2rem .6rem;border-radius:6px;font-size:.72rem;font-weight:700;text-transform:uppercase}}
  .prio-immediate{{background:rgba(239,68,68,.18);color:#fca5a5;border:1px solid rgba(239,68,68,.4)}}
  .prio-short{{background:rgba(234,179,8,.18);color:#fde047;border:1px solid rgba(234,179,8,.4)}}
  .prio-hardening{{background:rgba(59,130,246,.18);color:#93c5fd;border:1px solid rgba(59,130,246,.4)}}

  .sev-row{{display:flex;align-items:center;gap:1rem;margin-bottom:.6rem}}
  .sev-label{{font-size:.8rem;font-weight:600;color:var(--muted);width:80px}}
  .sev-bar-wrap{{flex:1;background:var(--surface2);border-radius:4px;height:8px}}
  .sev-bar{{height:8px;border-radius:4px}}
  .sev-count{{font-weight:700;width:35px;text-align:right;font-variant-numeric:tabular-nums}}

  .finding-card{{background:var(--surface);border:1px solid var(--border);
    border-radius:12px;margin-bottom:1rem;overflow:hidden;
    box-shadow:0 4px 14px rgba(2,6,23,.28),inset 0 1px 0 rgba(255,255,255,.03);
    transition:border-color 150ms cubic-bezier(.2,0,0,1)}}
  .finding-header{{display:flex;align-items:center;gap:1rem;
    padding:1rem 1.5rem;background:var(--surface2);border-bottom:1px solid var(--border)}}
  .finding-num{{color:var(--muted);font-size:.9rem;font-weight:600;min-width:30px;font-variant-numeric:tabular-nums}}
  .finding-title{{flex:1;font-weight:600;font-size:1rem}}
  .severity-badge{{padding:.25rem .8rem;border-radius:20px;
    font-size:.75rem;font-weight:700;color:#fff}}
  .verify-badge{{padding:.22rem .65rem;border-radius:20px;font-size:.72rem;font-weight:700;border:1px solid var(--border)}}
  .verify-confirmed{{color:#34d399;background:rgba(16,185,129,.14);border-color:rgba(16,185,129,.4)}}
  .verify-unconfirmed{{color:#fbbf24;background:rgba(234,179,8,.14);border-color:rgba(234,179,8,.4)}}
  .verify-passive{{color:#93c5fd;background:rgba(59,130,246,.14);border-color:rgba(59,130,246,.4)}}
  .finding-body{{padding:1.5rem}}
  .finding-meta{{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem;margin-bottom:1.2rem}}
  .meta-item label{{font-size:.75rem;color:var(--muted);display:block;
    text-transform:uppercase;letter-spacing:.05em;margin-bottom:.3rem}}
  .meta-item span,.meta-item code{{font-weight:600;font-family:'JetBrains Mono',monospace;font-size:.82rem;word-break:break-word}}
  .finding-section{{margin-bottom:1.2rem}}
  .finding-section>label{{font-size:.75rem;font-weight:700;color:var(--muted);
    display:block;text-transform:uppercase;letter-spacing:.05em;margin-bottom:.5rem}}
  .finding-section p{{line-height:1.6;color:var(--text)}}
  .finding-grid-2{{display:grid;grid-template-columns:1fr 1fr;gap:1.5rem}}

  .code-block{{
    font-family:'JetBrains Mono',monospace;font-size:.85rem;
    background:var(--surface2);border:1px solid var(--border);
    border-radius:8px;padding:.8rem 1rem;
    word-break:break-all;white-space:pre-wrap;
    user-select:all;
  }}
  .url-block{{color:#60a5fa}}
  .vector-block{{color:#cbd5e1}}
  .evidence-text{{color:var(--muted);line-height:1.6}}

  .toc{{display:flex;flex-wrap:wrap;gap:.5rem;margin-bottom:1rem}}
  .toc a{{
    display:inline-flex;align-items:center;min-height:40px;
    padding:.35rem .85rem;border-radius:8px;font-size:.8rem;font-weight:600;
    text-decoration:none;border:1px solid var(--border);color:var(--muted);
    transition:border-color 150ms cubic-bezier(.2,0,0,1),color 150ms cubic-bezier(.2,0,0,1),transform 120ms cubic-bezier(.2,0,0,1);
  }}
  .toc a:active{{transform:scale(.96)}}
  .toc a:focus-visible{{outline:2px solid var(--accent);outline-offset:2px}}
  @media(hover:hover)and(pointer:fine){{
    .finding-card:hover{{border-color:var(--accent)}}
    .toc a:hover{{border-color:var(--accent);color:var(--accent)}}
  }}
  @media(pointer:coarse){{
    .toc a{{min-height:44px}}
  }}
  @media(prefers-reduced-motion:reduce){{
    .finding-card,.toc a{{transition:none}}
    .toc a:active{{transform:none}}
  }}

  .hdr-list{{display:flex;flex-wrap:wrap;gap:.4rem}}
  .hdr-badge{{padding:.25rem .6rem;border-radius:6px;font-size:.78rem;font-family:'JetBrains Mono',monospace;border:1px solid var(--border)}}
  .hdr-present{{color:var(--green);background:rgba(16,185,129,.12);border-color:rgba(16,185,129,.35)}}
  .hdr-missing{{color:var(--red);background:rgba(239,68,68,.12);border-color:rgba(239,68,68,.35)}}
  .muted-note{{color:var(--muted);font-size:.85rem}}

  footer{{text-align:center;color:var(--muted);font-size:.8rem;margin-top:3rem;
    padding-top:1rem;border-top:1px solid var(--border)}}

  @media(max-width:768px){{
    .stats-grid,.finding-meta{{grid-template-columns:repeat(2,1fr)}}
    .finding-grid-2{{grid-template-columns:1fr}}
    .grade-banner{{flex-direction:column;align-items:flex-start}}
  }}

  @media print {{
    body{{background:#ffffff;color:#0f172a;padding:0.5in;font-size:11pt}}
    .report-header,.grade-banner,.stat-card,.panel,.finding-card,.rem-item,.code-block,.finding-header{{
      background:#ffffff !important;color:#0f172a !important;border-color:#cbd5e1 !important;
      box-shadow:none !important;
    }}
    .panel,.finding-card,.grade-banner,.rem-item{{break-inside:avoid;page-break-inside:avoid}}
    .evidence-text,.report-meta,.panel-title,.meta-item label,.finding-section>label,.rem-cwe,footer{{color:#475569 !important}}
    .url-block,.vector-block{{color:#0f172a !important}}
    .severity-badge,.grade-badge,.prio-badge,.hdr-badge{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
    .prio-immediate{{color:#991b1b !important;background:#fee2e2 !important}}
    .prio-short{{color:#854d0e !important;background:#fef9c3 !important}}
    .prio-hardening{{color:#1e40af !important;background:#dbeafe !important}}
    .toc{{display:none}}
  }}
</style>
</head>
<body>

<div class="report-header">
  <h1>Defensive Security Assessment Report</h1>
  <div class="report-meta">
    <span>Target: <strong>{esc(target)}</strong></span>
    <span>{now}</span>
    <span>{len(clean_findings)} Finding{'s' if len(clean_findings)!=1 else ''} (deduplicated)</span>
  </div>
</div>

{grade_banner}
{exec_panel}
<div class="stats-grid">{stat_cards}</div>
{posture_panel}
{sec_header_panel}
{notes_panel}
<div class="panel">
  <div class="panel-title">Severity Distribution</div>
  {summary_html}
</div>
{remediation_panel}

<div class="panel">
  <div class="panel-title">Quick Navigation</div>
  <div class="toc">
    {toc_html}
  </div>
</div>

<div class="panel-title" style="margin-bottom:.8rem">Detailed Findings</div>
{findings_html}
{scenario_panel}

<footer>
  Generated by BugHunter AI v2.0 &mdash; Defensive Security Auditing Workstation (For authorized internal assessments only).<br>
  All verification content is HTML-escaped and safe to view. A strict Content Security Policy (script-src 'none') blocks script execution.
</footer>

</body>
</html>"""


# ── Export Functions ───────────────────────────────────────────────────────────

def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_symlink_or_reparse(path: str) -> bool:
    if not isinstance(path, (str, os.PathLike)):
        return True
    try:
        s = os.fspath(path)
    except (TypeError, ValueError):
        return True
    if not isinstance(s, str) or not s.strip() or _has_control_chars(s):
        return True
    try:
        if os.path.islink(s):
            return True
        st = os.lstat(s)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    if not (getattr(st, "st_file_attributes", 0) & 0x400):
        return False
    tag = getattr(st, "st_reparse_tag", 0)
    return tag in (0, 0xA0000003, 0xA000000C)


def _has_symlink_or_reparse_ancestor(path: str) -> bool:
    if not isinstance(path, (str, os.PathLike)):
        return True
    s = os.fspath(path)
    if not s.strip() or _has_control_chars(s):
        return True
    try:
        cur = os.path.abspath(s)
    except (OSError, ValueError):
        return True
    while True:
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        if _is_symlink_or_reparse(cur):
            return True
        cur = parent
    return False


def _atomic_write_text(path: str, content: str) -> None:
    import tempfile

    if not isinstance(path, (str, os.PathLike)):
        raise ValueError("Invalid output path")
    raw_path = os.fspath(path)
    if not raw_path.strip() or _has_control_chars(raw_path):
        raise ValueError("Invalid output path (empty or contains control characters)")
    if _is_symlink_or_reparse(raw_path) or _has_symlink_or_reparse_ancestor(raw_path):
        raise ValueError(f"Refusing to overwrite or traverse symlink/reparse path: {_scrub_report_text(raw_path)}")
    parent = os.path.dirname(os.path.abspath(raw_path)) or "."
    if _is_symlink_or_reparse(parent):
        raise ValueError(f"Refusing to write inside symlink or reparse directory: {_scrub_report_text(parent)}")
    os.makedirs(parent, exist_ok=True)
    if _has_symlink_or_reparse_ancestor(raw_path) or _is_symlink_or_reparse(parent):
        raise ValueError(f"Refusing to write inside symlink or reparse directory: {_scrub_report_text(parent)}")
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".rep_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if _is_symlink_or_reparse(raw_path) or _has_symlink_or_reparse_ancestor(raw_path):
            raise ValueError(f"Refusing to overwrite or traverse symlink/reparse path: {_scrub_report_text(raw_path)}")
        os.replace(tmp_path, raw_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def read_safe_text_file(
    path: str,
    *,
    max_bytes: int = 2 * 1024 * 1024,
    encoding: str = "utf-8",
    label: str = "file",
) -> str:
    """Safely read a regular local text file enforcing symlink/reparse, S_ISREG, and bounded byte limits."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"Invalid {label} path")
    raw = os.fspath(path)
    if not raw.strip() or _has_control_chars(raw):
        raise ValueError(f"Invalid {label} path (empty or contains control characters)")
    if _is_symlink_or_reparse(raw) or _has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Refusing to read symlink/reparse {label}: {_scrub_report_text(raw)}")
    st_pre = os.lstat(raw)
    st_pre_mode = getattr(st_pre, "st_mode", None)
    if st_pre_mode is not None and not stat.S_ISREG(st_pre_mode):
        raise ValueError(f"{label} is not a regular file: {_scrub_report_text(raw)}")
    if st_pre.st_size > max_bytes:
        raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
    if _is_symlink_or_reparse(raw) or _has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Refusing to read symlink/reparse {label}: {_scrub_report_text(raw)}")
    with open(raw, "rb") as fh:
        st_fd = os.fstat(fh.fileno())
        if not stat.S_ISREG(st_fd.st_mode):
            raise ValueError(f"{label} is not a regular file: {_scrub_report_text(raw)}")
        pre_ino = getattr(st_pre, "st_ino", 0)
        fd_ino = getattr(st_fd, "st_ino", 0)
        pre_dev = getattr(st_pre, "st_dev", 0)
        fd_dev = getattr(st_fd, "st_dev", 0)
        if pre_ino and fd_ino and (pre_ino != fd_ino or pre_dev != fd_dev):
            raise ValueError(f"{label} modified concurrently during open: {_scrub_report_text(raw)}")
        fd_size = getattr(st_fd, "st_size", 0)
        if isinstance(fd_size, int) and not isinstance(fd_size, bool) and fd_size > max_bytes:
            raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
    try:
        return data.decode(encoding)
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not valid {encoding}") from exc


def export_report(
    findings: list[dict],
    target: str,
    output_dir: str,
    session_notes: str = "",
    fmt: str = "html",
    security_headers: dict | None = None,
    posture_report: dict | None = None,
) -> dict:
    if _is_symlink_or_reparse(output_dir) or _has_symlink_or_reparse_ancestor(output_dir):
        raise ValueError(f"Refusing to export report into symlink or reparse directory: {_scrub_report_text(output_dir)}")
    os.makedirs(output_dir, exist_ok=True)
    if _is_symlink_or_reparse(output_dir) or _has_symlink_or_reparse_ancestor(output_dir):
        raise ValueError(f"Refusing to export report into symlink or reparse directory: {_scrub_report_text(output_dir)}")
    safe_target = _scrub_report_text(target or "")
    raw_slug = re.sub(r"^https?://", "", safe_target, flags=re.IGNORECASE)
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", raw_slug).strip("_") or "target"
    ts = datetime.now().strftime("%Y%m%d_%H%M")

    paths = {}

    # Always generate HTML + Markdown + JSON + SARIF
    md_path   = os.path.join(output_dir, f"report_{slug}_{ts}.md")
    html_path = os.path.join(output_dir, f"report_{slug}_{ts}.html")
    json_path = os.path.join(output_dir, f"report_{slug}_{ts}.json")
    sarif_path = os.path.join(output_dir, f"report_{slug}_{ts}.sarif")

    _atomic_write_text(
        md_path,
        generate_markdown(findings, target, session_notes, security_headers=security_headers, posture_report=posture_report),
    )
    _atomic_write_text(
        html_path,
        generate_html(findings, target, session_notes, security_headers=security_headers, posture_report=posture_report),
    )
    _atomic_write_text(
        json_path,
        json.dumps(
            generate_json_report(findings, target, session_notes, security_headers=security_headers, posture_report=posture_report),
            indent=2,
            ensure_ascii=False,
            default=str,
        ),
    )
    _atomic_write_text(
        sarif_path,
        json.dumps(
            generate_sarif_report(findings, target),
            indent=2,
            ensure_ascii=False,
            default=str,
        ),
    )

    paths["markdown"] = md_path
    paths["html"] = html_path
    paths["json"] = json_path
    paths["sarif"] = sarif_path

    # Generate platform-specific templates for top 10 findings
    top_findings = deduplicate_findings(sort_findings(findings))[:10]

    for platform, gen_fn in [("hackerone", generate_hackerone),
                              ("bugcrowd", generate_bugcrowd),
                              ("intigriti", generate_intigriti)]:
        platform_dir = os.path.join(output_dir, platform)
        if _is_symlink_or_reparse(platform_dir) or _has_symlink_or_reparse_ancestor(platform_dir):
            raise ValueError(f"Refusing to export into symlink or reparse directory: {_scrub_report_text(platform_dir)}")
        os.makedirs(platform_dir, exist_ok=True)
        if _is_symlink_or_reparse(platform_dir) or _has_symlink_or_reparse_ancestor(platform_dir):
            raise ValueError(f"Refusing to export into symlink or reparse directory: {_scrub_report_text(platform_dir)}")
        for i, f in enumerate(top_findings, 1):
            p_path = os.path.join(platform_dir, f"finding_{i:02d}_{str(f.get('severity','')).lower()}.md")
            _atomic_write_text(p_path, gen_fn(f, target))
        paths[platform] = platform_dir

    return paths


# ── Helpers ────────────────────────────────────────────────────────────────────

def _get_vrt_category(vuln_type: str, title: str = "") -> str:
    categories = {
        "SQL Injection": "Server-Side Injection > SQL Injection",
        "Blind SQL Injection (Time-Based)": "Server-Side Injection > SQL Injection > Blind",
        "Cross-Site Scripting (XSS)": "Cross-Site Scripting (XSS) > Reflected",
        "Unencoded Input Reflection": "Cross-Site Scripting (XSS) > Unencoded Input Reflection",
        "Server-Side Request Forgery (SSRF)": "Server-Side Request Forgery",
        "Local File Inclusion (LFI)": "Sensitive Data Exposure > File Disclosure",
        "Sensitive File Exposure": "Sensitive Data Exposure > Exposed Configuration / Metadata",
        "Open Redirect": "Unvalidated Redirects and Forwards > Open Redirect",
        "Unvalidated Redirect": "Unvalidated Redirects and Forwards > Open Redirect",
        "Server-Side Template Injection (SSTI)": "Server-Side Injection > Server-Side Template Injection",
        "Missing Security Headers": "Misconfiguration > Application Misconfiguration",
        "CORS Misconfiguration": "Misconfiguration > Cross-Origin Resource Sharing (CORS)",
        "Insecure Cookie": "Broken Authentication > Insecure Cookie Handling",
        "Restricted Admin Interface": "Broken Access Control > Exposed Administrative Interface",
        "Forbidden Admin Panel": "Broken Access Control > Exposed Administrative Interface",
        "Insecure HTTP Method (TRACE)": "Misconfiguration > Insecure HTTP Method",
        "Verbose Error / Stack Trace Disclosure": "Sensitive Data Exposure > Detailed Error Messages / Stack Trace",
        "Directory Listing Enabled": "Misconfiguration > Directory Listing Enabled",
        "Missing Cache-Control on Sensitive Endpoint": "Misconfiguration > Missing Cache-Control",
        "Outdated Server Software Header": "Misconfiguration > Outdated Software Version Disclosure",
        "Known CVE": "Using Components with Known Vulnerabilities",
        "Exposed Secrets on GitHub": "Sensitive Data Exposure > Credential Disclosure",
        "Security Posture": "Misconfiguration > Defensive Security Posture",
        "Threat Intelligence": "External Threat Intelligence > Reputation Signal",
    }
    if vuln_type in categories:
        return categories[vuln_type]
    t = f"{vuln_type} {title}".lower()
    if "tls" in t or "ssl" in t or "certificate" in t:
        return "Misconfiguration > SSL/TLS Configuration"
    if "csp" in t or "hsts" in t or "header" in t:
        return "Misconfiguration > Security Headers"
    if "spf" in t or "dmarc" in t or "caa" in t:
        return "Misconfiguration > DNS / Email Authentication"
    return "Other"


def _get_attacker_action(vuln_type: str) -> str:
    actions = {
        "SQL Injection": "read, modify, or delete database records",
        "Blind SQL Injection (Time-Based)": "infer database contents through response timing",
        "Cross-Site Scripting (XSS)": "execute unauthorized scripts in a user's browser",
        "Unencoded Input Reflection": "inject unescaped markup into rendered HTML responses",
        "Server-Side Request Forgery (SSRF)": "cause the server to make unintended internal requests",
        "Local File Inclusion (LFI)": "read unauthorized files from the server filesystem",
        "Sensitive File Exposure": "retrieve exposed configuration or metadata files",
        "Open Redirect": "redirect users from a trusted domain to an external destination",
        "Unvalidated Redirect": "redirect users from a trusted domain to an untrusted URL",
        "CORS Misconfiguration": "read sensitive cross-origin responses from authenticated sessions",
        "Server-Side Template Injection (SSTI)": "execute unauthorized expressions on the server",
        "Insecure HTTP Method (TRACE)": "echo diagnostic HTTP request headers via TRACE",
        "Verbose Error / Stack Trace Disclosure": "gather internal stack traces and implementation details",
        "Directory Listing Enabled": "enumerate files and directories exposed by the web server",
    }
    return actions.get(vuln_type, "compromise the security posture of the application")


def _get_impact(vuln_type: str, title: str = "") -> str:
    impacts = {
        "SQL Injection": "Improper SQL query construction can permit unauthorized database read, modification, or deletion and compromise credential or PII confidentiality.",
        "Blind SQL Injection (Time-Based)": "Database contents may be inferred without visible error output if timing-sensitive query behavior is reachable.",
        "Cross-Site Scripting (XSS)": "Unescaped script execution in user browsers can compromise session tokens, perform unauthorized actions, or alter page content.",
        "Unencoded Input Reflection": "User-controlled input containing angle brackets is reflected unencoded in HTML output, indicating weak output encoding that can enable Cross-Site Scripting (XSS).",
        "Server-Side Request Forgery (SSRF)": "Unvalidated server-side outbound requests can expose internal services or metadata endpoints.",
        "Local File Inclusion (LFI)": "Unvalidated file path handling can expose sensitive server configuration files, source code, or keys.",
        "Sensitive File Exposure": "Externally accessible configuration files, repository metadata, or API specifications may leak credentials, internal routes, or architecture details.",
        "Open Redirect": "Unvalidated redirect parameters allow attackers to send users from a trusted domain to external phishing or malicious destinations.",
        "Unvalidated Redirect": "Unvalidated redirect parameters allow trusted domain URLs to forward users to external destinations, facilitating phishing.",
        "Server-Side Template Injection (SSTI)": "Unescaped template evaluation can lead to unauthorized code execution on the server.",
        "Missing Security Headers": "Absence of standard browser security headers increases exposure to clickjacking, MIME sniffing, protocol downgrade, and script injection.",
        "CORS Misconfiguration": "Permissive cross-origin policies can allow untrusted origins to read sensitive authenticated API responses.",
        "Insecure Cookie": "Cookies lacking Secure, HttpOnly, or SameSite attributes risk interception over unencrypted channels or client-side script access.",
        "Known CVE": "A publicly disclosed vulnerability affects the detected software component, increasing risk if vendor patches have not been applied.",
        "Exposed Secrets on GitHub": "Credentials, API keys, or tokens referencing this domain may be publicly exposed in source repositories.",
        "Restricted Admin Interface": "An administrative portal is discoverable on the external perimeter (403 Forbidden); if network or auth controls drift, privileged access could be exposed.",
        "Forbidden Admin Panel": "An administrative interface is externally discoverable; ensure access controls, MFA, and network allowlisting remain strictly enforced.",
        "Insecure HTTP Method (TRACE)": "HTTP TRACE/TRACK echoes incoming requests back to clients, increasing exposure to Cross-Site Tracing and header disclosure.",
        "Verbose Error / Stack Trace Disclosure": "Detailed error messages or stack traces reveal internal file paths, framework versions, and query structure to external observers.",
        "Directory Listing Enabled": "Automatic directory indexing exposes internal file structures, backup files, and unpublished assets to visitors.",
        "Missing Cache-Control on Sensitive Endpoint": "Authentication or account responses without Cache-Control: no-store may be retained in browser or proxy caches.",
        "Outdated Server Software Header": "Server banners advertise an outdated or End-of-Life runtime version, increasing exposure to known public vulnerabilities.",
        "Cloudflare Origin IP Exposure": (
            "Unproxied DNS records (such as MX, SPF, or direct subdomains) or Certificate Transparency history expose direct origin IP addresses, allowing attackers to bypass Cloudflare WAF, rate-limiting, and DDoS protections."
        ),
        "Subdomain Takeover Candidate": "A dangling CNAME points an authoritative domain hostname to an unclaimed third-party cloud service, allowing attackers to serve arbitrary content or capture cookies under a trusted subdomain.",
        "Exposed Source Map Reference": "Public JS source maps expose unminified client-side code, internal route trees, hidden API endpoints, and developer comments.",
        "Client-Side Secret Exposure": "Hardcoded API keys, tokens, or private key material exposed in client responses may permit unauthorized service consumption or infrastructure access.",
        "Insecure postMessage Pattern": "Permissive cross-window postMessage targetOrigin wildcards or missing event.origin checks can leak tokens or let untrusted origins inject actions into the DOM.",
        "Host Header / Cache Poisoning Reflection": "Reflecting unvalidated X-Forwarded-Host headers into redirects or page links enables web cache poisoning, password-reset link hijacking, or phishing redirects.",
        "WordPress User Enumeration": "Publicly accessible REST author endpoints expose valid WordPress usernames and slugs for targeted brute-force attacks.",
        "WordPress XML-RPC Enabled": "Enabled xmlrpc.php expands brute-force amplification (system.multicall) and SSRF pingback attack surface.",
        "GraphQL Endpoint Exposed": "Exposed GraphQL schema or Playgrounds without depth/complexity or introspection restrictions reveal internal data types and mutations.",
        "OIDC / JWKS Metadata Exposed": "OpenID Connect metadata reveals endpoint capabilities (verify dynamic client registration and weak grant types remain disabled).",
    }
    if vuln_type in impacts:
        return impacts[vuln_type]

    t = f"{vuln_type} {title}".lower()
    if "virustotal" in t:
        return "VirusTotal threat-intelligence engines flagged this domain or associated indicators as suspicious or malicious, which may affect user trust and indicate compromise or abuse."
    if "abuseipdb" in t:
        return "The hosting IP address carries prior abuse reports in AbuseIPDB, indicating potential historical compromise, spam, or inherited reputation risk."
    if "greynoise" in t:
        return "GreyNoise observed internet-wide scanning or malicious noise from the associated IP address, suggesting potential host compromise or shared-IP abuse."
    if "threat intelligence" in t:
        return "External threat-intelligence feeds flagged reputation or abuse signals associated with this domain or hosting IP."

    if "mixed content" in t:
        return "Loading subresources over unencrypted HTTP inside an HTTPS page exposes assets to tampering and eavesdropping, weakening transport integrity."
    if "insecure form" in t:
        return "Submitting form data over plain HTTP exposes credentials or sensitive user input to network interception."
    if "sri" in t or "subresource integrity" in t:
        return "External scripts or stylesheets loaded without Subresource Integrity (SRI) hashes expose users to supply-chain tampering if the third-party CDN is compromised."
    if "outdated" in t:
        return "Outdated frontend libraries contain known security flaws (such as DOM XSS or prototype pollution) that remain unpatched."
    if "tabnabbing" in t or "noopener" in t:
        return "External target='_blank' links without rel='noopener noreferrer' allow opened pages to access window.opener."
    if "hsts" in t:
        return "Missing or weak Strict-Transport-Security (HSTS) allows protocol downgrade attacks and unencrypted initial connections."
    if "csp" in t:
        return "Missing or permissive Content-Security-Policy (CSP) directives weaken browser-level defenses against XSS and unauthorized script execution."
    if "cookie" in t:
        return "Missing Secure, HttpOnly, or SameSite cookie flags increase risk of session token theft or CSRF."
    if "subdomain takeover" in t:
        return "A dangling CNAME points an authoritative domain hostname to an unclaimed third-party cloud service, allowing attackers to serve arbitrary content or capture cookies under a trusted subdomain."
    if "origin ip exposure" in t or "cloudflare origin" in t:
        return "Unproxied DNS records (such as MX, SPF, or direct subdomains) or Certificate Transparency history expose direct origin IP addresses, allowing attackers to bypass Cloudflare WAF, rate-limiting, and DDoS protections."
    if "client-side secret" in t:
        return "Hardcoded API keys, tokens, or private key material exposed in client responses may permit unauthorized service consumption or infrastructure access."
    if "source map" in t:
        return "Public JS source maps expose unminified client-side code, internal route trees, hidden API endpoints, and developer comments."
    if "graphql" in t:
        return "Exposed GraphQL schema or Playgrounds without depth/complexity or introspection restrictions reveal internal data types and mutations."
    if "oidc" in t or "jwks" in t:
        return "OpenID Connect metadata reveals endpoint capabilities (verify dynamic client registration and weak grant types remain disabled)."
    if "user enumeration" in t:
        return "Publicly accessible REST author endpoints expose valid usernames and slugs for targeted brute-force attacks."
    if "postmessage" in t:
        return "Permissive cross-window postMessage targetOrigin wildcards or missing event.origin checks can leak tokens or let untrusted origins inject actions into the DOM."
    if "host header" in t or "cache poisoning" in t:
        return "Reflecting unvalidated X-Forwarded-Host headers into redirects or page links enables web cache poisoning, password-reset link hijacking, or phishing redirects."
    if "xml-rpc" in t or "xmlrpc" in t:
        return "Enabled xmlrpc.php expands brute-force amplification (system.multicall) and SSRF pingback attack surface."
    if "spf" in t or "dmarc" in t:
        return "Incomplete SPF or DMARC DNS records allow unauthorized senders to spoof organizational email domains in phishing campaigns."
    if "caa" in t:
        return "Without DNS CAA records, any public Certificate Authority could issue certificates for the domain if domain validation is bypassed."
    if "tls" in t or "ssl" in t or "certificate" in t or "cipher" in t or "https redirect" in t:
        return "Weak TLS protocols, invalid/expiring certificates, weak ciphers, or missing HTTPS redirects undermine encryption confidentiality and trust."
    if "security.txt" in t:
        return "Missing /.well-known/security.txt makes it harder for researchers or partners to locate an official security contact."
    if "technology header" in t or "server" in t:
        return "Verbose Server or X-Powered-By headers disclose exact runtime versions, aiding reconnaissance."
    if "security posture" in t or "header" in t:
        return "Defensive posture gaps reduce defense-in-depth protections against common browser, transport, and configuration risks."
    return "This finding weakens application confidentiality, integrity, or defensive defense-in-depth controls."


def _get_remediation(vuln_type: str, title: str = "") -> str:
    remediations = {
        "SQL Injection": "Use parameterized queries / prepared statements for all database access. Never concatenate user input into SQL statements.",
        "Blind SQL Injection (Time-Based)": "Replace dynamic SQL construction with parameterized queries / prepared statements and strict input type validation.",
        "Cross-Site Scripting (XSS)": "Apply context-aware output encoding on all rendered data, validate input, and enforce a strict Content Security Policy (CSP).",
        "Unencoded Input Reflection": "Apply context-aware HTML output encoding (escaping <, >, &, \", ') before rendering user input in HTML, and enforce a strict CSP.",
        "Server-Side Request Forgery (SSRF)": "Validate destination URLs against an explicit allowlist, block private/loopback/link-local IP ranges, and restrict outbound egress.",
        "Local File Inclusion (LFI)": "Avoid passing user input into filesystem paths; use fixed identifiers mapped to an explicit allowlist of safe files.",
        "Sensitive File Exposure": "Remove exposed configuration/metadata files (such as .env or .git) from the web root, block dotfile and internal status access in the web server, and rotate any exposed credentials.",
        "Open Redirect": "Validate redirect targets against relative paths or an explicit allowlist of trusted destinations rather than accepting arbitrary URLs.",
        "Unvalidated Redirect": "Restrict redirect parameters to relative paths or a server-side allowlist of approved destinations, or use opaque redirect tokens.",
        "Server-Side Template Injection (SSTI)": "Never pass untrusted user input directly into template strings; pass data strictly as template context variables.",
        "Missing Security Headers": "Configure Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.",
        "CORS Misconfiguration": "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins and never combine wildcard or null origins with Access-Control-Allow-Credentials: true.",
        "Insecure Cookie": "Set Secure, HttpOnly, and SameSite=Lax/Strict flags on all session and sensitive cookies.",
        "Known CVE": "Upgrade the affected software component to the latest vendor-patched release and review applicable security advisories.",
        "Exposed Secrets on GitHub": "Revoke and rotate any exposed credentials immediately, purge secrets from repository history, and enable CI secret scanning.",
        "Restricted Admin Interface": "Verify strong authentication, MFA, and network-level IP allowlisting or VPN/Zero-Trust access controls protect all administrative portals.",
        "Forbidden Admin Panel": "Ensure administrative interfaces enforce MFA, strict authorization, and network-level IP allowlisting or VPN isolation.",
        "Insecure HTTP Method (TRACE)": "Disable HTTP TRACE and TRACK methods in web server and reverse proxy configurations (e.g., TraceEnable off in Apache).",
        "Verbose Error / Stack Trace Disclosure": "Disable debug/stack-trace output in production responses, return generic error pages, and route detailed diagnostics only to secure server logs.",
        "Directory Listing Enabled": "Disable automatic directory indexing in web server configuration (Options -Indexes in Apache; autoindex off in Nginx).",
        "Missing Cache-Control on Sensitive Endpoint": "Add Cache-Control: no-store, no-cache, must-revalidate and Pragma: no-cache headers on all authentication and account responses.",
        "Outdated Server Software Header": "Upgrade the web server and runtime to actively supported versions and suppress detailed Server / X-Powered-By version headers.",
        "Cloudflare Origin IP Exposure": (
            "Restrict origin server ingress firewall rules exclusively to published Cloudflare IP ranges, enable Cloudflare Authenticated Origin Pulls (mTLS), proxy exposed subdomains or decouple mail/origin hosts onto separate IPs, and rotate any exposed origin IP addresses."
        ),
        "Subdomain Takeover Candidate": "Remove unused DNS CNAME/ALIAS records immediately upon decommissioning cloud resources or reclaim/lock the target service endpoint.",
        "Exposed Source Map Reference": "Strip `sourceMappingURL` directives from public production bundles and host `.js.map` files strictly in private CI/error-tracking systems.",
        "Client-Side Secret Exposure": "Revoke and rotate the exposed credential immediately, remove sensitive tokens from client-delivered assets, and inject server secrets solely on the backend.",
        "Insecure postMessage Pattern": "Replace wildcard `'*'` targetOrigin with explicit trusted origin URLs and enforce strict `event.origin === 'https://trusted.example.com'` validation inside listeners.",
        "Host Header / Cache Poisoning Reflection": "Ignore untrusted `Host`/`X-Forwarded-Host` headers in application URL builders, validate against an explicit host allowlist, and key CDN caches cleanly.",
        "WordPress User Enumeration": "Restrict `/wp-json/wp/v2/users` access via REST permission filters to authenticated privileged users only.",
        "WordPress XML-RPC Enabled": "Disable `xmlrpc.php` at the web server or WAF layer unless a verified integration requires it.",
        "GraphQL Endpoint Exposed": "Disable GraphQL introspection and GraphiQL in production, enforce per-resolver authorization, and cap query depth/alias complexity.",
        "OIDC / JWKS Metadata Exposed": "Disable dynamic client registration and legacy implicit/password grants unless required; restrict OIDC metadata scopes cleanly.",
    }
    if vuln_type in remediations:
        return remediations[vuln_type]

    t = f"{vuln_type} {title}".lower()
    if "virustotal" in t:
        return "Inspect hosted web content, DNS records, and outbound scripts for unauthorized changes; submit a clean-reassessment request to VirusTotal once verified."
    if "abuseipdb" in t:
        return "Audit host integrity, firewall egress logs, and mail/proxy services for abuse; request IP reputation cleanup or migrate to a clean dedicated IP if inherited."
    if "greynoise" in t:
        return "Review host access logs, running processes, and outbound firewall policies for unauthorized scanning activity and verify dedicated IP ownership."
    if "threat intelligence" in t:
        return "Verify server and DNS integrity against compromise indicators, audit outbound connections, and address any inherited IP reputation issues."

    if "mixed content" in t:
        return "Update all embedded script, stylesheet, iframe, and image URLs to HTTPS so no plain HTTP subresources load on HTTPS pages."
    if "insecure form" in t:
        return "Update all HTML <form> action attributes to submit strictly over HTTPS."
    if "sri" in t or "subresource integrity" in t:
        return "Add integrity=\"sha384-...\" (SRI) and crossorigin=\"anonymous\" attributes to all external third-party <script> and <link> elements."
    if "outdated" in t:
        return "Upgrade outdated frontend libraries (e.g., jQuery, Bootstrap, AngularJS, Lodash, Moment.js, Axios) to actively maintained, patched versions."
    if "tabnabbing" in t or "noopener" in t:
        return "Add rel=\"noopener noreferrer\" to all external links using target=\"_blank\"."
    if "hsts" in t:
        return "Configure Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses."
    if "csp" in t:
        return "Enforce a strict Content-Security-Policy defining default-src 'self', object-src 'none', and base-uri 'self', avoiding 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources."
    if "cookie" in t:
        return "Set Secure, HttpOnly, and SameSite=Lax (or SameSite=Strict) on cookies, and ensure SameSite=None always includes Secure."
    if "subdomain takeover" in t:
        return "Remove unused DNS CNAME/ALIAS records immediately upon decommissioning cloud resources or reclaim/lock the target service endpoint."
    if "origin ip exposure" in t or "cloudflare origin" in t:
        return "Restrict origin server ingress firewall rules exclusively to published Cloudflare IP ranges, enable Cloudflare Authenticated Origin Pulls (mTLS), proxy exposed subdomains, and rotate exposed origin IPs."
    if "client-side secret" in t:
        return "Revoke and rotate the exposed credential immediately, remove sensitive tokens from client-delivered assets, and inject server secrets solely on the backend."
    if "source map" in t:
        return "Strip `sourceMappingURL` directives from public production bundles and host `.js.map` files strictly in private CI/error-tracking systems."
    if "graphql" in t:
        return "Disable GraphQL introspection and GraphiQL in production, enforce per-resolver authorization, and cap query depth/alias complexity."
    if "oidc" in t or "jwks" in t:
        return "Disable dynamic client registration and legacy implicit/password grants unless required; restrict OIDC metadata scopes cleanly."
    if "user enumeration" in t:
        return "Restrict `/wp-json/wp/v2/users` access via REST permission filters to authenticated privileged users only."
    if "postmessage" in t:
        return "Replace wildcard `'*'` targetOrigin with explicit trusted origin URLs and enforce strict `event.origin` validation inside listeners."
    if "host header" in t or "cache poisoning" in t:
        return "Ignore untrusted `Host`/`X-Forwarded-Host` headers in application URL builders, validate against an explicit host allowlist, and key CDN caches cleanly."
    if "xml-rpc" in t or "xmlrpc" in t:
        return "Disable `xmlrpc.php` at the web server or WAF layer unless a verified integration requires it."
    if "spf" in t:
        return "Publish a single valid v=spf1 DNS TXT record ending with -all (or ~all during rollout) and remove duplicate or permissive (+all/?all) SPF records."
    if "dmarc" in t:
        return "Publish a _dmarc DNS TXT record with v=DMARC1; p=quarantine (or p=reject) and a valid rua= reporting address."
    if "caa" in t:
        return "Add DNS CAA records restricting certificate issuance exclusively to your authorized Certificate Authority."
    if "https redirect" in t:
        return "Configure port 80 (HTTP) to return a permanent 301/308 redirect to the equivalent https:// URL."
    if "tls" in t or "ssl" in t or "certificate" in t or "cipher" in t:
        return "Renew/install a valid CA-signed TLS certificate, disable TLS 1.0/1.1 and weak ciphers (RC4/3DES/DES/MD5), and enforce TLS 1.2+ / TLS 1.3."
    if "security.txt" in t:
        return "Publish /.well-known/security.txt with an authorized security contact and expiration date per RFC 9116."
    if "technology header" in t or "server" in t:
        return "Minimize or strip Server, X-Powered-By, and X-AspNet-Version headers at the web server or reverse proxy."
    if "header" in t:
        return "Configure the missing HTTP security response headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP/CORP)."
    if "security posture" in t:
        return (
            "Harden TLS (1.2+/1.3 with valid certificates), enforce strict security headers (HSTS, CSP, XFO, XCTO), "
            "add SRI hashes on external scripts, and configure SPF/DMARC/CAA DNS policies."
        )
    return "Apply strict input validation, principle of least privilege, and OWASP hardening guidance for this control."


def _get_owasp_cwe(vuln_type: str, title: str = "") -> str:
    """Map finding type/title to OWASP Top 10 (2021) and CWE identifier."""
    t = f"{vuln_type} {title}".lower()
    if "sql" in t:
        return "A03:2021 Injection | CWE-89"
    if "xss" in t or "cross-site scripting" in t or "unencoded input reflection" in t or "input reflection" in t:
        return "A03:2021 Injection | CWE-79"
    if "ssti" in t or "template" in t:
        return "A03:2021 Injection | CWE-1336"
    if "ssrf" in t:
        return "A10:2021 SSRF | CWE-918"
    if "lfi" in t or "file inclusion" in t:
        return "A01:2021 Broken Access Control | CWE-22"
    if "exposed secrets" in t or "github" in t:
        return "A07:2021 Identification & Authentication Failures | CWE-798"
    if "sensitive file" in t:
        return "A01:2021 Broken Access Control | CWE-538"
    if "admin" in t:
        return "A01:2021 Broken Access Control | CWE-284"
    if "redirect" in t and "https redirect" not in t:
        return "A01:2021 Broken Access Control | CWE-601"
    if "cors" in t:
        return "A05:2021 Security Misconfiguration | CWE-942"
    if "directory listing" in t:
        return "A05:2021 Security Misconfiguration | CWE-548"
    if "cache-control" in t or "cache control" in t:
        return "A05:2021 Security Misconfiguration | CWE-525"
    if "verbose error" in t or "stack trace" in t:
        return "A05:2021 Security Misconfiguration | CWE-209"
    if "http method" in t or "trace" in t:
        return "A05:2021 Security Misconfiguration | CWE-693"
    if "sri" in t or "subresource integrity" in t:
        return "A08:2021 Software & Data Integrity Failures | CWE-353"
    if "outdated" in t or "cve" in t:
        return "A06:2021 Vulnerable & Outdated Components | CWE-1104"
    if "mixed content" in t or "insecure form" in t or "https redirect" in t:
        return "A02:2021 Cryptographic Failures | CWE-319"
    if "deprecated tls" in t or "cipher" in t:
        return "A02:2021 Cryptographic Failures | CWE-326"
    if "tls" in t or "ssl" in t or "certificate" in t:
        return "A02:2021 Cryptographic Failures | CWE-295"
    if "cookie" in t:
        return "A05:2021 Security Misconfiguration | CWE-614"
    if "origin ip exposure" in t or "cloudflare origin" in t or "subdomain takeover" in t:
        return "A05:2021 Security Misconfiguration | CWE-284" if "takeover" in t else "A05:2021 Security Misconfiguration | CWE-200"
    if "client-side secret" in t:
        return "A07:2021 Identification & Authentication Failures | CWE-798"
    if "source map" in t or "graphql" in t or "oidc" in t or "jwks" in t or "user enumeration" in t:
        return "A05:2021 Security Misconfiguration | CWE-200"
    if "postmessage" in t:
        return "A01:2021 Broken Access Control | CWE-346"
    if "host header" in t or "cache poisoning" in t:
        return "A05:2021 Security Misconfiguration | CWE-349"
    if "xml-rpc" in t or "xmlrpc" in t:
        return "A05:2021 Security Misconfiguration | CWE-284"
    if "spf" in t or "dmarc" in t:
        return "A05:2021 Security Misconfiguration | CWE-290"
    if "threat intelligence" in t or "virustotal" in t or "abuseipdb" in t or "greynoise" in t:
        return "A05:2021 Security Misconfiguration | CWE-200"
    if "technology header" in t:
        return "A05:2021 Security Misconfiguration | CWE-200"
    if "header" in t or "csp" in t or "hsts" in t or "caa" in t or "security posture" in t or "security.txt" in t or "noopener" in t:
        return "A05:2021 Security Misconfiguration | CWE-693"
    return "A05:2021 Security Misconfiguration | CWE-16"


def generate_doctor_brief(
    findings: list[dict],
    target: str,
    defensive_grade: dict | None = None,
) -> str:
    """Generate a concise, copy-ready executive brief (Arabic + English) for academic/doctor submission."""
    clean = deduplicate_findings(sort_findings(findings))
    safe_target = _scrub_report_text(target)
    counts = {s: sum(1 for f in clean if f.get("severity") == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    grade = (defensive_grade or {}).get("grade", "N/A")
    score = (defensive_grade or {}).get("score", "N/A")
    top = [f for f in clean if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")][:5]
    lines = [
        f"BugHunter AI v2.0 — Executive Brief ({safe_target})",
        f"Security Grade: {grade} ({score}/100)",
        f"Findings: {len(clean)} total | CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']} MEDIUM={counts['MEDIUM']} LOW={counts['LOW']} INFO={counts['INFO']}",
        "",
        "Top Priority Findings:",
    ]
    if top:
        for idx, f in enumerate(top, 1):
            safe_ftitle = _scrub_report_text(f.get("title", f.get("vuln_type")))
            lines.append(f"  {idx}. [{f.get('severity')}] {safe_ftitle} ({_get_owasp_cwe(f.get('vuln_type', ''), f.get('title', ''))})")
    else:
        lines.append("  - No Critical, High, or Medium findings detected.")
    lines += [
        "",
        "ملخص سريع للعرض على الدكتور:",
        f"- الهدف: {safe_target} | التقييم الدفاعي: {grade} ({score}/100)",
        f"- إجمالي الملاحظات: {len(clean)} (حرج: {counts['CRITICAL']} | عالي: {counts['HIGH']} | متوسط: {counts['MEDIUM']})",
    ]
    return "\n".join(lines) + "\n"


def _sarif_level(severity: str) -> str:
    sev = str(severity or "").upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def generate_sarif_report(
    findings: list[dict],
    target: str,
    defensive_grade: dict | None = None,
) -> dict:
    """Generate a SARIF 2.1.0 compliant security report for CI/CD and GitHub Code Scanning."""
    clean = deduplicate_findings(sort_findings(findings))
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    for f in clean:
        vtype = str(f.get("vuln_type") or "Security Finding")
        rule_id = "BH-" + (re.sub(r"[^A-Z0-9]+", "-", vtype.upper()).strip("-") or "FINDING")
        owasp_cwe = _get_owasp_cwe(vtype, str(f.get("title", "")))
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": vtype,
                "shortDescription": {"text": vtype},
                "fullDescription": {"text": f"{vtype} ({owasp_cwe})"},
                "defaultConfiguration": {"level": _sarif_level(f.get("severity", "INFO"))},
                "properties": {
                    "tags": ["security", owasp_cwe],
                },
            }

        uri = _scrub_report_text(str(f.get("url") or target or "target").strip())
        msg_title = re.sub(r"[\r\n]+", " ", _scrub_report_text(str(f.get("title") or vtype)))
        desc = re.sub(r"[\r\n]+", " ", _scrub_report_text(str(f.get("description") or "")))
        message = f"{msg_title}: {desc}" if desc and desc != msg_title else msg_title
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(f.get("severity", "INFO")),
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        }
                    }
                ],
                "properties": {
                    "severity": str(f.get("severity", "INFO")).upper(),
                    "cvss_score": f.get("cvss_score", 0.0),
                    "owasp_cwe": owasp_cwe,
                },
            }
        )

    run_props: dict = {"target": _scrub_report_text(target)}
    exec_ok = True
    if isinstance(defensive_grade, dict):
        run_props["defensive_grade"] = _scrub_report_obj(defensive_grade)
        if defensive_grade.get("unreachable"):
            exec_ok = False

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BugHunter AI",
                        "version": "2.0",
                        "informationUri": "https://github.com/abdelrahmanabuzed-onepice/bughunter-ai",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [{"executionSuccessful": exec_ok}],
                "results": results,
                "properties": run_props,
            }
        ],
    }
