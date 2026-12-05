# BugHunter AI v2.0 — Architecture Overview

BugHunter AI is a strictly defensive security posture auditing, CVE/threat-intelligence correlation, non-destructive verification, and AI-assisted remediation workstation built with Python, CustomTkinter, SQLite, and local/cloud LLM routing.

---

## 1. High-Level System Flow

```mermaid
flowchart TD
    Entry["main.py (GUI or --target CLI)"] --> GUI["gui/simple_app.py (BugHunterSimple)"]
    Entry -->|--target| Pipe["modules/pipeline.py (HuntPipeline)"]
    GUI -->|Daemon Thread| Pipe

    subgraph Pipeline ["6-Phase Automated Defensive Pipeline"]
        P1["1. Target & Scope Setup\n(normalize_target -> reports/<slug>_<ts>/)"]
        P2["2. Passive Recon & Posture\n(modules/recon/recon.py + posture_audit.py)"]
        P3["3. CVE & Threat Intelligence\n(modules/intel/: nvd_cve, github_search, free_apis)"]
        P4["4. Defensive Audit Checks\n(modules/scanner/scanner.py + defensive_rules.py)"]
        P5["5. AI Remediation Analysis\n(modules/ai_engine/engine.py)"]
        P6["6. Doctor-Ready Report Export\n(modules/reporter.py)"]
        P1 --> P2 --> P3 --> P4 --> P5 --> P6
    end

    Pipe --> Pipeline
    Pipe -->|Sessions, Findings, Scan History| DB[("db/database.py\nSQLite (bughunter.db)")]
    P3 -->|1-hr TTL Cache| DB
    P6 -->|HTML, Markdown, JSON,\nPlatform Templates| Reports["reports/ (gitignored)"]
    P6 -->|self.after(0, ...)| GUI
```

---

## 2. Presentation Layer & CLI Entry Point

- **`main.py`**:
  - Configures UTF-8 console wrapping on Windows inside `main()` (preserving pytest stdio capture).
  - Supports **headless CLI mode** via `--target`, `--no-ai`, `--posture-only`, `--free-apis`, `--ai-provider`, and `--out`.
  - Without `--target`, launches `BugHunterSimple` from `gui/simple_app.py`.
- **`gui/simple_app.py` (`BugHunterSimple`)**:
  - Single-window dark-mode (`#080B10` / `#0E1117` / `#131920`) defensive auditing workstation.
  - **Target Controls**: `START AUDIT` button with `Skip AI`, `Posture Only`, `Free APIs`, and `ai_provider` (`auto`, `ollama`, `gemini`, `openai`, `off`).
  - **Three-panel layout**:
    1. **Scan Phases & Results (`_build_phases_panel`)**: Tracks the 6 `PHASES` (`setup`, `recon`, `intel`, `scan`, `ai`, `report`), severity counters (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), and output folder shortcut.
    2. **Findings Feed (`_build_findings_panel`)**: Dynamically appends severity-badged finding cards with CVSS scores and target URLs.
    3. **Live Terminal (`_build_terminal_panel`)**: Color-tagged log stream with one-click copy and right-click context menu.
  - **Report Export Buttons**: Revealed on completion (`on_done`) to open the **Doctor HTML Report**, **JSON Report**, **Markdown Report**, or **Audit Folder**.
  - **Settings Dialog (`_open_settings`)**: Persists Ollama model selection, optional Gemini/OpenAI/GitHub/VirusTotal/urlscan.io/AbuseIPDB/GreyNoise keys, custom audit headers, and HTTP timeout via `config.save_config()`.
- **`gui/clipboard_utils.py` (`resolve_ctrl_shortcut`)**:
  - Layout-independent `Ctrl+C / V / X / A` resolution using `keysym` + virtual `keycode` fallback for non-Latin keyboard layouts without double-pasting on Latin layouts, and skips copying from masked (`show="*"`) API key inputs.
- **`gui/app.py` (`BugHunterApp`)**:
  - Full multi-tab defensive auditing workbench providing manual access to Posture Audit, Passive Recon, CVE & Threat Intel, Defensive Audit Checks & Rules Catalog (`modules/defensive_rules.py`), AI Remediation Chat, and Doctor-Ready Reporting.

---

## 3. Multi-Threaded Pipeline & Concurrency Model

- **Worker Thread**: Clicking **START AUDIT** validates and normalizes the target via `normalize_target()`, creates a `HuntPipeline` instance, and runs `HuntPipeline.start()` on a daemon `threading.Thread`.
- **UI Thread Marshalling**: Pipeline callbacks (`on_phase`, `on_log`, `on_finding`, `on_done`) never mutate Tkinter widgets directly from the worker thread; `BugHunterSimple` wraps every UI update in `self.after(0, ...)`.
- **Cooperative Cancellation**: `HuntPipeline.stop()` sets `self.stop_flag = True`, checked between phases and URL scan iterations so active assessments halt cleanly.
- **Conditional Header Deduplication**: `_phase_recon()` defers `fingerprint_headers()` missing-header/cookie findings until `run_posture_audit()` finishes so posture findings are never double-reported.

---

## 4. Passive Recon, Posture Auditing & Non-Destructive Checks

### Passive Reconnaissance (`modules/recon/recon.py`)
- **Privacy Guard (`is_private_or_internal_target`)**: Detects `localhost`, internal suffixes (`.local`, `.internal`, `.localhost`, `.lan`, `.home`, `.corp`, `.intranet`), and private/loopback/link-local/reserved IP ranges; `HuntPipeline` skips `crt.sh`, Wayback Machine, WHOIS, GitHub secret search, and external free threat-intel APIs for private targets.
- **Subdomain Discovery**:
  - `enumerate_subdomains_crtsh(domain)`: Queries `crt.sh` Certificate Transparency JSON logs.
  - `enumerate_subdomains_dns(domain)`: Resolves common subdomains via `dnspython` `A` record lookups (gracefully degrades if `dnspython` is absent).
- **Historical Surface Mining**: `wayback_urls()` & `wayback_interesting_urls()` query the Wayback Machine CDX API and classify parameterized URLs, JS files, JSON/API endpoints, PHP/ASP scripts, admin paths, and backup extensions.
- **HTTP Fingerprinting & Header Auditing (`fingerprint_headers`)**:
  - Detects server/framework stack (`_detect_tech`).
  - Evaluates 7 security headers via `grade_security_headers()`, producing `score` (0–100), `grade` (`A+` through `F`), and `summary`.
  - Audits CORS responses via `analyze_cors_headers()` for wildcard/null + credentials or reflected untrusted `Origin` misconfigurations.
  - Checks session cookies (`_analyze_cookies`) for missing `Secure`, `HttpOnly`, and `SameSite` flags.
- **DNS, WHOIS & `robots.txt`**: `get_dns_records()`, `whois_lookup()` (optional `python-whois`), and `get_robots_txt()`.

### Defensive Security Posture Auditor (`modules/recon/posture_audit.py`)
- **TLS/SSL Inspection (`audit_tls_certificate`, `check_https_redirect`)**: Evaluates protocol version (flagging SSLv2/SSLv3/TLS 1.0/TLS 1.1), cipher strength (flagging RC4/DES/3DES/NULL/EXPORT/MD5 or `<128`-bit keys), certificate verification/expiration, and plain HTTP-to-HTTPS redirect enforcement.
- **HTTP Posture (`audit_http_posture`)**: Inspects HSTS (`max-age >= 31536000`, `includeSubDomains`), parses CSP directives (`_analyze_csp` for `*`, `'unsafe-inline'`, `'unsafe-eval'`, `data:`, `http:`, missing `default-src`/`object-src`/`base-uri`), checks advisory isolation headers (`COOP`, `CORP`), detects version leaks (`Server`, `X-Powered-By`, `X-AspNet-Version`), and audits cookie flags (`SameSite=None` without `Secure`).
- **Client-Side HTML Hygiene (`audit_html_assets`)**: Detects HTTPS mixed content, missing Subresource Integrity (`integrity=`) on third-party scripts, `target="_blank"` tabnabbing links, plain HTTP `<form>` actions, and outdated frontend libraries (`jQuery`, `Bootstrap 3.x`, `AngularJS 1.x`, `Lodash`, `Moment.js`, `Handlebars`, `Underscore`, `Axios`, `jQuery UI`).
- **Email & Well-Known Posture (`audit_email_security`, `audit_well_known`)**: Evaluates `MX`, `SPF` (including RFC 7208 duplicate SPF checks and `+all`/`?all`), `DMARC` (`p=none`, `sp=none`, `rua=`), `CAA` DNS records, `/.well-known/security.txt` (RFC 9116), and `/robots.txt`.
- **Weighted Scorecard (`compute_security_score`, `run_posture_audit`)**: Produces a 0–100 score, `A+`–`F` grade, rating label, and normalized `Security Posture` findings.

### Non-Destructive Defensive Scanner & Rules (`modules/scanner/scanner.py`, `modules/defensive_rules.py`)
- **Non-Destructive Checks (`modules/scanner/scanner.py`)**:
  - `audit_exposed_paths()` & `dir_fuzz()`: Inspects `COMMON_AUDIT_PATHS` for exposed `.git/HEAD`, `.env` (filtering HTML soft-404s), `server-status`, `swagger.json`/`openapi.json`/`actuator/health`, and `403` administrative interfaces.
  - `audit_http_methods()`: Checks `OPTIONS` (`Allow`/`Public`) and `TRACE` responses for legacy `TRACE`/`TRACK` support.
  - `audit_error_disclosure()`: Sends benign boundary inputs (`'`, `"`, `[]`) to detect verbose SQL/framework stack trace disclosures.
  - `audit_input_reflection()`: Sends the benign non-executable marker `BUGHUNTER_AUDIT_<>_7391` and flags unencoded reflection in HTML responses (ignoring JSON APIs).
  - `audit_redirect_validation()`: Probes redirect-like parameters using RFC 2606 `https://example.invalid` with `allow_redirects=False`.
  - `audit_security_rules()`: Evaluates baseline headers and body for directory listings, stack traces, missing `Cache-Control: no-store` on sensitive endpoints, and outdated `Server`/`X-Powered-By` banners.
- **Defensive Rules Catalog (`modules/defensive_rules.py`)**:
  - Defines `DEFENSIVE_RULES` across 8 categories (`tls_hardening`, `csp_headers`, `email_auth`, `input_validation`, `access_control`, `dependency_hygiene`, `data_protection`, `redirect_safety`) with OWASP/CWE mappings and remediation checklists.
  - Provides `get_all_categories()`, `get_rules_for_category()`, tech-stack prioritization via `context_suggest()`, and safe string transforms via `normalize_audit_vector()`.

---

## 5. CVE & Threat Intelligence Correlation

- **NIST NVD API v2 & CISA KEV (`modules/intel/nvd_cve.py`)**:
  - `get_kev_catalog()` caches the CISA Known Exploited Vulnerabilities feed (12-hour TTL).
  - `lookup_cve()`, `search_cves()`, and `get_recent_cves()` query `services.nvd.nist.gov/rest/json/cves/2.0` with a 1-hour in-memory TTL cache.
  - `_parse_cve()` extracts CVSS v4.0 / v3.1 / v3.0 / v2.0 base scores, vectors, affected CPE criteria, network exploitability context, and CISA KEV status (`in_cisa_kev`, `kev_due_date`).
  - `HuntPipeline._phase_intel()` correlates detected `tech_stack` entries with NVD CVEs and raises `CRITICAL` findings for CVSS >= 9.0.
- **GitHub Defensive Intelligence (`modules/intel/github_search.py`)**:
  - Queries the GitHub REST API for defensive security tooling (`search_security_tools`) and domain-referencing secret/credential leaks (`search_secrets_patterns`, active when `github_token` is configured).
- **Optional Free Threat-Intel APIs (`modules/intel/free_apis.py`)**:
  - Opt-in (`--free-apis` / `use_free_apis=True`) passive lookups via `query_urlscan()`, `query_virustotal_domain()`, `query_abuseipdb()`, and `query_greynoise()`, orchestrated by `run_free_intel_apis()`.

---

## 6. AI Routing & Configuration (`modules/ai_engine/engine.py`, `config.py`)

- **Configuration Hierarchy (`config.py`)**:
  1. `DEFAULTS` (`ai_provider="ollama"`, `ollama_model="qwen2.5:7b"`, `verify_ssl=True`, `threads=10`, `timeout=10`)
  2. Local overrides persisted in `config.json` (gitignored)
  3. Environment variable overrides (`BUGHUNTER_GEMINI_API_KEY`, `BUGHUNTER_OPENAI_API_KEY`, `BUGHUNTER_GITHUB_TOKEN`, `BUGHUNTER_VIRUSTOTAL_KEY`, `BUGHUNTER_URLSCAN_KEY`, `BUGHUNTER_ABUSEIPDB_KEY`, `BUGHUNTER_GREYNOISE_KEY`)
- **Provider Routing (`engine.py`)**:
  - `from __future__ import annotations` preserves Python 3.9 type-annotation compatibility.
  - `SYSTEM_PROMPT` constrains all responses to defensive posture review, OWASP/CWE context, and remediation guidance without offensive payloads.
  - `chat()` dispatches to `_ollama_chat()` (default local `/api/chat`, optional token streaming), `_gemini_chat()` (`gemini-2.5-flash` with `gemini-2.0-flash` fallback via `x-goog-api-key`), or `_openai_chat()` (`gpt-4o-mini`).
  - `analyze_http()`, `explain_vulnerability()`, `generate_report_text()`, and `check_ollama_status()` support both automated pipeline Phase 5 and interactive remediation queries.

---

## 7. SQLite Persistence (`db/database.py`)

- **Database File**: `bughunter.db` (gitignored, initialized on import via `init_db()` with `WAL` journal mode and `10.0s` timeout).
- **Schema**:
  - `sessions`: Scan targets, timestamps, and notes (`new_session`, `get_sessions`).
  - `findings`: Foreign-keyed security findings ordered by `cvss_score DESC` (`add_finding`, `get_findings`).
  - `scan_history`: JSON-serialized per-module execution logs (`log_scan`).
  - `exploit_cache`: Query cache with a 1-hour TTL (`cache_exploit`, `get_cached_exploit`).

---

## 8. Reporting & Export Engine (`modules/reporter.py`)

- **Deduplication, Grading & Remediation Plan**:
  - `deduplicate_findings()` collapses identical `(vuln_type, parameter, base_url)` scanner items while preserving distinct `Security Posture`, `Threat Intelligence`, and `Known CVE` titles; `sort_findings()` orders from `CRITICAL` to `INFO`.
  - `resolve_defensive_grade()` resolves the deterministic `A+`–`F` grade, numeric score (0–100), rating label, and summary (using `posture_report["scorecard"]` or computing via `compute_security_score`).
  - `build_remediation_plan()` groups deduplicated actions into `Immediate`, `Short-Term`, and `Hardening` tiers enriched with `_get_owasp_cwe()`, `_get_impact()`, and `_get_remediation()`.
- **Doctor-Ready HTML Report (`generate_html`)**:
  - Escapes all target URLs, titles, parameters, audit inputs, evidence, and session notes via `html.escape(..., quote=True)`.
  - Enforces a strict `<meta http-equiv="Content-Security-Policy" content="... script-src 'none'; ...">` header.
  - Includes overall defensive grade banner, executive summary, severity cards, Posture Scorecard, Security Header Grade, prioritized remediation plan, quick navigation TOC, and `@media print` CSS for PDF export.
- **JSON, Markdown & Platform Templates (`generate_json_report`, `generate_markdown`, `export_report`)**:
  - `export_report()` writes `report_<slug>_<ts>.html`, `.md`, `.json`, plus `hackerone/`, `bugcrowd/`, and `intigriti/` per-finding markdown templates (top 10 findings).
  - Automated `HuntPipeline` runs write `target_info.json`, `recon.json`, `intel.json`, `scan_results.json`, `ai_analysis.txt`, `findings.json`, `report.json`, `report.md`, `report.html`, and `summary.json` into `reports/<slug>_<ts>/` (gitignored).
