# BugHunter AI — Architecture Overview

BugHunter AI is a desktop security reconnaissance, CVE intelligence, active vulnerability probing, and AI-assisted triage workstation built with Python, CustomTkinter, SQLite, and local/cloud LLM routing.

---

## 1. High-Level System Flow

```mermaid
flowchart TD
    Entry["main.py (Entry Point)"] --> GUI["gui/simple_app.py (BugHunterSimple)"]
    GUI -->|Daemon Thread| Pipe["modules/pipeline.py (HuntPipeline)"]

    subgraph Pipeline ["6-Phase Automated Pipeline"]
        P1["1. Setup & Target Normalization\n(normalize_target -> reports/<slug>_<ts>/)"]
        P2["2. Reconnaissance\n(modules/recon/recon.py)"]
        P3["3. Threat & CVE Intel\n(modules/intel/)"]
        P4["4. Vulnerability Scanning\n(modules/scanner/scanner.py)"]
        P5["5. AI Triage & Analysis\n(modules/ai_engine/engine.py)"]
        P6["6. Reporting & Exports\n(modules/reporter.py)"]
        P1 --> P2 --> P3 --> P4 --> P5 --> P6
    end

    Pipe --> Pipeline
    Pipe -->|Sessions, Findings, Scan History| DB[("db/database.py\nSQLite (bughunter.db)")]
    P3 -->|1-hr TTL Cache| DB
    P6 -->|HTML, Markdown, JSON,\nHackerOne/Bugcrowd/Intigriti| Reports["reports/ (gitignored)"]
    P6 -->|self.after(0, ...)| GUI
```

---

## 2. Presentation Layer (CustomTkinter GUI)

- **`main.py`**: Configures UTF-8 console wrapping on Windows and launches `BugHunterSimple` from `gui/simple_app.py`.
- **`gui/simple_app.py` (`BugHunterSimple`)**:
  - Single-window dark-mode (`#080B10` / `#0E1117` / `#131920`) security workstation.
  - **Three-panel layout**:
    1. **Scan Phases & Results (`_build_phases_panel`)**: Tracks the 6 `PHASES` (`setup`, `recon`, `exploit`, `scan`, `ai`, `report`), severity counters (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), and output folder shortcut.
    2. **Findings Feed (`_build_findings_panel`)**: Dynamically appends severity-badged finding cards with CVSS scores and target URLs.
    3. **Live Terminal (`_build_terminal_panel`)**: Color-tagged log stream with one-click copy and right-click context menu.
  - **Platform Export Buttons**: Revealed on completion (`on_done`) to open the standalone HTML report or HackerOne / Bugcrowd / Intigriti submission folders.
  - **Settings Dialog (`_open_settings`)**: Persists Ollama model selection, optional Gemini/OpenAI/GitHub keys, HackerOne `X-Bug-Bounty` header, and HTTP timeout via `config.save_config()`.
- **`gui/clipboard_utils.py` (`resolve_ctrl_shortcut`)**:
  - Layout-independent `Ctrl+C / V / X / A` resolution using `keysym` + virtual `keycode` fallback for non-Latin keyboard layouts (e.g., Arabic) without double-pasting on Latin layouts, and skips copying from masked (`show="*"`) API key inputs.
- **`gui/app.py` (`BugHunterApp`)**:
  - Multi-tab workbench view providing manual access to individual recon, scanner, intel, payload generator, and AI chat modules.

---

## 3. Multi-Threaded Pipeline & Concurrency Model

- **Worker Thread**: Clicking **START HUNT** validates and normalizes the target via `normalize_target()`, creates a `HuntPipeline` instance, and runs `HuntPipeline.start()` on a daemon `threading.Thread`.
- **UI Thread Marshalling**: Pipeline callbacks (`on_phase`, `on_log`, `on_finding`, `on_done`) never mutate Tkinter widgets directly from the worker thread; `BugHunterSimple` wraps every UI update in `self.after(0, ...)`.
- **Cooperative Cancellation**: `HuntPipeline.stop()` sets `self.stop_flag = True`, checked between phases and URL scan iterations so active hunts halt cleanly.

---

## 4. Reconnaissance & Active Vulnerability Probing

### Reconnaissance (`modules/recon/recon.py`)
- **Subdomain Discovery**:
  - `enumerate_subdomains_crtsh(domain)`: Queries `crt.sh` Certificate Transparency JSON logs.
  - `enumerate_subdomains_dns(domain)`: Brute-forces common subdomains via `dnspython` `A` record lookups (gracefully degrades if `dnspython` is absent).
- **Historical Surface Mining**: `wayback_urls()` & `wayback_interesting_urls()` query the Wayback Machine CDX API and classify parameterized URLs, JS files, JSON/API endpoints, PHP/ASP scripts, admin paths, and backup extensions.
- **HTTP Fingerprinting & Header Auditing (`fingerprint_headers`)**:
  - Detects server/framework stack (`_detect_tech`).
  - Evaluates 7 security headers (`X-Frame-Options`, `X-XSS-Protection`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`) via `grade_security_headers()`, producing `score` (0–100), `grade` (`A+` through `F`), and `summary`.
  - Audits CORS responses via `analyze_cors_headers()` for wildcard + credentials or reflected untrusted `Origin` misconfigurations.
  - Checks session cookies (`_analyze_cookies`) for missing `Secure`, `HttpOnly`, and `SameSite` flags.
- **DNS, WHOIS & `robots.txt`**: `get_dns_records()`, `whois_lookup()` (optional `python-whois` support), and `get_robots_txt()` (extracting disallowed paths to feed the active scanner).

### Vulnerability Scanner & Payloads (`modules/scanner/scanner.py`, `modules/payload_generator.py`)
- **Active Probes**:
  - `dir_fuzz()`: Probes `COMMON_PATHS` for exposed endpoints (`200`, `201`, `301`, `302`, `403` admin panels).
  - Parameterized probes: `test_sqli()` (error-based), `test_sqli_time_based()`, `test_xss()` (reflected marker), `test_ssrf()`, `test_lfi()`, `test_open_redirect()` (`Location` header check with `allow_redirects=False`), and `test_ssti()`.
- **Payload Library (`modules/payload_generator.py`)**: Provides categorized payloads (`xss`, `sqli`, `ssrf`, `lfi`, `ssti`, `xxe`, `jwt`, `open_redirect`), WAF-bypass encoders (`encode_payload`, `get_bypass_variants`), and tech-driven recommendations (`context_suggest`).

---

## 5. CVE & Threat Intelligence Correlation

- **NIST NVD API v2 (`modules/intel/nvd_cve.py`)**:
  - `lookup_cve()`, `search_cves()`, and `get_recent_cves()` query `services.nvd.nist.gov/rest/json/cves/2.0`.
  - `_parse_cve()` extracts CVSS v3.1 / v3.0 / v2 base scores, vectors, affected CPE criteria, and network exploitability heuristics (`_get_exploitability`).
  - `HuntPipeline._phase_exploit_intel()` correlates detected `tech_stack` entries with NVD CVEs and raises `CRITICAL` findings for CVSS >= 9.0.
- **Exploit-DB (`modules/intel/exploitdb.py`)**: Searches Exploit-DB JSON/HTML endpoints, fetches raw PoC scripts, queries GHDB dorks, and parses RSS feeds.
- **GitHub Intelligence (`modules/intel/github_search.py`)**: Queries GitHub REST API (unauthenticated or via `BUGHUNTER_GITHUB_TOKEN`) for CVE PoC repositories (`search_cve_poc`) and potential domain credential leaks (`search_secrets_patterns`).

---

## 6. AI Routing & Configuration (`modules/ai_engine/engine.py`, `config.py`)

- **Configuration Hierarchy (`config.py`)**:
  1. `DEFAULTS` (`ai_provider="ollama"`, `ollama_model="qwen2.5:7b"`, `verify_ssl=True`, `threads=10`, `timeout=10`)
  2. Local overrides persisted in `config.json` (gitignored)
  3. Environment variable overrides (`BUGHUNTER_GEMINI_API_KEY`, `BUGHUNTER_OPENAI_API_KEY`, `BUGHUNTER_GITHUB_TOKEN`, `BUGHUNTER_VIRUSTOTAL_KEY`, `BUGHUNTER_URLSCAN_KEY`, `BUGHUNTER_ABUSEIPDB_KEY`, `BUGHUNTER_GREYNOISE_KEY`)
- **Provider Routing (`engine.py`)**:
  - `chat()` dispatches to `_ollama_chat()` (default local `/api/chat`, optional token streaming), `_gemini_chat()` (`gemini-1.5-flash`), or `_openai_chat()` (`gpt-4o-mini`).
  - `check_ollama_status()` probes `/api/tags` to populate the GUI AI status badge and determine whether Phase 5 AI triage executes or skips cleanly.

---

## 7. SQLite Persistence (`db/database.py`)

- **Database File**: `bughunter.db` (gitignored, initialized on import via `init_db()`).
- **Schema**:
  - `sessions`: Scan targets, timestamps, and notes (`new_session`, `get_sessions`).
  - `findings`: Foreign-keyed vulnerability records ordered by `cvss_score DESC` (`add_finding`, `get_findings`).
  - `scan_history`: JSON-serialized per-module execution logs (`log_scan`).
  - `exploit_cache`: Query cache with a 1-hour TTL (`cache_exploit`, `get_cached_exploit`).

---

## 8. Reporting & Export Engine (`modules/reporter.py`)

- **Deduplication & Ordering**: `deduplicate_findings()` collapses identical `(vuln_type, parameter, base_url)` entries and `sort_findings()` orders from `CRITICAL` to `INFO`.
- **XSS-Safe HTML Report (`generate_html`)**:
  - Escapes all target URLs, titles, parameters, payloads, evidence, and session notes via `html.escape(..., quote=True)`.
  - Enforces a strict `<meta http-equiv="Content-Security-Policy" content="... script-src 'none'; ...">` header so reflected payloads cannot execute when inspecting reports locally.
  - Displays severity stat cards, distribution bars, **Security Header Grade** breakdown, quick navigation TOC, and per-finding impact/remediation blocks.
- **JSON, Markdown & Bounty Platform Exports (`generate_json_report`, `generate_markdown`, `export_report`)**:
  - Writes `report_<slug>_<ts>.html`, `.md`, `.json`, plus `hackerone/`, `bugcrowd/`, and `intigriti/` per-finding markdown templates (top 10 findings).
  - Automated pipeline runs write `target_info.json`, `recon.json`, `intel.json`, `scan_results.json`, `ai_analysis.txt`, `findings.json`, `report.json`, `report.md`, `report.html`, and `summary.json` into `reports/<slug>_<ts>/` (gitignored).
