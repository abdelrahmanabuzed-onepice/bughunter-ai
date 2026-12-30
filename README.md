# BugHunter AI 🛡️🤖
## Defensive Security Posture Auditor, CVE Intelligence & Remediation Workstation

[![Python Version](https://img.shields.io/badge/Python-3.9%2B-blue.svg?style=flat&logo=python)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/GUI-CustomTkinter-blueviolet.svg)](https://github.com/TomSchimansky/CustomTkinter)
[![AI Engine](https://img.shields.io/badge/Local_AI-Ollama%20%7C%20Qwen2.5-orange.svg)](https://ollama.ai/)
[![Database](https://img.shields.io/badge/Storage-SQLite3-lightgrey.svg)](https://sqlite.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Commercial Bundle](https://img.shields.io/badge/Gumroad-Commercial_Kit_%2429-ff90e8?logo=gumroad&logoColor=black)](https://abuzed17.gumroad.com/l/bughunter-ai-defensive-security-audit-kit)

> **Commercial Support & Packaged Kit:** Need the packaged audit workstation with `BUYER_QUICKSTART.md`, commercial agency license, and priority setup support? Get it on **[Gumroad](https://abuzed17.gumroad.com/l/bughunter-ai-defensive-security-audit-kit)**.

**BugHunter AI v2.2.0** is a security posture auditing and authorized-testing workstation built for defensive posture reviews, Bug Bounty scope triage, CVE/CISA KEV correlation, configuration hardening, and isolated XSS verification against authorized targets (`--xss` mode). It combines passive reconnaissance, Cloudflare origin-exposure & dangling-CNAME auditing, TLS/HTTP/email/HTML posture scoring, a **129-scenario defensive & edge-case catalog**, scope-to-Burp config planning, NVD CVE & CISA KEV correlation, non-destructive defensive checks, and **local, air-gapped LLMs via Ollama** (with optional Gemini/OpenAI fallback) to produce doctor-ready HTML, Markdown, JSON, and SARIF reports.

---

## 🚀 Key Highlights & Architectural Strengths

- **🔒 Local & Sovereign AI Remediation Analysis**:
  - Uses local LLMs (e.g., `qwen2.5:7b`) via **Ollama** (`http://localhost:11434`) to prioritize findings into Immediate, Short-Term, and Hardening tiers and draft plain-English executive summaries without sending target data to external cloud APIs (unless Gemini/OpenAI is explicitly configured).
- **🛡️ Defensive Security Posture Auditing (v2.0)**:
  - Audits TLS protocol/cipher strength and certificate expiration, HTTP-to-HTTPS redirects, HSTS & CSP directive hygiene, cookie flags (`Secure`, `HttpOnly`, `SameSite`), SPF/DMARC/CAA DNS policies, `/.well-known/security.txt`, and client-side HTML assets (mixed content, missing SRI, unsafe `target="_blank"`, outdated JS libraries), computing a weighted **0–100 score** and **`A+`–`F` grade**.
- **✅ Non-Destructive Defensive Checks & ROE Pacing**:
  - Audits exposed misconfiguration paths (`.git/HEAD`, `.env`, `.DS_Store`, `server-status`, `swagger.json`, `openapi.json`, `v2/api-docs`, `v3/api-docs`, `graphql`, `.well-known/openid-configuration`, `wp-json/wp/v2/users`, `xmlrpc.php`), insecure legacy HTTP methods (`TRACE`/`TRACK`), unkeyed `X-Forwarded-Host` reflection, exposed JS source maps, client-side secret leaks (strictly redacted), unsafe `postMessage` patterns, and unvalidated redirects using RFC 2606 `example.invalid` — with built-in `--max-rps` pacing and custom `--header` ROE tags.
- **🌐 Passive Cloudflare Origin & Subdomain Takeover Recon**:
  - Detects Cloudflare CDN fronting across A/AAAA/NS/CNAME/CF-RAY signals, flags direct origin IP leaks via MX, SPF (`ip4`/`ip6`/`a`/`mx`), Certificate Transparency (`crt.sh`), and unproxied subdomains (with wildcard DNS filtering), and checks 15 cloud provider dangling-CNAME fingerprints.
- **🧭 129-Scenario Defensive Catalog & Scope-to-Burp Planner**:
  - Includes `modules/scenario_catalog.py` (`--scenarios`) covering Common, Uncommon, Rare, and Edge-Case security scenarios across Auth/OIDC/JWT/PKI, API Gateways/GraphQL/WebSockets, Cache/Smuggling, Cloud/DNS, Injection/SSRF, and Business Logic, plus `modules/scope_planner.py` (`--plan-scope`) generating prioritized Bug-Type Blueprints and ready-to-import Burp Suite Project Options JSON configs.
- **🔎 CVE & Threat Intelligence Correlation**:
  - Queries **NIST NVD REST API v2** (supporting CVSS v4.0, v3.1, v3.0, v2.0) and **CISA KEV** catalog, checks GitHub for domain-referencing secret leaks (when `github_token` is provided), and supports opt-in passive threat-intel APIs (**urlscan.io**, **VirusTotal**, **AbuseIPDB**, **GreyNoise**).
  - Automatically skips external OSINT and third-party threat-intel queries for private/internal targets (`localhost`, `.local`, `.internal`, RFC 1918/loopback IPs).
- **🎨 Dark-Mode Desktop GUI & Headless CLI**:
  - Ergonomic CustomTkinter interface (`BugHunterSimple`) with real-time phase tracking, live logs, and one-click report opening, plus full headless CLI support (`python main.py --target ...`).
- **📊 Doctor-Ready Reports (HTML, Markdown, JSON, SARIF)**:
  - Generates standalone CSP-hardened (`script-src 'none'`) dark-mode HTML reports with `@media print` PDF styling, Markdown summaries, structured JSON reports, SARIF 2.1.0 output, and prioritized remediation plans.

---

## 📸 Report Preview

![BugHunter AI Dark HTML Report](docs/screenshots/security_report.png)

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    subgraph Entry ["🖥️ Entry Points"]
        CLI["Headless CLI (main.py --target)"]
        GUI["CustomTkinter Desktop UI (gui/simple_app.py)"]
    end

    subgraph Core ["⚙️ 6-Phase Defensive Pipeline (HuntPipeline)"]
        Setup["1. Target & Scope Setup\n(normalize_target)"]
        Recon["2. Passive Recon & Posture\n(DNS, Subdomains, Headers, TLS, CSP, SPF/DMARC)"]
        Intel["3. CVE & Threat Intel\n(NVD CVEs + CISA KEV, GitHub Secrets, Free APIs)"]
        Scan["4. Defensive Audit Checks\n(Exposed Paths, TRACE, Error/Reflection, Rules)"]
        AI["5. AI Remediation Analysis\n(Ollama / Gemini / OpenAI)"]
        Reporter["6. Doctor-Ready Reports\n(HTML + Print CSS, Markdown, JSON)"]
    end

    subgraph Storage ["💾 Persistence"]
        DB[("Local SQLite Database\n(bughunter.db)")]
    end

    Entry --> Core
    Core --> DB
    Setup --> Recon --> Intel --> Scan --> AI --> Reporter
    Reporter --> Entry
```

---

## 📦 Project Structure

```
bughunter-ai/
├── gui/
│   ├── simple_app.py          # Active single-window CustomTkinter workstation UI
│   ├── clipboard_utils.py     # Layout-independent Ctrl+C/V/X/A shortcut helpers
│   ├── app.py                 # Full multi-tab defensive auditing workbench UI
│   └── __init__.py
├── modules/
│   ├── recon/
│   │   ├── recon.py           # Subdomains, Wayback CDX, DNS, headers, CORS, WHOIS, privacy guard
│   │   └── posture_audit.py   # TLS, HSTS/CSP, cookies, SPF/DMARC/CAA, HTML asset hygiene & grading
│   ├── intel/
│   │   ├── nvd_cve.py         # NIST NVD API v2 + CISA KEV correlation with TTL cache
│   │   ├── github_search.py   # GitHub defensive tool & domain secret-exposure search
│   │   └── free_apis.py       # Opt-in urlscan.io, VirusTotal, AbuseIPDB & GreyNoise checks
│   ├── scanner/
│   │   ├── scanner.py         # Non-destructive exposed path, TRACE, boundary, reflection & rule checks
│   │   ├── xss_hunter.py      # Authorized scope-locked XSS verification bot (--xss)
│   │   └── xss_report.py      # Standalone CSP-locked XSS HTML/Markdown report generator
│   ├── ai_engine/
│   │   └── engine.py          # Defensive AI routing (Ollama local LLM, Gemini, OpenAI)
│   ├── defensive_rules.py     # Defensive audit catalog, tech-stack prioritization & text normalization
│   ├── scenario_catalog.py    # 129-entry Common/Uncommon/Rare/Edge-Case defensive scenario taxonomy
│   ├── scope_planner.py       # Scope-to-Bug-Type matrix & Burp Suite Project Options JSON builder
│   ├── pipeline.py            # Automated 6-phase defensive pipeline orchestrator
│   └── reporter.py            # CSP-safe HTML, Markdown, JSON & prioritized remediation reports
├── db/
│   ├── database.py            # SQLite session, finding, scan history & TTL cache backend
│   └── __init__.py
├── tests/
│   ├── test_core.py           # Config, DB schema & clipboard unit tests
│   ├── test_modules.py        # Zero-network tests for rules, scanner, reporter, AI, NVD & pipeline
│   ├── test_posture_audit.py  # Security posture grading, HTML asset rules & free APIs tests
│   ├── test_remediation_fixes.py # Regression tests for fail-closed grading, GET form parsing & recon
│   ├── test_v2_defensive.py   # Comprehensive zero-network acceptance & integration tests
│   ├── test_verify_ssl_setting.py # TLS verify_ssl enforcement tests
│   ├── test_xss_exploit_marker.py # Exploit marker verification tests
│   ├── test_xss_proof.py      # Proof URL & loopback XSS lab E2E tests
│   └── xss_lab.py             # Deliberately vulnerable 127.0.0.1 XSS test server
├── config.py                  # Default settings, config.json persistence & BUGHUNTER_* env overrides
├── requirements.txt           # Python dependencies
├── launch.bat                 # One-click Windows launcher
└── main.py                    # Desktop GUI & headless CLI entry point
```

---

## 🛠️ Quick Start

### 1. Prerequisites
- **Python 3.9+** (tested on Python 3.9, 3.11, and 3.12)
- *(Optional)* **Ollama** installed and running locally for offline AI remediation analysis:
  ```bash
  ollama pull qwen2.5:7b
  ollama serve
  ```

### 2. Installation
Clone the repository and install required Python packages:

```bash
git clone https://github.com/abdelrahmanabuzed-onepice/bughunter-ai.git
cd bughunter-ai

# Create virtual environment (recommended)
python -m venv venv
venv\Scripts\activate      # On Windows
# source venv/bin/activate  # On Linux/macOS

# Install dependencies
pip install -r requirements.txt
```

### 3. Launching the Application
Start the desktop GUI:

```bash
python main.py               # Single-window CustomTkinter workstation (BugHunterSimple)
python main.py --workbench   # Multi-tab workbench (BugHunterApp)
```
*Or double-click `launch.bat` on Windows (checks local `venv`/`.venv` and Python 3.12 -> 3.11 -> 3.9).*

Or run a headless CLI audit:

```bash
python main.py --target example.com --no-ai
python main.py --target https://app.example.com --posture-only --free-apis --out ./audit_out
python main.py --target https://api.example.com --header "X-Bug-Bounty: h1-handle" --max-rps 2.0 --no-ai
python main.py --scenarios kong
python main.py --plan-scope scope.json --program demo --out reports/scope_demo
```

### 4. Running the Test Suite
All unit tests are offline/zero-network:

```bash
pytest -v
```

### 5. Isolated XSS Hunter Bot & Local Lab (`127.0.0.1`)
Run the deliberately vulnerable loopback test harness in `tests/xss_lab.py` against `main.py --xss`:

```bash
python tests/xss_lab.py 8901
python main.py --xss http://127.0.0.1:8901 --xss-no-confirm
```

- Headless browser execution confirmation (`browser_confirm_redirect(..., allow_interaction=True)`) requires the optional `playwright` package (`pip install playwright && playwright install chromium`) and is automatically skipped with an explanatory note when `playwright` is absent. Pass `--xss-no-confirm` to disable headless Chromium verification and `--xss-proof-url <url>` to customize the benign redirect proof host.

---

## 🔧 What Was Fixed

- **Fail-Closed Unreachable Grading (`P0-1`)**: Targets that fail HTTP/TLS connectivity no longer receive a fabricated `Grade A (92/100)` or exit code `0`. `compute_security_score()`, `reporter`, and `main.py` now emit `UNREACHABLE (0/100)`, set SARIF `executionSuccessful: false`, and exit with code `2`.
- **GET Form Query Parsing (`P0-2`)**: `XSSFinder.test_form()` now parses existing action query parameters via `urllib.parse.urlsplit` / `parse_qsl` before constructing probes, eliminating double-`?` URLs and false-positive XSS findings on unread form inputs.
- **Authorized Internal Target Recon (`P1-1`)**: `HuntPipeline` now authorizes explicit non-IMDS internal targets in `fingerprint_headers()` and `get_robots_txt()` (`allow_private=True`) while keeping Cloud IMDS (`169.254.169.254`, `metadata.google.internal`) and public-to-private redirects blocked.
- **Launcher, DB Isolation & Workbench Polish (`P1-2` / `P1-3` / `P2`)**: `launch.bat` checks local `venv`/`.venv` and Python `3.12`/`3.11`/`3.9`; CLI `--out` isolates `bughunter.db` inside the output directory; `db/database.py` initializes lazily without dirtying the repo on import; `audit_email_security()` and `enumerate_subdomains_dns()` skip IP/localhost targets and avoid false SPF/DMARC penalties on DNS timeouts; `BugHunterApp` avoids duplicate AI chat history turns; and Bugcrowd/Intigriti/XSS reports scrub IPs, secrets, and user paths.

---

## ⚙️ Configuration

Settings can be customized via `config.py`, persisted in `config.json` (gitignored), edited inside the Settings dialog, or supplied via environment variables (`BUGHUNTER_GEMINI_API_KEY`, `BUGHUNTER_OPENAI_API_KEY`, `BUGHUNTER_GITHUB_TOKEN`, `BUGHUNTER_VIRUSTOTAL_KEY`, `BUGHUNTER_URLSCAN_KEY`, `BUGHUNTER_ABUSEIPDB_KEY`, `BUGHUNTER_GREYNOISE_KEY`):

- **`ai_provider`**: Default `ollama` (Zero cloud dependency). Supports `gemini` or `openai` as optional fallbacks.
- **`ollama_model`**: `qwen2.5:7b` (recommended balance between reasoning precision and execution speed).
- **`verify_ssl`**: Enabled (`True`) by default for TLS verification during HTTP requests.
- **`threads` / `timeout`**: Request concurrency and timeout thresholds (`10` by default).
- **`user_agent` / `custom_headers`**: Customizable User-Agent and authorization headers for audit identification.

---

## ⚖️ Responsible Use & Legal Disclaimer

> **DISCLAIMER:**  
> BugHunter AI is developed solely for authorized defensive security assessments, posture auditing, and educational research conducted under explicit authorization. Assessing targets without prior written consent is illegal. The authors accept no liability for misuse or damages.

---

## 👤 Author
**Abdelrahman Abouzed**
- GitHub Profile: [Abdelrahman Abouzed (`@abdelrahmanabuzed-onepice`)](https://github.com/abdelrahmanabuzed-onepice)
- Engineering Portfolio: [BugHunter AI Portfolio Overview](https://abdelrahmanabuzed-onepice.github.io/#bughunter-ai)
- Related Tools: [Blue Team Defense Toolkit](https://github.com/abdelrahmanabuzed-onepice/blue-team-defense-toolkit) • [Recon OSINT Arsenal](https://github.com/abdelrahmanabuzed-onepice/recon-osint-arsenal)
- LinkedIn: [Abdelrahman Abouzed on LinkedIn](https://www.linkedin.com/in/abdelrahman-abouzed/)

**بالعربية:** منصة **BugHunter AI** لفحص أمان المواقع، التدقيق الدفاعي للشهادات والترويسات (A+–F)، كشف ثغرات XSS متعددة السياقات، وربط الثغرات مع **NVD CVE** و**CISA KEV** مع تقارير HTML وSARIF جاهزة.

## 📄 License

This project is licensed under the [MIT License](LICENSE).
