# BugHunter AI 🛡️🤖
## Defensive Security Posture Auditor, CVE Intelligence & Remediation Workstation

[![Python Version](https://img.shields.io/badge/Python-3.9%2B-blue.svg?style=flat&logo=python)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/GUI-CustomTkinter-blueviolet.svg)](https://github.com/TomSchimansky/CustomTkinter)
[![AI Engine](https://img.shields.io/badge/Local_AI-Ollama%20%7C%20Qwen2.5-orange.svg)](https://ollama.ai/)
[![Database](https://img.shields.io/badge/Storage-SQLite3-lightgrey.svg)](https://sqlite.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**BugHunter AI v2.0** is a strictly defensive security auditing workstation built for authorized internal assessments, security posture reviews, and defensive hardening. It combines passive reconnaissance, TLS/HTTP/email/HTML posture scoring, NVD CVE & CISA KEV correlation, non-destructive configuration checks, and **local, air-gapped LLMs via Ollama** (with optional Gemini/OpenAI fallback) to produce doctor-ready remediation reports.

---

## 🚀 Key Highlights & Architectural Strengths

- **🔒 Local & Sovereign AI Remediation Analysis**:
  - Uses local LLMs (e.g., `qwen2.5:7b`) via **Ollama** (`http://localhost:11434`) to prioritize findings into Immediate, Short-Term, and Hardening tiers and draft plain-English executive summaries without sending target data to external cloud APIs (unless Gemini/OpenAI is explicitly configured).
- **🛡️ Defensive Security Posture Auditing (v2.0)**:
  - Audits TLS protocol/cipher strength and certificate expiration, HTTP-to-HTTPS redirects, HSTS & CSP directive hygiene, cookie flags (`Secure`, `HttpOnly`, `SameSite`), SPF/DMARC/CAA DNS policies, `/.well-known/security.txt`, and client-side HTML assets (mixed content, missing SRI, unsafe `target="_blank"`, outdated JS libraries), computing a weighted **0–100 score** and **`A+`–`F` grade**.
- **✅ Non-Destructive Defensive Checks**:
  - Audits exposed misconfiguration paths (`.git/HEAD`, `.env`, `server-status`, `swagger.json`, `openapi.json`), insecure legacy HTTP methods (`TRACE`/`TRACK`), verbose stack trace disclosure via benign boundary inputs, unencoded benign marker reflection, unvalidated redirects using RFC 2606 `example.invalid`, and passive server/cache-control rules.
- **🔎 CVE & Threat Intelligence Correlation**:
  - Queries **NIST NVD REST API v2** (supporting CVSS v4.0, v3.1, v3.0, v2.0) and **CISA KEV** catalog, checks GitHub for domain-referencing secret leaks (when `github_token` is provided), and supports opt-in passive threat-intel APIs (**urlscan.io**, **VirusTotal**, **AbuseIPDB**, **GreyNoise**).
  - Automatically skips external OSINT and third-party threat-intel queries for private/internal targets (`localhost`, `.local`, `.internal`, RFC 1918/loopback IPs).
- **🎨 Dark-Mode Desktop GUI & Headless CLI**:
  - Ergonomic CustomTkinter interface (`BugHunterSimple`) with real-time phase tracking, live logs, and one-click report opening, plus full headless CLI support (`python main.py --target ...`).
- **📊 Doctor-Ready Reports (HTML, Markdown, JSON)**:
  - Generates standalone CSP-hardened (`script-src 'none'`) HTML reports with `@media print` PDF styling, Markdown summaries, structured JSON reports, and prioritized remediation plans.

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
│   │   └── scanner.py         # Non-destructive exposed path, TRACE, boundary, reflection & rule checks
│   ├── ai_engine/
│   │   └── engine.py          # Defensive AI routing (Ollama local LLM, Gemini, OpenAI)
│   ├── defensive_rules.py     # Defensive audit catalog, tech-stack prioritization & text normalization
│   ├── pipeline.py            # Automated 6-phase defensive pipeline orchestrator
│   └── reporter.py            # CSP-safe HTML, Markdown, JSON & prioritized remediation reports
├── db/
│   ├── database.py            # SQLite session, finding, scan history & TTL cache backend
│   └── __init__.py
├── tests/
│   ├── test_core.py           # Config, DB schema & clipboard unit tests
│   ├── test_modules.py        # Zero-network tests for rules, scanner, reporter, AI, NVD & pipeline
│   ├── test_posture_audit.py  # Security posture grading, HTML asset rules & free APIs tests
│   └── test_v2_defensive.py   # Comprehensive zero-network acceptance & integration tests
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
python main.py
```
*Or double-click `launch.bat` on Windows.*

Or run a headless CLI audit:

```bash
python main.py --target example.com --no-ai
python main.py --target https://app.example.com --posture-only --free-apis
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

- By default, headless browser execution confirmation (`browser_confirm_redirect(..., allow_interaction=True)`) checks passive load first and only simulates up to 3 `Tab` keystrokes to test focus-triggered payloads (`interaction_used=True`); unassisted auto-fire remains distinct (`CRITICAL` vs `HIGH`).
- Pass `--xss-no-confirm` to skip headless Chromium verification and `--xss-proof-url <url>` to customize the benign redirect proof host.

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
