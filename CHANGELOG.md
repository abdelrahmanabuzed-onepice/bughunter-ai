# Changelog

All notable changes to **BugHunter AI** are documented in this file.

## [2.1.0] - 2026-12-20

### Fixed
- **Fail-Closed Unreachable Target Handling (`P0-1`)**: `compute_security_score()` and `resolve_defensive_grade()` now return `Grade UNREACHABLE (0/100)` when live HTTP/TLS connectivity fails, SARIF marks `executionSuccessful: false`, and `main.py` exits with code `2`.
- **GET Form Query Merging (`P0-2`)**: `XSSFinder.test_form()` and `_build_url_with_query()` parse existing action query strings via `urllib.parse.urlsplit` / `parse_qsl` to prevent malformed double-`?` URLs and false-positive XSS alerts.
- **Authorized Internal Assessment Recon (`P1-1`)**: `recon.fingerprint_headers()` and `recon.get_robots_txt()` support `allow_private=True` for explicit authorized non-IMDS targets while unconditionally blocking Cloud IMDS endpoints and cross-scope redirects.
- **Windows Launcher & Multi-Tab Workbench (`P1-2`, `P1-3`)**: `launch.bat` prioritizes `venv`/`.venv` and Python `3.12`/`3.11`/`3.9`; added `--workbench` and `--version` CLI flags; fixed duplicate prompt appending in `BugHunterApp._send_ai_message()`.
- **Pipeline, Database, DNS & Report Hardening (`P2-1`..`P2-4`)**:
  - Propagated fatal pipeline/report errors to `on_done` and CLI exit codes; prevented `❌`/`⚠️` AI error strings from being saved as completed AI remediation sections.
  - Replaced import-time `bughunter.db` creation with lazy validated initialization (`db.database`) and isolated CLI `--out` runs to `<out>/bughunter.db`.
  - Skipped bogus DNS subdomain/SPF/DMARC checks on IP literals and `localhost`, and distinguished DNS timeouts from missing SPF/DMARC records.
  - Honored `verify_ssl` across `browser_confirm_redirect()`, `free_apis.py`, `github_search.py`, and `engine.py`; sanitized IPv6 filenames in `xss_hunter.py`; added secret/IP/path scrubbing to Bugcrowd, Intigriti, and XSS reports; updated SARIF `informationUri`.
- **Packaging & CI**: Removed unused `markdown` dependency from `requirements.txt`, expanded GitHub Actions CI matrix to Python `3.9`, `3.11`, and `3.12` across `ubuntu-latest` and `windows-latest`.
