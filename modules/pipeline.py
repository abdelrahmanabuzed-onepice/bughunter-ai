"""
Automated Defensive Audit Pipeline — Orchestrates the full assessment automatically.
Given a target domain or URL, runs:
Target Setup → Passive Recon & Posture → CVE & Threat Intel → Defensive Checks → AI Remediation → Doctor-Ready Report
Creates a dedicated output folder for every target.
"""

from __future__ import annotations

import inspect
import os
import re
import sys
import json
from datetime import datetime
from urllib.parse import urlparse, parse_qs, urlunparse

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from config import config
from db.database import new_session, add_finding

# ── Phase definitions ──────────────────────────────────────────────────────────

PHASES = [
    {"id": "setup",  "name": "Target & Scope Setup",        "icon": "📁"},
    {"id": "recon",  "name": "Passive Recon & Posture",     "icon": "🔍"},
    {"id": "intel",  "name": "CVE & Threat Intelligence",   "icon": "🛡️"},
    {"id": "scan",   "name": "Defensive Audit Checks",      "icon": "✅"},
    {"id": "ai",     "name": "AI Remediation Analysis",     "icon": "🤖"},
    {"id": "report", "name": "Doctor-Ready Report Export",  "icon": "📄"},
]


_TECH_VERSION_RE = re.compile(r"(?:^|[/\s-])v?(\d+\.\d+(?:\.\d+)*[a-z0-9_-]*)\b", re.IGNORECASE)


def _extract_tech_version(tech: str) -> str | None:
    """Return concrete major.minor+ version from a banner string, or None when unversioned."""
    m = _TECH_VERSION_RE.search(tech or "")
    return m.group(1) if m else None


def normalize_target(target: str) -> dict:
    """Normalize a domain or URL into canonical target_url, base_url, domain, hostname, scheme, and slug."""
    raw = (target or "").strip()
    if not raw:
        raise ValueError("Target domain or URL cannot be empty.")

    if "://" not in raw:
        raw = f"https://{raw}"

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "https").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{scheme}'. Use http or https.")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Credentials/userinfo in target URL are not allowed.")

    raw_netloc = parsed.netloc.strip().lower()
    if not raw_netloc:
        raise ValueError(f"Invalid target URL '{target}': missing host.")

    if any(ch.isspace() for ch in raw_netloc):
        raise ValueError(f"Invalid target host '{raw_netloc}'.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in target '{target}'.") from exc

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError(f"Invalid target URL '{target}': missing hostname.")

    host_part = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host_part}:{port}" if port is not None else host_part

    path = parsed.path or ""
    normalized_url = urlunparse((scheme, netloc, path, "", parsed.query, ""))
    if path == "" and normalized_url.endswith("/"):
        normalized_url = normalized_url[:-1]

    base_url = f"{scheme}://{netloc}"
    slug = re.sub(r"[^a-z0-9_-]+", "_", netloc).strip("_") or "target"
    return {
        "target_url": normalized_url,
        "base_url": base_url,
        "domain": netloc,
        "hostname": hostname,
        "scheme": scheme,
        "slug": slug,
    }


class HuntPipeline:
    """
    Fully automated hunt pipeline.
    Callbacks:
      on_phase(phase_id, status)    — 'running' | 'done' | 'error'
      on_log(message, level)        — info | success | warning | error | muted
      on_finding(finding_dict)      — new vulnerability found
      on_done(report_paths)         — hunt complete, report paths dict
    """

    def __init__(self, target: str, output_dir: str,
                 on_phase=None, on_log=None, on_finding=None, on_done=None,
                 skip_ai: bool = False, posture_only: bool = False,
                 use_free_apis: bool = False, ai_provider: str = "auto"):
        norm = normalize_target(target)
        self.target_url = norm["target_url"]
        self.domain = norm["domain"]
        self.hostname = norm["hostname"]
        self.base_url = norm["base_url"]

        # Output folder: reports/<domain>_<date>/
        from modules.reporter import _has_symlink_or_reparse_ancestor, _is_symlink_or_reparse, _scrub_report_text

        ts = datetime.now().strftime("%Y%m%d_%H%M")
        self.out_dir = os.path.join(output_dir, f"{norm['slug']}_{ts}")
        if _is_symlink_or_reparse(self.out_dir) or _has_symlink_or_reparse_ancestor(self.out_dir):
            raise ValueError(f"Refusing to use symlink or reparse output directory: {_scrub_report_text(self.out_dir)}")
        os.makedirs(self.out_dir, exist_ok=True)
        if _is_symlink_or_reparse(self.out_dir) or _has_symlink_or_reparse_ancestor(self.out_dir):
            raise ValueError(f"Refusing to use symlink or reparse output directory: {_scrub_report_text(self.out_dir)}")

        # Callbacks
        self.on_phase   = on_phase   or (lambda *a: None)
        self.on_log     = on_log     or (lambda *a: None)
        self.on_finding = on_finding or (lambda *a: None)
        self.on_done    = on_done    or (lambda *a: None)

        # State
        self.session_id = None
        self.findings = []
        self.subdomains = []
        self.urls_to_scan = []
        self.tech_stack = []
        self.security_headers = None
        self.posture_report = None
        self._baseline_headers = {}
        self._baseline_body = ""
        self.skip_ai = skip_ai
        self.posture_only = posture_only
        self.use_free_apis = use_free_apis
        self.ai_provider = (ai_provider or "auto").lower()
        self.stop_flag = False
        self.fatal_error: str | None = None

    # ── Public API ─────────────────────────────────────────────────────────────

    def start(self):
        """Run the full defensive audit pipeline in the current thread."""
        self.on_log(f"Target: {self.domain}", "info")
        self.on_log(f"Output: {self.out_dir}", "muted")

        try:
            self._phase_setup()
            if self.stop_flag: return
            self._phase_recon()
            if self.stop_flag: return
            if not self.posture_only or self.use_free_apis:
                self._phase_intel()
                if self.stop_flag: return
            if not self.posture_only:
                self._phase_scan()
                if self.stop_flag: return
            self._phase_ai()
            if self.stop_flag: return
            self._phase_report()
        except Exception as e:
            self.fatal_error = str(e)
            self.on_log(f"Pipeline error: {e}", "error")
            self.on_done({"error": str(e), "dir": self.out_dir, "unreachable": True})

    def stop(self):
        self.stop_flag = True

    # ── Phase 1: Setup ─────────────────────────────────────────────────────────

    def _phase_setup(self):
        self.on_phase("setup", "running")
        self.on_log("Creating session and output directory...", "info")

        self.session_id = new_session(self.target_url)

        # Write target info file atomically & safely scrubbed
        self._save_json(
            "target_info.json",
            {
                "target": self.target_url,
                "domain": self.domain,
                "scan_started": datetime.now().isoformat(),
                "output_dir": self.out_dir,
            },
        )

        self.on_log(f"Session #{self.session_id} created", "success")
        self.on_phase("setup", "done")

    # ── Phase 2: Passive Recon & Posture ───────────────────────────────────────

    def _phase_recon(self):
        self.on_phase("recon", "running")
        recon_data = {}

        from modules.recon.recon import is_private_or_internal_target
        is_private = is_private_or_internal_target(self.hostname)
        if is_private:
            self.on_log(
                "Private/internal target detected — skipping external OSINT/threat-intel lookups to preserve privacy.",
                "info",
            )

        # 1. DNS + crt.sh subdomains
        crt_subs: list[dict] = []
        dns_subs: list[dict] = []
        self.on_log("Enumerating subdomains (DNS" + ("" if is_private else " + crt.sh") + ")...", "info")
        try:
            from modules.recon.recon import enumerate_subdomains_crtsh, enumerate_subdomains_dns
            crt_subs = [] if is_private else enumerate_subdomains_crtsh(self.hostname)
            dns_subs = enumerate_subdomains_dns(
                self.hostname,
                callback=lambda r: self.on_log(f"  ✓ {r['subdomain']} → {r['ips'][0]}", "success"),
            )
            all_subs = {s["subdomain"] for s in crt_subs if "error" not in s}
            all_subs |= {s["subdomain"] for s in dns_subs}
            self.subdomains = list(all_subs)
            recon_data["subdomains"] = self.subdomains
            self.on_log(f"Found {len(self.subdomains)} subdomains", "success")

            if not is_private and self.subdomains:
                try:
                    from modules.recon.recon import check_subdomain_takeover
                    takeovers = check_subdomain_takeover(self.subdomains)
                    recon_data["subdomain_takeovers"] = takeovers
                    for tk_hit in takeovers:
                        sev = "HIGH" if tk_hit.get("confidence") == "HIGH" else "MEDIUM"
                        self._make_finding(
                            vuln_type="Subdomain Takeover Candidate",
                            severity=sev,
                            title=f"Subdomain Takeover Candidate ({tk_hit.get('subdomain', '')} -> {tk_hit.get('provider', '')})",
                            description=tk_hit.get("evidence", "Dangling CNAME detected."),
                            url=f"https://{tk_hit.get('subdomain', '')}",
                            verification_status=(
                                "Confirmed (Unclaimed Provider Fingerprint)"
                                if tk_hit.get("fingerprint")
                                else "Potential (Dangling CNAME NXDOMAIN)"
                            ),
                            evidence_snippet=f"CNAME: {tk_hit.get('cname', '')} | Provider: {tk_hit.get('provider', '')}",
                            cvss=7.5 if sev == "HIGH" else 5.3,
                        )
                except Exception as tk_err:
                    self.on_log(f"Subdomain takeover check error: {tk_err}", "warning")
        except Exception as e:
            self.on_log(f"Subdomain enum error: {e}", "warning")

        # 2. HTTP Header fingerprint (defer header/cookie findings until posture_audit runs)
        pending_missing_hdrs: list[str] = []
        pending_cookies: list[dict] = []
        header_map: dict = {}
        self.on_log("Fingerprinting headers and tech stack...", "info")
        try:
            from modules.recon.recon import fingerprint_headers
            if "allow_private" in inspect.signature(fingerprint_headers).parameters:
                hfp = fingerprint_headers(self.target_url, allow_private=is_private)
            else:
                hfp = fingerprint_headers(self.target_url)
            if "error" not in hfp:
                self.tech_stack = hfp.get("tech_stack", [])
                header_map = hfp.get("headers", {}) or {}
                self._baseline_headers = header_map
                recon_data["headers"] = hfp
                recon_data["tech_stack"] = self.tech_stack
                sec_hdrs = hfp.get("security_headers", {})
                self.security_headers = sec_hdrs
                pending_missing_hdrs = list(sec_hdrs.get("missing", []))
                pending_cookies = list(hfp.get("cookies", []))

                self.on_log(f"Server: {hfp.get('server','?')} | Tech: {', '.join(self.tech_stack) or 'Unknown'}", "info")
                if sec_hdrs.get("summary"):
                    self.on_log(f"Headers: {sec_hdrs['summary']}", "info")

                cors_info = hfp.get("cors", {})
                if cors_info.get("vulnerable"):
                    self._make_finding(
                        vuln_type="CORS Misconfiguration",
                        severity=cors_info.get("severity", "HIGH"),
                        title=f"CORS Misconfiguration ({cors_info.get('acao', '')})",
                        description=cors_info.get("issue", "Insecure CORS configuration detected."),
                        url=self.target_url,
                        cvss=7.4 if cors_info.get("severity") == "HIGH" else 5.3,
                    )
        except Exception as e:
            self.on_log(f"Header fingerprint error: {e}", "warning")

        # 3. DNS Records & Cloudflare Origin Exposure Audit
        dns_records: dict = {}
        self.on_log("Fetching DNS records...", "info")
        try:
            from modules.recon.recon import get_dns_records
            dns_records = get_dns_records(self.hostname)
            recon_data["dns_records"] = dns_records
        except Exception as e:
            self.on_log(f"DNS records error: {e}", "warning")

        if not is_private:
            try:
                from modules.recon.recon import audit_cloudflare_origin_exposure
                cf_audit = audit_cloudflare_origin_exposure(
                    self.hostname,
                    dns_records=dns_records,
                    subdomains=dns_subs,
                    crtsh_subdomains=crt_subs,
                    http_headers=header_map,
                    include_crtsh=False,
                    include_dns_subs=False,
                    include_headers=False,
                )
                recon_data["cloudflare_origin_audit"] = cf_audit
                if cf_audit.get("cloudflare_detected"):
                    cands = cf_audit.get("origin_candidates") or []
                    self.on_log(
                        f"Cloudflare audit: {cf_audit.get('status')} ({len(cands)} potential unproxied origin source(s))",
                        "warning" if cands else "success",
                    )
                    if cands:
                        has_high = any(c.get("confidence") == "HIGH" for c in cands)
                        hosts_preview = ", ".join(
                            dict.fromkeys(h for c in cands for h in c.get("hostnames", []))
                        ) or self.hostname
                        sources_preview = ", ".join(
                            dict.fromkeys(s for c in cands for s in c.get("sources", []))
                        )
                        self._make_finding(
                            vuln_type="Cloudflare Origin IP Exposure",
                            severity="HIGH" if has_high else "MEDIUM",
                            title=f"Cloudflare Origin Exposure ({len(cands)} unproxied DNS/subdomain candidate(s))",
                            description=(
                                f"Domain uses Cloudflare fronting, but passive DNS/MX/SPF/subdomain lookups "
                                f"revealed {len(cands)} non-Cloudflare origin candidate(s) via [{sources_preview}] "
                                f"for host(s): {hosts_preview}. Restrict origin firewall ingress to Cloudflare IPs only."
                            ),
                            url=self.target_url,
                            verification_status="Passive Observation (DNS/Subdomain/Record Audit)",
                            evidence_snippet=f"Sources: {sources_preview} | Hosts: {hosts_preview}",
                            cvss=7.5 if has_high else 5.3,
                        )
            except Exception as e:
                self.on_log(f"Cloudflare origin audit error: {e}", "warning")

        # 4. Wayback Machine URLs (public targets only)
        if not is_private:
            self.on_log("Mining Wayback Machine for URLs...", "info")
            try:
                from modules.recon.recon import wayback_interesting_urls
                wb_cats = wayback_interesting_urls(self.hostname)
                recon_data["wayback"] = wb_cats
                total_urls = sum(len(v) for v in wb_cats.values())
                self.on_log(f"Wayback: {total_urls} interesting URLs found", "success")

                # Add param URLs to scan list
                self.urls_to_scan.extend(wb_cats.get("params", [])[:20])
                self.urls_to_scan.extend(wb_cats.get("php_asp", [])[:10])
            except Exception as e:
                self.on_log(f"Wayback error: {e}", "warning")

        # Always include base URL
        if self.target_url not in self.urls_to_scan:
            self.urls_to_scan.insert(0, self.target_url)

        # 5. WHOIS (public targets only)
        if not is_private:
            self.on_log("Running WHOIS lookup...", "info")
            try:
                from modules.recon.recon import whois_lookup
                whois_data = whois_lookup(self.hostname)
                recon_data["whois"] = whois_data
            except Exception as e:
                self.on_log(f"WHOIS error: {e}", "warning")

        # 6. robots.txt
        self.on_log("Checking robots.txt...", "info")
        try:
            from modules.recon.recon import get_robots_txt
            if "allow_private" in inspect.signature(get_robots_txt).parameters:
                robots = get_robots_txt(self.target_url, allow_private=is_private)
            else:
                robots = get_robots_txt(self.target_url)
            recon_data["robots"] = robots
            if robots.get("disallowed"):
                self.on_log(f"robots.txt: {len(robots['disallowed'])} disallowed paths", "info")
                for path in robots["disallowed"][:5]:
                    full = self.base_url + path if path.startswith("/") else self.base_url + "/" + path
                    self.urls_to_scan.append(full)
        except Exception as e:
            self.on_log(f"robots.txt error: {e}", "warning")

        # 7. Defensive Security Posture Audit (TLS, Headers/CSP, Cookies, HTML Assets, SPF/DMARC)
        self.on_log("Running Defensive Security Posture Audit (TLS, CSP, SPF/DMARC)...", "info")
        try:
            from modules.recon.posture_audit import run_posture_audit
            posture = run_posture_audit(self.target_url)
            self._baseline_body = posture.pop("_baseline_body", "") or ""
            self.posture_report = posture
            recon_data["posture"] = {
                "scorecard": posture.get("scorecard"),
                "tls": posture.get("tls"),
                "email_posture": posture.get("email_posture"),
                "well_known": posture.get("well_known"),
                "html_assets": posture.get("html_assets"),
            }
            sc = posture.get("scorecard", {})
            if sc.get("unreachable"):
                self.on_log(
                    f"Target unreachable: {sc.get('error') or 'HTTP/TLS checks could not connect'}",
                    "error",
                )
            else:
                self.on_log(
                    f"Security Posture Grade: {sc.get('grade', 'N/A')} ({sc.get('score', 0)}/100)",
                    "success" if sc.get("score", 0) >= 75 else "warning",
                )
            for pf in posture.get("findings", []):
                self._make_finding(
                    vuln_type=pf["vuln_type"],
                    severity=pf["severity"],
                    title=pf["title"],
                    description=pf["description"],
                    url=pf["url"],
                    verification_status=pf.get("verification_status", ""),
                    evidence_snippet=pf.get("evidence_snippet", ""),
                    cvss=pf.get("cvss_score", 0.0),
                )
        except Exception as e:
            self.on_log(f"Posture audit error: {e}", "warning")

        # Conditional deduplication: emit fingerprint_headers header/cookie findings
        # only when posture_audit did not produce header/cookie/posture findings
        posture_http = (self.posture_report or {}).get("http_posture") or {}
        posture_findings = (self.posture_report or {}).get("findings") or []
        posture_covered_http = bool(
            posture_http.get("headers_missing")
            or posture_http.get("cookie_issues")
            or any(pf.get("vuln_type") == "Security Posture" for pf in posture_findings)
        )
        if not posture_covered_http:
            if pending_missing_hdrs:
                self._make_finding(
                    vuln_type="Missing Security Headers",
                    severity="LOW",
                    title=f"Missing Security Headers ({len(pending_missing_hdrs)})",
                    description=f"The following security headers are absent: {', '.join(pending_missing_hdrs)}",
                    url=self.target_url,
                    cvss=3.1,
                )
                self.on_log(f"Missing headers: {', '.join(pending_missing_hdrs)}", "warning")

            for cookie in pending_cookies:
                if not cookie.get("secure") or not cookie.get("httponly"):
                    issues = []
                    if not cookie.get("secure"):
                        issues.append("no Secure flag")
                    if not cookie.get("httponly"):
                        issues.append("no HttpOnly flag")
                    self._make_finding(
                        vuln_type="Insecure Cookie",
                        severity="LOW",
                        title=f"Insecure Cookie: {cookie['name']}",
                        description=f"Cookie '{cookie['name']}' has: {', '.join(issues)}",
                        url=self.target_url,
                        cvss=3.5,
                    )

        # Save recon data
        self._save_json("recon.json", recon_data)
        self.on_log(f"Recon complete. {len(self.urls_to_scan)} URLs queued for defensive checks.", "success")
        self.on_phase("recon", "done")

    # ── Phase 3: CVE & Threat Intelligence ─────────────────────────────────────

    def _phase_intel(self):
        self.on_phase("intel", "running")
        intel_data = {}

        from modules.recon.recon import is_private_or_internal_target
        is_private = is_private_or_internal_target(self.hostname)

        if not self.posture_only:
            has_versioned_tech = any(_extract_tech_version(t) for t in self.tech_stack[:3])
            # Warm CISA KEV catalog once per run only when versioned banners need CVE correlation
            if has_versioned_tech:
                try:
                    from modules.intel.nvd_cve import get_kev_catalog, search_cves
                    get_kev_catalog()
                except Exception as e:
                    self.on_log(f"CISA KEV warm error: {e}", "warning")

            # Search CVEs only for versioned technologies to avoid false positives
            if self.tech_stack:
                for tech in self.tech_stack[:3]:
                    if not _extract_tech_version(tech):
                        self.on_log(
                            f"Skipping version-blind NVD CVE lookup for unversioned banner '{tech}' (prevents false positives)",
                            "info",
                        )
                        intel_data.setdefault("skipped_unversioned_tech", []).append(tech)
                        continue
                    self.on_log(f"Searching NVD CVEs for: {tech}", "info")
                    try:
                        from modules.intel.nvd_cve import search_cves
                        cves = search_cves(tech, results_per_page=5)
                        intel_data[f"cves_{tech}"] = cves
                        critical = [c for c in cves if c.get("cvss_score", 0) >= 9.0]
                        high = [c for c in cves if 7.0 <= c.get("cvss_score", 0) < 9.0]
                        if critical:
                            self.on_log(f"  ⚠ {len(critical)} CRITICAL CVEs for {tech}!", "error")
                            for c in critical[:2]:
                                kev_note = " [CISA KEV]" if c.get("in_cisa_kev") else ""
                                self._make_finding(
                                    vuln_type="Known CVE",
                                    severity="CRITICAL",
                                    title=f"{c['id']} — {tech}{kev_note}",
                                    description=c.get("description", "")[:300],
                                    url=self.target_url,
                                    verification_status=f"Banner Version Match ({tech} — verify patch backports)",
                                    evidence_snippet=(
                                        f"Detected banner `{tech}` matched NVD record {c['id']} "
                                        f"(CVSS {c.get('cvss_score', 9.0)}){kev_note}."
                                    ),
                                    cvss=c.get("cvss_score", 9.0),
                                )
                        if high:
                            self.on_log(f"  ! {len(high)} HIGH severity CVEs for {tech}", "warning")
                    except Exception as e:
                        self.on_log(f"CVE search error: {e}", "warning")

            # GitHub defensive secret-leak check (public targets only)
            if not is_private:
                self.on_log("Checking GitHub for domain-referencing secret exposures...", "info")
                try:
                    from modules.intel.github_search import search_secrets_patterns
                    secrets = search_secrets_patterns(self.hostname)
                    intel_data["github_secrets"] = secrets
                    if secrets and "error" not in secrets[0]:
                        self.on_log(f"  ⚠ Found {len(secrets)} potential secret exposures on GitHub!", "error")
                        self._make_finding(
                            vuln_type="Exposed Secrets on GitHub",
                            severity="HIGH",
                            title=f"Possible credentials/secrets for {self.domain} on GitHub",
                            description=f"Found {len(secrets)} GitHub code files referencing {self.domain} with possible credentials.",
                            url=f"https://github.com/search?q={self.domain}+password&type=code",
                            cvss=7.5,
                        )
                except Exception as e:
                    self.on_log(f"GitHub search error: {e}", "warning")

        if self.use_free_apis:
            if is_private:
                self.on_log(
                    "Private/internal target detected — skipping external free threat-intel APIs to preserve privacy.",
                    "info",
                )
            else:
                self.on_log(
                    "Querying optional Free Threat-Intel APIs (urlscan.io, VirusTotal, AbuseIPDB, GreyNoise)...",
                    "info",
                )
                try:
                    from modules.intel.free_apis import run_free_intel_apis
                    free_intel = run_free_intel_apis(self.hostname, config)
                    intel_data["free_apis"] = free_intel
                    us = free_intel.get("urlscan", {})
                    if not us.get("error"):
                        self.on_log(f"  urlscan.io: {us.get('total_scans', 0)} public scan(s) found", "info")
                    gn = free_intel.get("greynoise", {})
                    if gn.get("enabled") and not gn.get("error"):
                        self.on_log(f"  GreyNoise: classification={gn.get('classification', 'unknown')}", "info")
                    for ff in free_intel.get("findings", []):
                        self._make_finding(
                            vuln_type=ff["vuln_type"],
                            severity=ff["severity"],
                            title=ff["title"],
                            description=ff["description"],
                            url=ff["url"],
                            cvss=ff.get("cvss_score", 0.0),
                        )
                except Exception as e:
                    self.on_log(f"Free APIs intel error: {e}", "warning")

        self._save_json("intel.json", intel_data)
        self.on_log("Threat & CVE intelligence phase complete.", "success")
        self.on_phase("intel", "done")

    # ── Phase 4: Defensive Audit Checks ────────────────────────────────────────

    def _phase_scan(self):
        self.on_phase("scan", "running")
        scan_data = {"findings": [], "exposed_paths": []}

        from modules.scanner.scanner import (
            audit_exposed_paths,
            audit_http_methods,
            audit_reverse_proxy_headers,
            audit_security_rules,
            audit_error_disclosure,
            audit_input_reflection,
            audit_redirect_validation,
        )

        def _record_scan_finding(f: dict, context_label: str = ""):
            ftype = f.get("type", "Defensive Audit Finding")
            evidence = f.get("evidence", "")
            if ftype == "Restricted Admin Interface":
                evidence = (
                    "An administrative interface responded with 403 Forbidden; "
                    "verify access controls, network allowlisting, and authentication enforcement remain strict."
                )
            title = f"{ftype} ({context_label})" if context_label else ftype
            recorded = self._make_finding(
                vuln_type=ftype,
                severity=f.get("severity", "INFO"),
                title=title,
                description=evidence,
                url=f.get("url", self.target_url),
                parameter=f.get("parameter", ""),
                payload=f.get("payload", ""),
                verification_status=f.get("verification_status", ""),
                evidence_snippet=f.get("evidence_snippet", ""),
                cvss=f.get("cvss", 0.0),
            )
            scan_data["findings"].append(recorded)

        # 1. Exposed misconfiguration paths & sensitive files
        self.on_log(f"Auditing exposed paths & sensitive files: {self.base_url}", "info")
        try:
            exposed = audit_exposed_paths(
                self.base_url,
                callback=lambda f: _record_scan_finding(f),
            )
            scan_data["exposed_paths"] = exposed
            self.on_log(f"Exposed path audit complete ({len(exposed)} item(s))", "success")
        except Exception as e:
            self.on_log(f"Exposed path audit error: {e}", "warning")

        # 2. Insecure HTTP methods (TRACE/TRACK)
        self.on_log("Auditing HTTP methods (OPTIONS / TRACE)...", "info")
        try:
            audit_http_methods(
                self.base_url,
                callback=lambda f: _record_scan_finding(f),
            )
        except Exception as e:
            self.on_log(f"HTTP method audit error: {e}", "warning")

        # 2b. Unkeyed reverse proxy / X-Forwarded-Host reflection
        try:
            audit_reverse_proxy_headers(
                self.base_url,
                callback=lambda f: _record_scan_finding(f),
            )
        except Exception as e:
            self.on_log(f"Reverse-proxy header audit error: {e}", "warning")

        # 3. Baseline defensive rules (directory listing, error traces, cache-control, outdated banners)
        try:
            audit_security_rules(
                self.target_url,
                self._baseline_headers,
                self._baseline_body,
                callback=lambda f: _record_scan_finding(f),
            )
        except Exception as e:
            self.on_log(f"Defensive rules audit error: {e}", "warning")

        # 4. Non-destructive parameter checks on discovered parameterized URLs
        urls_with_params = [u for u in self.urls_to_scan if "?" in u and "=" in u]
        self.on_log(f"Running defensive parameter checks on {len(urls_with_params)} URLs...", "info")

        for i, url in enumerate(urls_with_params[:30]):
            if self.stop_flag:
                break
            self.on_log(f"  [{i+1}/{min(len(urls_with_params),30)}] Checking: {url[:70]}...", "muted")
            try:
                parsed = urlparse(url)
                params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                path_label = parsed.path or "/"

                audit_error_disclosure(base, params, callback=lambda f, p=path_label: _record_scan_finding(f, p))
                audit_input_reflection(base, params, callback=lambda f, p=path_label: _record_scan_finding(f, p))
                audit_redirect_validation(base, params, callback=lambda f, p=path_label: _record_scan_finding(f, p))
            except Exception as e:
                self.on_log(f"  Check error on {url[:50]}: {e}", "warning")

        # 5. Base URL defensive parameter checks using safe RFC 2606 target
        self.on_log("Running defensive checks on base URL parameters...", "info")
        common_params = [
            {"id": "1"},
            {"page": "home"},
            {"q": "audit"},
            {"url": "https://example.invalid"},
            {"redirect": "https://example.invalid"},
        ]
        for params in common_params:
            if self.stop_flag:
                break
            try:
                audit_error_disclosure(self.base_url, params, callback=lambda f: _record_scan_finding(f, "common parameter"))
                audit_input_reflection(self.base_url, params, callback=lambda f: _record_scan_finding(f, "common parameter"))
                audit_redirect_validation(self.base_url, params, callback=lambda f: _record_scan_finding(f, "common parameter"))
            except Exception:
                pass

        self._save_json("scan_results.json", scan_data)
        self.on_log(f"Defensive audit complete. Total findings so far: {len(self.findings)}", "success")
        self.on_phase("scan", "done")

    # ── Phase 5: AI Remediation Analysis ───────────────────────────────────────

    def _phase_ai(self):
        self.on_phase("ai", "running")
        if self.skip_ai or self.ai_provider == "off":
            self.on_log("AI analysis skipped (Fast Mode / Off)", "info")
            self.on_phase("ai", "done")
            return
        self.on_log("Sending findings to AI for defensive remediation analysis...", "info")

        try:
            from modules.ai_engine.engine import chat, check_ollama_status
            chosen = self.ai_provider
            if chosen == "auto":
                chosen = config.get("ai_provider", "ollama")

            if chosen == "ollama":
                status = check_ollama_status()
                if not status["running"]:
                    if self.ai_provider == "auto" and config.get("gemini_api_key"):
                        chosen = "gemini"
                        self.on_log("Ollama offline — falling back to Gemini API", "info")
                    else:
                        self.on_log("Ollama not running — skipping AI analysis", "warning")
                        self.on_phase("ai", "done")
                        return
            elif chosen == "gemini" and not config.get("gemini_api_key"):
                self.on_log("Gemini selected but no gemini_api_key configured — skipping AI analysis", "warning")
                self.on_phase("ai", "done")
                return
            elif chosen == "openai" and not config.get("openai_api_key"):
                self.on_log("OpenAI selected but no openai_api_key configured — skipping AI analysis", "warning")
                self.on_phase("ai", "done")
                return

            tech = ", ".join(self.tech_stack) or "Unknown"
            subs_count = len(self.subdomains)
            sc = (self.posture_report or {}).get("scorecard") or {}
            grade_txt = f"{sc.get('grade', 'N/A')} ({sc.get('score', 'N/A')}/100)" if sc else "Not computed"
            findings_summary = "\n".join([
                f"- [{f['severity']}] {f['vuln_type']}: {f['title']} (CVSS: {f.get('cvss_score', f.get('cvss', 'N/A'))})"
                for f in self.findings
            ]) or "No security findings detected."

            prompt = f"""I completed a strictly defensive security posture audit on {self.domain}.

Tech Stack: {tech}
Subdomains observed: {subs_count}
URLs checked: {len(self.urls_to_scan)}
Posture Scorecard: {grade_txt}

Findings:
{findings_summary}

Based on this defensive assessment, please:
1. Prioritize the findings into Immediate, Short-Term, and Hardening tiers based on real defensive risk
2. Provide concrete configuration hardening and code-level remediation steps for the top findings
3. Recommend 3-5 defensive verification checks relevant to the detected tech stack
4. Write a 2-paragraph plain-English executive summary suitable for sending to the doctor"""

            self.on_log(f"AI analyzing remediation priorities via {chosen}...", "info")
            ai_response = chat(prompt, provider=chosen)
            if not isinstance(ai_response, str) or not ai_response.strip() or ai_response.lstrip().startswith(("❌", "⚠️")):
                self.on_log(f"AI remediation unavailable ({ai_response.strip()[:120] if isinstance(ai_response, str) else 'empty response'})", "warning")
                self.on_phase("ai", "done")
                return
            self._save_text("ai_analysis.txt", ai_response)
            self.on_log("AI remediation analysis complete.", "success")

            self.findings.append({
                "vuln_type": "AI Analysis",
                "severity": "INFO",
                "title": "AI Defensive Remediation Analysis",
                "description": ai_response,
                "url": self.target_url,
                "cvss_score": 0,
                "ai_generated": True,
            })

        except Exception as e:
            self.on_log(f"AI analysis error: {e}", "warning")

        self.on_phase("ai", "done")

    # ── Phase 6: Doctor-Ready Report Export ────────────────────────────────────

    def _phase_report(self):
        self.on_phase("report", "running")
        self.on_log("Generating doctor-ready assessment reports...", "info")

        try:
            from modules.reporter import (
                generate_doctor_brief,
                generate_html,
                generate_json_report,
                generate_markdown,
            )

            vuln_findings = [f for f in self.findings if f.get("vuln_type") != "AI Analysis"]
            ai_analysis = next((f["description"] for f in self.findings if f.get("ai_generated")), "")

            # Recompute posture scorecard with all findings and html_assets before report export
            if self.posture_report:
                from modules.recon.posture_audit import compute_security_score
                self.posture_report["scorecard"] = compute_security_score(
                    self.posture_report.get("tls", {}),
                    self.posture_report.get("http_posture", {}),
                    self.posture_report.get("email_posture", {}),
                    vuln_findings,
                    html_assets=self.posture_report.get("html_assets"),
                )

            from modules.scenario_catalog import suggest_scenarios_for_target
            recommended_scenarios = suggest_scenarios_for_target(
                self.tech_stack, vuln_findings, limit=12
            )
            if isinstance(self.posture_report, dict):
                self.posture_report["recommended_scenarios"] = recommended_scenarios

            # Save Markdown
            md = generate_markdown(
                vuln_findings,
                self.target_url,
                security_headers=self.security_headers,
                posture_report=self.posture_report,
                scenarios=recommended_scenarios,
            )
            if ai_analysis:
                md += f"\n\n---\n\n## 🤖 AI Defensive Remediation Analysis\n\n{ai_analysis}\n"
            md_path = os.path.join(self.out_dir, "report.md")
            self._save_text("report.md", md)

            # Save HTML
            html = generate_html(
                vuln_findings,
                self.target_url,
                security_headers=self.security_headers,
                posture_report=self.posture_report,
                scenarios=recommended_scenarios,
            )
            html_path = os.path.join(self.out_dir, "report.html")
            self._save_text("report.html", html)

            # Save findings & structured JSON report
            self._save_json("findings.json", vuln_findings)
            json_report = generate_json_report(
                vuln_findings,
                self.target_url,
                security_headers=self.security_headers,
                posture_report=self.posture_report,
                scenarios=recommended_scenarios,
            )
            self._save_json("report.json", json_report)
            json_path = os.path.join(self.out_dir, "report.json")

            defensive_grade = json_report.get("defensive_grade")

            from modules.reporter import generate_sarif_report
            sarif_report = generate_sarif_report(
                vuln_findings,
                self.target_url,
                defensive_grade=defensive_grade,
            )
            self._save_json("report.sarif", sarif_report)
            sarif_path = os.path.join(self.out_dir, "report.sarif")

            brief_path = os.path.join(self.out_dir, "doctor_summary.txt")
            self._save_text(
                "doctor_summary.txt",
                generate_doctor_brief(vuln_findings, self.target_url, defensive_grade=defensive_grade),
            )

            unreachable = bool(
                (isinstance(defensive_grade, dict) and defensive_grade.get("unreachable"))
                or ((self.posture_report or {}).get("scorecard") or {}).get("unreachable")
            )

            # Write summary
            summary = {
                "target": self.target_url,
                "domain": self.domain,
                "scan_completed": datetime.now().isoformat(),
                "defensive_grade": defensive_grade,
                "unreachable": unreachable,
                "total_findings": len(vuln_findings),
                "critical": len([f for f in vuln_findings if f.get("severity") == "CRITICAL"]),
                "high":     len([f for f in vuln_findings if f.get("severity") == "HIGH"]),
                "medium":   len([f for f in vuln_findings if f.get("severity") == "MEDIUM"]),
                "low":      len([f for f in vuln_findings if f.get("severity") == "LOW"]),
                "subdomains_found": len(self.subdomains),
                "urls_scanned": len(self.urls_to_scan),
                "tech_stack": self.tech_stack,
                "security_headers": self.security_headers,
                "posture_scorecard": (self.posture_report or {}).get("scorecard"),
                "report_html": html_path,
                "report_md": md_path,
                "report_json": json_path,
                "report_sarif": sarif_path,
                "doctor_summary": brief_path,
            }
            self._save_json("summary.json", summary)

            grade_str = (
                f"{defensive_grade.get('grade', 'N/A')} ({defensive_grade.get('score', 0)}/100)"
                if isinstance(defensive_grade, dict) else "N/A"
            )
            self.on_log(f"Report saved to: {self.out_dir}", "info" if unreachable else "success")
            self.on_log(
                f"Defensive Grade: {grade_str} | Total: {summary['total_findings']} findings | "
                f"{summary['critical']} CRITICAL | {summary['high']} HIGH",
                "error" if unreachable else "success",
            )
            self.on_phase("report", "error" if unreachable else "done")
            self.on_done({
                "html": html_path,
                "md": md_path,
                "json": json_path,
                "sarif": sarif_path,
                "dir": self.out_dir,
                "summary": summary,
                "unreachable": unreachable,
            })

        except Exception as e:
            self.fatal_error = str(e)
            self.on_log(f"Report error: {e}", "error")
            self.on_phase("report", "error")
            self.on_done({"error": str(e), "dir": self.out_dir, "unreachable": True})

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _make_finding(self, vuln_type, severity, title, description,
                      url, parameter="", payload="", cvss=0.0,
                      verification_status: str = "", evidence_snippet: str = "") -> dict:
        f = {
            "vuln_type": vuln_type, "severity": severity,
            "title": title, "description": description,
            "url": url, "parameter": parameter,
            "payload": payload, "cvss_score": cvss,
            "found_at": datetime.now().isoformat(),
        }
        if verification_status:
            f["verification_status"] = verification_status
        if evidence_snippet:
            f["evidence_snippet"] = evidence_snippet
        db_evidence = (
            f"[{verification_status}] {evidence_snippet}"
            if (verification_status and evidence_snippet)
            else (evidence_snippet or description)
        )
        self.findings.append(f)
        if self.session_id:
            add_finding(
                self.session_id, vuln_type=vuln_type, severity=severity,
                title=title, description=description, url=url,
                parameter=parameter, payload=payload, evidence=db_evidence,
                cvss_score=cvss
            )
        self.on_finding(f)
        return f

    def _save_json(self, filename: str, data):
        from modules.reporter import _atomic_write_text, _scrub_report_obj

        path = os.path.join(self.out_dir, filename)
        _atomic_write_text(path, json.dumps(_scrub_report_obj(data), indent=2, ensure_ascii=False, default=str))

    def _save_text(self, filename: str, text: str):
        from modules.reporter import _atomic_write_text

        path = os.path.join(self.out_dir, filename)
        _atomic_write_text(path, text)
