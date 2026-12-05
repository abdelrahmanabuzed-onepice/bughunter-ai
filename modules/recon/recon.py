"""
Recon Module — DNS, Subdomains, crt.sh, Wayback Machine, Headers, WHOIS
100% Free — no API keys needed.
"""

from __future__ import annotations

import requests
try:
    import dns.resolver
except ImportError:
    dns = None
try:
    import whois
except ImportError:
    whois = None
import json
import re
import sys, os
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from config import config
from urllib.parse import urlparse

def get_headers():
    h = {"User-Agent": config["user_agent"]}
    if config.get("custom_headers"):
        h.update(config["custom_headers"])
    return h

HEADERS = get_headers()


# ── Subdomain Enumeration ──────────────────────────────────────────────────────

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
    "blog", "shop", "store", "app", "portal", "vpn", "remote", "cdn",
    "static", "assets", "media", "img", "images", "upload", "download",
    "m", "mobile", "secure", "login", "auth", "oauth", "sso", "beta",
    "demo", "old", "new", "legacy", "internal", "intranet", "extranet",
    "git", "gitlab", "jenkins", "jira", "confluence", "wiki", "docs",
    "smtp", "pop", "imap", "mx", "ns1", "ns2", "dns", "cpanel", "whm",
    "webmail", "autodiscover", "autoconfig", "forum", "community", "help",
    "support", "status", "monitor", "grafana", "kibana", "elastic", "db",
    "database", "mysql", "redis", "mongo", "backup", "s3", "bucket",
]


def enumerate_subdomains_dns(domain: str, callback=None) -> list[dict]:
    """Brute-force subdomains via DNS resolution."""
    if dns is None:
        return []
    found = []
    for sub in COMMON_SUBDOMAINS:
        fqdn = f"{sub}.{domain}"
        try:
            answers = dns.resolver.resolve(fqdn, "A")
            ips = [str(r) for r in answers]
            result = {"subdomain": fqdn, "ips": ips, "source": "dns_brute"}
            found.append(result)
            if callback:
                callback(result)
        except Exception:
            pass
    return found


def enumerate_subdomains_crtsh(domain: str) -> list[dict]:
    """Find subdomains via crt.sh certificate transparency logs — FREE."""
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            headers=HEADERS,
            timeout=15
        )
        if resp.status_code == 200:
            data = resp.json()
            seen = set()
            results = []
            for entry in data:
                names = entry.get("name_value", "").split("\n")
                for name in names:
                    name = name.strip().lstrip("*.")
                    if name and name not in seen and domain in name:
                        seen.add(name)
                        results.append({
                            "subdomain": name,
                            "issuer": entry.get("issuer_name", ""),
                            "logged_at": entry.get("entry_timestamp", "")[:10],
                            "source": "crt.sh",
                        })
            return results
    except Exception as e:
        return [{"error": str(e)}]
    return []


# ── Wayback Machine ────────────────────────────────────────────────────────────

def wayback_urls(domain: str, limit: int = 100) -> list[str]:
    """Fetch historical URLs from the Wayback Machine CDX API — FREE."""
    try:
        resp = requests.get(
            "http://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": limit,
            },
            headers=HEADERS,
            timeout=20
        )
        if resp.status_code == 200:
            data = resp.json()
            return [row[0] for row in data[1:] if row]  # Skip header row
    except Exception as e:
        return [f"Error: {e}"]
    return []


def wayback_interesting_urls(domain: str) -> dict:
    """Extract categorized interesting URLs from Wayback Machine."""
    all_urls = wayback_urls(domain, limit=500)
    categories = {
        "params": [],
        "js_files": [],
        "json_api": [],
        "php_asp": [],
        "admin_paths": [],
        "backups": [],
    }
    for url in all_urls:
        if "?" in url and "=" in url:
            categories["params"].append(url)
        if url.endswith(".js"):
            categories["js_files"].append(url)
        if ".json" in url or "/api/" in url:
            categories["json_api"].append(url)
        if url.endswith(".php") or url.endswith(".asp") or url.endswith(".aspx"):
            categories["php_asp"].append(url)
        if any(p in url.lower() for p in ["admin", "panel", "dashboard", "manage", "control"]):
            categories["admin_paths"].append(url)
        if any(p in url.lower() for p in [".bak", ".backup", ".old", ".zip", ".tar", ".sql"]):
            categories["backups"].append(url)
    return categories


# ── DNS Records ────────────────────────────────────────────────────────────────

def get_dns_records(domain: str) -> dict:
    """Retrieve all DNS record types for a domain."""
    records = {}
    if dns is None:
        return {rtype: [] for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records[rtype] = [str(r) for r in answers]
        except Exception:
            records[rtype] = []
    return records


# ── HTTP Header Fingerprinting ─────────────────────────────────────────────────

def fingerprint_headers(url: str) -> dict:
    """Analyze HTTP headers for server, tech stack, and security misconfigs."""
    if not url.startswith("http"):
        url = f"https://{url}"
    try:
        resp = requests.get(
            url,
            headers=HEADERS,
            timeout=config["timeout"],
            verify=config["verify_ssl"],
            allow_redirects=True
        )
        h = dict(resp.headers)
        sec_headers = grade_security_headers(h)
        cors_info = analyze_cors_headers(h, request_origin=HEADERS.get("Origin", ""))
        findings = {
            "status_code": resp.status_code,
            "final_url": resp.url,
            "headers": h,
            "tech_stack": _detect_tech(h, resp.text[:2000]),
            "security_headers": sec_headers,
            "cors": cors_info,
            "server": h.get("Server", h.get("server", "Hidden")),
            "cookies": _analyze_cookies(resp.cookies),
        }
        return findings
    except Exception as e:
        return {"error": str(e)}


def _detect_tech(headers: dict, body: str) -> list[str]:
    tech = []
    h_lower = {k.lower(): v.lower() for k, v in headers.items()}
    server = h_lower.get("server", "")
    x_powered = h_lower.get("x-powered-by", "")

    for name, pattern in {
        "Apache": "apache", "Nginx": "nginx", "IIS": "iis",
        "PHP": "php", "ASP.NET": "asp.net", "Express": "express",
        "Django": "django", "Rails": "ruby", "Laravel": "laravel",
        "WordPress": "wp-content", "Drupal": "drupal", "Joomla": "joomla",
        "Cloudflare": "cloudflare", "AWS": "amazon", "Azure": "azure",
    }.items():
        if pattern in server or pattern in x_powered or pattern in body.lower():
            tech.append(name)
    return tech


SECURITY_HEADER_NAMES = [
    "X-Frame-Options",
    "X-XSS-Protection",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "Referrer-Policy",
    "Permissions-Policy",
]


def grade_security_headers(headers: dict) -> dict:
    """Evaluate HTTP security headers and compute a percentage score and letter grade."""
    h = {k.lower(): v for k, v in (headers or {}).items()}
    present = [name for name in SECURITY_HEADER_NAMES if name.lower() in h]
    missing = [name for name in SECURITY_HEADER_NAMES if name.lower() not in h]
    total = len(SECURITY_HEADER_NAMES)
    score = round((len(present) / total) * 100) if total else 0

    if len(present) == total:
        grade = "A+"
    elif len(present) >= 6:
        grade = "A"
    elif len(present) >= 5:
        grade = "B"
    elif len(present) >= 3:
        grade = "C"
    elif len(present) >= 1:
        grade = "D"
    else:
        grade = "F"

    return {
        "present": present,
        "missing": missing,
        "total": total,
        "score": score,
        "grade": grade,
        "summary": f"{len(present)}/{total} security headers configured (Grade {grade}, {score}%)",
    }


def _check_security_headers(headers: dict) -> dict:
    return grade_security_headers(headers)


def analyze_cors_headers(headers: dict, request_origin: str = "") -> dict:
    """Analyze CORS response headers for wildcard/credential or reflected-origin misconfigurations."""
    h = {k.lower(): str(v).strip() for k, v in (headers or {}).items()}
    acao = h.get("access-control-allow-origin", "")
    acac = h.get("access-control-allow-credentials", "").lower()
    creds_allowed = acac == "true"

    if not acao:
        return {
            "vulnerable": False,
            "severity": "INFO",
            "issue": "No CORS headers exposed",
            "acao": "",
            "acac": acac,
        }

    if acao == "*" and creds_allowed:
        return {
            "vulnerable": True,
            "severity": "HIGH",
            "issue": "Wildcard Access-Control-Allow-Origin (*) combined with Allow-Credentials: true",
            "acao": acao,
            "acac": acac,
        }

    if acao.lower() == "null" and creds_allowed:
        return {
            "vulnerable": True,
            "severity": "HIGH",
            "issue": "Null Access-Control-Allow-Origin combined with Allow-Credentials: true",
            "acao": acao,
            "acac": acac,
        }

    if request_origin and acao.lower() == request_origin.strip().lower():
        sev = "HIGH" if creds_allowed else "MEDIUM"
        return {
            "vulnerable": True,
            "severity": sev,
            "issue": f"Untrusted Origin ({request_origin}) reflected in Access-Control-Allow-Origin",
            "acao": acao,
            "acac": acac,
        }

    if acao == "*":
        return {
            "vulnerable": False,
            "severity": "INFO",
            "issue": "Permissive wildcard Access-Control-Allow-Origin (*) without credentials",
            "acao": acao,
            "acac": acac,
        }

    return {
        "vulnerable": False,
        "severity": "INFO",
        "issue": f"Restricted CORS origin: {acao}",
        "acao": acao,
        "acac": acac,
    }


def _analyze_cookies(cookies) -> list[dict]:
    results = []
    for c in cookies:
        results.append({
            "name": c.name,
            "secure": c.secure,
            "httponly": c.has_nonstandard_attr("HttpOnly"),
            "samesite": c._rest.get("SameSite", "Not Set"),
        })
    return results


# ── WHOIS ──────────────────────────────────────────────────────────────────────

def whois_lookup(domain: str) -> dict:
    """Perform a WHOIS lookup on a domain."""
    if whois is None:
        return {"error": "python-whois not installed"}
    try:
        w = whois.whois(domain)
        return {
            "registrar": str(w.registrar),
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "name_servers": w.name_servers,
            "emails": w.emails,
            "org": str(w.org),
            "country": str(w.country),
        }
    except Exception as e:
        return {"error": str(e)}


# ── robots.txt & sitemap ───────────────────────────────────────────────────────

def get_robots_txt(base_url: str) -> dict:
    """Fetch and parse robots.txt for disallowed paths."""
    if not base_url.startswith("http"):
        base_url = f"https://{base_url}"
    try:
        resp = requests.get(f"{base_url.rstrip('/')}/robots.txt",
                            headers=HEADERS, timeout=config["timeout"],
                            verify=config["verify_ssl"])
        if resp.status_code == 200:
            lines = resp.text.splitlines()
            disallowed = [l.split(":", 1)[1].strip() for l in lines
                         if l.lower().startswith("disallow:")]
            sitemaps = [l.split(":", 1)[1].strip() for l in lines
                        if l.lower().startswith("sitemap:")]
            return {"raw": resp.text, "disallowed": disallowed, "sitemaps": sitemaps}
    except Exception as e:
        return {"error": str(e)}
    return {"raw": "", "disallowed": [], "sitemaps": []}
