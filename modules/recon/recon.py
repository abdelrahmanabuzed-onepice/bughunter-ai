"""
Recon Module — Passive DNS, Subdomains, crt.sh, Wayback Machine, Headers, WHOIS
100% Free — no API keys needed.
"""

from __future__ import annotations

import ipaddress
import os
import sys
from urllib.parse import urlparse

import requests

try:
    import dns.resolver
except ImportError:
    dns = None
try:
    import whois
except ImportError:
    whois = None

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from config import config


_INTERNAL_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
)


def get_headers() -> dict[str, str]:
    h = {"User-Agent": config.get("user_agent", "BugHunterAI/2.0")}
    custom = config.get("custom_headers")
    if isinstance(custom, dict) and custom:
        h.update({str(k): str(v) for k, v in custom.items()})
    return h


def is_private_or_internal_target(hostname: str) -> bool:
    """Return True if hostname refers to localhost, internal domain suffixes, or private/reserved IP space."""
    raw = (hostname or "").strip().lower()
    if not raw:
        return True

    # Handle full URL if accidentally passed
    if "://" in raw:
        parsed = urlparse(raw)
        raw = (parsed.hostname or "").strip().lower()
        if not raw:
            return True

    # Strip IPv6 brackets and optional port
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket != -1:
            host = raw[1:end_bracket]
        else:
            host = raw.strip("[]")
    elif raw.count(":") == 1:
        host, maybe_port = raw.split(":", 1)
        if not maybe_port.isdigit():
            host = raw
    else:
        host = raw

    host = host.rstrip(".")
    if not host or host == "localhost" or host.endswith(_INTERNAL_SUFFIXES):
        return True

    try:
        ip_obj = ipaddress.ip_address(host)
        return bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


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
    """Enumerate common subdomains via passive DNS resolution."""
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
            headers=get_headers(),
            timeout=max(int(config.get("timeout", 10)), 15),
            verify=config.get("verify_ssl", True),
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
            headers=get_headers(),
            timeout=max(int(config.get("timeout", 10)), 20),
            verify=config.get("verify_ssl", True),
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
    req_headers = get_headers()
    try:
        resp = requests.get(
            url,
            headers=req_headers,
            timeout=config.get("timeout", 10),
            verify=config.get("verify_ssl", True),
            allow_redirects=True,
        )
        h = dict(resp.headers)
        sec_headers = grade_security_headers(h)
        cors_info = analyze_cors_headers(h, request_origin=req_headers.get("Origin", ""))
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
    present = [name for name in SECURITY_HEADER_NAMES if str(h.get(name.lower()) or "").strip()]
    missing = [name for name in SECURITY_HEADER_NAMES if not str(h.get(name.lower()) or "").strip()]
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
        resp = requests.get(
            f"{base_url.rstrip('/')}/robots.txt",
            headers=get_headers(),
            timeout=config.get("timeout", 10),
            verify=config.get("verify_ssl", True),
        )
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
