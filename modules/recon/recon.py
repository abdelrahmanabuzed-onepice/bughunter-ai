"""
Recon Module — Passive DNS, Subdomains, crt.sh, Wayback Machine, Headers, WHOIS
100% Free — no API keys needed.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import sys
from urllib.parse import urljoin, urlparse, urlsplit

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
    ".home.arpa",
    ".localdomain",
    ".onion",
    ".arpa",
    ".invalid",
    ".corp",
    ".intranet",
)
_CLOUD_IMDS_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "metadata",
})
_CLOUD_IMDS_IPS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "168.63.129.16",
    "192.0.0.192",
    "fd00:ec2::254",
})


def _scrub_recon_text(text: str) -> str:
    try:
        from modules.scanner.scanner import _scrub_public_ips
        return _scrub_public_ips(str(text or ""))
    except Exception:
        return str(text or "")


def _is_disallowed_ip_obj(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        ip_obj = mapped
    return bool(
        str(ip_obj) in _CLOUD_IMDS_IPS
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def _resolves_to_private(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        try:
            if _is_disallowed_ip_obj(ipaddress.ip_address(raw_ip)):
                return True
        except ValueError:
            continue
    return False


def get_headers() -> dict[str, str]:
    h = {"User-Agent": config.get("user_agent", "BugHunterAI/2.0")}
    custom = config.get("custom_headers")
    if isinstance(custom, dict) and custom:
        h.update({str(k): str(v) for k, v in custom.items()})
    return h


def is_private_or_internal_target(hostname: str) -> bool:
    """Return True if hostname/URL has control chars, non-HTTP scheme, internal suffixes, or private/IMDS IP."""
    if not isinstance(hostname, str):
        return True
    orig = hostname
    low_orig = orig.lower()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in orig) or any(
        tok in low_orig for tok in ("%00", "%09", "%0a", "%0d")
    ):
        return True
    raw_in = orig.strip()
    if not raw_in:
        return True
    low_in = raw_in.lower()

    raw = low_in
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            return True
        raw = (parsed.hostname or "").strip().lower()
        if not raw:
            return True

    if raw.startswith("["):
        end_bracket = raw.find("]")
        host = raw[1:end_bracket] if end_bracket != -1 else raw.strip("[]")
    elif raw.count(":") == 1:
        host, maybe_port = raw.split(":", 1)
        if not maybe_port.isdigit():
            host = raw
    else:
        host = raw

    host = host.split("%", 1)[0].rstrip(".")
    if not host or any(ch.isspace() for ch in host) or host == "localhost" or host in _CLOUD_IMDS_HOSTS or host.endswith(_INTERNAL_SUFFIXES):
        return True

    try:
        return _is_disallowed_ip_obj(ipaddress.ip_address(host))
    except ValueError:
        try:
            packed = socket.inet_aton(host)
            return _is_disallowed_ip_obj(ipaddress.IPv4Address(packed))
        except OSError:
            pass
        return _resolves_to_private(host)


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


def _is_cloud_imds_host_or_ip(raw_host: str) -> bool:
    host = (raw_host or "").strip().strip("[]").split("%", 1)[0].rstrip(".").lower()
    if not host:
        return True
    if host in _CLOUD_IMDS_HOSTS or host in _CLOUD_IMDS_IPS:
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        mapped = getattr(ip_obj, "ipv4_mapped", None)
        if mapped is not None:
            ip_obj = mapped
        return str(ip_obj) in _CLOUD_IMDS_IPS
    except ValueError:
        try:
            packed = socket.inet_aton(host)
            return str(ipaddress.IPv4Address(packed)) in _CLOUD_IMDS_IPS
        except OSError:
            pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
            mapped = getattr(ip_obj, "ipv4_mapped", None)
            if mapped is not None:
                ip_obj = mapped
            if str(ip_obj) in _CLOUD_IMDS_IPS:
                return True
        except ValueError:
            continue
    return False


def _is_ip_or_localhost(domain: str) -> bool:
    raw = (domain or "").strip()
    if raw.startswith("["):
        end_b = raw.find("]")
        clean = (raw[1:end_b] if end_b != -1 else raw.strip("[]")).lower().rstrip(".")
    elif raw.count(":") == 1:
        clean = raw.split(":", 1)[0].lower().rstrip(".")
    else:
        clean = raw.lower().rstrip(".")
    if not clean or clean == "localhost" or clean.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def enumerate_subdomains_dns(domain: str, callback=None) -> list[dict]:
    """Enumerate common subdomains via passive DNS resolution."""
    if dns is None or _is_ip_or_localhost(domain):
        return []
    clean = (domain or "").strip().lower().rstrip(".")
    found = []
    for sub in COMMON_SUBDOMAINS:
        fqdn = f"{sub}.{clean}"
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
    clean_domain = (domain or "").strip().lower().rstrip(".")
    if not clean_domain or is_private_or_internal_target(clean_domain) or not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", clean_domain):
        return []
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%.{clean_domain}&output=json",
            headers=get_headers(),
            timeout=max(int(config.get("timeout", 10)), 15),
            verify=config.get("verify_ssl", True),
            allow_redirects=False,
        )
        if resp.status_code == 200:
            data = resp.json()
            seen = set()
            results = []
            for entry in data:
                names = entry.get("name_value", "").split("\n")
                for name in names:
                    name = name.strip().lower().lstrip("*.")
                    if name and name not in seen and (name == clean_domain or name.endswith(f".{clean_domain}")):
                        seen.add(name)
                        results.append({
                            "subdomain": name,
                            "issuer": entry.get("issuer_name", ""),
                            "logged_at": entry.get("entry_timestamp", "")[:10],
                            "source": "crt.sh",
                        })
            return results
    except Exception as e:
        return [{"error": _scrub_recon_text(str(e))}]
    return []


# ── Wayback Machine ────────────────────────────────────────────────────────────

def wayback_urls(domain: str, limit: int = 100) -> list[str]:
    """Fetch historical URLs from the Wayback Machine CDX API — FREE."""
    clean_domain = (domain or "").strip().lower().rstrip(".")
    if not clean_domain or is_private_or_internal_target(clean_domain) or not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", clean_domain):
        return []
    safe_limit = max(1, min(int(limit) if not isinstance(limit, bool) else 100, 1000))
    try:
        resp = requests.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{clean_domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": safe_limit,
            },
            headers=get_headers(),
            timeout=max(int(config.get("timeout", 10)), 20),
            verify=config.get("verify_ssl", True),
            allow_redirects=False,
        )
        if resp.status_code == 200:
            data = resp.json()
            return [row[0] for row in data[1:] if row]
    except Exception as e:
        return [f"Error: {_scrub_recon_text(str(e))}"]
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
    if dns is None or _is_ip_or_localhost(domain):
        return {rtype: [] for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records[rtype] = [str(r) for r in answers]
        except Exception:
            records[rtype] = []
    return records


# ── HTTP Header Fingerprinting ─────────────────────────────────────────────────

def _normalize_http_target_url(raw_url: str, *, allow_private: bool = False) -> str:
    """Validate and normalize an HTTP(S) target URL, always rejecting control chars, non-HTTP schemes, and Cloud IMDS."""
    s = (raw_url or "").strip()
    low = s.lower()
    if not s or any(ch in s for ch in ("\r", "\n", "\x00")) or "%0d" in low or "%0a" in low or "%00" in low:
        return ""
    candidate = s if "://" in s else f"https://{s}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return ""
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or _is_cloud_imds_host_or_ip(host):
        return ""
    eff_allow_private = allow_private or bool(config.get("allow_private_targets", False))
    if not eff_allow_private and is_private_or_internal_target(candidate):
        return ""
    return candidate


def _normalize_public_http_url(raw_url: str) -> str:
    """Backward-compatible helper enforcing public-only targets."""
    return _normalize_http_target_url(raw_url, allow_private=False)


def _safe_recon_get(
    raw_url: str,
    headers: dict[str, str],
    max_redirects: int = 5,
    *,
    allow_private_initial: bool = False,
):
    """Fetch an HTTP(S) URL with per-hop SSRF/IMDS validation on redirects."""
    current = _normalize_http_target_url(raw_url, allow_private=allow_private_initial)
    if not current:
        raise ValueError("Blocked non-HTTP(S) or private/internal/IMDS recon target.")
    initial_was_private = is_private_or_internal_target(current)
    timeout = config.get("timeout", 10)
    verify = config.get("verify_ssl", True)
    for _ in range(max_redirects + 1):
        resp = requests.get(
            current,
            headers=headers,
            timeout=timeout,
            verify=verify,
            allow_redirects=False,
        )
        if resp.status_code in (301, 302, 303, 307, 308):
            location = str(resp.headers.get("Location") or "").strip()
            if not location:
                return resp
            next_url = urljoin(current, location)
            safe_next = _normalize_http_target_url(next_url, allow_private=initial_was_private)
            if not safe_next:
                raise ValueError("Blocked HTTP redirect to private/internal/IMDS or non-HTTP target.")
            current = safe_next
            continue
        return resp
    raise ValueError("Too many HTTP redirects during recon fetch.")


def fingerprint_headers(url: str, *, allow_private: bool = False) -> dict:
    """Analyze HTTP headers for server, tech stack, and security misconfigs."""
    req_headers = get_headers()
    try:
        resp = _safe_recon_get(url, req_headers, allow_private_initial=allow_private)
        h = dict(resp.headers)
        sec_headers = grade_security_headers(h)
        cors_info = analyze_cors_headers(h, request_origin=req_headers.get("Origin", ""))
        findings = {
            "status_code": resp.status_code,
            "final_url": _scrub_recon_text(str(resp.url)),
            "headers": h,
            "tech_stack": _detect_tech(h, resp.text[:2000]),
            "security_headers": sec_headers,
            "cors": cors_info,
            "server": _scrub_recon_text(str(h.get("Server", h.get("server", "Hidden")))),
            "cookies": _analyze_cookies(resp.cookies),
        }
        return findings
    except Exception as e:
        return {"error": _scrub_recon_text(str(e))}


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
        return {"error": _scrub_recon_text(str(e))}


# ── robots.txt & sitemap ───────────────────────────────────────────────────────

def get_robots_txt(base_url: str, *, allow_private: bool = False) -> dict:
    """Fetch and parse robots.txt for disallowed paths."""
    safe_base = _normalize_http_target_url(base_url, allow_private=allow_private)
    if not safe_base:
        return {"error": "Blocked non-HTTP(S) or private/internal/IMDS robots.txt target."}
    try:
        resp = _safe_recon_get(
            f"{safe_base.rstrip('/')}/robots.txt",
            get_headers(),
            allow_private_initial=allow_private,
        )
        if resp.status_code == 200:
            lines = resp.text.splitlines()
            disallowed = [l.split(":", 1)[1].strip() for l in lines
                         if l.lower().startswith("disallow:")]
            sitemaps = [l.split(":", 1)[1].strip() for l in lines
                        if l.lower().startswith("sitemap:")]
            return {"raw": resp.text, "disallowed": disallowed, "sitemaps": sitemaps}
    except Exception as e:
        return {"error": _scrub_recon_text(str(e))}
    return {"raw": "", "disallowed": [], "sitemaps": []}
