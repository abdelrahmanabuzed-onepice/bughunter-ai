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
import uuid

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

# Official published Cloudflare edge IPv4 & IPv6 CIDRs
CLOUDFLARE_IPV4_CIDRS = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)
CLOUDFLARE_IPV6_CIDRS = (
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)
_CLOUDFLARE_NETWORKS = tuple(
    ipaddress.ip_network(cidr) for cidr in (*CLOUDFLARE_IPV4_CIDRS, *CLOUDFLARE_IPV6_CIDRS)
)
_KNOWN_THIRD_PARTY_MAIL_SUFFIXES = (
    "google.com",
    "googlemail.com",
    "protection.outlook.com",
    "mail.protection.outlook.com",
    "olc.protection.outlook.com",
    "pphosted.com",
    "mimecast.com",
    "zoho.com",
    "zoho.eu",
    "mx.cloudflare.net",
    "cloudflare.net",
    "mailgun.org",
    "sendgrid.net",
    "amazonses.com",
    "yandex.net",
    "yandex.ru",
    "fastmail.com",
    "messagingengine.com",
    "protonmail.ch",
    "mail.ru",
    "privateemail.com",
    "titan.email",
    "secureserver.net",
    "yahoodns.net",
    "icloud.com",
    "hover.com",
    "rackspace.com",
    "emailsrvr.com",
)
_HIGH_SIGNAL_ORIGIN_SUBS = frozenset({
    "direct",
    "origin",
    "origin-www",
    "direct-connect",
    "cpanel",
    "cpanel-old",
    "whm",
    "panel",
    "plesk",
    "webmail",
    "mail",
    "mail2",
    "owa",
    "smtp",
    "pop",
    "imap",
    "ftp",
    "server",
    "server1",
    "backend",
    "vps",
    "host",
    "ssh",
    "remote",
    "vpn",
    "dev",
    "staging",
    "old",
    "legacy",
})
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$")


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


def _is_disallowed_ip_str(raw_ip: str) -> bool:
    s = (raw_ip or "").strip().strip("[]").split("%", 1)[0]
    if not s:
        return True
    try:
        return _is_disallowed_ip_obj(ipaddress.ip_address(s))
    except ValueError:
        return True


def is_cloudflare_ip(raw_ip: str) -> bool:
    """Return True if *raw_ip* belongs to a published Cloudflare edge IPv4/IPv6 CIDR."""
    s = (raw_ip or "").strip().strip("[]").split("%", 1)[0]
    if not s:
        return False
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return any(addr in net for net in _CLOUDFLARE_NETWORKS if net.version == addr.version)


def _clean_public_domain(raw_domain: str) -> str:
    """Normalize a domain or URL to a lowercase public hostname, returning '' if invalid or internal."""
    s = (raw_domain or "").strip()
    low = s.lower()
    if not s or any(ord(ch) < 32 or ord(ch) == 127 for ch in s) or any(
        tok in low for tok in ("%00", "%09", "%0a", "%0d")
    ):
        return ""
    if "://" in s:
        parsed = urlsplit(s)
        if parsed.scheme.lower() not in ("http", "https"):
            return ""
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    else:
        host_part = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if host_part.startswith("["):
            host = host_part[1:host_part.find("]")] if "]" in host_part else host_part.strip("[]")
        elif host_part.count(":") == 1:
            host, _ = host_part.split(":", 1)
        else:
            host = host_part
        host = host.strip().lower().rstrip(".")
    if not host or is_private_or_internal_target(host) or not _DOMAIN_LABEL_RE.match(host):
        return ""
    return host


def _is_third_party_mail_host(hostname: str) -> bool:
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    return any(host == suffix or host.endswith(f".{suffix}") for suffix in _KNOWN_THIRD_PARTY_MAIL_SUFFIXES)


def _resolve_host_ips(hostname: str) -> list[str]:
    """Resolve public A/AAAA IP addresses for *hostname* safely (skipping private/IMDS IPs)."""
    clean = (hostname or "").strip().lower().rstrip(".")
    if not clean or any(ch.isspace() for ch in clean) or clean == "localhost" or clean in _CLOUD_IMDS_HOSTS or clean.endswith(_INTERNAL_SUFFIXES):
        return []

    ips: list[str] = []
    if dns is not None:
        for rtype in ("A", "AAAA"):
            try:
                answers = dns.resolver.resolve(clean, rtype)
                for ans in answers:
                    ip_str = str(ans).strip().split("%", 1)[0]
                    if ip_str and not _is_disallowed_ip_str(ip_str) and ip_str not in ips:
                        ips.append(ip_str)
            except Exception:
                pass
    if not ips:
        try:
            infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
            for info in infos:
                ip_str = str(info[4][0]).strip().split("%", 1)[0]
                if ip_str and not _is_disallowed_ip_str(ip_str) and ip_str not in ips:
                    ips.append(ip_str)
        except OSError:
            pass
    return ips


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
    "direct", "origin", "origin-www", "direct-connect", "cpanel-old",
    "panel", "plesk", "web", "mail2", "owa", "backend", "server",
    "server1", "host", "vps",
    "kong", "gateway", "graphql", "staging-api", "test-api",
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
    """Enumerate common subdomains via passive DNS resolution with Cloudflare proxy classification."""
    if dns is None or _is_ip_or_localhost(domain):
        return []

    clean_domain = (domain or "").strip().lower().rstrip(".")
    if not clean_domain or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in clean_domain):
        return []

    found = []
    for sub in COMMON_SUBDOMAINS:
        fqdn = f"{sub}.{clean_domain}"
        try:
            answers = dns.resolver.resolve(fqdn, "A")
            ips = [str(r) for r in answers]
            cf_ips = [ip for ip in ips if is_cloudflare_ip(ip)]
            direct_ips = [ip for ip in ips if not is_cloudflare_ip(ip) and not _is_disallowed_ip_str(ip)]
            result = {
                "subdomain": fqdn,
                "ips": ips,
                "source": "dns_brute",
                "cloudflare_proxied": bool(cf_ips) and not direct_ips,
                "cloudflare_ips": cf_ips,
                "direct_ips": direct_ips,
            }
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

SUBDOMAIN_TAKEOVER_FINGERPRINTS: list[dict[str, object]] = [
    {
        "provider": "GitHub Pages",
        "cname_suffixes": (".github.io", ".github.com"),
        "body_markers": ("there isn't a github pages site here", "for root urls (like http://example.com/) you must provide an index.html file"),
    },
    {
        "provider": "Heroku",
        "cname_suffixes": (".herokuapp.com", ".herokudns.com"),
        "body_markers": ("no such app", "there's nothing here, yet."),
    },
    {
        "provider": "AWS S3",
        "cname_suffixes": (".s3.amazonaws.com", ".s3-website"),
        "body_markers": ("nosuchbucket", "the specified bucket does not exist"),
    },
    {
        "provider": "AWS CloudFront",
        "cname_suffixes": (".cloudfront.net",),
        "body_markers": ("bad request: the request could not be satisfied", "generated by cloudfront"),
    },
    {
        "provider": "Azure App Service / CloudApp",
        "cname_suffixes": (".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net"),
        "body_markers": ("404 web site not found", "error 404 - web app not found"),
    },
    {
        "provider": "Fastly",
        "cname_suffixes": (".fastly.net", ".fastlylb.net"),
        "body_markers": ("fastly error: unknown domain",),
    },
    {
        "provider": "Netlify",
        "cname_suffixes": (".netlify.app", ".netlify.com"),
        "body_markers": ("not found - request id:",),
    },
    {
        "provider": "Vercel",
        "cname_suffixes": (".vercel.app", ".now.sh"),
        "body_markers": ("the deployment could not be found on vercel", "deployment_not_found"),
    },
    {
        "provider": "Fly.io",
        "cname_suffixes": (".fly.dev",),
        "body_markers": ("could not find app",),
    },
    {
        "provider": "Zendesk",
        "cname_suffixes": (".zendesk.com",),
        "body_markers": ("help center closed", "oops, this help center no longer exists"),
    },
    {
        "provider": "ReadMe.io",
        "cname_suffixes": (".readme.io",),
        "body_markers": ("project doesnt exist... yet!",),
    },
    {
        "provider": "Surge.sh",
        "cname_suffixes": (".surge.sh",),
        "body_markers": ("project not found",),
    },
    {
        "provider": "Pantheon",
        "cname_suffixes": (".pantheonsite.io",),
        "body_markers": ("404 error unknown site!", "the gods are wise, but do not know of the site which you seek."),
    },
    {
        "provider": "WP Engine",
        "cname_suffixes": (".wpengine.com", ".wpenginepowered.com"),
        "body_markers": ("the site you were looking for couldn't be found.",),
    },
    {
        "provider": "Cargo",
        "cname_suffixes": (".cargo.site",),
        "body_markers": ("404 not found", "if you're moving your domain away from cargo"),
    },
]


def _resolve_cname_target(hostname: str) -> str:
    """Resolve canonical CNAME target for *hostname*, or '' if absent."""
    if dns is None:
        return ""
    clean = (hostname or "").strip().lower().rstrip(".")
    if not clean:
        return ""
    try:
        answers = dns.resolver.resolve(clean, "CNAME")
        for ans in answers:
            target = str(getattr(ans, "target", ans)).strip().rstrip(".").lower()
            if target:
                return target
    except Exception:
        return ""
    return ""


def check_subdomain_takeover(
    subdomains: list,
    resolve_cnames: bool = True,
    probe_http: bool = True,
) -> list[dict]:
    """Passively inspect public subdomains for dangling CNAME / unclaimed cloud provider fingerprints."""
    from modules.scanner.scanner import apply_roe_throttle

    findings: list[dict] = []
    seen_hosts: set[str] = set()
    for item in subdomains or []:
        raw_host = item.get("subdomain", "") if isinstance(item, dict) else str(item or "")
        host = _clean_public_domain(raw_host)
        if not host or host in seen_hosts:
            continue
        seen_hosts.add(host)

        cname = _resolve_cname_target(host) if resolve_cnames else (
            str(item.get("cname", "")).strip().rstrip(".").lower() if isinstance(item, dict) else ""
        )
        if not cname:
            continue

        matched_provider = None
        for fp in SUBDOMAIN_TAKEOVER_FINGERPRINTS:
            suffixes = fp["cname_suffixes"]
            if any(cname == suf.lstrip(".") or cname.endswith(suf) for suf in suffixes):
                matched_provider = fp
                break
        if not matched_provider:
            continue

        target_ips = _resolve_host_ips(cname) if resolve_cnames else []
        nxdomain = (len(target_ips) == 0) if resolve_cnames else False
        matched_marker = ""
        if probe_http:
            try:
                apply_roe_throttle()
                resp = _safe_recon_get(f"https://{host}/", get_headers(), max_redirects=2)
                low_body = (getattr(resp, "text", None) or "").lower()
                for marker in matched_provider["body_markers"]:
                    if marker in low_body:
                        matched_marker = marker
                        break
            except Exception:
                pass

        if nxdomain or matched_marker:
            reason = (
                f"CNAME `{cname}` points to unclaimed {matched_provider['provider']} signature ('{matched_marker}')"
                if matched_marker
                else f"Dangling CNAME `{cname}` ({matched_provider['provider']}) resolves to no active A/AAAA record"
            )
            findings.append({
                "subdomain": host,
                "cname": cname,
                "provider": str(matched_provider["provider"]),
                "nxdomain": nxdomain,
                "fingerprint": matched_marker,
                "confidence": "HIGH" if matched_marker else "MEDIUM",
                "evidence": reason,
            })
    return findings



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
    clean_domain = (domain or "").strip().lower().rstrip(".")
    if (
        dns is None
        or _is_ip_or_localhost(domain)
        or not clean_domain
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in clean_domain)
    ):
        return {rtype: [] for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]}
    records = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
        try:
            answers = dns.resolver.resolve(clean_domain, rtype)
            records[rtype] = [str(r) for r in answers]
        except Exception:
            records[rtype] = []
    return records


def _parse_mx_exchange(raw_mx: str) -> tuple[str, str]:
    parts = str(raw_mx or "").strip().split()
    if len(parts) >= 2:
        return parts[0], parts[1].strip().rstrip(".").lower()
    if parts:
        return "", parts[0].strip().rstrip(".").lower()
    return "", ""


def analyze_dns_records_cloudflare(
    domain: str,
    records: dict | None = None,
    http_headers: dict | None = None,
    resolve_hosts: bool = True,
) -> dict:
    """Passively inspect DNS records (A, AAAA, NS, MX, TXT/SPF, CNAME) and headers for Cloudflare fronting and origin leaks."""
    clean_domain = _clean_public_domain(domain)
    if not clean_domain:
        return {
            "domain": _scrub_recon_text((domain or "").strip().lower()),
            "cloudflare_detected": False,
            "signals": [],
            "apex_cloudflare_ips": [],
            "apex_direct_ips": [],
            "nameservers": [],
            "mx_records": [],
            "spf_records": [],
            "spf_ip_mechanisms": [],
            "exposed_records": [],
            "error": "Skipped private/internal or invalid domain target.",
        }

    rec = records if records is not None else get_dns_records(clean_domain)
    signals: list[str] = []
    apex_cf_ips: list[str] = []
    apex_direct_ips: list[str] = []

    for rtype in ("A", "AAAA"):
        for raw_ip in rec.get(rtype, []) or []:
            ip_val = str(raw_ip).strip()
            if _is_disallowed_ip_str(ip_val):
                continue
            if is_cloudflare_ip(ip_val):
                if ip_val not in apex_cf_ips:
                    apex_cf_ips.append(ip_val)
            elif ip_val not in apex_direct_ips:
                apex_direct_ips.append(ip_val)

    if apex_cf_ips:
        signals.append(f"Apex A/AAAA resolves to Cloudflare edge IP(s): {', '.join(apex_cf_ips[:4])}")

    nameservers = [str(ns).strip().rstrip(".").lower() for ns in (rec.get("NS") or []) if str(ns).strip()]
    cf_ns = [ns for ns in nameservers if ns.endswith(".cloudflare.com") or ns == "cloudflare.com"]
    if cf_ns:
        signals.append(f"Authoritative NS uses Cloudflare: {', '.join(cf_ns[:3])}")

    cname_vals = [str(c).strip().rstrip(".").lower() for c in (rec.get("CNAME") or []) if str(c).strip()]
    for cname in cname_vals:
        if cname.endswith("cloudflare.net") or cname.endswith("cloudflare.com"):
            signals.append(f"CNAME points to Cloudflare: {cname}")

    hdr_lower = {str(k).lower(): str(v) for k, v in (http_headers or {}).items()}
    server_hdr = hdr_lower.get("server", "").strip()
    cf_ray = hdr_lower.get("cf-ray", "").strip()
    if "cloudflare" in server_hdr.lower():
        signals.append(f"HTTP Server header: {server_hdr}")
    if cf_ray:
        signals.append(f"HTTP CF-RAY header present ({cf_ray})")

    cloudflare_detected = bool(signals)
    exposed_records: list[dict] = []

    if cloudflare_detected and apex_direct_ips:
        exposed_records.append({
            "source": "dns_a_direct",
            "record": "A/AAAA",
            "host": clean_domain,
            "ips": list(apex_direct_ips),
            "note": "Apex domain resolves directly outside Cloudflare IP ranges.",
        })

    # Inspect non-Cloudflare CNAME targets
    for cname in cname_vals:
        if cname.endswith("cloudflare.net") or cname.endswith("cloudflare.com"):
            continue
        c_ips = _resolve_host_ips(cname) if resolve_hosts else []
        direct_c_ips = [ip for ip in c_ips if not is_cloudflare_ip(ip)]
        if direct_c_ips:
            exposed_records.append({
                "source": "dns_cname",
                "record": "CNAME",
                "host": cname,
                "ips": direct_c_ips,
                "note": f"CNAME target `{cname}` resolves outside Cloudflare.",
            })

    # Inspect MX exchanges for direct non-SaaS mail servers sharing/exposing origin IPs
    mx_analysis: list[dict] = []
    for raw_mx in rec.get("MX", []) or []:
        prio, exch = _parse_mx_exchange(raw_mx)
        if not exch:
            continue
        third_party = _is_third_party_mail_host(exch)
        mx_ips = _resolve_host_ips(exch) if (resolve_hosts and not third_party) else []
        cf_mx = [ip for ip in mx_ips if is_cloudflare_ip(ip)]
        direct_mx = [ip for ip in mx_ips if not is_cloudflare_ip(ip)]
        entry = {
            "priority": prio,
            "host": exch,
            "ips": mx_ips,
            "cloudflare_proxied": bool(cf_mx) and not direct_mx,
            "third_party_mail": third_party,
        }
        mx_analysis.append(entry)
        if direct_mx:
            exposed_records.append({
                "source": "mx_record",
                "record": "MX",
                "host": exch,
                "ips": direct_mx,
                "note": f"Unproxied MX host `{exch}` resolves directly to non-Cloudflare IP(s).",
            })

    # Inspect TXT / SPF records for ip4:/ip6:/a:/mx: origin clues
    spf_records: list[str] = []
    spf_mechanisms: list[dict] = []
    for raw_txt in rec.get("TXT", []) or []:
        txt = str(raw_txt).strip()
        if len(txt) >= 2 and txt[0] == '"' and txt[-1] == '"':
            txt = txt[1:-1]
        txt = txt.replace('" "', "")
        if not re.match(r"^v=spf1(?:\s|$)", txt, re.IGNORECASE):
            continue
        spf_records.append(txt)
        for tok in txt.split()[1:]:
            low_tok = tok.lower().lstrip("+-~?")
            if low_tok.startswith(("ip4:", "ip6:")):
                proto, val = low_tok.split(":", 1)
                try:
                    net = ipaddress.ip_network(val, strict=False)
                except ValueError:
                    continue
                if net.prefixlen == 0 or _is_disallowed_ip_obj(net.network_address) or net.is_multicast:
                    continue
                is_cf = is_cloudflare_ip(str(net.network_address))
                is_specific = (net.version == 4 and net.prefixlen >= 22) or (net.version == 6 and net.prefixlen >= 48)
                label = str(net.network_address) if net.num_addresses == 1 else str(net)
                mech = {
                    "mechanism": proto,
                    "value": label,
                    "is_cloudflare": is_cf,
                    "is_specific": is_specific,
                }
                spf_mechanisms.append(mech)
                if not is_cf and is_specific:
                    exposed_records.append({
                        "source": "spf_ip",
                        "record": "TXT (SPF)",
                        "host": clean_domain,
                        "ips": [label],
                        "note": f"SPF mechanism `{tok}` lists non-Cloudflare server address/block `{label}`.",
                    })
            elif low_tok == "a" or low_tok.startswith(("a/", "a:", "mx/", "mx:")) or low_tok == "mx":
                candidate_hosts: list[str] = []
                if low_tok == "a" or low_tok.startswith("a/"):
                    candidate_hosts = [clean_domain]
                elif low_tok.startswith("a:"):
                    spec = low_tok.split(":", 1)[1].split("/", 1)[0].strip().rstrip(".")
                    if spec:
                        candidate_hosts = [spec]
                elif low_tok == "mx" or low_tok.startswith("mx/"):
                    for raw_mx in rec.get("MX", []) or []:
                        _, exch = _parse_mx_exchange(raw_mx)
                        if exch and exch not in candidate_hosts:
                            candidate_hosts.append(exch)
                elif low_tok.startswith("mx:"):
                    spec = low_tok.split(":", 1)[1].split("/", 1)[0].strip().rstrip(".")
                    if spec:
                        dns_mod = globals().get("dns")
                        if resolve_hosts and dns_mod is not None and getattr(dns_mod, "resolver", None) is not None:
                            try:
                                for ans in dns_mod.resolver.resolve(spec, "MX"):
                                    if hasattr(ans, "exchange"):
                                        exch = str(ans.exchange).strip().rstrip(".").lower()
                                    else:
                                        _, exch = _parse_mx_exchange(str(ans))
                                    if exch and exch not in candidate_hosts:
                                        candidate_hosts.append(exch)
                            except Exception:
                                pass
                        if not candidate_hosts:
                            candidate_hosts = [spec]

                for host_part in candidate_hosts:
                    if not host_part or _is_third_party_mail_host(host_part):
                        continue
                    resolved = _resolve_host_ips(host_part) if resolve_hosts else []
                    direct_resolved = [
                        ip for ip in resolved
                        if not is_cloudflare_ip(ip) and not _is_disallowed_ip_str(ip)
                    ]
                    if direct_resolved:
                        exposed_records.append({
                            "source": "spf_host",
                            "record": "TXT (SPF)",
                            "host": host_part,
                            "ips": direct_resolved,
                            "note": f"SPF mechanism `{tok}` resolves `{host_part}` outside Cloudflare.",
                        })

    return {
        "domain": clean_domain,
        "cloudflare_detected": cloudflare_detected,
        "signals": signals,
        "apex_cloudflare_ips": apex_cf_ips,
        "apex_direct_ips": apex_direct_ips,
        "nameservers": nameservers,
        "mx_records": mx_analysis,
        "spf_records": spf_records,
        "spf_ip_mechanisms": spf_mechanisms,
        "exposed_records": exposed_records,
    }


def _detect_wildcard_ips(domain: str) -> set[str]:
    nonce_host = f"_cf-wc-{uuid.uuid4().hex[:10]}.{domain}"
    return set(_resolve_host_ips(nonce_host))


def _prioritize_origin_hostnames(hostnames: list[str]) -> list[str]:
    def _rank(fqdn: str) -> tuple[int, str]:
        label = fqdn.split(".", 1)[0].lower()
        return (0 if label in _HIGH_SIGNAL_ORIGIN_SUBS else 1, fqdn)

    return sorted(dict.fromkeys(hostnames), key=_rank)


def audit_cloudflare_origin_exposure(
    domain: str,
    *,
    dns_records: dict | None = None,
    subdomains: list[dict] | None = None,
    crtsh_subdomains: list[dict] | None = None,
    http_headers: dict | None = None,
    include_crtsh: bool = True,
    include_dns_subs: bool = True,
    include_headers: bool = True,
    max_crtsh_resolve: int = 35,
) -> dict:
    """Passively audit Cloudflare fronting and unproxied origin-IP exposure across DNS, MX, SPF, and subdomains."""
    clean_domain = _clean_public_domain(domain)
    if not clean_domain:
        return {
            "domain": _scrub_recon_text((domain or "").strip().lower()),
            "skipped_private": True,
            "cloudflare_detected": False,
            "status": "SKIPPED_PRIVATE",
            "signals": [],
            "apex_cloudflare_ips": [],
            "apex_direct_ips": [],
            "nameservers": [],
            "mx_records": [],
            "spf_records": [],
            "proxied_subdomains": [],
            "unproxied_subdomains": [],
            "origin_candidates": [],
            "remediation": [],
        }

    headers_used = http_headers
    if headers_used is None and include_headers:
        fp = fingerprint_headers(f"https://{clean_domain}")
        if isinstance(fp, dict) and "error" not in fp:
            headers_used = fp.get("headers") or {}
        else:
            headers_used = {}

    records_audit = analyze_dns_records_cloudflare(
        clean_domain,
        records=dns_records,
        http_headers=headers_used,
        resolve_hosts=True,
    )

    dns_subs = list(subdomains) if subdomains is not None else (
        enumerate_subdomains_dns(clean_domain) if include_dns_subs else []
    )
    crt_entries = list(crtsh_subdomains) if crtsh_subdomains is not None else (
        enumerate_subdomains_crtsh(clean_domain) if include_crtsh else []
    )

    proxied_subs: list[dict] = []
    unproxied_subs: list[dict] = []
    seen_hosts: set[str] = set()

    for entry in dns_subs:
        sub_host = str(entry.get("subdomain") or "").strip().lower().rstrip(".")
        if not sub_host:
            continue
        seen_hosts.add(sub_host)
        raw_ips = [ip for ip in (entry.get("ips") or []) if not _is_disallowed_ip_str(ip)]
        if not raw_ips:
            continue
        cf_ips = [ip for ip in raw_ips if is_cloudflare_ip(ip)]
        direct_ips = [ip for ip in raw_ips if not is_cloudflare_ip(ip)]
        item = {
            "subdomain": sub_host,
            "ips": raw_ips,
            "cloudflare_ips": cf_ips,
            "direct_ips": direct_ips,
            "source": entry.get("source", "dns_brute"),
        }
        if direct_ips:
            unproxied_subs.append(item)
        elif cf_ips:
            proxied_subs.append(item)

    crt_candidates: list[str] = []
    for entry in crt_entries:
        if not isinstance(entry, dict) or "error" in entry:
            continue
        sub_host = str(entry.get("subdomain") or "").strip().lower().rstrip(".")
        if sub_host and sub_host != clean_domain and sub_host not in seen_hosts:
            crt_candidates.append(sub_host)

    prioritized_crt = _prioritize_origin_hostnames(crt_candidates)[:max(0, int(max_crtsh_resolve))]
    wildcard_ips = _detect_wildcard_ips(clean_domain) if prioritized_crt else set()

    for sub_host in prioritized_crt:
        seen_hosts.add(sub_host)
        ips = _resolve_host_ips(sub_host)
        if not ips:
            continue
        if wildcard_ips and set(ips).issubset(wildcard_ips):
            continue
        cf_ips = [ip for ip in ips if is_cloudflare_ip(ip)]
        direct_ips = [ip for ip in ips if not is_cloudflare_ip(ip)]
        item = {
            "subdomain": sub_host,
            "ips": ips,
            "cloudflare_ips": cf_ips,
            "direct_ips": direct_ips,
            "source": "crt.sh",
        }
        if direct_ips:
            unproxied_subs.append(item)
        elif cf_ips:
            proxied_subs.append(item)

    candidates_map: dict[str, dict] = {}

    def _add_candidate(ip_key: str, source: str, host: str, reason: str) -> None:
        bucket = candidates_map.setdefault(
            ip_key,
            {"ip": ip_key, "sources": [], "hostnames": [], "reasons": []},
        )
        if source not in bucket["sources"]:
            bucket["sources"].append(source)
        if host and host not in bucket["hostnames"]:
            bucket["hostnames"].append(host)
        if reason and reason not in bucket["reasons"]:
            bucket["reasons"].append(reason)

    for rec_hit in records_audit.get("exposed_records", []):
        for ip_val in rec_hit.get("ips", []):
            _add_candidate(
                ip_val,
                rec_hit["source"],
                rec_hit.get("host", clean_domain),
                rec_hit.get("note", ""),
            )

    for sub_hit in unproxied_subs:
        sub_host = sub_hit["subdomain"]
        src = "crtsh_dns" if sub_hit["source"] == "crt.sh" else "subdomain_dns"
        for ip_val in sub_hit["direct_ips"]:
            _add_candidate(
                ip_val,
                src,
                sub_host,
                f"Unproxied subdomain `{sub_host}` ({sub_hit['source']}) resolves directly.",
            )

    signals = list(records_audit["signals"])
    if not records_audit["cloudflare_detected"] and proxied_subs:
        signals.append(
            f"Subdomain `{proxied_subs[0]['subdomain']}` resolves to Cloudflare edge IP(s)."
        )
    cf_detected = bool(signals)
    origin_candidates: list[dict] = []
    conf_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    for cand in candidates_map.values():
        sources = cand["sources"]
        hosts = cand["hostnames"]
        has_high_prefix = any(h.split(".", 1)[0].lower() in _HIGH_SIGNAL_ORIGIN_SUBS for h in hosts)
        if "dns_a_direct" in sources or len(sources) >= 2 or (has_high_prefix and len(hosts) >= 1):
            conf = "HIGH"
        elif any(s in sources for s in ("mx_record", "spf_ip", "spf_host", "dns_cname")):
            conf = "MEDIUM"
        else:
            conf = "LOW"
        origin_candidates.append({
            "ip": cand["ip"],
            "confidence": conf,
            "sources": sources,
            "hostnames": hosts,
            "reasons": cand["reasons"],
        })

    origin_candidates.sort(key=lambda c: (conf_rank.get(c["confidence"], 3), -len(c["sources"]), c["ip"]))

    if not cf_detected:
        status = "NOT_CLOUDFLARE"
    elif origin_candidates:
        status = "ORIGIN_EXPOSED"
    else:
        status = "CLOUDFLARE_PROTECTED"

    remediation = [
        "Restrict origin server ingress on ports 80/443 exclusively to official Cloudflare IPv4/IPv6 ranges or use Cloudflare Tunnel / Authenticated Origin Pulls (mTLS).",
        "Proxy or isolate exposed subdomains (cpanel, webmail, direct, dev, staging) behind Cloudflare Proxy / Zero Trust Access rather than public direct A records.",
        "Decouple outbound/inbound mail servers from the web origin IP so MX and SPF records do not disclose the application host.",
        "Rotate the origin server IP after firewall lock-down if historical DNS/Certificate Transparency logs already revealed it.",
    ]

    return {
        "domain": clean_domain,
        "skipped_private": False,
        "cloudflare_detected": cf_detected,
        "status": status,
        "signals": signals,
        "apex_cloudflare_ips": records_audit["apex_cloudflare_ips"],
        "apex_direct_ips": records_audit["apex_direct_ips"],
        "nameservers": records_audit["nameservers"],
        "mx_records": records_audit["mx_records"],
        "spf_records": records_audit["spf_records"],
        "proxied_subdomains": proxied_subs,
        "unproxied_subdomains": unproxied_subs,
        "origin_candidates": origin_candidates,
        "remediation": remediation if status == "ORIGIN_EXPOSED" else [],
    }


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
    from modules.scanner.scanner import apply_roe_throttle

    current = _normalize_http_target_url(raw_url, allow_private=allow_private_initial)
    if not current:
        raise ValueError("Blocked non-HTTP(S) or private/internal/IMDS recon target.")
    initial_was_private = is_private_or_internal_target(current)
    timeout = config.get("timeout", 10)
    verify = config.get("verify_ssl", True)
    for _ in range(max_redirects + 1):
        apply_roe_throttle()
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
    via = h_lower.get("via", "")
    all_hdr_blob = " ".join(f"{k}: {v}" for k, v in h_lower.items())
    low_body = (body or "").lower()

    for name, pattern in {
        "Apache": "apache", "Nginx": "nginx", "IIS": "iis", "Kong": "kong",
        "PHP": "php", "ASP.NET": "asp.net", "Express": "express", "Node.js": "node.js",
        "Django": "django", "Rails": "ruby", "Laravel": "laravel",
        "WordPress": "wp-content", "Drupal": "drupal", "Joomla": "joomla",
        "React": "__next_data__", "GraphQL": "graphql",
        "Cloudflare": "cloudflare", "AWS": "amazon", "Azure": "azure",
    }.items():
        if (
            pattern in server
            or pattern in x_powered
            or pattern in via
            or pattern in all_hdr_blob
            or pattern in low_body
        ):
            tech.append(name)
    if "WordPress" not in tech and ("wp-json" in low_body or "wp-includes" in low_body):
        tech.append("WordPress")
    if "Cloudflare" not in tech and "cf-ray" in h_lower:
        tech.append("Cloudflare")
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
