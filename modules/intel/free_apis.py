"""
Optional Free Threat Intelligence APIs (v2.0)
- urlscan.io (public search works without key; optional urlscan_key)
- VirusTotal v3 domain reputation (requires free virustotal_key)
- AbuseIPDB IP reputation (requires free abuseipdb_key)
- GreyNoise Community IP classification (requires free greynoise_key)
All calls are strictly opt-in, passive, read-only, private-target-guarded, and concurrent.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import ipaddress
import math
import socket
import threading
import time
from typing import Any
from urllib.parse import urlparse
import requests

from config import config
from modules.scanner.scanner import _scrub_public_ips

_INTERNAL_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
    ".localdomain",
    ".home.arpa",
    ".onion",
    ".invalid",
    ".arpa",
)
_CLOUD_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "metadata",
    "168.63.129.16",
    "192.0.0.192",
})
_INTEL_LOCK = threading.RLock()
_INTEL_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_INTEL_CACHE_TTL = 900.0  # 15 minutes


def _clamp_intel_timeout(timeout: float, default: float = 8.0) -> float:
    if isinstance(timeout, bool):
        return default
    try:
        val = float(timeout)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(val) or val <= 0:
        return default
    return max(0.5, min(val, 30.0))


def _extract_clean_host(target: str) -> str:
    """Extract lowercase hostname cleanly from a raw domain, host:port, or full URL."""
    if not isinstance(target, str):
        return ""
    orig = target
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in orig) or any(
        tok in orig.lower() for tok in ("%0d", "%0a", "%00", "%09")
    ):
        return ""
    raw = orig.strip()
    if not raw:
        return ""
    if "://" in raw:
        host = (urlparse(raw).hostname or "").strip().lower().rstrip(".")
        return host
    parsed = urlparse(f"https://{raw}")
    if parsed.hostname:
        return parsed.hostname.strip().lower().rstrip(".")
    return raw.split(":", 1)[0].split("/", 1)[0].strip().lower().rstrip(".")


def _is_private_or_internal(host: str) -> bool:
    """Return True if *host* is localhost, private LAN/CGNAT/loopback/link-local, or internal/malformed."""
    if not isinstance(host, str):
        return True
    raw_orig = host
    if any(ch in raw_orig for ch in ("\r", "\n", "\x00", "\t")) or any(
        tok in raw_orig.lower() for tok in ("%0d", "%0a", "%00", "%09")
    ):
        return True
    clean = raw_orig.strip().lower().rstrip(".")
    if (
        not clean
        or any(
            ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in ("/", "\\", "?", "#", "@")
            for ch in clean
        )
    ):
        return True
    if clean == "localhost" or clean in _CLOUD_METADATA_HOSTS or any(clean.endswith(sfx) for sfx in _INTERNAL_SUFFIXES):
        return True
    try:
        addr = ipaddress.ip_address(clean.strip("[]").split("%", 1)[0])
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None:
            addr = mapped
        if (
            addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_unspecified
            or str(addr) in ("168.63.129.16", "192.0.0.192")
        ):
            return True
        if addr.version == 4:
            if (
                addr in ipaddress.ip_network("0.0.0.0/8")
                or addr in ipaddress.ip_network("10.0.0.0/8")
                or addr in ipaddress.ip_network("172.16.0.0/12")
                or addr in ipaddress.ip_network("192.168.0.0/16")
                or addr in ipaddress.ip_network("100.64.0.0/10")
            ):
                return True
        elif addr.is_private:
            return True
        return False
    except ValueError:
        try:
            packed = socket.inet_aton(clean)
            alt_v4 = ipaddress.IPv4Address(packed)
        except OSError:
            alt_v4 = None
        if alt_v4 is not None:
            return _is_private_or_internal(str(alt_v4))
        return "." not in clean


def _resolves_to_private(host: str) -> bool:
    """Return True if *host* resolves via IPv4 or IPv6 DNS records to a private/loopback/metadata IP."""
    try:
        ip = socket.gethostbyname(host)
        if _is_private_or_internal(ip):
            return True
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
            resolved = info[4][0]
            if _is_private_or_internal(resolved):
                return True
    except OSError:
        pass
    return False


def _scrub_intel_error(err: Any, secret: str = "") -> str:
    msg = str(err or "")
    if secret:
        msg = msg.replace(secret, "[REDACTED]")
    return _scrub_public_ips(msg)


def _cache_get(key: str) -> dict[str, Any] | None:
    now = time.time()
    with _INTEL_LOCK:
        entry = _INTEL_CACHE.get(key)
        if entry and (now - entry[0]) < _INTEL_CACHE_TTL:
            return copy.deepcopy(entry[1])
    return None


def _cache_set(key: str, value: dict[str, Any]) -> None:
    with _INTEL_LOCK:
        _INTEL_CACHE[key] = (time.time(), copy.deepcopy(value))


def query_urlscan(domain: str, api_key: str = "", timeout: float = 8.0) -> dict[str, Any]:
    """Query urlscan.io public search API for external domain intelligence."""
    host = _extract_clean_host(domain)
    if _is_private_or_internal(host) or _resolves_to_private(host):
        return {"enabled": False, "reason": "Private or internal target blocked from external lookup"}

    safe_timeout = _clamp_intel_timeout(timeout)
    headers = {"User-Agent": "BugHunterAI/2.0"}
    if api_key:
        headers["API-Key"] = api_key
    try:
        resp = requests.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{host}", "size": 5},
            headers=headers,
            timeout=safe_timeout,
            verify=bool(config.get("verify_ssl", True)),
            allow_redirects=False,
        )
        if resp.status_code != 200:
            return {"enabled": True, "error": f"HTTP {resp.status_code}"}
        payload = resp.json()
        if not isinstance(payload, dict):
            return {"enabled": True, "error": "Invalid JSON response"}
        results = payload.get("results", [])
        if not isinstance(results, list):
            results = []
        latest = results[0] if results and isinstance(results[0], dict) else {}
        page = latest.get("page") if isinstance(latest.get("page"), dict) else {}
        verdicts_obj = latest.get("verdicts") if isinstance(latest.get("verdicts"), dict) else {}
        verdicts = verdicts_obj.get("overall") if isinstance(verdicts_obj.get("overall"), dict) else {}
        task_obj = latest.get("task") if isinstance(latest.get("task"), dict) else {}
        return {
            "enabled": True,
            "total_scans": len(results),
            "last_scan": task_obj.get("time", ""),
            "server": page.get("server", ""),
            "ip": page.get("ip", ""),
            "malicious": verdicts.get("malicious") is True,
            "score": verdicts.get("score", 0),
        }
    except Exception as exc:
        return {"enabled": True, "error": _scrub_intel_error(exc, api_key)}


def query_virustotal_domain(domain: str, api_key: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query VirusTotal v3 domain report using a free API key."""
    if not api_key:
        return {"enabled": False, "reason": "No VirusTotal API key configured"}
    host = _extract_clean_host(domain)
    if _is_private_or_internal(host) or _resolves_to_private(host):
        return {"enabled": False, "reason": "Private or internal target blocked from external lookup"}

    safe_timeout = _clamp_intel_timeout(timeout)
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{host}",
            headers={"x-apikey": api_key, "User-Agent": "BugHunterAI/2.0"},
            timeout=safe_timeout,
            verify=bool(config.get("verify_ssl", True)),
            allow_redirects=False,
        )
        if resp.status_code != 200:
            return {"enabled": True, "error": f"HTTP {resp.status_code}"}
        payload = resp.json()
        if not isinstance(payload, dict):
            return {"enabled": True, "error": "Invalid JSON response"}
        data_obj = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        attrs = data_obj.get("attributes") if isinstance(data_obj.get("attributes"), dict) else {}
        stats = attrs.get("last_analysis_stats") if isinstance(attrs.get("last_analysis_stats"), dict) else {}
        cats = attrs.get("categories") if isinstance(attrs.get("categories"), dict) else {}
        return {
            "enabled": True,
            "reputation": attrs.get("reputation", 0),
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "categories": list(cats.values())[:5],
        }
    except Exception as exc:
        return {"enabled": True, "error": _scrub_intel_error(exc, api_key)}


def query_abuseipdb(domain: str, api_key: str, timeout: float = 8.0) -> dict[str, Any]:
    """Resolve domain IP and query AbuseIPDB using a free API key."""
    if not api_key:
        return {"enabled": False, "reason": "No AbuseIPDB API key configured"}
    host = _extract_clean_host(domain)
    if _is_private_or_internal(host) or _resolves_to_private(host):
        return {"enabled": False, "reason": "Private or internal target blocked from external lookup"}

    try:
        ip = socket.gethostbyname(host)
        if _is_private_or_internal(ip):
            return {"enabled": False, "reason": "Resolved IP is private/internal; blocked from external lookup"}

        safe_timeout = _clamp_intel_timeout(timeout)
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=safe_timeout,
            verify=bool(config.get("verify_ssl", True)),
            allow_redirects=False,
        )
        if resp.status_code != 200:
            return {"enabled": True, "ip": ip, "error": f"HTTP {resp.status_code}"}
        payload = resp.json()
        if not isinstance(payload, dict):
            return {"enabled": True, "ip": ip, "error": "Invalid JSON response"}
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        return {
            "enabled": True,
            "ip": ip,
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "isp": data.get("isp", ""),
            "country": data.get("countryCode", ""),
        }
    except Exception as exc:
        return {"enabled": True, "error": _scrub_intel_error(exc, api_key)}


def query_greynoise(domain: str, api_key: str, timeout: float = 8.0) -> dict[str, Any]:
    """Resolve domain IP and query GreyNoise Community API using a free API key."""
    if not api_key:
        return {"enabled": False, "reason": "No GreyNoise API key configured"}
    host = _extract_clean_host(domain)
    if _is_private_or_internal(host) or _resolves_to_private(host):
        return {"enabled": False, "reason": "Private or internal target blocked from external lookup"}

    try:
        ip = socket.gethostbyname(host)
        if _is_private_or_internal(ip):
            return {"enabled": False, "reason": "Resolved IP is private/internal; blocked from external lookup"}

        safe_timeout = _clamp_intel_timeout(timeout)
        resp = requests.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers={
                "key": api_key,
                "Accept": "application/json",
                "User-Agent": "BugHunterAI/2.0",
            },
            timeout=safe_timeout,
            verify=bool(config.get("verify_ssl", True)),
            allow_redirects=False,
        )
        if resp.status_code == 200:
            raw_json = resp.json()
            data = raw_json if isinstance(raw_json, dict) else {}
            return {
                "enabled": True,
                "ip": ip,
                "noise": data.get("noise") is True,
                "riot": data.get("riot") is True,
                "classification": str(data.get("classification", "unknown")),
                "name": str(data.get("name", "")),
                "link": str(data.get("link", "")),
                "last_seen": str(data.get("last_seen", "")),
                "message": str(data.get("message", "")),
            }
        if resp.status_code == 404:
            return {
                "enabled": True,
                "ip": ip,
                "noise": False,
                "riot": False,
                "classification": "unknown",
                "message": "IP not observed in GreyNoise",
            }
        return {"enabled": True, "ip": ip, "error": f"HTTP {resp.status_code}"}
    except Exception as exc:
        return {"enabled": True, "error": _scrub_intel_error(exc, api_key)}


def run_free_intel_apis(
    domain: str,
    cfg: dict[str, Any],
    use_cache: bool | None = None,
) -> dict[str, Any]:
    """Run all configured/public free threat-intel APIs concurrently for an external domain."""
    clean_host = _extract_clean_host(domain)
    if _is_private_or_internal(clean_host):
        blocked = {"enabled": False, "reason": "Private or internal target blocked from external lookup"}
        return {
            "urlscan": dict(blocked),
            "virustotal": dict(blocked),
            "abuseipdb": dict(blocked),
            "greynoise": dict(blocked),
            "findings": [],
        }

    cache_enabled = bool(cfg.get("use_intel_cache", False)) if use_cache is None else bool(use_cache)
    cache_key = (
        f"{clean_host}:"
        f"us={int(bool(cfg.get('urlscan_key')))}:"
        f"vt={int(bool(cfg.get('virustotal_key')))}:"
        f"ab={int(bool(cfg.get('abuseipdb_key')))}:"
        f"gn={int(bool(cfg.get('greynoise_key')))}"
    )
    if cache_enabled:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_us = pool.submit(query_urlscan, clean_host, api_key=cfg.get("urlscan_key", ""))
        f_vt = pool.submit(query_virustotal_domain, clean_host, api_key=cfg.get("virustotal_key", ""))
        f_ab = pool.submit(query_abuseipdb, clean_host, api_key=cfg.get("abuseipdb_key", ""))
        f_gn = pool.submit(query_greynoise, clean_host, api_key=cfg.get("greynoise_key", ""))
        us = f_us.result()
        vt = f_vt.result()
        ab = f_ab.result()
        gn = f_gn.result()

    out: dict[str, Any] = {
        "urlscan": us,
        "virustotal": vt,
        "abuseipdb": ab,
        "greynoise": gn,
        "findings": [],
    }

    safe_intel_url = _scrub_public_ips(f"https://{clean_host}")
    if us.get("enabled") and not us.get("error") and us.get("malicious") is True:
        out["findings"].append({
            "vuln_type": "Threat Intelligence",
            "severity": "MEDIUM",
            "title": _scrub_public_ips(f"urlscan.io Flagged Domain Malicious (score={us.get('score', 0)})"),
            "description": _scrub_public_ips(f"Latest urlscan.io verdict marked {clean_host} as malicious (last_scan={us.get('last_scan', 'N/A')})."),
            "url": safe_intel_url,
            "cvss_score": 5.3,
        })

    if vt.get("enabled") and not vt.get("error") and (vt.get("malicious", 0) > 0 or vt.get("suspicious", 0) > 0):
        out["findings"].append({
            "vuln_type": "Threat Intelligence",
            "severity": "MEDIUM" if vt.get("malicious", 0) > 0 else "LOW",
            "title": _scrub_public_ips(f"VirusTotal Flagged Domain ({vt.get('malicious', 0)} malicious, {vt.get('suspicious', 0)} suspicious)"),
            "description": _scrub_public_ips(f"VirusTotal reputation={vt.get('reputation', 0)}; categories={vt.get('categories', [])}."),
            "url": safe_intel_url,
            "cvss_score": 5.0 if vt.get("malicious", 0) > 0 else 3.0,
        })

    if ab.get("enabled") and not ab.get("error") and ab.get("abuse_confidence_score", 0) >= 25:
        out["findings"].append({
            "vuln_type": "Threat Intelligence",
            "severity": "LOW",
            "title": _scrub_public_ips(f"AbuseIPDB Confidence {ab.get('abuse_confidence_score')}% ({ab.get('total_reports', 0)} reports)"),
            "description": _scrub_public_ips(f"Hosting IP ({ab.get('isp', 'Unknown')}, {ab.get('country', '')}) has prior abuse reports."),
            "url": safe_intel_url,
            "cvss_score": 3.5,
        })

    if gn.get("enabled") and not gn.get("error") and str(gn.get("classification", "")).lower() == "malicious":
        out["findings"].append({
            "vuln_type": "Threat Intelligence",
            "severity": "MEDIUM",
            "title": _scrub_public_ips(f"GreyNoise Classified Hosting IP as Malicious ({gn.get('name') or 'Unknown'})"),
            "description": _scrub_public_ips(f"GreyNoise observed scanning/malicious activity for hosting IP (last_seen={gn.get('last_seen', 'N/A')}). {gn.get('message', '')}".strip()),
            "url": safe_intel_url,
            "cvss_score": 5.5,
        })

    if cache_enabled and not any("error" in out[k] for k in ("urlscan", "virustotal", "abuseipdb", "greynoise")):
        _cache_set(cache_key, out)

    return out
