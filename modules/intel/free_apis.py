"""
Optional Free Threat Intelligence APIs (v2.0)
- urlscan.io (public search works without key; optional urlscan_key)
- VirusTotal v3 domain reputation (requires free virustotal_key)
- AbuseIPDB IP reputation (requires free abuseipdb_key)
- GreyNoise Community IP classification (requires free greynoise_key)
All calls are strictly opt-in, passive, read-only, and fail-safe.
"""

from __future__ import annotations

import socket
from typing import Any
import requests


def query_urlscan(domain: str, api_key: str = "", timeout: float = 8.0) -> dict[str, Any]:
    """Query urlscan.io public search API for domain intelligence."""
    host = domain.split(":")[0].lower()
    headers = {"User-Agent": "BugHunterAI/2.0"}
    if api_key:
        headers["API-Key"] = api_key
    try:
        resp = requests.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{host}", "size": 5},
            headers=headers,
            timeout=timeout,
        )
        if resp.status_code != 200:
            return {"enabled": True, "error": f"HTTP {resp.status_code}"}
        results = resp.json().get("results", [])
        latest = results[0] if results else {}
        page = latest.get("page", {})
        verdicts = latest.get("verdicts", {}).get("overall", {})
        return {
            "enabled": True,
            "total_scans": len(results),
            "last_scan": latest.get("task", {}).get("time", ""),
            "server": page.get("server", ""),
            "ip": page.get("ip", ""),
            "malicious": bool(verdicts.get("malicious", False)),
            "score": verdicts.get("score", 0),
        }
    except Exception as exc:
        return {"enabled": True, "error": str(exc)}


def query_virustotal_domain(domain: str, api_key: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query VirusTotal v3 domain report using a free API key."""
    if not api_key:
        return {"enabled": False, "reason": "No VirusTotal API key configured"}
    host = domain.split(":")[0].lower()
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{host}",
            headers={"x-apikey": api_key, "User-Agent": "BugHunterAI/2.0"},
            timeout=timeout,
        )
        if resp.status_code != 200:
            return {"enabled": True, "error": f"HTTP {resp.status_code}"}
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "enabled": True,
            "reputation": attrs.get("reputation", 0),
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "categories": list((attrs.get("categories") or {}).values())[:5],
        }
    except Exception as exc:
        return {"enabled": True, "error": str(exc)}


def query_abuseipdb(domain: str, api_key: str, timeout: float = 8.0) -> dict[str, Any]:
    """Resolve domain IP and query AbuseIPDB using a free API key."""
    if not api_key:
        return {"enabled": False, "reason": "No AbuseIPDB API key configured"}
    host = domain.split(":")[0].lower()
    try:
        ip = socket.gethostbyname(host)
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=timeout,
        )
        if resp.status_code != 200:
            return {"enabled": True, "ip": ip, "error": f"HTTP {resp.status_code}"}
        data = resp.json().get("data", {})
        return {
            "enabled": True,
            "ip": ip,
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "isp": data.get("isp", ""),
            "country": data.get("countryCode", ""),
        }
    except Exception as exc:
        return {"enabled": True, "error": str(exc)}


def query_greynoise(domain: str, api_key: str, timeout: float = 8.0) -> dict[str, Any]:
    """Resolve domain IP and query GreyNoise Community API using a free API key."""
    if not api_key:
        return {"enabled": False, "reason": "No GreyNoise API key configured"}
    host = domain.split(":")[0].lower()
    try:
        ip = socket.gethostbyname(host)
        resp = requests.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers={
                "key": api_key,
                "Accept": "application/json",
                "User-Agent": "BugHunterAI/2.0",
            },
            timeout=timeout,
        )
        if resp.status_code == 200:
            data = resp.json() or {}
            return {
                "enabled": True,
                "ip": ip,
                "noise": bool(data.get("noise", False)),
                "riot": bool(data.get("riot", False)),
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
        return {"enabled": True, "error": str(exc)}


def run_free_intel_apis(domain: str, cfg: dict[str, Any]) -> dict[str, Any]:
    """Run all configured/public free threat-intel APIs for a domain."""
    out: dict[str, Any] = {
        "urlscan": query_urlscan(domain, api_key=cfg.get("urlscan_key", "")),
        "virustotal": query_virustotal_domain(domain, api_key=cfg.get("virustotal_key", "")),
        "abuseipdb": query_abuseipdb(domain, api_key=cfg.get("abuseipdb_key", "")),
        "greynoise": query_greynoise(domain, api_key=cfg.get("greynoise_key", "")),
        "findings": [],
    }

    vt = out["virustotal"]
    if vt.get("enabled") and not vt.get("error") and (vt.get("malicious", 0) > 0 or vt.get("suspicious", 0) > 0):
        out["findings"].append({
            "vuln_type": "Threat Intelligence",
            "severity": "MEDIUM" if vt.get("malicious", 0) > 0 else "LOW",
            "title": f"VirusTotal Flagged Domain ({vt.get('malicious', 0)} malicious, {vt.get('suspicious', 0)} suspicious)",
            "description": f"VirusTotal reputation={vt.get('reputation', 0)}; categories={vt.get('categories', [])}.",
            "url": f"https://{domain}",
            "cvss_score": 5.0 if vt.get("malicious", 0) > 0 else 3.0,
        })

    ab = out["abuseipdb"]
    if ab.get("enabled") and not ab.get("error") and ab.get("abuse_confidence_score", 0) >= 25:
        out["findings"].append({
            "vuln_type": "Threat Intelligence",
            "severity": "LOW",
            "title": f"AbuseIPDB Confidence {ab.get('abuse_confidence_score')}% ({ab.get('total_reports', 0)} reports)",
            "description": f"Hosting IP ({ab.get('isp', 'Unknown')}, {ab.get('country', '')}) has prior abuse reports.",
            "url": f"https://{domain}",
            "cvss_score": 3.5,
        })

    gn = out["greynoise"]
    if gn.get("enabled") and not gn.get("error") and str(gn.get("classification", "")).lower() == "malicious":
        out["findings"].append({
            "vuln_type": "Threat Intelligence",
            "severity": "MEDIUM",
            "title": f"GreyNoise Classified Hosting IP as Malicious ({gn.get('name') or 'Unknown'})",
            "description": f"GreyNoise observed scanning/malicious activity for hosting IP (last_seen={gn.get('last_seen', 'N/A')}). {gn.get('message', '')}".strip(),
            "url": f"https://{domain}",
            "cvss_score": 5.5,
        })

    return out
