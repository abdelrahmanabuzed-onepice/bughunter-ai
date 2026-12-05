"""
NVD / CVE & CISA KEV Threat Intelligence Module (v2.0) — 100% Free
- NIST NVD REST API v2 (supports CVSS v4.0, v3.1, v3.0, v2.0)
- CISA Known Exploited Vulnerabilities (KEV) correlation
- Built-in TTL caching to respect NVD rate limits
"""

from __future__ import annotations

import os
import sys
import time
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from config import config

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_NVD_CACHE: dict[str, tuple[float, object]] = {}
_NVD_CACHE_TTL = 3600.0  # 1 hour
_KEV_CACHE: dict[str, object] = {"ts": 0.0, "map": {}}
_KEV_CACHE_TTL = 43200.0  # 12 hours


def get_kev_catalog(force_refresh: bool = False) -> dict[str, dict]:
    """Fetch and cache CISA Known Exploited Vulnerabilities keyed by CVE ID."""
    now = time.time()
    if not force_refresh and _KEV_CACHE["map"] and (now - float(_KEV_CACHE["ts"])) < _KEV_CACHE_TTL:
        return _KEV_CACHE["map"]  # type: ignore[return-value]

    try:
        resp = requests.get(
            CISA_KEV_URL,
            headers={"User-Agent": config["user_agent"]},
            timeout=10,
        )
        if resp.status_code == 200:
            vulns = resp.json().get("vulnerabilities", [])
            kev_map = {
                v.get("cveID", "").upper(): {
                    "vendor": v.get("vendorProject", ""),
                    "product": v.get("product", ""),
                    "date_added": v.get("dateAdded", ""),
                    "due_date": v.get("dueDate", ""),
                    "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                }
                for v in vulns
                if v.get("cveID")
            }
            _KEV_CACHE["ts"] = now
            _KEV_CACHE["map"] = kev_map
            return kev_map
    except Exception:
        pass
    return _KEV_CACHE["map"]  # type: ignore[return-value]


def lookup_cve(cve_id: str) -> dict:
    """Fetch full details for a specific CVE ID."""
    cid = cve_id.upper()
    cached = _NVD_CACHE.get(f"id:{cid}")
    if cached and (time.time() - cached[0]) < _NVD_CACHE_TTL:
        return cached[1]  # type: ignore[return-value]

    try:
        resp = requests.get(
            NVD_API,
            params={"cveId": cid},
            headers={"User-Agent": config["user_agent"]},
            timeout=config["timeout"],
        )
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulnerabilities", [])
            if vulns:
                kev_map = get_kev_catalog()
                parsed = _parse_cve(vulns[0]["cve"], kev_map=kev_map)
                _NVD_CACHE[f"id:{cid}"] = (time.time(), parsed)
                return parsed
        return {"error": f"CVE not found or API error (HTTP {resp.status_code})"}
    except Exception as e:
        return {"error": str(e)}


def search_cves(keyword: str, results_per_page: int = 10) -> list[dict]:
    """Search CVEs by keyword with TTL caching and CISA KEV tagging."""
    cache_key = f"kw:{keyword.lower()}:{results_per_page}"
    cached = _NVD_CACHE.get(cache_key)
    if cached and (time.time() - cached[0]) < _NVD_CACHE_TTL:
        return cached[1]  # type: ignore[return-value]

    try:
        resp = requests.get(
            NVD_API,
            params={"keywordSearch": keyword, "resultsPerPage": results_per_page},
            headers={"User-Agent": config["user_agent"]},
            timeout=15,
        )
        if resp.status_code == 200:
            vulns = resp.json().get("vulnerabilities", [])
            kev_map = get_kev_catalog()
            parsed = [_parse_cve(v["cve"], kev_map=kev_map) for v in vulns]
            _NVD_CACHE[cache_key] = (time.time(), parsed)
            return parsed
        return [{"error": f"HTTP {resp.status_code}"}]
    except Exception as e:
        return [{"error": str(e)}]


def get_recent_cves(days: int = 7, results: int = 15) -> list[dict]:
    """Get recently published/modified CVEs."""
    from datetime import datetime, timedelta, timezone
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    try:
        resp = requests.get(
            NVD_API,
            params={
                "pubStartDate": start.strftime(fmt),
                "pubEndDate": end.strftime(fmt),
                "resultsPerPage": results,
            },
            headers={"User-Agent": config["user_agent"]},
            timeout=15,
        )
        if resp.status_code == 200:
            vulns = resp.json().get("vulnerabilities", [])
            kev_map = get_kev_catalog()
            return [_parse_cve(v["cve"], kev_map=kev_map) for v in vulns]
    except Exception as e:
        return [{"error": str(e)}]
    return []


def _parse_cve(cve: dict, kev_map: dict[str, dict] | None = None) -> dict:
    cve_id = cve.get("id", "")
    descriptions = cve.get("descriptions", [])
    desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description")

    # CVSS Score (v4.0 -> v3.1 -> v3.0 -> v2.0)
    cvss_score = 0.0
    cvss_vector = ""
    severity = "UNKNOWN"
    metrics = cve.get("metrics", {})
    v40 = metrics.get("cvssMetricV40", [])
    v31 = metrics.get("cvssMetricV31", [])
    v30 = metrics.get("cvssMetricV30", [])
    v2  = metrics.get("cvssMetricV2", [])

    if v40:
        m = v40[0]["cvssData"]
        cvss_score = m.get("baseScore", 0.0)
        cvss_vector = m.get("vectorString", "")
        severity = m.get("baseSeverity", "UNKNOWN")
    elif v31:
        m = v31[0]["cvssData"]
        cvss_score = m.get("baseScore", 0.0)
        cvss_vector = m.get("vectorString", "")
        severity = m.get("baseSeverity", "UNKNOWN")
    elif v30:
        m = v30[0]["cvssData"]
        cvss_score = m.get("baseScore", 0.0)
        cvss_vector = m.get("vectorString", "")
        severity = m.get("baseSeverity", "UNKNOWN")
    elif v2:
        m = v2[0]["cvssData"]
        cvss_score = m.get("baseScore", 0.0)
        severity = v2[0].get("baseSeverity", "UNKNOWN")

    refs = [r["url"] for r in cve.get("references", [])[:5]]

    configs = cve.get("configurations", [])
    affected = []
    for cfg in configs:
        for node in cfg.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                if cpe_match.get("vulnerable"):
                    affected.append(cpe_match.get("criteria", ""))

    kev = (kev_map if kev_map is not None else _KEV_CACHE["map"]).get(cve_id.upper())  # type: ignore[union-attr]

    return {
        "id": cve_id,
        "description": desc,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "severity": severity,
        "published": cve.get("published", "")[:10],
        "modified": cve.get("lastModified", "")[:10],
        "references": refs,
        "affected_products": affected[:10],
        "exploitability": _get_exploitability(cvss_vector),
        "in_cisa_kev": bool(kev),
        "kev_due_date": kev.get("due_date", "") if kev else "",
    }


def _get_exploitability(vector: str) -> str:
    if not vector:
        return "Unknown"
    if "AV:N" in vector and "AC:L" in vector:
        return "High — Network accessible, low complexity"
    if "AV:N" in vector:
        return "Medium — Network accessible"
    return "Low — Local access required"
