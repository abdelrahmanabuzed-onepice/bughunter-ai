"""
NVD / CVE & CISA KEV Threat Intelligence Module (v2.0) — 100% Free
- NIST NVD REST API v2 (supports CVSS v4.0, v3.1, v3.0, v2.0 + optional NVD_API_KEY)
- CISA Known Exploited Vulnerabilities (KEV) correlation & ransomware flagging
- CWE extraction, KEV+CVSS risk prioritization, and thread-safe TTL caching
"""

from __future__ import annotations

import math
import os
import re
import sys
import threading
import time
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from config import config

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CACHE_LOCK = threading.RLock()
_NVD_CACHE: dict[str, tuple[float, object]] = {}
_NVD_CACHE_TTL = 3600.0  # 1 hour
_KEV_CACHE: dict[str, object] = {"ts": 0.0, "map": {}}
_KEV_CACHE_TTL = 43200.0  # 12 hours


def _scrub_nvd_error(text: str) -> str:
    try:
        from modules.scanner.scanner import _scrub_public_ips
        cleaned = _scrub_public_ips(str(text or ""))
    except Exception:
        cleaned = str(text or "")
    api_key = (config.get("nvd_api_key") or os.environ.get("NVD_API_KEY") or "").strip()
    if api_key:
        cleaned = cleaned.replace(api_key, "[REDACTED-TOKEN]")
    return cleaned


def _safe_nvd_timeout(default: float = 10.0) -> float:
    raw = config.get("timeout", default)
    if isinstance(raw, bool):
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(val) or val <= 0:
        return default
    return max(0.5, min(val, 30.0))


def _nvd_headers() -> dict[str, str]:
    headers = {"User-Agent": config["user_agent"]}
    api_key = (config.get("nvd_api_key") or os.environ.get("NVD_API_KEY") or "").strip()
    if api_key:
        headers["apiKey"] = api_key
    return headers


def prioritize_cves(cves: list[dict]) -> list[dict]:
    """Order CVEs so CISA KEV active exploits and highest CVSS scores appear first."""
    return sorted(
        cves,
        key=lambda item: (bool(item.get("in_cisa_kev")), float(item.get("cvss_score") or 0.0)),
        reverse=True,
    )


def get_kev_catalog(force_refresh: bool = False) -> dict[str, dict]:
    """Fetch and cache CISA Known Exploited Vulnerabilities keyed by CVE ID."""
    now = time.time()
    with _CACHE_LOCK:
        if not force_refresh and _KEV_CACHE["map"] and (now - float(_KEV_CACHE["ts"])) < _KEV_CACHE_TTL:
            return _KEV_CACHE["map"]  # type: ignore[return-value]

    try:
        resp = requests.get(
            CISA_KEV_URL,
            headers={"User-Agent": config["user_agent"]},
            timeout=_safe_nvd_timeout(10.0),
            verify=config.get("verify_ssl", True),
            allow_redirects=False,
        )
        if resp.status_code == 200:
            payload = resp.json()
            vulns = payload.get("vulnerabilities", []) if isinstance(payload, dict) else []
            if not isinstance(vulns, list):
                vulns = []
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
            with _CACHE_LOCK:
                _KEV_CACHE["ts"] = now
                _KEV_CACHE["map"] = kev_map
            return kev_map
    except Exception:
        pass
    with _CACHE_LOCK:
        return _KEV_CACHE["map"]  # type: ignore[return-value]


def lookup_cve(cve_id: str) -> dict:
    """Fetch full details for a validated CVE ID."""
    cid = (cve_id or "").strip().upper()
    if not _CVE_ID_RE.match(cid):
        return {"error": f"Invalid CVE ID format: {cve_id!r} (expected CVE-YYYY-NNNN+)"}

    with _CACHE_LOCK:
        cached = _NVD_CACHE.get(f"id:{cid}")
        if cached and (time.time() - cached[0]) < _NVD_CACHE_TTL:
            return cached[1]  # type: ignore[return-value]

    try:
        resp = requests.get(
            NVD_API,
            params={"cveId": cid},
            headers=_nvd_headers(),
            timeout=_safe_nvd_timeout(10.0),
            verify=config.get("verify_ssl", True),
            allow_redirects=False,
        )
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
            if isinstance(vulns, list) and vulns and isinstance(vulns[0], dict) and isinstance(vulns[0].get("cve"), dict):
                kev_map = get_kev_catalog()
                parsed = _parse_cve(vulns[0]["cve"], kev_map=kev_map)
                with _CACHE_LOCK:
                    _NVD_CACHE[f"id:{cid}"] = (time.time(), parsed)
                return parsed
        return {"error": f"CVE not found or API error (HTTP {resp.status_code})"}
    except Exception as e:
        return {"error": _scrub_nvd_error(str(e))}


def search_cves(keyword: str, results_per_page: int = 10) -> list[dict]:
    """Search CVEs by keyword with TTL caching, CISA KEV tagging, and severity prioritization."""
    clean_kw = (keyword or "").strip()
    if not clean_kw:
        return []
    safe_limit = max(1, min(10 if isinstance(results_per_page, bool) else int(results_per_page), 50))
    cache_key = f"kw:{clean_kw.lower()}:{safe_limit}"
    with _CACHE_LOCK:
        cached = _NVD_CACHE.get(cache_key)
        if cached and (time.time() - cached[0]) < _NVD_CACHE_TTL:
            return cached[1]  # type: ignore[return-value]

    try:
        resp = requests.get(
            NVD_API,
            params={"keywordSearch": clean_kw, "resultsPerPage": safe_limit},
            headers=_nvd_headers(),
            timeout=15,
            verify=config.get("verify_ssl", True),
            allow_redirects=False,
        )
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
            if not isinstance(vulns, list):
                vulns = []
            kev_map = get_kev_catalog()
            parsed = prioritize_cves([_parse_cve(v["cve"], kev_map=kev_map) for v in vulns if isinstance(v, dict) and isinstance(v.get("cve"), dict)])
            with _CACHE_LOCK:
                _NVD_CACHE[cache_key] = (time.time(), parsed)
            return parsed
        return [{"error": f"HTTP {resp.status_code}"}]
    except Exception as e:
        return [{"error": _scrub_nvd_error(str(e))}]


def get_recent_cves(days: int = 7, results: int = 15) -> list[dict]:
    """Get recently published/modified CVEs ordered by KEV & CVSS severity."""
    from datetime import datetime, timedelta, timezone
    safe_days = max(1, min(7 if isinstance(days, bool) else int(days), 120))
    safe_results = max(1, min(15 if isinstance(results, bool) else int(results), 50))
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=safe_days)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    try:
        resp = requests.get(
            NVD_API,
            params={
                "pubStartDate": start.strftime(fmt),
                "pubEndDate": end.strftime(fmt),
                "resultsPerPage": safe_results,
            },
            headers=_nvd_headers(),
            timeout=15,
            verify=config.get("verify_ssl", True),
            allow_redirects=False,
        )
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
            if not isinstance(vulns, list):
                vulns = []
            kev_map = get_kev_catalog()
            return prioritize_cves([_parse_cve(v["cve"], kev_map=kev_map) for v in vulns if isinstance(v, dict) and isinstance(v.get("cve"), dict)])
    except Exception as e:
        return [{"error": _scrub_nvd_error(str(e))}]
    return []


def _parse_cve(cve: dict, kev_map: dict[str, dict] | None = None) -> dict:
    cve_id = cve.get("id", "")
    descriptions = cve.get("descriptions", [])
    desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description")

    # CVSS Score (v4.0 -> v3.1 -> v3.0 -> v2.0)
    cvss_score = 0.0
    cvss_vector = ""
    severity = "UNKNOWN"
    metrics = cve.get("metrics", {})
    v40 = metrics.get("cvssMetricV40", [])
    v31 = metrics.get("cvssMetricV31", [])
    v30 = metrics.get("cvssMetricV30", [])
    v2 = metrics.get("cvssMetricV2", [])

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

    # Extract CWE identifiers cleanly
    cwes: list[str] = []
    for weak in cve.get("weaknesses", []):
        for wdesc in weak.get("description", []):
            val = str(wdesc.get("value") or "").strip()
            if val.startswith("CWE-") and val not in cwes:
                cwes.append(val)

    configs = cve.get("configurations", [])
    affected = []
    for cfg in configs:
        for node in cfg.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                if cpe_match.get("vulnerable"):
                    affected.append(cpe_match.get("criteria", ""))

    with _CACHE_LOCK:
        active_kev = kev_map if kev_map is not None else _KEV_CACHE["map"]
    kev = active_kev.get(cve_id.upper())  # type: ignore[union-attr]

    return {
        "id": cve_id,
        "description": desc,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "severity": severity,
        "cwes": cwes,
        "published": cve.get("published", "")[:10],
        "modified": cve.get("lastModified", "")[:10],
        "references": refs,
        "affected_products": affected[:10],
        "exploitability": _get_exploitability(cvss_vector),
        "in_cisa_kev": bool(kev),
        "kev_due_date": kev.get("due_date", "") if kev else "",
        "kev_ransomware": kev.get("ransomware", "Unknown") if kev else "Unknown",
    }


def _get_exploitability(vector: str) -> str:
    if not vector:
        return "Unknown"
    if "AV:N" in vector and "AC:L" in vector:
        return "High — Network accessible, low complexity"
    if "AV:N" in vector:
        return "Medium — Network accessible"
    return "Low — Local access required"
