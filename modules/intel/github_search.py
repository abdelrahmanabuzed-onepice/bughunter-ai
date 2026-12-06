"""
GitHub Defensive Intelligence Module — 100% Free
Uses GitHub REST API (unauthenticated = 60 req/hr, with free token = 5000 req/hr)
Searches for defensive security tools and leaked credential exposure referencing an external domain.
"""

from __future__ import annotations

import ipaddress
import os
import re
import sys
from typing import Any

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from config import config
from modules.intel.free_apis import _extract_clean_host, _is_private_or_internal

GH_API = "https://api.github.com"

_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_TOKEN_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}|"
    r"nvapi-[A-Za-z0-9_-]{12,}|hf_[A-Za-z0-9]{12,}|csk-[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{16,})\b"
)
_BEARER_RE = re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._\-+/=]{8,}")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)

_SECRET_QUERY_TERMS: tuple[tuple[str, str], ...] = (
    ("password", "password"),
    ("api_key", "api_key"),
    ("secret", "secret"),
    ("token", "token"),
    ("env_file", "filename:.env"),
    ("aws_access_key", "AKIA"),
)


def _scrub_error(text: Any) -> str:
    """Redact credentials, API tokens, and non-local IPv4s from error messages."""
    raw = str(text or "")
    cleaned = _USERINFO_RE.sub(r"\1[REDACTED]@", raw)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _TOKEN_RE.sub("[REDACTED-TOKEN]", cleaned)

    def _sub_ip(match: re.Match[str]) -> str:
        ip_tok = match.group(0)
        try:
            addr = ipaddress.ip_address(ip_tok)
            if isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _LOCAL_NETS):
                return ip_tok
        except ValueError:
            return ip_tok
        return "[REDACTED-IP]"

    return _IPV4_RE.sub(_sub_ip, cleaned)


def _headers() -> dict[str, str]:
    h = {
        "Accept": "application/vnd.github+json",
        "User-Agent": config["user_agent"],
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = config.get("github_token", "")
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def search_repos(query: str, sort: str = "stars", per_page: int = 15) -> list[dict[str, Any]]:
    """Search GitHub repositories by query."""
    try:
        resp = requests.get(
            f"{GH_API}/search/repositories",
            headers=_headers(),
            params={"q": query, "sort": sort, "per_page": per_page},
            timeout=config["timeout"],
        )
        if resp.status_code == 200:
            items = resp.json().get("items", [])
            return [
                {
                    "name": r["full_name"],
                    "description": r.get("description") or "",
                    "stars": r["stargazers_count"],
                    "url": r["html_url"],
                    "clone_url": r["clone_url"],
                    "language": r.get("language") or "Unknown",
                    "updated": r["updated_at"][:10],
                    "topics": r.get("topics", []),
                }
                for r in items
            ]
        if resp.status_code == 403:
            return [{"error": "Rate limit hit. Add a free GitHub token in Settings to get 5000 req/hr."}]
        return [{"error": f"GitHub API error: HTTP {resp.status_code}"}]
    except Exception as e:
        return [{"error": _scrub_error(e)}]


def search_code(query: str, language: str = "", per_page: int = 10) -> list[dict[str, Any]]:
    """Search GitHub code for defensive secret exposure patterns."""
    q = query
    if language:
        q += f" language:{language}"
    try:
        resp = requests.get(
            f"{GH_API}/search/code",
            headers=_headers(),
            params={"q": q, "per_page": per_page},
            timeout=config["timeout"],
        )
        if resp.status_code == 200:
            items = resp.json().get("items", [])
            return [
                {
                    "repo": i["repository"]["full_name"],
                    "file": i["path"],
                    "url": i["html_url"],
                    "repo_url": i["repository"]["html_url"],
                }
                for i in items
            ]
        if resp.status_code == 403:
            return [{"error": "Rate limit. Add GitHub token in Settings."}]
        return [{"error": f"HTTP {resp.status_code}"}]
    except Exception as e:
        return [{"error": _scrub_error(e)}]


def search_security_tools(category: str = "recon") -> list[dict[str, Any]]:
    """Search for popular defensive security and auditing tools by category."""
    categories = {
        "recon": "passive reconnaissance asset discovery tool",
        "posture": "security posture header tls audit tool",
        "sast": "static code security analysis linter",
        "sca": "software composition vulnerability dependency scanner",
        "secrets": "secret scanning credential leak detection tool",
    }
    query = categories.get(category, category) + " topic:security"
    return search_repos(query, sort="stars")


def get_readme(repo_full_name: str) -> str:
    """Fetch the README of a GitHub repository."""
    try:
        resp = requests.get(
            f"{GH_API}/repos/{repo_full_name}/readme",
            headers={**_headers(), "Accept": "application/vnd.github.raw+json"},
            timeout=config["timeout"],
        )
        if resp.status_code == 200:
            return resp.text[:3000]
        return f"[!] Could not fetch README (HTTP {resp.status_code})"
    except Exception as e:
        return f"[!] Error: {_scrub_error(e)}"


def get_file_content(repo_full_name: str, file_path: str) -> str:
    """Fetch raw content of a specific file in a repo."""
    try:
        resp = requests.get(
            f"{GH_API}/repos/{repo_full_name}/contents/{file_path}",
            headers={**_headers(), "Accept": "application/vnd.github.raw+json"},
            timeout=config["timeout"],
        )
        if resp.status_code == 200:
            return resp.text[:5000]
        return f"[!] HTTP {resp.status_code}"
    except Exception as e:
        return f"[!] Error: {_scrub_error(e)}"


def search_secrets_patterns(domain: str, max_queries: int = 4) -> list[dict[str, Any]]:
    """Search GitHub code for leaked credentials referencing an external domain (deduplicated)."""
    if not config.get("github_token"):
        return []
    clean_host = _extract_clean_host(domain)
    if _is_private_or_internal(clean_host):
        return []

    limit = max(1, min(int(max_queries), len(_SECRET_QUERY_TERMS)))
    deduped: dict[tuple[str, str], dict[str, Any]] = {}
    first_error: dict[str, Any] | None = None

    for tag, term in _SECRET_QUERY_TERMS[:limit]:
        rows = search_code(f'"{clean_host}" {term}')
        if rows and isinstance(rows[0], dict) and "error" in rows[0]:
            if first_error is None:
                first_error = rows[0]
            if "Rate limit" in str(rows[0].get("error", "")):
                break
            continue

        for item in rows:
            repo = str(item.get("repo") or "")
            file_path = str(item.get("file") or "")
            if not repo or not file_path:
                continue
            key = (repo, file_path)
            if key not in deduped:
                deduped[key] = {**item, "matched_patterns": [tag]}
            elif tag not in deduped[key]["matched_patterns"]:
                deduped[key]["matched_patterns"].append(tag)

    if deduped:
        return list(deduped.values())
    return [first_error] if first_error else []
