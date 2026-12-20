"""
GitHub Defensive Intelligence Module — 100% Free
Uses GitHub REST API (unauthenticated = 60 req/hr, with free token = 5000 req/hr)
Searches for defensive security tools and leaked credential exposure referencing an external domain.
"""

from __future__ import annotations

import inspect
import os
import re
import sys
from typing import Any

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from config import config
from modules.intel.free_apis import _extract_clean_host, _is_private_or_internal, _resolves_to_private
from modules.scanner.scanner import _scrub_public_ips

GH_API = "https://api.github.com"

_TOKEN_ALIAS_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_-]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|"
    r"nvapi-[A-Za-z0-9_-]{12,}|hf_[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{16,})\b"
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
    """Redact credentials, API tokens, Windows/Linux paths, and public IPv4/IPv6 from errors."""
    raw = _TOKEN_ALIAS_RE.sub("[REDACTED-TOKEN]", str(text or ""))
    return _scrub_public_ips(raw)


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


def _accepts_verify(fn) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return True
    return any(
        p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "verify"
        for p in sig.parameters.values()
    )


def search_repos(query: str, sort: str = "stars", per_page: int = 15) -> list[dict[str, Any]]:
    """Search GitHub repositories by query."""
    try:
        kw: dict[str, Any] = {
            "headers": _headers(),
            "params": {"q": query, "sort": sort, "per_page": per_page},
            "timeout": config["timeout"],
        }
        if _accepts_verify(requests.get):
            kw["verify"] = bool(config.get("verify_ssl", True))
        resp = requests.get(f"{GH_API}/search/repositories", **kw)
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
        kw: dict[str, Any] = {
            "headers": _headers(),
            "params": {"q": q, "per_page": per_page},
            "timeout": config["timeout"],
        }
        if _accepts_verify(requests.get):
            kw["verify"] = bool(config.get("verify_ssl", True))
        resp = requests.get(f"{GH_API}/search/code", **kw)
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
        kw: dict[str, Any] = {
            "headers": {**_headers(), "Accept": "application/vnd.github.raw+json"},
            "timeout": config["timeout"],
        }
        if _accepts_verify(requests.get):
            kw["verify"] = bool(config.get("verify_ssl", True))
        resp = requests.get(f"{GH_API}/repos/{repo_full_name}/readme", **kw)
        if resp.status_code == 200:
            return resp.text[:3000]
        return f"[!] Could not fetch README (HTTP {resp.status_code})"
    except Exception as e:
        return f"[!] Error: {_scrub_error(e)}"


def get_file_content(repo_full_name: str, file_path: str) -> str:
    """Fetch raw content of a specific file in a repo."""
    try:
        kw: dict[str, Any] = {
            "headers": {**_headers(), "Accept": "application/vnd.github.raw+json"},
            "timeout": config["timeout"],
        }
        if _accepts_verify(requests.get):
            kw["verify"] = bool(config.get("verify_ssl", True))
        resp = requests.get(f"{GH_API}/repos/{repo_full_name}/contents/{file_path}", **kw)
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
    if _is_private_or_internal(clean_host) or _resolves_to_private(clean_host):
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
