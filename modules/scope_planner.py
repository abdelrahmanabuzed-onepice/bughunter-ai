"""
Scope-to-Bug-Type Planner & Burp Suite Config Generator for BugHunter AI.
Maps program scope assets, tech stack hints, and policy exclusions into a
prioritized Bug Type Matrix, manual verification workflow, and Burp Suite
Project Options JSON configuration.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from modules.scenario_catalog import SCENARIO_CATALOG

_EXPLORER_HOSTS = (
    "etherscan.io",
    "basescan.org",
    "worldscan.org",
    "polygonscan.com",
    "bscscan.com",
    "gnosisscan.io",
    "arbiscan.io",
    "optimistic.etherscan.io",
)

ARCHETYPE_DEFS: dict[str, dict[str, Any]] = {
    "fintech_wallet": {
        "label": "Financial, Wallet, Crypto & Checkout Flows",
        "priority": "P1_CRITICAL_LOGIC",
        "burp_tools": ["Repeater", "Turbo Intruder (Single-Packet H2 Race)", "Comparer"],
        "scenario_prefixes": (
            "BIZ-01", "BIZ-02", "BIZ-03", "BIZ-04", "BIZ-05", "BIZ-06", "BIZ-07",
            "BIZ-09", "BIZ-10", "API-16", "AUTH-01", "AUTH-04", "AUTH-06",
        ),
        "focus_questions": [
            "Can a single-packet HTTP/2 burst double-spend balances, withdrawals, swaps, or promos?",
            "Can fees, currency precision, negative amounts, or rounding rules be abused?",
            "Does final confirmation enforce prior KYC/2FA/quote steps server-side?",
            "Are withdrawal addresses, bank accounts, or transaction receipts isolated across accounts?",
        ],
    },
    "auth_identity": {
        "label": "Authentication, SSO, OAuth2/OIDC & Account Recovery",
        "priority": "P1_CRITICAL_AUTH",
        "burp_tools": ["Repeater", "Proxy Intercept", "Decoder / JWT Editor"],
        "scenario_prefixes": (
            "AUTH-05", "AUTH-06", "AUTH-09", "AUTH-11", "AUTH-12", "AUTH-13", "AUTH-14",
            "AUTH-15", "AUTH-16", "AUTH-17", "AUTH-18", "AUTH-21", "AUTH-22", "AUTH-23",
            "AUTH-24", "AUTH-25", "AUTH-32", "AUTH-33", "AUTH-34", "BIZ-12",
        ),
        "focus_questions": [
            "Does OAuth/OIDC validate exact redirect_uri, cryptographic state, and S256 PKCE?",
            "Are JWT alg, kid, jku/x5u, and revocation checked strictly on every backend service?",
            "Do OTP/reset flows strictly validate 2FA / step-up verification across all sub-endpoints?",
            "Does password reset or email link trust Host / X-Forwarded-Host headers?",
        ],
    },
    "api_graphql": {
        "label": "Core REST APIs, Gateways, GraphQL & WebSockets",
        "priority": "P1_HIGH_API",
        "burp_tools": ["Repeater (Dual Test Accounts A vs B)", "Comparer", "WebSockets History"],
        "scenario_prefixes": (
            "AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04", "API-01", "API-02", "API-03",
            "API-04", "API-05", "API-06", "API-09", "API-10", "API-11", "API-12",
            "API-17", "API-18", "API-19", "API-20", "API-23", "API-24",
            "SSRF-01", "SSRF-02", "SSRF-03",
        ),
        "focus_questions": [
            "Between Test Account A and Test Account B: do GET/PUT/PATCH/DELETE and nested child IDs check ownership?",
            "Can low-privilege roles call admin/staff endpoints or pass protected JSON fields (Mass Assignment)?",
            "Do GraphQL mutations/resolvers check per-object authorization and limit query aliases?",
            "Do reverse proxies/gateways differ from origin path parsing or forward client identity headers?",
        ],
    },
    "web3_contracts": {
        "label": "Web3 Smart Contracts & Cross-Chain Bridges (Local Fork Only)",
        "priority": "P1_CRITICAL_WEB3",
        "burp_tools": ["Foundry / Hardhat / Anvil Local Fork ONLY (Never Mainnet/Testnet)", "Block Explorer Source Audit"],
        "scenario_prefixes": ("BIZ-02", "BIZ-05", "BIZ-10", "AUTH-28"),
        "focus_questions": [
            "Verify each upgradable proxy's CURRENT deployed implementation before testing.",
            "Audit access-control roles (DEFAULT_ADMIN_ROLE, MINTER_ROLE, UPGRADER_ROLE, PAUSER_ROLE) on local fork.",
            "Check cross-chain BridgeDeposit / LimitedMinterBridge for double-mint, daily cap bypass, or replay.",
            "Skip exclusions: centralization risks, MEV/frontrunning, gas hints, or attacker-deployed tokenConfigs.",
        ],
    },
    "web_portal": {
        "label": "Authenticated Web Portals, Dashboards, KYC & dApps",
        "priority": "P2_PORTAL_MIXED",
        "burp_tools": ["Burp Browser + DOM Invader", "Repeater", "Proxy HTTP History"],
        "scenario_prefixes": (
            "AUTH-03", "AUTH-04", "AUTH-08", "AUTH-10", "API-26", "API-27",
            "INJ-01", "INJ-02", "INJ-03", "INJ-04", "INJ-13", "INJ-14",
            "INJ-16", "INJ-18", "SSRF-04",
        ),
        "focus_questions": [
            "Do CORS rules reflect untrusted origins or null with Allow-Credentials: true (with real impact)?",
            "Do KYC/document uploads, CSV/PDF exports, or webhooks allow traversal, SSRF, or secondary IDOR?",
            "Do state-changing endpoints validate CSRF tokens and strict Content-Type: application/json?",
            "Do JS bundles reveal hidden endpoints, feature flags, staging URLs, or unsafe wallet signing/postMessage flows?",
        ],
    },
    "mobile_client": {
        "label": "Mobile Apps (Android APK / iOS IPA) & Deep-Link BFFs",
        "priority": "P2_MOBILE_STATIC",
        "burp_tools": ["Static APK/Manifest Inspection + Burp Proxy"],
        "scenario_prefixes": (
            "MOB-01", "MOB-02", "MOB-03", "MOB-04", "MOB-05",
            "MOB-06", "MOB-07", "AUTH-33", "BIZ-08", "BIZ-11",
        ),
        "focus_questions": [
            "Does local APK strings/smali/JS reveal undocumented APIs or valid hardcoded credentials?",
            "Do deep links / Intents or WebViews validate host equality safely in shouldOverrideUrlLoading?",
            "Are Android Activities/Receivers/Providers exported=true without permissions?",
            "Can mobile API endpoints skip biometric/step-up checks enforced only inside the app UI?",
        ],
    },
    "cms_marketing": {
        "label": "Marketing Sites, Docs, DNS Wildcards & Static/CDN Hosts",
        "priority": "P4_QUICK_TRIAGE",
        "burp_tools": ["BugHunter AI --posture-only + DNS Takeover Pre-check"],
        "scenario_prefixes": (
            "CLOUD-01", "CLOUD-02", "CLOUD-03", "CLOUD-05", "CLOUD-06",
            "CLOUD-07", "CLOUD-09", "CACHE-01", "CACHE-03", "WP-01", "WP-02", "WP-04",
        ),
        "focus_questions": [
            "Fast check only: are there dangling CNAMEs (Subdomain Takeover) or public cloud buckets?",
            "Are unproxied *test*/*dev* hosts exposed without VPN behind a paid wildcard scope?",
            "Verify whether wildcard scope is Bounty Eligible or Reputation-Only before investing deep time.",
        ],
    },
}

_EXCLUDED_KEYWORD_MAP: dict[str, tuple[str, ...]] = {
    "xss": ("INJ-01", "INJ-02", "INJ-04", "INJ-05", "INJ-06"),
    "reflected_xss": ("INJ-01",),
    "self_xss": ("INJ-01", "INJ-02"),
    "csrf": ("AUTH-08", "AUTH-10", "API-22"),
    "clickjacking": (),
    "rate_limit": ("BIZ-12", "API-20", "AUTH-33"),
    "brute_force": ("BIZ-12", "API-20", "AUTH-33"),
    "headers": ("AUTH-07", "CACHE-02"),
    "cors": ("API-27",),
    "open_redirect": ("AUTH-18", "SSRF-02"),
    "dos": ("API-21", "INJ-19"),
}

_SCENARIO_BY_ID = {item["id"]: item for item in SCENARIO_CATALOG}


def _extract_host_and_path(asset: str) -> tuple[str, str, str]:
    """Return normalized (scheme, host_or_pattern, path) for an asset entry."""
    raw = (asset or "").strip()
    if not raw:
        return ("any", "", "")
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.scheme.lower() or "any", (parsed.netloc or "").split(":")[0].lower(), parsed.path or "")
    if "/" in raw and not raw.endswith((".apk", ".ipa")):
        parts = raw.split("/", 1)
        return ("any", parts[0].split(":")[0].lower(), "/" + parts[1])
    return ("any", raw.split(":")[0].lower(), "")


def _parse_asset_entry(entry: Any) -> tuple[str, bool, str]:
    """Normalize string or dict scope asset entry into (asset_str, bounty_eligible, note)."""
    if isinstance(entry, dict):
        asset_str = str(entry.get("asset") or "").strip()
        bounty = bool(entry.get("bounty_eligible", entry.get("bounty", True)))
        note = str(entry.get("note") or entry.get("description") or "").strip()
        return (asset_str, bounty, note)

    raw = str(entry or "").strip()
    bounty = True
    note = ""
    for tag in ("[reputation-only]", "[ineligible]", "[no-bounty]"):
        if tag in raw.lower():
            bounty = False
            raw = re.sub(re.escape(tag), "", raw, flags=re.IGNORECASE).strip()
            note = "Reputation only / bounty ineligible"
    return (raw, bounty, note)


def classify_asset(asset: Any, program_hints: Iterable[str] | None = None) -> dict[str, Any]:
    """Classify a single scope asset into asset kind, bounty status, and matching archetypes."""
    raw, bounty_eligible, note = _parse_asset_entry(asset)
    low = raw.lower()
    scheme, host, path = _extract_host_and_path(raw)

    asset_kind = "domain"
    if (
        re.search(r"0x[0-9a-f]{40}", low)
        or any(exp in host for exp in _EXPLORER_HOSTS)
        or "smart contract" in low
    ):
        asset_kind = "smart_contract"
    elif "github.com/" in low or "gitlab.com/" in low:
        asset_kind = "source_repo"
    elif (
        low.endswith((".apk", ".ipa"))
        or "play.google.com" in low
        or "apps.apple.com" in low
        or "itunes.apple.com" in low
        or re.match(r"^(?:com|org|io|ar|br|pk|net)\.[a-z0-9_.-]+$", low)
    ):
        asset_kind = "mobile_app"
    else:
        try:
            ipaddress.ip_network(low, strict=False)
            asset_kind = "cidr_or_ip"
        except ValueError:
            if low.startswith("*") and "." in low:
                asset_kind = "wildcard_domain"
            elif path and path != "/":
                asset_kind = "url"
            elif scheme in ("http", "https"):
                asset_kind = "url"

    haystack = " ".join([low, note.lower(), *(str(h).lower() for h in (program_hints or []))])
    archetypes: list[str] = []

    if asset_kind == "smart_contract":
        archetypes.append("web3_contracts")
    elif asset_kind == "mobile_app" or any(k in low for k in ("mobile", "android", "ios", "apk", "ipa")):
        archetypes.append("mobile_client")

    if asset_kind not in ("smart_contract", "source_repo", "mobile_app"):
        if any(k in haystack for k in ("ripio", "wallet", "crypto", "exchange", "trade", "fintech", "pay", "bank", "card", "swap", "checkout", "billing", "fiat", "treasury", "earn", "defi", "bridge", "web3", "billetera")):
            if asset_kind != "wildcard_domain" or "trade" in low or "pay" in low:
                archetypes.append("fintech_wallet")

        if any(k in low for k in ("auth", "login", "sso", "oauth", "oidc", "identity", "accounts", "account.", "signin", "id.", "keycloak", "kyc")):
            archetypes.append("auth_identity")

        if any(k in low for k in ("api", "graphql", "ws.", "wss", "gateway", "bff", "webhook", "socket", "grpc", "rest", "sandbox", "b2b", "defi.")):
            archetypes.append("api_graphql")

        if any(k in low for k in ("app.", "portal", "dashboard", "console", "admin", "merchant", "partner", "affiliate", "my.", "panel", "verified.", "concierge.", "trade.", "wallet.", "web.", "platform.", "bridge.", "kyc.")):
            archetypes.append("web_portal")

        if asset_kind in ("wildcard_domain", "domain") and any(
            k in low for k in ("www.", "blog", "docs", "help", "support", "status", "corporate", "static", "cdn", "marketing", "wordpress", "press", "promo", "landing")
        ):
            archetypes.append("cms_marketing")

        if asset_kind == "wildcard_domain" and "cms_marketing" not in archetypes:
            archetypes.append("cms_marketing")

    if not archetypes:
        archetypes.append("web_portal" if asset_kind in ("domain", "url") else "cms_marketing")

    primary = archetypes[0]
    priority = ARCHETYPE_DEFS[primary]["priority"]
    return {
        "asset": raw,
        "asset_kind": asset_kind,
        "bounty_eligible": bounty_eligible,
        "note": note,
        "scheme": scheme,
        "host": host,
        "path": path,
        "archetypes": archetypes,
        "primary_archetype": primary,
        "priority": priority,
    }


def _normalize_excluded_ids(excluded_vuln_types: Iterable[str] | None) -> set[str]:
    blocked_ids: set[str] = set()
    for raw in excluded_vuln_types or []:
        low = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
        if not low:
            continue
        for key, ids in _EXCLUDED_KEYWORD_MAP.items():
            if key in low or low in key:
                blocked_ids.update(ids)
    return blocked_ids


def map_scope_to_bug_matrix(
    program_name: str,
    in_scope: Iterable[Any],
    out_of_scope: Iterable[Any] | None = None,
    excluded_vuln_types: Iterable[str] | None = None,
    program_hints: Iterable[str] | None = None,
    roe_headers: dict[str, str] | None = None,
    rate_limit: str = "",
) -> dict[str, Any]:
    """
    Build a structured Bug Type Decision Matrix & Scope Classification for any Bug Bounty program.
    Splits every asset into categories, matches prioritized vulnerability classes from
    SCENARIO_CATALOG, separates reputation-only assets, and flags OOS traps.
    """
    classified_assets = [
        classify_asset(a, program_hints=program_hints)
        for a in in_scope
        if _parse_asset_entry(a)[0]
    ]
    oos_list = [_parse_asset_entry(a)[0] for a in (out_of_scope or []) if _parse_asset_entry(a)[0]]
    excluded_raw = [str(e).strip() for e in (excluded_vuln_types or []) if str(e).strip()]
    blocked_ids = _normalize_excluded_ids(excluded_raw)

    reputation_only_assets = [a["asset"] for a in classified_assets if not a["bounty_eligible"]]

    by_archetype: dict[str, dict[str, Any]] = {}
    for item in classified_assets:
        for arch_id in item["archetypes"]:
            meta = ARCHETYPE_DEFS[arch_id]
            bucket = by_archetype.setdefault(
                arch_id,
                {
                    "archetype": arch_id,
                    "label": meta["label"],
                    "priority": meta["priority"],
                    "burp_tools": list(meta["burp_tools"]),
                    "assets": [],
                    "reputation_only_assets": [],
                    "focus_questions": list(meta["focus_questions"]),
                    "expected_bug_types": [],
                    "excluded_bug_types": [],
                },
            )
            label = item["asset"] if item["bounty_eligible"] else f"{item['asset']} [REPUTATION ONLY]"
            if label not in bucket["assets"]:
                bucket["assets"].append(label)
            if not item["bounty_eligible"] and item["asset"] not in bucket["reputation_only_assets"]:
                bucket["reputation_only_assets"].append(item["asset"])

    for arch_id, bucket in by_archetype.items():
        prefixes = ARCHETYPE_DEFS[arch_id]["scenario_prefixes"]
        for sid in prefixes:
            sc = _SCENARIO_BY_ID.get(sid)
            if not sc:
                continue
            entry = {
                "id": sc["id"],
                "title": sc["title"],
                "rarity": sc["rarity"],
                "category": sc["category"],
                "owasp_cwe": sc["owasp_cwe"],
                "signal": sc["signal"],
            }
            if sid in blocked_ids:
                bucket["excluded_bug_types"].append(entry)
            else:
                bucket["expected_bug_types"].append(entry)

    clean_roe_headers: dict[str, str] = {}
    for k, v in (roe_headers or {}).items():
        ck = re.sub(r"[\x00-\x1f\x7f:]+", "", str(k or "")).strip()
        cv = re.sub(r"[\x00-\x1f\x7f]+", "", str(v or "")).strip()
        if ck:
            clean_roe_headers[ck] = cv

    ordered_buckets = sorted(by_archetype.values(), key=lambda b: (b["priority"], b["archetype"]))
    return {
        "program": program_name,
        "roe_headers": clean_roe_headers,
        "rate_limit": rate_limit,
        "total_in_scope": len(classified_assets),
        "total_paid_in_scope": len(classified_assets) - len(reputation_only_assets),
        "total_out_of_scope": len(oos_list),
        "reputation_only_assets": reputation_only_assets,
        "out_of_scope_assets": oos_list,
        "excluded_vuln_types": excluded_raw,
        "classified_assets": classified_assets,
        "bug_type_groups": ordered_buckets,
    }


def _host_to_burp_regex(host: str, is_wildcard: bool) -> str:
    clean = host.strip().lower()
    if is_wildcard:
        base = clean.lstrip("*.")
        return rf"^(?:.+\.)?{re.escape(base)}$"
    return rf"^{re.escape(clean)}$"


def build_burp_project_config(plan: dict[str, Any], include_reputation_only: bool = False) -> dict[str, Any]:
    """
    Generate a Burp Suite Project Options JSON dictionary containing:
    - Exact Target Scope Include/Exclude regex rules (paid web assets only by default)
    - Proxy HTTP History static-asset noise filter
    - Proxy Match-and-Replace rules for mandatory program ROE HTTP headers
    """
    include_rules: list[dict[str, Any]] = []
    exclude_rules: list[dict[str, Any]] = []
    seen_inc: set[tuple[str, str, str]] = set()
    seen_exc: set[tuple[str, str, str]] = set()

    for asset in plan.get("classified_assets", []):
        if not include_reputation_only and not asset.get("bounty_eligible", True):
            continue
        kind = asset.get("asset_kind")
        if kind not in ("domain", "wildcard_domain", "url"):
            continue
        host = asset.get("host") or ""
        if not host:
            continue
        proto = asset.get("scheme") or "any"
        if proto != "https":
            proto = "any"
        host_rx = _host_to_burp_regex(host, kind == "wildcard_domain")
        path = asset.get("path") or ""
        file_rx = rf"^{re.escape(path)}.*" if path and path != "/" else ""
        key = (proto, host_rx, file_rx)
        if key not in seen_inc:
            seen_inc.add(key)
            rule: dict[str, Any] = {
                "enabled": True,
                "host": host_rx,
                "protocol": proto,
            }
            if file_rx:
                rule["file"] = file_rx
            include_rules.append(rule)

    for raw_oos in plan.get("out_of_scope_assets", []):
        c = classify_asset(raw_oos)
        if c["asset_kind"] not in ("domain", "wildcard_domain", "url") or not c["host"]:
            continue
        host_rx = _host_to_burp_regex(c["host"], c["asset_kind"] == "wildcard_domain")
        file_rx = rf"^{re.escape(c['path'])}.*" if c["path"] and c["path"] != "/" else ""
        key = ("any", host_rx, file_rx)
        if key not in seen_exc:
            seen_exc.add(key)
            rule = {"enabled": True, "host": host_rx, "protocol": "any"}
            if file_rx:
                rule["file"] = file_rx
            exclude_rules.append(rule)

    # Filter out static visual noise from Target Scope / Proxy capture clutter (keep .js & .map!).
    exclude_rules.append(
        {
            "enabled": True,
            "file": r".*\.(?:png|jpe?g|gif|webp|ico|css|woff2?|ttf|eot|mp4|mp3)(?:\?.*)?$",
            "protocol": "any",
        }
    )

    match_replace_rules: list[dict[str, Any]] = []
    for hdr_name, hdr_val in (plan.get("roe_headers") or {}).items():
        safe_name = re.sub(r"[\x00-\x1f\x7f:]+", "", str(hdr_name or "")).strip()
        safe_val = re.sub(r"[\x00-\x1f\x7f]+", "", str(hdr_val or "")).strip()
        if not safe_name:
            continue
        match_replace_rules.append(
            {
                "category": "regex",
                "comment": f"ROE Header ({plan.get('program', 'program')}): {safe_name}",
                "enabled": True,
                "rule_type": "request_header",
                "string_match": "",
                "string_replace": f"{safe_name}: {safe_val}",
            }
        )

    noisy_ext = ["gif", "jpg", "jpeg", "png", "ico", "css", "woff", "woff2", "ttf", "svg"]
    return {
        "target": {
            "scope": {
                "advanced_mode": True,
                "include": include_rules,
                "exclude": exclude_rules,
            },
            "filter": {
                "by_file_extension": {
                    "hide_items": noisy_ext,
                    "hide_specific": True,
                    "show_only_specific": False,
                },
                "by_mime_type": {
                    "show_css": False,
                    "show_flash": False,
                    "show_html": True,
                    "show_images": False,
                    "show_other_binary": False,
                    "show_other_text": True,
                    "show_script": True,
                    "show_xml": True,
                },
                "by_request_type": {
                    "hide_not_found_items": False,
                    "show_only_in_scope_items": True,
                    "show_only_parameterized_requests": False,
                    "show_only_requested_items": False,
                },
                "filter_mode": "SETTINGS",
            },
        },
        "proxy": {
            "intercept_client_requests": {
                "do_intercept": False,
            },
            "match_replace_disable_out_of_scope": True,
            "match_replace_rules": match_replace_rules,
            "http_history_display_filter": {
                "by_file_extension": {
                    "hide_items": noisy_ext,
                    "hide_specific": True,
                    "show_only_specific": False,
                },
                "by_request_type": {
                    "show_only_in_scope_items": True,
                    "hide_items_without_responses": False,
                    "show_only_parameterized_requests": False,
                },
                "by_mime_type": {
                    "show_html": True,
                    "show_script": True,
                    "show_xml": True,
                    "show_css": False,
                    "show_images": False,
                    "show_other_binary": False,
                    "show_other_text": True,
                    "show_flash": False,
                },
                "filter_disabled": False,
                "filter_mode": "SETTINGS",
            },
        },
    }


def load_scope_spec(source: str) -> dict[str, Any]:
    """Load scope definition from a JSON file path or a comma/newline-separated asset string."""
    candidate = Path(source)
    if candidate.is_file():
        data = json.loads(candidate.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            return data
        if isinstance(data, list):
            return {"in_scope": data}
    assets = [part.strip() for part in re.split(r"[\r\n,]+", source or "") if part.strip()]
    return {"in_scope": assets}


def render_scope_plan_markdown(plan: dict[str, Any]) -> str:
    """Render a clear Arabic/English tactical Bug-Type Blueprint Markdown document."""
    lines = [
        f"# Scope Bug-Type Blueprint — {plan.get('program', 'Target')}",
        "",
        "## 1. قواعد البرنامج وقيود الأمان (ROE)",
        f"- **الأصول داخل النطاق (In-Scope):** `{plan.get('total_in_scope', 0)}` (مدفوعة الجوائز: `{plan.get('total_paid_in_scope', 0)}`)",
        f"- **الأصول المستبعدة (Out-of-Scope):** `{plan.get('total_out_of_scope', 0)}`",
    ]
    if plan.get("rate_limit"):
        lines.append(f"- **حد السرعة (Rate Limit):** `{plan['rate_limit']}`")
    if plan.get("roe_headers"):
        hdrs = ", ".join(f"`{k}: {v}`" for k, v in plan["roe_headers"].items())
        lines.append(f"- **الهيدرات الإلزامية (Match & Replace في Burp):** {hdrs}")
    if plan.get("reputation_only_assets"):
        lines.append(
            "- **تحذير — أصول للسمعة فقط بدون مكافأة مالية (`Reputation Only`):** "
            + ", ".join(f"`{a}`" for a in plan["reputation_only_assets"])
        )
    if plan.get("excluded_vuln_types"):
        lines.append(f"- **أنواع ثغرات مستبعدة (لا تضيّع وقتك فيها):** {', '.join(plan['excluded_vuln_types'])}")

    if plan.get("out_of_scope_assets"):
        lines.extend(["", "## 2. أصول ممنوعة (Out-of-Scope — مضافة في Burp Exclude)"])
        for oos in plan["out_of_scope_assets"]:
            lines.append(f"- `{oos}`")

    lines.extend(["", "## 3. تقسيم النطاق وأنواع الثغرات المستهدفة (مرتبة بالأولوية)"])
    for idx, group in enumerate(plan.get("bug_type_groups", []), start=1):
        lines.extend(
            [
                "",
                f"### {idx}. {group['label']} (`{group['priority']}`)",
                f"- **الأدوات داخل Burp / المحلية:** {', '.join(group['burp_tools'])}",
                "- **الأصول المطابقة:** " + ", ".join(f"`{a}`" for a in group["assets"]),
                "- **أسئلة الاختبار اليدوي الحاسمة:**",
            ]
        )
        for q in group["focus_questions"]:
            lines.append(f"  - {q}")
        lines.append("- **أنواع الثغرات المصنفة:**")
        for sc in group["expected_bug_types"]:
            lines.append(f"  - `{sc['id']}` ({sc['rarity'].upper()} | {sc['owasp_cwe']}) — **{sc['title']}**: {sc['signal']}")
        if group["excluded_bug_types"]:
            ex_ids = ", ".join(f"`{sc['id']}` ({sc['title']})" for sc in group["excluded_bug_types"])
            lines.append(f"- **مستبعد بحسب سياسة البرنامج:** {ex_ids}")

    return "\n".join(lines) + "\n"
