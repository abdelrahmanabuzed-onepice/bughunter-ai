"""
BugHunter AI — Configuration & API Key Manager
All services used are FREE. Keys are optional enhancements.
"""

import json
import os

CONFIG_FILE = os.path.join(os.path.dirname(__file__), "config.json")

DEFAULTS = {
    # AI Settings
    "ai_provider": "ollama",          # ollama | gemini | openai
    "ollama_model": "qwen2.5:7b",      # Best available: 7.6B, tools support
    "ollama_url": "http://localhost:11434",
    "gemini_api_key": "",             # free at aistudio.google.com
    "openai_api_key": "",

    # Free API Keys (all have free tiers)
    "github_token": "",               # free at github.com/settings/tokens
    "virustotal_key": "",             # free at virustotal.com
    "urlscan_key": "",                # free at urlscan.io
    "abuseipdb_key": "",              # free at abuseipdb.com
    "greynoise_key": "",              # free at greynoise.io

    # Scanner Settings
    "xss_proof_url": "https://www.google.com",  # XSS Hunter execution-proof redirect target
    "threads": 10,
    "timeout": 10,
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "custom_headers": {},             # e.g. {"X-Authorized-Audit": "Internal-Security-Team"}
    "follow_redirects": True,
    "verify_ssl": True,

    # App Settings
    "theme": "dark",
    "font_size": 13,
}

_ENV_KEY_MAP = {
    "gemini_api_key": "BUGHUNTER_GEMINI_API_KEY",
    "openai_api_key": "BUGHUNTER_OPENAI_API_KEY",
    "github_token": "BUGHUNTER_GITHUB_TOKEN",
    "virustotal_key": "BUGHUNTER_VIRUSTOTAL_KEY",
    "urlscan_key": "BUGHUNTER_URLSCAN_KEY",
    "abuseipdb_key": "BUGHUNTER_ABUSEIPDB_KEY",
    "greynoise_key": "BUGHUNTER_GREYNOISE_KEY",
}


def load_config() -> dict:
    cfg = DEFAULTS.copy()
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                cfg.update(saved)
        except (json.JSONDecodeError, OSError):
            cfg = DEFAULTS.copy()
    for key, env_var in _ENV_KEY_MAP.items():
        env_val = os.environ.get(env_var)
        if env_val:
            cfg[key] = env_val
    return cfg


def save_config(cfg: dict):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


# Global config instance
config = load_config()
