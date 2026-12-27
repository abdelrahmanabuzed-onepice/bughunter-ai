"""
BugHunter AI — Configuration & API Key Manager
All services used are FREE. Keys are optional enhancements.
"""

import json
import os
import stat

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
    "max_rps": 0.0,                   # 0.0 = unlimited; set e.g. 2.0 for Bug Bounty ROE pacing
    "follow_redirects": True,
    "verify_ssl": True,
    "allow_private_targets": False,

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


def _clamp_int(val, default: int, lo: int, hi: int) -> int:
    if isinstance(val, bool):
        return default
    try:
        n = int(val)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(lo, min(hi, n))


def _clamp_float(val, default: float, lo: float, hi: float) -> float:
    import math

    if isinstance(val, bool):
        return default
    try:
        f = float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(f) or f <= 0:
        return default
    return max(lo, min(hi, f))


_MAX_CONFIG_BYTES = 1024 * 1024


def _is_symlink_or_reparse(path: str) -> bool:
    if not isinstance(path, (str, os.PathLike)):
        return True
    try:
        s = os.fspath(path)
    except (TypeError, ValueError):
        return True
    if not isinstance(s, str) or not s.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return True
    try:
        if os.path.islink(s):
            return True
        st = os.lstat(s)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    if not (getattr(st, "st_file_attributes", 0) & 0x400):
        return False
    tag = getattr(st, "st_reparse_tag", 0)
    return tag in (0, 0xA0000003, 0xA000000C)


def _has_symlink_or_reparse_ancestor(path: str) -> bool:
    if not isinstance(path, (str, os.PathLike)):
        return True
    s = os.fspath(path)
    if not s.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return True
    try:
        cur = os.path.abspath(s)
    except (OSError, ValueError):
        return True
    while True:
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        if _is_symlink_or_reparse(cur):
            return True
        cur = parent
    return False


def _normalize_config(cfg: dict) -> dict:
    out = dict(DEFAULTS)
    if isinstance(cfg, dict):
        out.update(cfg)
    out["threads"] = _clamp_int(out.get("threads"), DEFAULTS["threads"], 1, 64)
    out["timeout"] = _clamp_float(out.get("timeout"), float(DEFAULTS["timeout"]), 0.5, 120.0)
    raw_rps = out.get("max_rps", 0.0)
    if isinstance(raw_rps, bool) or raw_rps in (0, 0.0, "0", "0.0", None, ""):
        out["max_rps"] = 0.0
    else:
        out["max_rps"] = _clamp_float(raw_rps, 0.0, 0.1, 100.0)
    out["font_size"] = _clamp_int(out.get("font_size"), DEFAULTS["font_size"], 8, 36)
    return out


def load_config() -> dict:
    cfg = DEFAULTS.copy()
    if (
        os.path.exists(CONFIG_FILE)
        and not _is_symlink_or_reparse(CONFIG_FILE)
        and not _has_symlink_or_reparse_ancestor(CONFIG_FILE)
    ):
        try:
            st_pre = os.lstat(CONFIG_FILE)
            st_mode = getattr(st_pre, "st_mode", None)
            if (st_mode is None or stat.S_ISREG(st_mode)) and st_pre.st_size <= _MAX_CONFIG_BYTES:
                with open(CONFIG_FILE, "rb") as f:
                    st_fd = os.fstat(f.fileno())
                    pre_ino = getattr(st_pre, "st_ino", 0)
                    fd_ino = getattr(st_fd, "st_ino", 0)
                    pre_dev = getattr(st_pre, "st_dev", 0)
                    fd_dev = getattr(st_fd, "st_dev", 0)
                    same_inode = not (pre_ino and fd_ino and (pre_ino != fd_ino or pre_dev != fd_dev))
                    if stat.S_ISREG(st_fd.st_mode) and same_inode and getattr(st_fd, "st_size", 0) <= _MAX_CONFIG_BYTES:
                        raw_bytes = f.read(_MAX_CONFIG_BYTES + 1)
                        if len(raw_bytes) <= _MAX_CONFIG_BYTES:
                            saved = json.loads(raw_bytes.decode("utf-8"))
                            if isinstance(saved, dict):
                                cfg.update(saved)
        except (json.JSONDecodeError, UnicodeDecodeError, OSError):
            cfg = DEFAULTS.copy()
    for key, env_var in _ENV_KEY_MAP.items():
        env_val = os.environ.get(env_var)
        if env_val:
            cfg[key] = env_val
    return _normalize_config(cfg)


def save_config(cfg: dict):
    import tempfile

    if _is_symlink_or_reparse(CONFIG_FILE) or _has_symlink_or_reparse_ancestor(CONFIG_FILE):
        raise ValueError("Refusing to overwrite symlink or reparse config file")
    parent = os.path.dirname(os.path.abspath(CONFIG_FILE)) or "."
    if _is_symlink_or_reparse(parent):
        raise ValueError("Refusing to write config inside symlink or reparse directory")
    os.makedirs(parent, exist_ok=True)
    if _is_symlink_or_reparse(CONFIG_FILE) or _has_symlink_or_reparse_ancestor(CONFIG_FILE):
        raise ValueError("Refusing to write config inside symlink or reparse directory")
    normalized = _normalize_config(cfg if isinstance(cfg, dict) else {})
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".cfg_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(normalized, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        if _is_symlink_or_reparse(CONFIG_FILE) or _has_symlink_or_reparse_ancestor(CONFIG_FILE):
            raise ValueError("Refusing to overwrite symlink or reparse config file")
        os.replace(tmp_path, CONFIG_FILE)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


# Global config instance
config = load_config()
