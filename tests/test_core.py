"""Core unit tests for BugHunter AI (headless, zero-network)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config
from db import database
from gui.clipboard_utils import resolve_ctrl_shortcut


def test_default_verify_ssl_enabled():
    assert config.DEFAULTS["verify_ssl"] is True


def test_env_var_overrides_api_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CONFIG_FILE", str(tmp_path / "config.json"))
    monkeypatch.setenv("BUGHUNTER_GITHUB_TOKEN", "ghp_test_token_123")
    loaded = config.load_config()
    assert loaded["github_token"] == "ghp_test_token_123"
    assert loaded["verify_ssl"] is True


def test_save_and_load_config_roundtrip(tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.json"
    monkeypatch.setattr(config, "CONFIG_FILE", str(cfg_file))
    custom = {**config.DEFAULTS, "threads": 5, "timeout": 15}
    config.save_config(custom)
    loaded = config.load_config()
    assert loaded["threads"] == 5
    assert loaded["timeout"] == 15


def test_database_init_and_schema(tmp_path, monkeypatch):
    db_file = tmp_path / "test_bughunter.db"
    monkeypatch.setattr(database, "DB_PATH", str(db_file))
    database.init_db()
    conn = database.get_conn()
    try:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {"sessions", "findings", "scan_history"}.issubset(tables)
    finally:
        conn.close()


def test_ctrl_shortcut_avoids_latin_double_paste_and_supports_arabic_layout():
    # English layout: Tk class binding handles C/V/X natively -> fallback must return None
    assert resolve_ctrl_shortcut("v", 86, 0x4, is_text_input=True) is None
    assert resolve_ctrl_shortcut("c", 67, 0x4, is_text_input=True) is None
    assert resolve_ctrl_shortcut("x", 88, 0x4, is_text_input=True) is None
    # Ctrl+A is handled across both layouts
    assert resolve_ctrl_shortcut("a", 65, 0x4, is_text_input=True) == "select_all"

    # Non-Latin (Arabic) layout: keysym is non-ASCII, keycode fallback handles all 4
    assert resolve_ctrl_shortcut("Arabic_ra", 86, 0x4, is_text_input=True) == "paste"
    assert resolve_ctrl_shortcut("Arabic_hah", 67, 0x4, is_text_input=True) == "copy"
    assert resolve_ctrl_shortcut("Arabic_hamzaonwaw", 88, 0x4, is_text_input=True) == "cut"
    assert resolve_ctrl_shortcut("Arabic_sheen", 65, 0x4, is_text_input=True) == "select_all"

    # Shift+Ctrl or non-text widgets are ignored
    assert resolve_ctrl_shortcut("Arabic_ra", 86, 0x5, is_text_input=True) is None
    assert resolve_ctrl_shortcut("Arabic_ra", 86, 0x4, is_text_input=False) is None
