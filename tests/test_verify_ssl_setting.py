"""The verify_ssl setting must actually control TLS verification everywhere."""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config
from modules.scanner import scanner


def test_scanner_verify_ssl_follows_config(monkeypatch):
    monkeypatch.setitem(config.config, "verify_ssl", False)
    assert scanner._verify_ssl() is False
    monkeypatch.setitem(config.config, "verify_ssl", True)
    assert scanner._verify_ssl() is True


def test_scanner_requests_all_use_the_configured_verify_value():
    import ast

    source = (ROOT / "modules" / "scanner" / "scanner.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    offenders = []
    checked = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        owner = node.func.value
        if not (isinstance(owner, ast.Name) and owner.id == "requests"):
            continue
        checked += 1
        verify = next((kw.value for kw in node.keywords if kw.arg == "verify"), None)
        ok = (
            isinstance(verify, ast.Call)
            and isinstance(verify.func, ast.Name)
            and verify.func.id == "_verify_ssl"
        )
        if not ok:
            offenders.append(node.lineno)
    assert checked >= 7, f"expected the requests call sites to be found, saw {checked}"
    assert not offenders, f"requests calls without verify=_verify_ssl(): lines {offenders}"


def test_no_hardcoded_verify_false_outside_config():
    files = (
        list(ROOT.glob("modules/**/*.py"))
        + [ROOT / "main.py"]
        + list((ROOT / "gui").glob("*.py"))
    )
    patterns = (
        re.compile(r"verify\s*=\s*False"),
        re.compile(r"""verify_ssl["']?\s*:\s*(?:False|false)"""),
    )
    offenders = []
    for path in files:
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if any(p.search(line) for p in patterns):
                offenders.append(f"{path.relative_to(ROOT)}:{lineno}")
    assert not offenders, (
        "hardcoded verify=False / verify_ssl: False ignores the verify_ssl setting: "
        f"{offenders}"
    )


def test_gui_except_lambdas_bind_exception_early():
    """Posture/async except blocks scheduling callbacks must capture exc cleanly."""
    app_src = (ROOT / "gui" / "app.py").read_text(encoding="utf-8")
    assert "lambda e=exc: self.terminal.log" in app_src

