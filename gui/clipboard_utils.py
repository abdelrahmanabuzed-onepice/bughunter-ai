"""Pure keyboard-layout-independent clipboard shortcut helpers for Tkinter."""

from typing import Optional

_KEYCODE_ACTIONS = {
    67: "copy",
    86: "paste",
    88: "cut",
    65: "select_all",
}


def resolve_ctrl_shortcut(
    keysym: str,
    keycode: int,
    state: int,
    is_text_input: bool,
) -> Optional[str]:
    """Return the fallback action for Ctrl+C/V/X/A without double-firing on Latin layouts.

    On Latin layouts, Tkinter's built-in Entry/Text class bindings already execute
    <<Copy>>, <<Paste>>, and <<Cut>> before 'all' bindings run; re-running paste
    there causes double-pasting. Non-Latin layouts (e.g. Arabic) emit non-ASCII
    keysyms so native class bindings do not fire, and keycode fallback handles them.
    """
    if not is_text_input:
        return None
    # Ignore Ctrl+Shift+... combinations (bit 0 = Shift)
    if state & 0x1:
        return None

    ks = (keysym or "").lower()
    if ks in ("c", "v", "x"):
        return None

    return _KEYCODE_ACTIONS.get(keycode)
