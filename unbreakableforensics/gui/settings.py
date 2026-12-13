"""The few preferences the window remembers between sessions.

Only safe preferences are kept: the last output folder, whether animation is
reduced, and the paths of adb and the LEMON binary. Never image paths, device
serials, recovered content or credentials. Unknown keys are dropped on save.

Location: ``%APPDATA%\\UnbreakableForensics\\gui-settings.json`` on Windows,
otherwise ``~/.config/unbreakableforensics/gui-settings.json``. The environment
variable ``UF_GUI_SETTINGS`` points somewhere else (the tests use it).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from .. import jsonfile

ALLOWED = {
    "output_folder": str,
    "reduce_motion": bool,
    "adb_path": str,
    "lemon_binary": str,
    "capture_mode": str,
}
DEFAULTS = {"output_folder": "", "reduce_motion": False, "adb_path": "", "lemon_binary": "", "capture_mode": "network"}


def settings_path() -> Path:
    override = os.environ.get("UF_GUI_SETTINGS")
    if override:
        return Path(override)
    if sys.platform.startswith("win") and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "UnbreakableForensics" / "gui-settings.json"
    return Path.home() / ".config" / "unbreakableforensics" / "gui-settings.json"


def clean(values: dict) -> dict:
    result = dict(DEFAULTS)
    for key, kind in ALLOWED.items():
        if key in values and isinstance(values[key], kind):
            result[key] = values[key]
    if result["capture_mode"] not in ("network", "disk"):
        result["capture_mode"] = "network"
    return result


def load() -> dict:
    try:
        return clean(jsonfile.loads(settings_path().read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, AttributeError):
        return dict(DEFAULTS)


def save(values: dict) -> Path | None:
    path = settings_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(clean(values), indent=2), encoding="utf-8")
    except OSError:
        return None
    return path
