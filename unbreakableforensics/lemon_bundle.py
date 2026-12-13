"""The LEMON collectors that the Windows setup wizard installs (from 0.27.0).

The wizard's build downloads the four LEMON v2.0 release files, checks each
against the SHA-256 below and stops if any differs, then installs them in
``<install folder>\\lemon`` with LEMON's licence (GPL-2.0) and its source code.
The window uses the right one for the device's CPU when no other file is
chosen, after checking its hash again. ``UF_LEMON_DIR`` points elsewhere (for
tests, or a copy kept by hand).

LEMON is a separate program by EURECOM (https://github.com/eurecom-s3/lemon);
it is not part of Unbreakable Forensics and keeps its own licence.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

RELEASE = "https://github.com/eurecom-s3/lemon/releases/tag/v2.0"
# name: (CPU as uname -m prints it, SHA-256 of the release file, as GitHub lists it)
FILES = {
    "lemon.core.aarch64": ("aarch64", "312611d9702efb46263d38b623b5f0354d68446e7031c7f3f0e2a08170314963"),
    "lemon.core.x86_64": ("x86_64", "33ef9aab1e4105afd25e3ac6a74c754a7bd9fe3743714f03600434b92213e5c1"),
    "lemon.nocoreuni.aarch64": ("aarch64", "52da287b76667b02fd0ea38b950bbf81784376ad930661fa499c45e767d624b4"),
    "lemon.nocoreuni.x86_64": ("x86_64", "620c9965c9cfcc724843eb91532954bed89924c0255b50dd3dd9cf1ded5d1dbc"),
}
# The CO-RE build first; the "nocoreuni" build is the fallback for kernels where CO-RE does not load.
FIRST_CHOICE = {"aarch64": "lemon.core.aarch64", "x86_64": "lemon.core.x86_64"}


def folder() -> Path:
    """Where the wizard puts the files: ``lemon`` beside the private ``runtime`` environment."""
    override = os.environ.get("UF_LEMON_DIR")
    return Path(override) if override else Path(sys.prefix).parent / "lemon"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def verified(name: str, where: Path | None = None) -> Path | None:
    """The installed file if it is there and its hash matches the release, otherwise None."""
    if name not in FILES:
        return None
    path = (where or folder()) / name
    if not path.is_file():
        return None
    return path if sha256(path) == FILES[name][1] else None


def default_for(machine: str, where: Path | None = None) -> Path | None:
    """The CO-RE build for this CPU (``uname -m``), if it is installed and unchanged."""
    name = FIRST_CHOICE.get((machine or "").strip())
    return verified(name, where) if name else None


def status(where: Path | None = None) -> list[tuple[str, str]]:
    """Each file and whether it is installed and matches: for ``lemon-files`` and the guides."""
    base = where or folder()
    rows = []
    for name, (_cpu, expected) in FILES.items():
        path = base / name
        if not path.is_file():
            rows.append((name, "not installed"))
        elif sha256(path) == expected:
            rows.append((name, "installed, SHA-256 matches the release"))
        else:
            rows.append((name, "installed, SHA-256 DIFFERS from the release; do not use it"))
    return rows
