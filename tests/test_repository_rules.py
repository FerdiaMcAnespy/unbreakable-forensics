"""Repository rules that a test can check: every tracked Python file is ASCII."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def tracked_python_files():
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    listed = subprocess.run(["git", "ls-files", "-z", "*.py"], cwd=ROOT, capture_output=True)
    if listed.returncode != 0:
        pytest.skip("git cannot read this checkout here (for example, owned by another account)")
    return [name for name in listed.stdout.decode("utf-8", "replace").split("\0") if name]


def test_every_tracked_python_file_is_ascii():
    files = tracked_python_files()
    assert len(files) > 100
    offending = []
    for name in files:
        path = ROOT / name
        if not path.is_file():
            continue   # tracked but deleted in the working tree; git reports that itself
        data = path.read_bytes()
        for number, line in enumerate(data.split(b"\n"), 1):
            if any(byte > 0x7F for byte in line):
                offending.append(f"{name}:{number}")
    assert offending == []
