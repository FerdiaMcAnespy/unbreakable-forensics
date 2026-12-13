"""The clean install test of the all-in-one package (.github/workflows/installer-full.yml): started
only by hand, and every pinned archive has an official download address in it."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "installer-full.yml"
SCRIPT = ROOT / "installer" / "windows" / "build_local.py"
spec = importlib.util.spec_from_file_location("build_local_for_workflow", SCRIPT)
build_local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_local)


def test_the_full_install_test_is_started_only_by_hand():
    text = WORKFLOW.read_text(encoding="utf-8")
    triggers = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    assert [line.strip() for line in triggers.splitlines() if line.strip()] == ["workflow_dispatch:"]
    assert "vars.UF_HOSTED" not in text


def test_every_pinned_archive_has_an_official_github_release_address_in_the_workflow():
    pins = build_local.pinned_hashes(build_local.PINNED_DOC.read_text(encoding="utf-8"))
    text = WORKFLOW.read_text(encoding="utf-8")
    assert len(pins) == 5
    for name in pins:
        found = re.search(r"'" + re.escape(name) + r"' = '(https://github\.com/[^']+/releases/download/[^']+/)'", text)
        assert found, f"{name} has no release address in the workflow"


def test_the_jadx_handover_gets_the_real_fixture_dex_not_the_synthetic_one():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "tests\\fixtures\\dex\\classes.dex.hex" in text
    assert "test_reverse_dex" not in text
    assert (ROOT / "tests" / "fixtures" / "dex" / "classes.dex.hex").is_file()
