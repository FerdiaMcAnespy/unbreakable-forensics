"""Milestone 2.2: damaged images refused by name, and the clean-kernel fallback for the profile.

Every image and vmlinux here is synthetic (tests/profile_fallback_fixture.py).
"""

from __future__ import annotations

import json
import lzma

import profile_fallback_fixture as pf
import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.kernel import cleanref
from unbreakableforensics.kernel import profile as profile_mod
from unbreakableforensics.kernel.memory import PhysicalMemory
from unbreakableforensics.kernel.profile import ProfileError
from unbreakableforensics.lime import MemoryImage

PHYSICAL_TEXT = pf.BASE_PA + pf.KERNEL_AT


def refusal(path, clean_path=None) -> ProfileError:
    clean = cleanref.load(clean_path) if clean_path is not None else None
    try:
        with PhysicalMemory(MemoryImage(path)) as memory:
            with pytest.raises(ProfileError) as caught:
                profile_mod.build(memory, clean=clean)
    finally:
        if clean is not None:
            clean.close()
    assert caught.value.code in profile_mod.REFUSALS
    return caught.value


def test_damaged_kallsyms_markers_are_refused_by_name(tmp_path):
    error = refusal(pf.image(tmp_path / "markers.lime", damage_markers=True))
    assert error.code == "kallsyms_damaged"
    assert "no layout fits it" in str(error)


def test_a_truncated_token_table_is_refused_by_name(tmp_path):
    error = refusal(pf.image(tmp_path / "cut.lime", truncate_tokens=True))
    assert error.code == "kallsyms_truncated"
    assert "cut off at the end of the captured range" in str(error)


def test_a_corrupted_btf_header_is_refused_by_name(tmp_path):
    error = refusal(pf.image(tmp_path / "btf.lime", damage_btf_header=True))
    assert error.code == "btf_header_damaged"
    assert f"the first at {PHYSICAL_TEXT + 0x8000:#x}" in str(error) and "header is damaged" in str(error)


def test_a_wrong_build_clean_kernel_is_refused_by_name(tmp_path):
    path = pf.image(tmp_path / "markers.lime", damage_markers=True)
    error = refusal(path, pf.vmlinux(tmp_path / "vmlinux", build_id=pf.OTHER_BUILD_ID))
    assert error.code == "clean_kernel_build_mismatch"
    assert "kallsyms_damaged" not in str(error)  # the code is the fallback's; the message keeps both reasons
    assert "no layout fits it" in str(error) and "the clean kernel fallback was refused" in str(error)
    assert pf.OTHER_BUILD_ID.hex() in str(error) and pf.BUILD_ID.hex() in str(error)


def test_an_ambiguous_slide_is_refused_by_name(tmp_path):
    path = pf.image(tmp_path / "two.lime", places=(pf.KERNEL_AT, 2 * pf.KERNEL_AT), damage_markers=True)
    error = refusal(path, pf.vmlinux(tmp_path / "vmlinux"))
    assert error.code == "slide_ambiguous"
    assert "2 places in the image hold the clean kernel" in str(error) and "refusing to choose" in str(error)


def test_slide_methods_that_disagree_are_refused_by_name(tmp_path):
    path = pf.image(tmp_path / "voffset.lime", damage_markers=True, voffset_error=0x200000)
    error = refusal(path, pf.vmlinux(tmp_path / "vmlinux"))
    assert error.code == "slide_not_found"
    assert "the ways of finding the slide disagree" in str(error)


def test_only_the_fallback_works_and_gives_the_right_slide_and_symbols(tmp_path):
    path = pf.image(tmp_path / "markers.lime", damage_markers=True)
    with cleanref.load(pf.vmlinux(tmp_path / "vmlinux")) as clean:
        with PhysicalMemory(MemoryImage(path)) as memory:
            profile = profile_mod.build(memory, clean=clean)
            described = profile.describe()
    assert profile.fallback["slide"] == pf.SLIDE
    assert profile.fallback["physical_text"] == PHYSICAL_TEXT
    assert profile.image_offset == pf.LINK_TEXT + pf.SLIDE - PHYSICAL_TEXT
    for name, at in pf.offsets().items():
        assert profile.symbols[name] == pf.LINK_TEXT + pf.SLIDE + at
    assert all(check.passed for check in profile.checks)
    assert described["source"] == "clean kernel fallback"
    assert described["kallsyms"]["source"] == "clean kernel fallback"
    evidence = described["clean_kernel_fallback"]
    assert evidence["image_tables_refused"]["code"] == "kallsyms_damaged"
    assert [(m["method"], m["result"]) for m in evidence["slide_evidence"]] == [
        ("kimage_voffset", "found"), ("kallsyms_relative_base", "found"), ("page tables", "agrees")]
    assert [(c["name"], c["result"]) for c in evidence["build_checks"]] == [("banner", "passed"),
                                                                            ("build_id", "passed")]
    json.dumps(described)


def test_the_clean_kernel_does_not_change_a_profile_the_image_gives(tmp_path):
    path = pf.image(tmp_path / "whole.lime")
    with PhysicalMemory(MemoryImage(path)) as memory:
        alone = profile_mod.build(memory).describe()
        with cleanref.load(pf.vmlinux(tmp_path / "vmlinux", build_id=pf.OTHER_BUILD_ID)) as clean:
            given = profile_mod.build(memory, clean=clean).describe()
    assert json.dumps(given) == json.dumps(alone)
    assert "source" not in alone and alone["kallsyms"]["source"] == "image"


def test_profile_json_is_byte_identical_with_and_without_the_clean_kernel(tmp_path, capsys):
    path = pf.image(tmp_path / "whole.lime")
    clean = pf.vmlinux(tmp_path / "vmlinux")
    assert main(["profile", str(path), "--out", str(tmp_path / "alone")]) == 0
    assert main(["profile", str(path), "--out", str(tmp_path / "given"), "--clean-kernel", str(clean)]) == 0
    documents, symbol_files = [], []
    for folder in ("alone", "given"):
        document = json.loads((tmp_path / folder / "profile.json").read_text(encoding="utf-8"))
        isf_name = document["volatility_symbol_file"]
        # the run's time is in created_utc, seconds and the symbol file's metadata (so in its hash); nothing else
        del document["created_utc"], document["seconds"], document["outputs"][isf_name]
        documents.append(json.dumps(document))
        with lzma.open(tmp_path / folder / isf_name, "rt", encoding="utf-8") as handle:
            isf = json.load(handle)
        del isf["metadata"]["producer"]["datetime"]
        symbol_files.append(json.dumps(isf))
    assert documents[0] == documents[1]
    assert symbol_files[0] == symbol_files[1]
    assert (tmp_path / "alone" / "System.map.recovered").read_bytes() == \
        (tmp_path / "given" / "System.map.recovered").read_bytes()


def test_profile_command_records_the_fallback_and_prints_a_named_refusal(tmp_path, capsys):
    clean = pf.vmlinux(tmp_path / "vmlinux")
    path = pf.image(tmp_path / "markers.lime", damage_markers=True)
    assert main(["profile", str(path), "--out", str(tmp_path / "plain")]) == 1
    assert "refusal: kallsyms_damaged" in capsys.readouterr().err
    assert main(["profile", str(path), "--out", str(tmp_path / "fallback"), "--clean-kernel", str(clean)]) == 0
    document = json.loads((tmp_path / "fallback" / "profile.json").read_text(encoding="utf-8"))
    assert document["kernel"]["source"] == "clean kernel fallback"
    assert document["kernel"]["clean_kernel_fallback"]["slide"] == pf.SLIDE
    assert "Source: clean kernel fallback" in (tmp_path / "fallback" / "profile.md").read_text(encoding="utf-8")
    log = (tmp_path / "fallback" / "case_log.jsonl").read_text(encoding="utf-8")
    assert "clean-kernel-inputs" in log
    two = pf.image(tmp_path / "two.lime", places=(pf.KERNEL_AT, 2 * pf.KERNEL_AT), damage_markers=True)
    capsys.readouterr()
    assert main(["profile", str(two), "--out", str(tmp_path / "two"), "--clean-kernel", str(clean)]) == 1
    assert "refusal: slide_ambiguous" in capsys.readouterr().err
    assert '"code": "slide_ambiguous"' in (tmp_path / "two" / "case_log.jsonl").read_text(encoding="utf-8")


def test_forced_fallback_on_an_image_with_a_working_table_gives_the_right_slide_and_symbols(tmp_path):
    path = pf.image(tmp_path / "whole.lime")
    with cleanref.load(pf.vmlinux(tmp_path / "vmlinux")) as clean:
        with PhysicalMemory(MemoryImage(path)) as memory:
            normal = profile_mod.build(memory)
            forced = profile_mod.build(memory, clean=clean, force_fallback=True)
    assert normal.fallback is None
    assert forced.fallback["slide"] == pf.SLIDE
    assert forced.fallback["physical_text"] == PHYSICAL_TEXT
    assert forced.image_offset == normal.image_offset
    for name, at in pf.offsets().items():
        assert forced.symbols[name] == pf.LINK_TEXT + pf.SLIDE + at
        assert forced.symbols[name] == normal.symbols[name]
    assert forced.describe()["source"] == "clean kernel fallback"


def test_forced_fallback_without_a_clean_kernel_is_refused_by_name(tmp_path, capsys):
    path = pf.image(tmp_path / "whole.lime")
    with PhysicalMemory(MemoryImage(path)) as memory:
        with pytest.raises(ProfileError) as caught:
            profile_mod.build(memory, force_fallback=True)
    assert caught.value.code == "forced_fallback_needs_clean_kernel"
    assert caught.value.code in profile_mod.REFUSALS
    assert main(["profile", str(path), "--out", str(tmp_path / "refused"), "--test-clean-fallback"]) != 0
    assert "--test-clean-fallback needs --clean-kernel" in capsys.readouterr().err
    assert not (tmp_path / "refused").exists()


def test_forced_fallback_is_recorded_in_profile_json_and_the_log(tmp_path):
    path = pf.image(tmp_path / "whole.lime")
    clean = pf.vmlinux(tmp_path / "vmlinux")
    assert main(["profile", str(path), "--out", str(tmp_path / "forced"), "--clean-kernel", str(clean),
                 "--test-clean-fallback"]) == 0
    document = json.loads((tmp_path / "forced" / "profile.json").read_text(encoding="utf-8"))
    assert document["kernel"]["source"] == "clean kernel fallback"
    evidence = document["kernel"]["clean_kernel_fallback"]
    assert evidence["forced_for_validation"] is True
    assert evidence["image_tables_refused"]["code"] == "forced_for_validation"
    assert evidence["slide"] == pf.SLIDE
    assert "forced for validation" in (tmp_path / "forced" / "profile.md").read_text(encoding="utf-8")
    assert "profile-forced-fallback" in (tmp_path / "forced" / "case_log.jsonl").read_text(encoding="utf-8")


def test_forced_fallback_skips_saved_kallsyms_and_btf_files(tmp_path):
    path = pf.image(tmp_path / "whole.lime")
    clean = pf.vmlinux(tmp_path / "vmlinux")
    missing = str(tmp_path / "does-not-exist")
    assert main(["profile", str(path), "--out", str(tmp_path / "forced"), "--clean-kernel", str(clean),
                 "--kallsyms", missing, "--btf", missing, "--test-clean-fallback"]) == 0
    log = (tmp_path / "forced" / "case_log.jsonl").read_text(encoding="utf-8")
    assert "profile-inputs" not in log


def test_default_profile_json_has_no_forced_field_and_is_unchanged(tmp_path):
    path = pf.image(tmp_path / "whole.lime")
    clean = pf.vmlinux(tmp_path / "vmlinux")
    assert main(["profile", str(path), "--out", str(tmp_path / "alone")]) == 0
    assert main(["profile", str(path), "--out", str(tmp_path / "given"), "--clean-kernel", str(clean)]) == 0
    text = []
    for folder in ("alone", "given"):
        document = json.loads((tmp_path / folder / "profile.json").read_text(encoding="utf-8"))
        assert "forced_for_validation" not in json.dumps(document)
        assert "clean_kernel_fallback" not in document["kernel"]
        del document["created_utc"], document["seconds"]
        del document["outputs"][document["volatility_symbol_file"]]
        text.append(json.dumps(document, sort_keys=True))
    assert text[0] == text[1]
