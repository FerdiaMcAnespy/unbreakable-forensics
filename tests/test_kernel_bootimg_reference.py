"""A boot image or bare Image as the clean kernel with no System.map.

Every input is synthetic and built here from tests/kernel_text_fixture.py: a toy kernel, its boot image, and a
capture of it. Nothing is a real kernel and no real capture is read.
"""

from __future__ import annotations

import csv
import json
import struct

import pytest

from unbreakableforensics import cli
from unbreakableforensics.kernel import cleanref, textcmp
from unbreakableforensics.lime import write_lime

import clean_kernel_fixture as fx
import kernel_text_fixture as kt
from test_kernel import kallsyms_layout
from test_kernel_textcmp import BR_X17, LDR_X17_8, NOP, booted, put, standard, words
from test_kernel_textcmp_cli import image as lime_image, recording_stub
from test_kernel_textcmp_stage3 import B_1504_TO_1520, jump_kernel, set_key


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the symbol floor and share are lowered, as in the other text tests."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.5)


HOOK = (LDR_X17_8, BR_X17, 0x06000040, 0xFFFFFFC0)   # ldr x17, #8 ; br x17 ; the literal, inside fakemod


def boot_image_reference(tmp_path, kernel, name="boot.img", version=4):
    """The kernel as an LZ4 legacy boot image with no System.map, loaded."""
    kernel.finish()
    path = tmp_path / name
    path.write_bytes(fx.boot_image(fx.lz4_legacy(bytes(kernel.data)), version))
    return cleanref.load(path)


def system_map_reference(tmp_path, kernel):
    return kernel.load(tmp_path)


def vmlinux_reference(tmp_path, kernel):
    kernel.finish()
    data = bytes(kernel.data)
    names = []
    for row in kernel.symbols():
        if row[4] not in names:
            names.append(row[4])
    sections = []
    for name in names:
        if name == ".notes":
            sections.append((name, 7, kernel.after + 0x100, 0x24))
        elif name == ".bss":
            sections.append((name, 8, kernel.image_size, 0x1000))
        else:
            sections.append((name, 1, 0, 0x10))
    blob = fx.vmlinux(data, symbols=kernel.symbols(), mapping=[], segments=[(0, len(data), kernel.image_size)],
                      sections=sections, text_va=kt.TEXT_VA, file_size=len(data))
    path = tmp_path / "vmlinux"
    path.write_bytes(blob)
    return cleanref.load(path)


def add_own_kallsyms(kernel, link_addresses=True):
    """Append a kallsyms table (every symbol of the kernel) after the file's data, as the kernel's build would."""
    kernel.image_size += 0x2000      # room for the table; the header and _end say so
    kernel.data[0:64] = fx.image_header(kernel.image_size)
    base = kt.TEXT_VA if link_addresses else 0
    rows = [(base + offset, "T", name.encode("ascii")) for name, offset, *_rest in kernel.symbols()]
    # data names after the file's records: more than 256 entries, so the table has two markers like a real one
    rows += [(base + kernel.after + 0x2200 + 4 * i, "D", b"filler_%03d" % i) for i in range(280)]
    rows.sort()
    blob, _digit0, _table_at, _markers_at = kallsyms_layout(rows, base, percpu=False)
    kernel.finish()
    assert len(kernel.data) % 8 == 0
    kernel.data.extend(blob)


def run(reference, kernel, ram, hide=(), extra=None):
    """Compare ``ram`` with ``reference``. The capture names the record symbols unless ``extra`` says otherwise."""
    records = kt.record_symbols(kernel) if extra is None else extra
    profile, reader = kt.capture(kernel, ram, hide=hide, extra_symbols=records)
    try:
        return textcmp.run(reference, profile, reader, modules=[kt.module()])
    finally:
        reference.close()


def result_rows(result):
    return {row["address"]: row["result"] for row in result["rows"]}


def hook_address(offset):
    return f"0x{kt.TEXT_VA + kt.SLIDE + offset:016x}"


# ---- the six tests of the plan ----

def test_a_version_4_boot_image_with_no_map_is_accepted_and_counts_equal_the_vmlinux_reference(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1500, NOP, NOP)    # two changed words that no mechanism explains
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    from_boot = run(boot_image_reference(tmp_path / "a", kernel), kernel, ram)
    from_vmlinux = run(vmlinux_reference(tmp_path / "b", kernel), kernel, ram)
    assert from_boot["document"]["verification"]["result"] == "accepted"
    assert from_boot["document"]["reference_level"] == 1
    assert from_vmlinux["document"]["reference_level"] == 3
    assert words(from_boot) == words(from_vmlinux)
    # not compared: the per-function table. A vmlinux gives function sizes and a map-less Image gives only the
    # next symbol, so function ends can differ; the word counts above are what must agree.
    checks = {c.name: c.result for c in from_boot["checks"]}
    assert checks == {"banner": "passed", "build_id": "passed", "symbols": "not compared", "size": "passed"}


def test_a_planted_literal_jump_is_a_possible_hook_at_levels_1_2_and_3(tmp_path):
    seen = {}
    for level, make in ((1, boot_image_reference), (2, system_map_reference), (3, vmlinux_reference)):
        kernel = standard()
        ram = booted(kernel)
        put(ram, 0x1100, *HOOK)
        folder = tmp_path / f"level{level}"
        folder.mkdir()
        result = run(make(folder, kernel), kernel, ram)
        assert result["document"]["reference_level"] == level
        seen[level] = result_rows(result)[hook_address(0x1100)]
    assert seen == {1: "possible inline hook", 2: "possible inline hook", 3: "possible inline hook"}


def test_an_image_of_another_build_is_refused_on_the_build_id_and_never_compared(tmp_path):
    kernel = standard()
    other = standard()
    other.finish()
    note = fx.build_note(bytes(range(0x80, 0x94)))
    other.data[other.after + 0x100:other.after + 0x100 + len(note)] = note
    result = run(boot_image_reference(tmp_path, other), kernel, booted(kernel))
    assert result["document"]["verification"]["result"] == "refused"
    assert "build_id" in result["document"]["verification"]["reason"]
    assert result["document"]["regions"] == [] and result["rows"] == []
    assert result["document"]["reference_level"] is None
    assert result["section"]["status"] == "unknown"


def test_capture_symbols_with_the_build_id_note_unreadable_are_refused(tmp_path):
    kernel = standard()
    notes = (kernel.after + 0x100, kernel.after + 0x124)
    result = run(boot_image_reference(tmp_path, kernel), kernel, booted(kernel), hide=[notes])
    assert result["document"]["verification"]["result"] == "refused"
    checks = {c.name: c.result for c in result["checks"]}
    assert checks["build_id"] == "not compared" and checks["symbols"] == "not compared"
    assert "not shown to be this capture's build" in result["document"]["verification"]["reason"]
    assert result["rows"] == []


def run_with_moved_symbols(reference, kernel, ram, names, delta):
    profile, reader = kt.capture(kernel, ram, extra_symbols=kt.record_symbols(kernel))
    for name in names:
        profile.symbols[name] += delta
        for symbol in profile.kallsyms.symbols:
            if symbol.name == name:
                symbol.address += delta
    try:
        return textcmp.run(reference, profile, reader, modules=[kt.module()])
    finally:
        reference.close()


def test_a_capture_that_moves_the_jump_table_leaves_the_planted_change_not_explained(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_1520)
    (tmp_path / "control").mkdir()
    control = run(boot_image_reference(tmp_path / "control", kernel), kernel, ram)
    assert control["rows"] == []      # the jump label explains the branch when the table is where it is
    moved = run_with_moved_symbols(boot_image_reference(tmp_path, kernel), kernel, ram,
                                   ["__start___jump_table", "__stop___jump_table"], 0x100)
    assert moved["document"]["verification"]["result"] == "accepted"
    assert result_rows(moved)[hook_address(0x1504)].startswith("not explained")
    assert moved["section"]["status"] != "none found in what was read"


def test_a_capture_that_moves_the_alternatives_leaves_the_planted_change_not_explained(tmp_path):
    kernel = standard(jump=False)
    ram = booted(kernel)
    put(ram, 0x1300, 0xD5033E9F)      # dsb st, the alternative's replacement
    result = run_with_moved_symbols(boot_image_reference(tmp_path, kernel), kernel, ram,
                                    ["__alt_instructions", "__alt_instructions_end"], 0x100)
    assert result["document"]["verification"]["result"] == "accepted"
    assert result_rows(result)[hook_address(0x1300)].startswith("not explained")


def test_an_image_whose_own_kallsyms_tables_decode_is_level_2_and_the_symbols_check_runs(tmp_path):
    kernel = standard()
    add_own_kallsyms(kernel)
    reference = boot_image_reference(tmp_path, kernel)
    assert reference.symbol_source == cleanref.IMAGE_SOURCE and reference.level == 2
    assert reference.text_va == kt.TEXT_VA and "func_a" not in reference.duplicates
    result = run(reference, kernel, booted(kernel), extra=[])
    checks = {c.name: c.result for c in result["checks"]}
    assert checks == {"banner": "passed", "build_id": "passed", "symbols": "passed", "size": "passed"}
    assert result["document"]["reference_level"] == 2
    assert "level 2" in result["section"]["notes"][0]


# ---- more cases: offsets in the file, a bare Image, header 3, refusals ----

def test_own_kallsyms_stored_as_offsets_are_placed_with_a_link_address_found_from_the_capture(tmp_path):
    kernel = standard()
    add_own_kallsyms(kernel, link_addresses=False)
    reference = boot_image_reference(tmp_path, kernel)
    assert reference.offsets_only and reference.text_va == 0
    result = run(reference, kernel, booted(kernel), extra=[])
    assert result["document"]["verification"]["result"] == "accepted"
    assert result["document"]["reference_level"] == 2
    assert result["document"]["reference"]["text_va"] == hex(kt.TEXT_VA)


def test_a_bare_image_and_a_version_3_boot_image_give_the_same_level_1_result(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, *HOOK)
    kernel.finish()
    bare = tmp_path / "Image"
    bare.write_bytes(bytes(kernel.data))
    (tmp_path / "v3").mkdir()
    rows = []
    for reference in (cleanref.load(bare), boot_image_reference(tmp_path / "v3", kernel, version=3)):
        assert reference.symbol_source == "none" and reference.level is None
        result = run(reference, kernel, ram)
        assert result["document"]["reference_level"] == 1
        rows.append(result_rows(result))
    assert rows[0] == rows[1] and rows[0][hook_address(0x1100)] == "possible inline hook"


def test_an_image_with_no_symbols_and_a_capture_that_cannot_place_it_is_refused_with_the_reason(tmp_path):
    kernel = standard(relocations=False)
    result = run(boot_image_reference(tmp_path, kernel), kernel, booted(kernel))
    assert result["document"]["verification"]["result"] == "refused"
    assert "link address" in result["document"]["verification"]["reason"]
    assert "System.map" in result["document"]["verification"]["reason"]


def test_a_capture_whose_relocated_pointers_do_not_fit_gives_no_link_address(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, 0x1800, 0x1111111111111000)    # the relocated pointer is not addend + slide
    result = run(boot_image_reference(tmp_path, kernel), kernel, ram)
    assert result["document"]["verification"]["result"] == "refused"
    assert "no link address" in result["document"]["verification"]["reason"]


def test_system_map_and_vmlinux_references_keep_their_behaviour_and_state_their_levels(tmp_path):
    kernel = standard()
    (tmp_path / "m").mkdir()
    (tmp_path / "v").mkdir()
    with system_map_reference(tmp_path / "m", kernel) as with_map:
        assert (with_map.level, with_map.symbol_source) == (2, "System.map")
    with vmlinux_reference(tmp_path / "v", kernel) as with_elf:
        assert (with_elf.level, with_elf.symbol_source) == (3, "vmlinux .symtab")


# ---- the commands ----

def test_clean_kernel_describes_a_boot_image_with_no_map_and_says_no_level_yet(tmp_path, capsys):
    kernel = standard()
    kernel.finish()
    path = tmp_path / "boot.img"
    path.write_bytes(fx.boot_image(fx.lz4_legacy(bytes(kernel.data)), 4))
    out = tmp_path / "out"
    assert cli.main(["clean-kernel", "--clean-kernel", str(path), "--out", str(out)]) == 0
    document = json.loads((out / "clean-kernel.json").read_text(encoding="utf-8"))
    assert document["reference"]["level"] is None and "no level yet" in document["reference"]["level_text"]
    assert document["verification"]["reference_level"] is None
    assert "no level yet" in capsys.readouterr().out


def test_ram_map_with_a_boot_image_and_no_map_writes_the_level_in_every_output(tmp_path, monkeypatch):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, *HOOK)
    kernel.finish()
    path = tmp_path / "boot.img"
    path.write_bytes(fx.boot_image(fx.lz4_legacy(bytes(kernel.data)), 4))
    seen = []
    recording_stub(monkeypatch, seen, kernel, ram)
    out = tmp_path / "map"
    code = cli.main(["ram-map", str(lime_image(tmp_path)), "--out", str(out), "--quiet", "--clean-kernel", str(path)])
    assert code == 0
    text = json.loads((out / "kernel-text.json").read_text(encoding="utf-8"))
    assert text["verification"]["result"] == "accepted" and text["reference_level"] == 1
    assert "level 1" in text["reference_level_text"]
    checks = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert checks["kernel_text"]["reference_level"] == 1
    assert "level 1" in checks["kernel_text"]["notes"][0]
    assert checks["kernel_text"]["status"] == "found an indicator"
    ram_map = json.loads((out / "ram-map.json").read_text(encoding="utf-8"))
    assert ram_map["clean_kernel"]["reference_level"] == 1
    with open(out / "kernel-text-differences.csv", newline="", encoding="utf-8") as handle:
        assert next(csv.DictReader(handle))["result"] == "possible inline hook"
