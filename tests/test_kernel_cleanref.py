"""The clean-kernel reference: loading, the vmlinux-equals-Image check, build verification and the command."""

from __future__ import annotations

import hashlib
import json
import pathlib
import struct
import time
import types

import pytest

from unbreakableforensics import cli
from unbreakableforensics.kernel import cleanref
from unbreakableforensics.kernel import profile as profile_mod
from unbreakableforensics.kernel.kallsyms import Symbol
from unbreakableforensics.lime import write_lime

import clean_kernel_fixture as fx

SLIDE = 0x1234000
FLOOR = 10   # the fixture kernel has 21 unique symbols; a real kernel's floor is cleanref.MIN_SYMBOL_NAMES


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the minimum count of agreeing names is lowered for these tests."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", FLOOR)


def write(tmp_path, name, data):
    path = tmp_path / name
    if isinstance(data, str):
        path.write_text(data, encoding="ascii", newline="\n")  # Windows would write \r\n otherwise
    else:
        path.write_bytes(data)
    return path


def vmlinux_reference(tmp_path, **kwargs):
    return cleanref.load(write(tmp_path, "vmlinux", fx.vmlinux(**kwargs)))


def image_reference(tmp_path, data=None, symbols=fx.SYMBOLS):
    image = write(tmp_path, "Image", bytes(fx.layout() if data is None else data))
    return cleanref.load(image, system_map=write(tmp_path, "System.map", fx.system_map(symbols)))


class FakeReader:
    """Kernel virtual reads from a capture holding ``data`` at ``base``; ``hide`` ranges read as None."""

    def __init__(self, data, base, hide=()):
        self.data = bytes(data)
        self.base = base
        self.hide = hide

    def read(self, va, length, image=False):
        for low, high in self.hide:
            if va < high and va + length > low:
                return None
        offset = va - self.base
        if offset < 0 or offset + length > len(self.data):
            return None
        return self.data[offset:offset + length]


def fake_capture(slide=SLIDE, banner=fx.BANNER, data=None, moved=None, extra=()):
    """A profile-like object and reader for a capture of the fixture kernel loaded at ``slide``."""
    symbols = []
    for name, offset, _kind, _size, section in fx.SYMBOLS:
        if section == "ABS":
            symbols.append(Symbol(offset, "A", name))
            continue
        address = fx.TEXT_VA + offset + slide
        if moved and name in moved:
            address += moved[name]
        symbols.append(Symbol(address, "T", name))
    symbols += list(extra)
    by_name = {}
    for symbol in symbols:
        by_name.setdefault(symbol.name, symbol.address)
    profile = types.SimpleNamespace(banner=banner + b"\0", symbols=by_name,
                                    kallsyms=types.SimpleNamespace(symbols=symbols))
    memory = bytes(fx.layout() if data is None else data)
    return profile, FakeReader(memory, fx.TEXT_VA + slide)


def results(checks):
    return {c.name: c.result for c in checks}


def check(checks, name):
    return next(c for c in checks if c.name == name)


OTHER_BUILD_ID = bytes(range(0x80, 0x94))


def other_build(build_id=OTHER_BUILD_ID):
    """Another build of the toy kernel: the same banner and size, different code and build ID."""
    data = fx.layout(build_id=build_id)
    for offset in range(0x1000, 0x1040, 4):
        struct.pack_into("<I", data, offset, 0xD4200000)   # brk #0 in every function
    return data


# ---- loading ----

def test_vmlinux_and_image_with_system_map_give_the_same_symbols_and_bytes(tmp_path):
    with vmlinux_reference(tmp_path) as elf_ref, image_reference(tmp_path) as image_ref:
        assert elf_ref.kind == "vmlinux" and image_ref.kind == "Image"
        assert elf_ref.symbol_source == "vmlinux .symtab" and image_ref.symbol_source == "System.map"
        assert elf_ref.symbols == image_ref.symbols
        assert "abs_value" not in elf_ref.symbols and "dup_name" not in elf_ref.symbols
        assert elf_ref.duplicates == image_ref.duplicates == {"dup_name"}
        for va, length in ((fx.TEXT_VA, 64), (fx.TEXT_VA + 0x2000, 200), (fx.TEXT_VA + 0x3FF0, 0x20)):
            assert elf_ref.read(va, length) == image_ref.read(va, length)
        assert elf_ref.read(fx.TEXT_VA + 0x4000, 16) == bytes(16)
        assert (elf_ref.text_va, elf_ref.end_va) == (fx.TEXT_VA, fx.TEXT_VA + fx.IMAGE_SIZE)
        assert (image_ref.text_va, image_ref.end_va) == (fx.TEXT_VA, fx.TEXT_VA + fx.IMAGE_SIZE)


def test_a_read_outside_text_to_end_is_refused(tmp_path):
    with vmlinux_reference(tmp_path) as reference:
        with pytest.raises(ValueError, match="outside"):
            reference.read(fx.TEXT_VA + fx.IMAGE_SIZE - 4, 8)


def test_vmlinux_gives_function_sizes_data_marks_and_sections(tmp_path):
    with vmlinux_reference(tmp_path) as reference:
        assert (fx.TEXT_VA + 0x1010, fx.TEXT_VA + 0x1020, "func_b") in reference.functions
        assert reference.data_marks == [(fx.TEXT_VA + 0x1040, fx.TEXT_VA + 0x1048)]
        assert reference.sections[".text"] == (fx.TEXT_VA + 0x1000, fx.TEXT_VA + 0x2000)
        assert reference.sizes["func_a"] == 16


def test_the_banner_and_build_id_are_read_from_both_kinds(tmp_path):
    with vmlinux_reference(tmp_path) as elf_ref, image_reference(tmp_path) as image_ref:
        assert elf_ref.banner == image_ref.banner == fx.BANNER
        assert elf_ref.build_id == image_ref.build_id == fx.BUILD_ID
        assert image_ref.build_id_source == "__start_notes"
        assert elf_ref.build_id_source == "ELF note section and __start_notes"


def test_the_record_tables_are_located_by_linker_symbol_and_counted(tmp_path):
    with vmlinux_reference(tmp_path) as reference:
        tables = {t["name"]: t for t in reference.record_tables()}
    assert tables["alternatives"]["entries"] == 1 and tables["alternatives"]["section_agrees"] is True
    assert tables["RELA relocations"]["entries"] == 2
    assert tables["RELR relocations"]["entries"] == 2
    assert tables["jump table"]["entries"] == 2
    assert tables["unwind data (.eh_frame)"]["bytes"] == 0x10
    assert tables["kernel notes"]["bytes"] == 0x24


def test_a_boot_image_holding_lz4_loads_as_an_image_with_its_steps_and_hashes(tmp_path):
    boot = write(tmp_path, "boot.img", fx.boot_image(fx.lz4_legacy(bytes(fx.layout()))))
    with cleanref.load(boot, system_map=write(tmp_path, "System.map", fx.system_map())) as reference:
        assert reference.kind == "Image"
        assert reference.steps == ["boot image header version 4", "LZ4 legacy frame", "arm64 Image"]
        roles = [f["role"] for f in reference.files]
        assert roles == ["clean kernel", "System.map", "decoded Image"]
        assert all(len(f["sha256"]) == 64 and "/" not in f["name"] for f in reference.files)


def test_an_unrecognised_reference_file_is_refused(tmp_path):
    with pytest.raises(cleanref.CleanKernelError, match="not recognised"):
        cleanref.load(write(tmp_path, "notes.txt", b"hello, this is not a kernel" * 10))


def test_a_system_map_whose_text_address_does_not_fit_the_image_header_is_refused(tmp_path):
    with pytest.raises(cleanref.CleanKernelError, match="image_size"):
        image_reference(tmp_path, data=fx.layout(image_size=0x6000))


# ---- vmlinux equals Image ----

def test_vmlinux_and_image_from_the_same_build_pass_the_byte_check(tmp_path):
    with vmlinux_reference(tmp_path) as reference:
        same, detail = cleanref.compare_image(reference, bytes(fx.layout()))
    assert same and "16,384 bytes" in detail


def test_one_changed_byte_fails_the_byte_check_and_names_the_offset(tmp_path):
    changed = fx.layout()
    changed[0x1234] ^= 0xFF
    with vmlinux_reference(tmp_path) as reference:
        same, detail = cleanref.compare_image(reference, bytes(changed))
    assert not same and "0x1234" in detail


# ---- build verification ----

def test_the_same_build_is_accepted_with_its_slide(tmp_path):
    profile, reader = fake_capture()
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide == SLIDE
    assert results(checks) == {"banner": "passed", "build_id": "passed", "symbols": "passed", "size": "passed"}
    symbols = next(c for c in checks if c.name == "symbols")
    assert "agree" in symbols.detail


def test_a_different_banner_is_refused(tmp_path):
    profile, reader = fake_capture(banner=fx.BANNER.replace(b"6.1.99", b"6.1.98"))
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and results(checks)["banner"] == "failed"


def test_a_different_build_id_is_refused(tmp_path):
    other = fx.layout(build_id=bytes(20))
    profile, reader = fake_capture(data=other)
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and results(checks)["build_id"] == "failed"


def test_one_symbol_off_by_8_is_refused_and_named(tmp_path):
    profile, reader = fake_capture(moved={"func_c": 8})
    with image_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and results(checks)["symbols"] == "failed"
    assert "func_c" in next(c for c in checks if c.name == "symbols").detail


def test_unreadable_notes_in_the_capture_proceed_and_say_the_build_id_was_not_compared(tmp_path):
    profile, reader = fake_capture()
    notes = fx.TEXT_VA + SLIDE + 0x2100
    reader.hide = [(notes, notes + 0x24)]
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide == SLIDE and results(checks)["build_id"] == "not compared"
    assert "could not be read" in next(c for c in checks if c.name == "build_id").detail


def test_a_slide_that_is_not_a_multiple_of_4_kib_is_refused(tmp_path):
    profile, reader = fake_capture(slide=SLIDE + 0x10)
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and "4 KiB" in next(c for c in checks if c.name == "symbols").detail


def test_a_duplicate_symbol_name_is_not_used_for_alignment(tmp_path):
    profile, reader = fake_capture(extra=[Symbol(0xFFFFFFC0DEAD0000, "t", "dup_name"),
                                          Symbol(0xFFFFFFC0BEEF0000, "t", "dup_name")])
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide == SLIDE
    detail = next(c for c in checks if c.name == "symbols").detail
    assert "dup_name" not in detail and "duplicate" in detail


def test_a_different_kernel_size_is_refused(tmp_path):
    profile, reader = fake_capture(moved={"_end": 0x1000})
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and results(checks)["size"] == "failed"


def test_an_image_without_any_symbols_is_refused_with_the_reason(tmp_path):
    profile, reader = fake_capture()
    with cleanref.load(write(tmp_path, "Image", bytes(fx.layout()))) as reference:
        assert reference.symbol_source == "none" and reference.text_va is None
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and results(checks)["symbols"] == "failed"
    assert "System.map" in next(c for c in checks if c.name == "symbols").detail


def test_capture_symbols_attached_to_an_image_are_stated_and_not_used_as_a_check(tmp_path):
    profile, reader = fake_capture()
    with cleanref.load(write(tmp_path, "Image", bytes(fx.layout()))) as reference:
        cleanref.attach_capture_symbols(reference, profile.symbols, SLIDE)
        assert reference.symbol_source == "capture kallsyms with the slide removed"
        assert reference.text_va == fx.TEXT_VA
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide == SLIDE
    assert results(checks) == {"banner": "passed", "build_id": "passed", "symbols": "not compared",
                               "size": "passed"}


# ---- the command ----

def test_the_command_describes_a_reference_without_a_capture(tmp_path):
    out = tmp_path / "ref"
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    assert cli.main(["clean-kernel", "--clean-kernel", str(vm), "--out", str(out)]) == 0
    document = json.loads((out / "clean-kernel.json").read_text(encoding="utf-8"))
    assert document["format"] == "unbreakableforensics-clean-kernel/1"
    assert document["reference"]["kind"] == "vmlinux"
    assert document["reference"]["build_id"] == fx.BUILD_ID.hex()
    assert document["verification"]["result"] == "not made"
    assert "not verified" in document["verification"]["reason"]
    log = (out / "case_log.jsonl").read_text(encoding="utf-8")
    assert "clean-kernel-inputs" in log and "sha256" in log


def test_the_command_refuses_an_out_folder_that_already_holds_files(tmp_path):
    out = tmp_path / "ref"
    out.mkdir()
    (out / "clean-kernel.json").write_text("earlier", encoding="utf-8")
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    assert cli.main(["clean-kernel", "--clean-kernel", str(vm), "--out", str(out)]) == 2
    assert (out / "clean-kernel.json").read_text(encoding="utf-8") == "earlier"


def test_the_command_has_no_overwrite_option(tmp_path, capsys):
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    with pytest.raises(SystemExit):
        cli.main(["clean-kernel", "--clean-kernel", str(vm), "--out", str(tmp_path / "o"), "--overwrite"])
    capsys.readouterr()


def test_the_command_refuses_an_image_that_does_not_match_the_vmlinux(tmp_path, capsys):
    changed = fx.layout()
    changed[0x1234] ^= 0xFF
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    boot = write(tmp_path, "boot.img", fx.boot_image(fx.lz4_legacy(bytes(changed))))
    out = tmp_path / "ref"
    assert cli.main(["clean-kernel", "--clean-kernel", str(vm), "--clean-image", str(boot), "--out", str(out)]) == 1
    document = json.loads((out / "clean-kernel.json").read_text(encoding="utf-8"))
    assert document["image_matches_vmlinux"]["same"] is False
    assert document["verification"]["result"] == "refused"
    assert "0x1234" in capsys.readouterr().err


def stub_capture(monkeypatch, profile, reader):
    monkeypatch.setattr(profile_mod, "build", lambda memory, *a, **k: profile)
    monkeypatch.setattr(cleanref, "capture_reader", lambda prof: reader)


def test_the_command_accepts_a_capture_of_the_same_build(tmp_path, monkeypatch):
    profile, reader = fake_capture()
    stub_capture(monkeypatch, profile, reader)
    image = tmp_path / "capture.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    boot = write(tmp_path, "boot.img", fx.boot_image(fx.lz4_legacy(bytes(fx.layout()))))
    out = tmp_path / "ref"
    code = cli.main(["clean-kernel", str(image), "--clean-kernel", str(vm), "--clean-image", str(boot),
                     "--out", str(out)])
    assert code == 0
    document = json.loads((out / "clean-kernel.json").read_text(encoding="utf-8"))
    assert document["image_matches_vmlinux"]["same"] is True
    assert document["verification"]["result"] == "accepted"
    assert document["verification"]["slide"] == hex(SLIDE)
    assert document["capture"]["integrity"]["unchanged"] is True


def test_the_command_refuses_a_capture_of_another_build_with_the_reason(tmp_path, monkeypatch, capsys):
    profile, reader = fake_capture(banner=fx.BANNER.replace(b"#1 SMP", b"#2 SMP"))
    stub_capture(monkeypatch, profile, reader)
    image = tmp_path / "capture.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    out = tmp_path / "ref"
    assert cli.main(["clean-kernel", str(image), "--clean-kernel", str(vm), "--out", str(out)]) == 1
    document = json.loads((out / "clean-kernel.json").read_text(encoding="utf-8"))
    assert document["verification"]["result"] == "refused"
    assert "banner" in document["verification"]["reason"]
    assert document["verification"]["slide"] is None
    assert "refused" in capsys.readouterr().err


# ---- review findings: damaged inputs give a clean refusal ----

def damaged_lz4():
    block = bytes([0x40]) + b"abcd" + bytes([0x00, 0x00]) + bytes([0x50]) + b"12345"   # match offset 0
    return struct.pack("<II", 0x184C2102, len(block)) + block


def test_a_damaged_image_lz4_given_directly_is_refused_cleanly(tmp_path):
    path = write(tmp_path, "Image.lz4", damaged_lz4())
    with pytest.raises(cleanref.CleanKernelError, match="offset 0"):
        cleanref.load(path)
    with pytest.raises(cleanref.CleanKernelError, match="offset 0"):   # and again: nothing was left open
        cleanref.load(path)


def test_the_command_refuses_a_damaged_image_lz4_without_a_traceback(tmp_path, capsys):
    path = write(tmp_path, "Image.lz4", damaged_lz4())
    out = tmp_path / "ref"
    assert cli.main(["clean-kernel", "--clean-kernel", str(path), "--out", str(out)]) == 2
    err = capsys.readouterr().err
    assert "error:" in err and "offset 0" in err and "Traceback" not in err and "BufferError" not in err
    assert not out.exists()


GAP_SEGMENTS = [(0, 0x2000, 0x2000), (0x3000, 0x1000, 0x2000)]   # nothing at _text + 0x2000 .. 0x3000


def test_a_vmlinux_with_a_gap_between_its_segments_inside_text_to_end_is_refused(tmp_path):
    path = write(tmp_path, "vmlinux", fx.vmlinux(segments=GAP_SEGMENTS))
    with pytest.raises(cleanref.CleanKernelError, match="not covered"):
        cleanref.load(path)


def test_the_command_refuses_a_vmlinux_with_a_gap_before_making_the_out_folder(tmp_path, capsys):
    vm = write(tmp_path, "vmlinux", fx.vmlinux(segments=GAP_SEGMENTS))
    image = write(tmp_path, "Image", bytes(fx.layout()))
    out = tmp_path / "ref"
    assert cli.main(["clean-kernel", "--clean-kernel", str(vm), "--clean-image", str(image), "--out", str(out)]) == 2
    assert "not covered" in capsys.readouterr().err
    assert not out.exists()


def test_compare_image_turns_an_unreadable_vmlinux_range_into_a_clean_kernel_error(tmp_path):
    with vmlinux_reference(tmp_path) as reference:
        reference._elf.segments.pop()   # as if a segment were missing after loading
        with pytest.raises(cleanref.CleanKernelError, match="cannot be read"):
            cleanref.compare_image(reference, bytes(fx.layout()))


def test_the_command_logs_a_failure_entry_for_an_error_after_the_out_folder_is_made(tmp_path, monkeypatch, capsys):
    def broken(reference, image):
        raise cleanref.CleanKernelError("the vmlinux bytes at 0x2000 cannot be read")
    monkeypatch.setattr(cleanref, "compare_image", broken)
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    image = write(tmp_path, "Image", bytes(fx.layout()))
    out = tmp_path / "ref"
    assert cli.main(["clean-kernel", "--clean-kernel", str(vm), "--clean-image", str(image), "--out", str(out)]) == 2
    entries = [json.loads(line) for line in (out / "case_log.jsonl").read_text(encoding="utf-8").splitlines()]
    failed = [e for e in entries if e.get("action") == "clean-kernel-failed"]
    assert failed and "cannot be read" in failed[0]["reason"]
    assert "cannot be read" in capsys.readouterr().err
    assert not (out / "clean-kernel.json").exists()


# ---- review findings: scale ----

def test_data_marks_end_at_the_next_mapping_symbol_at_a_higher_address():
    mapping = [(0x40, "d"), (0x10, "x"), (0x40, "x"), (0x48, "x"), (0x60, "d"), (0x60, "d"), (0x80, "x"),
               (0x90, "d")]
    assert cleanref._data_marks(mapping) == [(0x40, 0x48), (0x60, 0x80), (0x60, 0x80)]


def test_fifty_thousand_mapping_symbols_load_in_a_few_seconds(tmp_path):
    mapping = [("$d" if i % 2 else "$x", 0x1000 + 2 * (i % 0x7E0)) for i in range(50_000)] + [("$x", 0x1FF0)]
    path = write(tmp_path, "vmlinux", fx.vmlinux(mapping=mapping))
    started = time.monotonic()
    with cleanref.load(path) as reference:
        marks = len(reference.data_marks)
    assert time.monotonic() - started < 10
    assert marks == 25_000


def test_the_vmlinux_symbol_table_is_parsed_once(tmp_path, monkeypatch):
    calls = []
    original = cleanref.elf64.ElfFile.symbols

    def counted(self):
        calls.append(1)
        return original(self)
    monkeypatch.setattr(cleanref.elf64.ElfFile, "symbols", counted)
    with vmlinux_reference(tmp_path):
        pass
    assert len(calls) == 1


# ---- review findings: another build must not be accepted ----

def test_the_symbol_floor_is_recorded_with_its_counts_and_share(tmp_path):
    profile, reader = fake_capture()
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    figures = check(checks, "symbols").figures
    assert slide == SLIDE
    assert figures["capture_names"] == 21 and figures["agreeing"] == 21 and figures["share"] == 1.0
    assert figures["minimum_names"] == FLOOR and figures["minimum_share"] == cleanref.MIN_SYMBOL_SHARE
    assert figures["required_missing"] == []


def test_the_default_floor_refuses_a_toy_kernel_with_too_few_agreeing_names(tmp_path, monkeypatch):
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 1000)
    profile, reader = fake_capture(data=fx.layout(build_id=bytes(20)))   # the build ID differs too
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and results(checks)["symbols"] == "failed"
    assert "fewer than 1,000" in check(checks, "symbols").detail


def test_a_share_below_the_minimum_is_refused(tmp_path):
    extra = [Symbol(fx.TEXT_VA + SLIDE + 0x1800 + 8 * i, "t", f"capture_only_{i}") for i in range(5)]
    profile, reader = fake_capture(extra=extra)     # 21 of 26 names are in the reference: 81 per cent
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and results(checks)["symbols"] == "failed"
    assert check(checks, "symbols").figures["share"] < cleanref.MIN_SYMBOL_SHARE


def test_probe_1_another_builds_image_with_a_two_symbol_system_map_is_refused(tmp_path):
    two = "".join(f"{fx.TEXT_VA + offset:016x} T {name}\n" for name, offset in (("_text", 0), ("_end", 0x5000)))
    image = write(tmp_path, "Image", bytes(other_build()))
    profile, reader = fake_capture()
    with cleanref.load(image, system_map=write(tmp_path, "System.map", two)) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and results(checks)["symbols"] == "failed"
    detail = check(checks, "symbols").detail
    assert "linux_banner" in detail and "_stext" in detail and "_etext" in detail


def test_probe_2_another_builds_vmlinux_with_only_text_and_end_is_refused_on_its_note_section(tmp_path):
    symbols = [s for s in fx.SYMBOLS if s[0] in ("_text", "_end")]
    path = write(tmp_path, "vmlinux", fx.vmlinux(bytes(other_build()), symbols=symbols))
    profile, reader = fake_capture()
    with cleanref.load(path) as reference:
        assert reference.build_id == OTHER_BUILD_ID and "__start_notes" not in reference.symbols
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None
    assert results(checks)["build_id"] == "failed" and results(checks)["symbols"] == "failed"
    assert OTHER_BUILD_ID.hex() in check(checks, "build_id").detail


def test_the_build_id_is_found_through_the_note_section_when_the_reference_lacks_start_notes(tmp_path):
    symbols = [s for s in fx.SYMBOLS if s[0] not in ("__start_notes", "__stop_notes")]
    profile, reader = fake_capture()
    with cleanref.load(write(tmp_path, "vmlinux", fx.vmlinux(symbols=symbols))) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert results(checks)["build_id"] == "passed" and slide == SLIDE
    assert "ELF .notes section" in check(checks, "build_id").detail


def test_probe_3_capture_symbols_on_an_image_without_a_build_id_give_no_slide(tmp_path):
    data = other_build()
    data[0x2100:0x2124] = bytes(0x24)    # no build ID note
    profile, reader = fake_capture()
    with cleanref.load(write(tmp_path, "Image", bytes(data))) as reference:
        cleanref.attach_capture_symbols(reference, profile.symbols, SLIDE)
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None
    assert results(checks)["symbols"] == "not compared" and results(checks)["build_id"] != "passed"
    assert "neither" in cleanref.refusal_reason(checks)


def test_a_negative_slide_is_refused(tmp_path):
    profile, reader = fake_capture(slide=-0x2000)
    with vmlinux_reference(tmp_path) as reference:
        checks, slide = cleanref.verify_build(reference, profile, reader)
    assert slide is None and results(checks)["symbols"] == "failed"
    assert "negative" in check(checks, "symbols").detail


# ---- review findings: the command ----

def test_the_command_names_a_vmlinux_given_as_clean_image(tmp_path, capsys):
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    out = tmp_path / "ref"
    assert cli.main(["clean-kernel", "--clean-kernel", str(vm), "--clean-image", str(vm), "--out", str(out)]) == 2
    assert "--clean-image is a vmlinux" in capsys.readouterr().err
    assert not out.exists()


def test_the_system_map_is_read_once_and_the_hash_is_of_the_bytes_parsed(tmp_path, monkeypatch):
    map_path = write(tmp_path, "System.map", fx.system_map())
    reads = []
    original = pathlib.Path.read_bytes

    def counted(self):
        if self.name == "System.map":
            reads.append(1)
        return original(self)
    monkeypatch.setattr(pathlib.Path, "read_bytes", counted)
    with cleanref.load(write(tmp_path, "Image", bytes(fx.layout())), system_map=map_path) as reference:
        row = next(f for f in reference.files if f["role"] == "System.map")
    assert len(reads) == 1
    assert row["sha256"] == hashlib.sha256(fx.system_map().encode("ascii")).hexdigest()


def test_the_command_records_the_symbol_counts_and_share_in_the_json(tmp_path, monkeypatch):
    profile, reader = fake_capture()
    stub_capture(monkeypatch, profile, reader)
    image = tmp_path / "capture.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    out = tmp_path / "ref"
    assert cli.main(["clean-kernel", str(image), "--clean-kernel", str(vm), "--out", str(out)]) == 0
    document = json.loads((out / "clean-kernel.json").read_text(encoding="utf-8"))
    symbols = next(c for c in document["verification"]["checks"] if c["name"] == "symbols")
    assert symbols["figures"]["agreeing"] == 21 and symbols["figures"]["share"] == 1.0


# ---- small padding gaps between segments, as in a real GKI vmlinux ----

# two small gaps, 80 bytes of the 0x5000-byte span, each explained: 0x30 bytes at _text + 0x27D0,
# alignment padding up to the 2 KiB boundary at 0x2800, and 0x20 bytes before _end, inside the SHT_NOBITS .bss
PAD_SEGMENTS = [(0, 0x2000, 0x2000), (0x2000, 0x7D0, 0x7D0),
                (0x2800, fx.FILE_SIZE - 0x2800, fx.IMAGE_SIZE - 0x2800 - 0x20)]


def test_the_padding_bound_is_the_arm64_segment_alignment_and_one_per_cent():
    assert cleanref.MAX_PAD_GAP == 0x10000
    assert cleanref.MAX_PAD_SHARE == 0.01


def test_a_vmlinux_with_small_padding_gaps_is_accepted_and_notes_them(tmp_path):
    with vmlinux_reference(tmp_path, segments=PAD_SEGMENTS) as reference:
        assert (reference.text_va, reference.end_va) == (fx.TEXT_VA, fx.TEXT_VA + fx.IMAGE_SIZE)
        assert reference.banner == fx.BANNER
        assert reference.build_id == fx.BUILD_ID
        notes = [n for n in reference.describe()["notes"] if "zero padding" in n]
        assert notes == ["2 gaps between the loaded segments inside _text .. _end, 80 bytes in all (the largest "
                         "48), are read as zero padding, as objcopy -O binary writes them"]


def test_a_read_across_a_padding_gap_gives_zeros_there(tmp_path):
    data = fx.layout()
    data[0x27D0:0x2800] = b"\xAA" * 0x30   # in the file but in no segment
    with vmlinux_reference(tmp_path, data=bytes(data), segments=PAD_SEGMENTS) as reference:
        got = reference.read(fx.TEXT_VA + 0x2700, 0x200)
        assert got == bytes(data[0x2700:0x27D0]) + bytes(0x30) + bytes(data[0x2800:0x2900])
        assert reference.read(fx.TEXT_VA + 0x4F00, 0x100) == bytes(0x100)


def test_compare_image_matches_an_objcopy_image_across_padding_gaps(tmp_path):
    with vmlinux_reference(tmp_path, segments=PAD_SEGMENTS) as reference:
        same, detail = cleanref.compare_image(reference, bytes(fx.layout()))
    assert same, detail


def test_a_padding_gap_at_or_above_the_per_gap_bound_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(cleanref, "MAX_PAD_GAP", 0x30)   # the 0x30-byte gap is now not shorter than the bound
    path = write(tmp_path, "vmlinux", fx.vmlinux(segments=PAD_SEGMENTS))
    with pytest.raises(cleanref.CleanKernelError, match="not covered.*2 gaps, 80 bytes in all, the largest 48"):
        cleanref.load(path)


def test_padding_gaps_above_the_share_bound_are_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(cleanref, "MAX_PAD_SHARE", 0.001)   # 80 bytes is about 0.4 per cent of 0x5000
    path = write(tmp_path, "vmlinux", fx.vmlinux(segments=PAD_SEGMENTS))
    with pytest.raises(cleanref.CleanKernelError, match="not covered"):
        cleanref.load(path)


def test_the_command_refuses_a_32_bit_kernel_before_reading_it(tmp_path, monkeypatch, capsys):
    """The clean kernel readers take 64-bit kernels only, so this command still refuses a 32-bit kernel (sessions
    410 and 460)."""
    def no_reader(_profile):
        raise AssertionError("a 32-bit kernel was read")

    monkeypatch.setattr(profile_mod, "build", lambda memory, *a, **k: types.SimpleNamespace(pointer_size=4))
    monkeypatch.setattr(cleanref, "capture_reader", no_reader)
    image = tmp_path / "capture.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    boot = write(tmp_path, "boot.img", fx.boot_image(fx.lz4_legacy(bytes(fx.layout()))))
    code = cli.main(["clean-kernel", str(image), "--clean-kernel", str(vm), "--clean-image", str(boot),
                     "--out", str(tmp_path / "ref")])
    assert code != 0
    assert "32-bit kernel" in capsys.readouterr().err
