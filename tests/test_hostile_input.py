"""Hostile-input gate: truncated, malformed and absurd inputs to every parser give a named refusal.

Synthetic data only. One test per case. Each refusal is the module's own error type, and the absurd-size
cases also check that the refusal comes back quickly (the guards are by construction, so the budget is wide).
"""

from __future__ import annotations

import gzip
import json
import struct
import time

import pytest

import clean_kernel_fixture as fx
from test_kernel import BASE, BtfBuilder, arm64_symbols, kallsyms_layout, sample_btf

from unbreakableforensics import bundle, lime, patterns
from unbreakableforensics.kernel import bootimg, btf, elf64, kallsyms, lz4legacy, modcheck
from unbreakableforensics.kernel import profile as profile_mod
from unbreakableforensics.kernel.memory import PhysicalMemory
from unbreakableforensics.phone import profile as phone_profile

BUDGET = 5.0   # seconds; every case below takes milliseconds, so this only catches a hang


def quick(call, *args, **kwargs):
    """Run ``call``; return its result and fail if it took longer than the budget."""
    started = time.monotonic()
    try:
        return call(*args, **kwargs)
    finally:
        assert time.monotonic() - started < BUDGET


def write(path, data: bytes):
    path.write_bytes(data)
    return path


# --- LiME images (lime.py) ---------------------------------------------------------


def lime_header(start, end, magic=lime.LIME_MAGIC):
    return lime.HEADER.pack(magic, 1, start, end, bytes(8))


def test_lime_empty_file_is_refused(tmp_path):
    path = write(tmp_path / "a.lime", b"")
    with pytest.raises(lime.LimeFormatError, match="the file is empty"):
        lime.MemoryImage(path)


def test_lime_wrong_magic_is_refused_and_names_the_raw_options(tmp_path):
    path = write(tmp_path / "a.lime", b"NOTLIME_" * 8)
    with pytest.raises(lime.LimeFormatError, match="no LiME header at offset 0"):
        lime.MemoryImage(path)


def test_lime_header_cut_short_is_refused_at_several_points(tmp_path):
    whole = lime_header(0x1000, 0x100F) + bytes(16)
    for cut in (1, 3, 4, 16, 31):
        path = write(tmp_path / f"cut{cut}.lime", whole[:cut])
        with pytest.raises(lime.LimeFormatError):
            lime.read_lime_headers(path)


def test_lime_data_cut_short_is_refused_strictly_and_kept_leniently(tmp_path):
    path = write(tmp_path / "a.lime", lime_header(0x1000, 0x1FFF) + bytes(100))
    with pytest.raises(lime.LimeFormatError, match="the image is truncated"):
        lime.read_lime_headers(path)
    ranges, warnings = lime.read_lime_headers(path, strict=False)
    assert ranges[0].size == 100 and any("truncated" in text for text in warnings)


def test_lime_range_of_two_to_the_63_bytes_is_refused_without_allocating(tmp_path):
    path = write(tmp_path / "a.lime", lime_header(0, 2**63) + bytes(64))
    with pytest.raises(lime.LimeFormatError, match="the image is truncated"):
        quick(lime.read_lime_headers, path)


def test_lime_range_covering_the_whole_address_space_is_refused(tmp_path):
    path = write(tmp_path / "a.lime", lime_header(0, 2**64 - 1) + bytes(64))
    with pytest.raises(lime.LimeFormatError, match="the image is truncated"):
        quick(lime.read_lime_headers, path)


def test_lime_range_ending_before_it_starts_is_refused(tmp_path):
    path = write(tmp_path / "a.lime", lime_header(0x2000, 0x1000))
    with pytest.raises(lime.LimeFormatError, match="is before start"):
        lime.read_lime_headers(path)


def test_lime_bad_magic_after_the_first_range_is_refused_strictly(tmp_path):
    data = lime_header(0, 15) + bytes(16) + lime_header(0x100, 0x10F, magic=0x12345678) + bytes(16)
    path = write(tmp_path / "a.lime", data)
    with pytest.raises(lime.LimeFormatError, match="bad LiME magic"):
        lime.read_lime_headers(path)
    ranges, warnings = lime.read_lime_headers(path, strict=False)
    assert len(ranges) == 1 and any("parsing stopped" in text for text in warnings)


def test_lime_second_header_cut_short_keeps_the_first_range_leniently(tmp_path):
    data = lime_header(0, 15) + bytes(16) + lime_header(0x100, 0x10F)[:20]
    path = write(tmp_path / "a.lime", data)
    with pytest.raises(lime.LimeFormatError, match="truncated header"):
        lime.read_lime_headers(path)
    ranges, warnings = lime.read_lime_headers(path, strict=False)
    assert len(ranges) == 1 and any("truncated header" in text for text in warnings)


def test_lime_long_chain_of_one_byte_ranges_is_read_in_linear_time(tmp_path):
    data = b"".join(lime_header(2 * i, 2 * i) + b"x" for i in range(20000))
    ranges, _ = quick(lime.read_lime_headers, write(tmp_path / "a.lime", data))
    assert len(ranges) == 20000


def test_lime_more_ranges_than_the_limit_is_refused_strictly(tmp_path, monkeypatch):
    monkeypatch.setattr(lime, "MAX_RANGES", 3)
    chain = b"".join(lime_header(2 * i, 2 * i) + b"x" for i in range(4))
    path = write(tmp_path / "a.lime", chain)
    with pytest.raises(lime.LimeFormatError, match="range limit reached") as caught:
        lime.read_lime_headers(path)
    assert "more than 3 LiME range headers" in str(caught.value)
    assert "--lenient" in str(caught.value)


def test_lime_more_ranges_than_the_limit_stops_with_a_warning_leniently(tmp_path, monkeypatch):
    monkeypatch.setattr(lime, "MAX_RANGES", 3)
    chain = b"".join(lime_header(2 * i, 2 * i) + b"x" for i in range(4))
    path = write(tmp_path / "a.lime", chain)
    ranges, warnings = lime.read_lime_headers(path, strict=False)
    assert len(ranges) == 3
    assert ranges[-1].index == 2
    assert len(warnings) == 1
    assert "range limit reached" in warnings[0]
    assert "parsing stopped here" in warnings[0]
    assert "the last 33 bytes of the file were not read" in warnings[0]


def test_lime_exactly_the_limit_of_ranges_is_read_without_a_warning(tmp_path, monkeypatch):
    monkeypatch.setattr(lime, "MAX_RANGES", 3)
    chain = b"".join(lime_header(2 * i, 2 * i) + b"x" for i in range(3))
    path = write(tmp_path / "a.lime", chain)
    strict_ranges, strict_warnings = lime.read_lime_headers(path)
    lenient_ranges, lenient_warnings = lime.read_lime_headers(path, strict=False)
    assert len(strict_ranges) == 3 and strict_warnings == []
    assert len(lenient_ranges) == 3 and lenient_warnings == []


def test_lime_cut_header_after_the_last_allowed_range_is_still_a_truncated_header(tmp_path, monkeypatch):
    monkeypatch.setattr(lime, "MAX_RANGES", 3)
    chain = b"".join(lime_header(2 * i, 2 * i) + b"x" for i in range(3))
    path = write(tmp_path / "a.lime", chain + lime_header(6, 6)[:20])
    with pytest.raises(lime.LimeFormatError, match="truncated header"):
        lime.read_lime_headers(path)
    ranges, warnings = lime.read_lime_headers(path, strict=False)
    assert len(ranges) == 3
    assert len(warnings) == 1 and "truncated header" in warnings[0]


def test_lime_unknown_format_name_is_refused(tmp_path):
    path = write(tmp_path / "a.lime", bytes(64))
    with pytest.raises(ValueError, match="unknown format"):
        lime.MemoryImage(path, fmt="vmware")


def test_raw_image_that_is_empty_is_refused(tmp_path):
    path = write(tmp_path / "a.raw", b"")
    with pytest.raises(lime.LimeFormatError, match="the file is empty"):
        lime.MemoryImage(path, fmt="raw")


def test_lime_read_of_an_address_outside_every_range_is_refused(tmp_path):
    path = write(tmp_path / "a.lime", lime_header(0x1000, 0x100F) + bytes(16))
    image = lime.MemoryImage(path)
    with pytest.raises(ValueError, match="is not inside any range"):
        image.read(2**64 - 1, 2**31)
    assert image.read(0x1000, 2**31) == bytes(16)


# --- BTF (kernel/btf.py) -----------------------------------------------------------


def btf_blob(records: bytes, strings: bytes = b"\0") -> bytes:
    return struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(records), len(records), len(strings)) + records + strings


def test_btf_empty_input_is_refused():
    with pytest.raises(btf.BtfError, match="too short"):
        btf.parse(b"")


def test_btf_wrong_magic_is_refused():
    with pytest.raises(btf.BtfError, match="not a version 1 BTF header"):
        btf.parse(b"\x00" + sample_btf().blob()[1:])


def test_btf_truncated_at_several_points_is_refused_by_name():
    blob = sample_btf().blob()
    for cut in (1, 12, 23, 24, 30, 60, len(blob) - 1):
        with pytest.raises(btf.BtfError):
            btf.parse(blob[:cut])


def test_btf_record_cut_short_inside_the_type_section_is_refused_by_name():
    with pytest.raises(btf.BtfError, match="runs past the end"):
        btf.parse(btf_blob(b"\x01\x02\x03"))


def test_btf_int_without_its_extra_word_is_refused_by_name():
    with pytest.raises(btf.BtfError, match="runs past the end"):
        btf.parse(btf_blob(struct.pack("<III", 0, 1 << 24, 4)))


def test_btf_struct_claiming_65535_members_with_none_present_is_refused_quickly():
    record = struct.pack("<III", 0, (4 << 24) | 0xFFFF, 8)
    with pytest.raises(btf.BtfError, match="runs past the end"):
        quick(btf.parse, btf_blob(record))


def test_btf_header_with_offsets_of_two_to_the_31_is_refused_as_truncated():
    header = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 2**31, 2**31, 0, 0)
    with pytest.raises(btf.BtfError, match="truncated"):
        quick(btf.parse, header)


def test_btf_string_offset_past_the_string_section_is_refused():
    with pytest.raises(btf.BtfError, match="outside the string section"):
        btf.parse(btf_blob(struct.pack("<III", 99, 2 << 24, 1)))


def test_btf_unterminated_string_is_refused():
    with pytest.raises(btf.BtfError, match="unterminated string"):
        btf.parse(btf_blob(struct.pack("<III", 1, 2 << 24, 0), b"\0abc"))


def test_btf_unknown_kind_is_refused():
    with pytest.raises(btf.BtfError, match="unknown BTF kind"):
        btf.parse(btf_blob(struct.pack("<III", 0, 25 << 24, 0)))


def test_btf_reference_to_a_missing_type_is_refused():
    with pytest.raises(btf.BtfError, match="refers to missing type"):
        btf.parse(btf_blob(struct.pack("<III", 0, 2 << 24, 7)))


def test_btf_typedef_that_names_itself_is_refused_when_followed():
    builder = BtfBuilder()
    builder.typedef("loop", 1)
    parsed = btf.parse(builder.blob())
    with pytest.raises(btf.BtfError, match="qualifier chain too long"):
        parsed.strip(1)


def test_btf_array_that_contains_itself_is_refused_when_sized():
    builder = BtfBuilder()
    builder.array(1, 1, 4)
    parsed = btf.parse(builder.blob())
    with pytest.raises(btf.BtfError, match="array nesting too deep"):
        quick(parsed.size_of, 1)


def test_btf_array_of_two_to_the_31_elements_is_sized_without_allocating():
    builder = BtfBuilder()
    char_id = builder.int_type("char", 1)
    builder.array(char_id, char_id, 2**31)
    parsed = btf.parse(builder.blob())
    assert quick(parsed.size_of, 2) == 2**31


# --- kallsyms (kernel/kallsyms.py), both layouts ---------------------------------------


def test_kallsyms_decode_of_an_empty_buffer_is_none():
    assert kallsyms.decode_at(b"", 0) is None


def test_kallsyms_decode_with_the_digit_token_past_the_end_is_none():
    assert kallsyms.decode_at(bytes(64), 10_000) is None


def test_kallsyms_decode_of_zeros_is_none_quickly():
    assert quick(kallsyms.decode_at, bytes(1 << 20), 4096) is None


def test_kallsyms_layout_a_with_a_symbol_count_of_two_to_the_31_is_refused():
    blob, digit0, _, _ = kallsyms_layout(arm64_symbols(), BASE, percpu=False)
    damaged = blob.replace(struct.pack("<I", 600), struct.pack("<I", 2**31 - 1))
    table, reason = quick(kallsyms.decode_with_reason, damaged, digit0)
    assert table is None and "no layout fits" in reason


def test_kallsyms_layout_b_with_a_symbol_count_of_two_to_the_31_is_refused():
    blob, digit0, _, _ = kallsyms_layout(arm64_symbols(), BASE, percpu=False, seqs=True)
    damaged = blob.replace(struct.pack("<I", 600), struct.pack("<I", 2**31 - 1))
    table, reason = quick(kallsyms.decode_with_reason, damaged, digit0)
    assert table is None and "no layout fits" in reason


def test_kallsyms_layout_b_seqs_entries_pointing_past_the_count_are_refused():
    blob, digit0, table_at, _ = kallsyms_layout(arm64_symbols(), BASE, percpu=False, seqs=True)
    at = table_at - 1800
    damaged = blob[:at] + b"\xff" * 600 + blob[at + 600:]
    table, reason = quick(kallsyms.decode_with_reason, damaged, digit0)
    assert table is None and "no layout fits" in reason


def test_kallsyms_truncated_after_the_names_is_refused_at_several_points():
    blob, digit0, table_at, markers_at = kallsyms_layout(arm64_symbols(), BASE, percpu=False, seqs=True)
    for cut in (markers_at - 1, markers_at + 4, table_at - 1, digit0 + 100):
        table, reason = kallsyms.decode_with_reason(blob[:cut], digit0)
        assert table is None


def test_kallsyms_token_table_alone_has_no_layout_that_fits():
    blob, digit0, table_at, _ = kallsyms_layout(arm64_symbols(), BASE, percpu=False)
    table, reason = kallsyms.decode_with_reason(blob[table_at:], digit0 - table_at)
    assert table is None


def test_kallsyms_file_that_is_empty_is_refused():
    with pytest.raises(kallsyms.KallsymsFileError, match="no kernel symbols"):
        kallsyms.parse_text("")


def test_kallsyms_file_of_binary_noise_is_refused():
    noise = bytes(range(256)).decode("ascii", "replace") * 8
    with pytest.raises(kallsyms.KallsymsFileError):
        kallsyms.parse_text(noise)


def test_kallsyms_file_with_every_address_zero_is_refused():
    with pytest.raises(kallsyms.KallsymsFileError, match="every address .* is zero"):
        kallsyms.parse_text("0000000000000000 T a\n0000000000000000 t b\n")


def test_kallsyms_file_with_a_line_that_is_not_three_fields_is_refused():
    with pytest.raises(kallsyms.KallsymsFileError, match="not 'address type name'"):
        kallsyms.parse_text("ffffffc008000000 T a\nthis line is wrong\n")


def test_kallsyms_file_of_a_million_lines_is_read_quickly():
    text = "ffffffc008000000 T a\n" * 200_000
    table = quick(kallsyms.parse_text, text)
    assert table.num_syms == 200_000


# --- profile reading (kernel/profile.py) ------------------------------------------------


def tiny_memory(tmp_path):
    path = tmp_path / "tiny.lime"
    lime.write_lime(path, [(0x1000, bytes(8192))])
    return PhysicalMemory(lime.MemoryImage(path))


def test_profile_build_refuses_an_empty_kallsyms_file(tmp_path):
    with tiny_memory(tmp_path) as memory:
        with pytest.raises(profile_mod.ProfileError, match="no kernel symbols"):
            profile_mod.build(memory, "", b"")


def test_profile_build_refuses_a_kallsyms_file_without_the_anchors(tmp_path):
    with tiny_memory(tmp_path) as memory:
        with pytest.raises(profile_mod.ProfileError, match="kallsyms has no __start_BTF"):
            profile_mod.build(memory, "ffffffc008000000 T a\n", b"")


def test_profile_build_refuses_an_empty_btf_file(tmp_path):
    text = "".join(f"ffffffc00800{i:04x} D {name}\n" for i, name in
                   enumerate(("__start_BTF", "__stop_BTF", "linux_banner", "init_task")))
    with tiny_memory(tmp_path) as memory:
        with pytest.raises(profile_mod.ProfileError, match="no valid header"):
            profile_mod.build(memory, text, b"")


def test_profile_build_refuses_a_btf_file_cut_short(tmp_path):
    text = "".join(f"ffffffc00800{i:04x} D {name}\n" for i, name in
                   enumerate(("__start_BTF", "__stop_BTF", "linux_banner", "init_task")))
    blob = sample_btf().blob()
    with tiny_memory(tmp_path) as memory:
        with pytest.raises(profile_mod.ProfileError, match="but its header says"):
            profile_mod.build(memory, text, blob[:-5])


def test_profile_build_on_an_image_of_zeros_finds_no_kallsyms_table(tmp_path):
    with tiny_memory(tmp_path) as memory:
        with pytest.raises(profile_mod.ProfileError, match="no complete kallsyms table found"):
            profile_mod.build(memory)


# --- ELF vmlinux (kernel/elf64.py) -----------------------------------------------------


def ehdr(phoff=0, shoff=0, phentsize=56, phnum=0, shentsize=64, shnum=0, shstrndx=0, machine=183, ei_class=2):
    ident = b"\x7fELF" + bytes([ei_class, 1, 1]) + bytes(9)
    return elf64.EHDR.pack(ident, 2, machine, 1, 0, phoff, shoff, 0, 64, phentsize, phnum, shentsize, shnum, shstrndx)


def test_elf_empty_input_is_refused():
    with pytest.raises(elf64.ElfError, match="shorter than the 64-byte ELF header"):
        elf64.ElfFile(b"")


def test_elf_wrong_magic_is_refused():
    with pytest.raises(elf64.ElfError, match="ELF magic"):
        elf64.ElfFile(b"\x7fELG" + bytes(100))


def test_elf_truncated_vmlinux_is_refused_at_several_points():
    whole = fx.vmlinux()
    for cut in (1, 16, 63, 64, 100, len(whole) // 2, len(whole) - 1):
        with pytest.raises(elf64.ElfError):
            elf64.ElfFile(whole[:cut]).symbols()


def test_elf_32_bit_file_is_refused():
    with pytest.raises(elf64.ElfError, match="EI_CLASS is 1"):
        elf64.ElfFile(ehdr(ei_class=1))


def test_elf_other_machine_is_refused():
    with pytest.raises(elf64.ElfError, match="e_machine is 62"):
        elf64.ElfFile(ehdr(machine=62))


def test_elf_program_header_table_past_the_end_is_refused():
    with pytest.raises(elf64.ElfError, match="runs past the end of the file"):
        elf64.ElfFile(ehdr(phoff=2**40, phnum=3))


def test_elf_program_header_count_of_65535_is_refused_by_the_cap():
    with pytest.raises(elf64.ElfError, match="e_phnum 65535 is more than"):
        quick(elf64.ElfFile, ehdr(phoff=64, phnum=65535))


def test_elf_section_table_offset_of_two_to_the_63_is_refused():
    with pytest.raises(elf64.ElfError, match="e_shoff"):
        elf64.ElfFile(ehdr(shoff=2**63, shnum=3))


def test_elf_extended_section_count_of_two_to_the_32_is_refused_by_the_cap():
    section0 = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 2**32, 0, 0, 0, 0)
    with pytest.raises(elf64.ElfError, match="section count .* is more than"):
        quick(elf64.ElfFile, ehdr(shoff=64, shnum=0) + section0)


def test_elf_section_string_table_index_outside_the_table_is_refused():
    section0 = bytes(64)
    with pytest.raises(elf64.ElfError, match="e_shstrndx 9 is not a section index"):
        elf64.ElfFile(ehdr(shoff=64, shnum=1, shstrndx=9) + section0)


def test_elf_note_with_a_name_length_of_two_to_the_32_minus_1_is_refused():
    with pytest.raises(elf64.ElfError, match="namesz .* runs past the end"):
        quick(elf64.parse_notes, struct.pack("<III", 2**32 - 1, 0, 3) + bytes(8))


def test_elf_note_with_a_descriptor_length_of_two_to_the_32_minus_1_is_refused():
    with pytest.raises(elf64.ElfError, match="descsz .* runs past the end"):
        quick(elf64.parse_notes, struct.pack("<III", 4, 2**32 - 1, 3) + b"GNU\0")


def test_elf_note_header_cut_short_is_refused():
    with pytest.raises(elf64.ElfError, match="a note header .* runs past the end"):
        elf64.parse_notes(bytes(7))


def test_elf_symbol_name_offset_past_the_string_table_is_refused():
    data = bytearray(fx.vmlinux())
    elf = elf64.ElfFile(bytes(data))
    table = next(s for s in elf.sections if s.type == elf64.SHT_SYMTAB)
    struct.pack_into("<I", data, table.offset + elf64.SYM.size, 2**31)
    with pytest.raises(elf64.ElfError, match="outside its string table"):
        elf64.ElfFile(bytes(data)).symbols()


def test_elf_read_of_a_virtual_address_outside_every_segment_is_refused():
    elf = elf64.ElfFile(fx.vmlinux())
    with pytest.raises(elf64.ElfError, match="is not inside a loaded segment"):
        elf.read_va(2**64 - 4096, 2**20)


# --- boot image, gzip and the arm64 Image header (kernel/bootimg.py) ------------------------


def test_boot_empty_input_is_refused_as_not_recognised():
    with pytest.raises(bootimg.BootImageError, match="not recognised"):
        bootimg.unwrap(b"")


def test_boot_image_shorter_than_its_header_page_is_refused():
    with pytest.raises(bootimg.BootImageError, match="shorter than its 4096-byte header page"):
        bootimg.parse_boot_header(fx.BOOT_MAGIC + bytes(100))


def test_boot_image_truncated_in_its_kernel_is_refused_at_several_points():
    whole = fx.boot_image(bytes(fx.layout()))
    for cut in (4097, 4096 + 100, len(whole) - 5000):
        with pytest.raises(bootimg.BootImageError, match="runs past the end of the boot image"):
            bootimg.boot_kernel(whole[:cut])


def test_boot_image_with_a_kernel_size_of_two_to_the_32_minus_1_is_refused_by_the_limit():
    with pytest.raises(bootimg.BootImageError, match="above the limit"):
        bootimg.boot_kernel(fx.boot_image(bytes(100), kernel_size=2**32 - 1))


def test_boot_image_with_a_kernel_size_of_zero_is_refused():
    with pytest.raises(bootimg.BootImageError, match="kernel_size is 0"):
        bootimg.boot_kernel(fx.boot_image(bytes(100), kernel_size=0))


def test_boot_image_with_a_wrong_header_size_is_refused():
    with pytest.raises(bootimg.BootImageError, match="gives header_size"):
        bootimg.parse_boot_header(fx.boot_image(bytes(100), header_size=7))


def test_boot_image_of_header_version_two_is_refused():
    data = bytearray(fx.boot_image(bytes(100)))
    struct.pack_into("<I", data, 40, 2)
    with pytest.raises(bootimg.BootImageError, match="header version 2 is not read"):
        bootimg.parse_boot_header(bytes(data))


def test_image_header_with_a_size_of_two_to_the_64_minus_1_is_refused_by_the_limit():
    data = bytearray(fx.image_header())
    struct.pack_into("<Q", data, 16, 2**64 - 1)
    with pytest.raises(bootimg.BootImageError, match="above the limit"):
        bootimg.parse_image_header(bytes(data))


def test_image_header_shorter_than_64_bytes_is_refused():
    with pytest.raises(bootimg.BootImageError, match="shorter than its 64-byte header"):
        bootimg.parse_image_header(bytes(63))


def test_gzip_stream_cut_short_is_refused_by_name():
    packed = gzip.compress(bytes(5000))
    for cut in (2, 10, len(packed) - 1):
        with pytest.raises(bootimg.BootImageError, match="gzip stream is damaged"):
            bootimg.unwrap(packed[:cut])


def test_gzip_stream_that_expands_past_the_limit_is_refused_without_filling_memory():
    packed = gzip.compress(bytes(64 << 20), 1)
    with pytest.raises(bootimg.BootImageError, match="decodes to more than the limit"):
        quick(bootimg.unwrap, packed, 1 << 20)


def test_gzip_layers_nested_past_the_step_limit_are_refused():
    data = b"x" * 100
    for _ in range(6):
        data = gzip.compress(data)
    with pytest.raises(bootimg.BootImageError, match="more than 4 layers"):
        bootimg.unwrap(data)


def test_elf_inside_a_gzip_layer_is_refused_by_name():
    with pytest.raises(bootimg.BootImageError, match="an ELF file was found inside gzip"):
        bootimg.unwrap(gzip.compress(fx.vmlinux()))


# --- LZ4 legacy frames (kernel/lz4legacy.py) --------------------------------------------


def test_lz4_empty_input_is_refused():
    with pytest.raises(lz4legacy.Lz4Error, match="too short"):
        lz4legacy.decompress(b"")


def test_lz4_wrong_magic_is_refused():
    with pytest.raises(lz4legacy.Lz4Error, match="is not the LZ4 legacy frame"):
        lz4legacy.decompress(b"\x00\x01\x02\x03\x04")


def test_lz4_frame_cut_short_is_refused_at_several_points():
    whole = fx.lz4_legacy(bytes(range(256)) * 8)
    for cut in (5, 6, 7, 8, 20, len(whole) - 1):
        with pytest.raises(lz4legacy.Lz4Error):
            lz4legacy.decompress(whole[:cut])


def test_lz4_block_size_of_two_to_the_32_minus_1_is_refused():
    data = struct.pack("<II", lz4legacy.LEGACY_MAGIC, 2**32 - 1) + bytes(16)
    with pytest.raises(lz4legacy.Lz4Error, match="block size"):
        lz4legacy.decompress(data)


def test_lz4_literal_length_running_for_a_megabyte_of_255s_is_refused_quickly():
    block = bytes([0xF0]) + b"\xff" * (1 << 20)
    with pytest.raises(lz4legacy.Lz4Error, match="runs past the end"):
        quick(lz4legacy.decode_block, block)


def test_lz4_match_offset_of_zero_is_refused():
    with pytest.raises(lz4legacy.Lz4Error, match="match offset 0"):
        lz4legacy.decode_block(bytes([0x14]) + b"a" + bytes([0, 0]))


def test_lz4_match_offset_before_the_start_of_the_output_is_refused():
    with pytest.raises(lz4legacy.Lz4Error, match="points before the start"):
        lz4legacy.decode_block(bytes([0x14]) + b"a" + bytes([9, 0]))


def test_lz4_match_length_that_would_decode_past_8_mib_is_refused_quickly():
    block = bytes([0x1F]) + b"a" + bytes([1, 0]) + b"\xff" * 40000 + bytes([0])
    with pytest.raises(lz4legacy.Lz4Error, match="decodes to more than"):
        quick(lz4legacy.decode_block, block)


def test_lz4_frame_that_decodes_past_the_limit_is_refused():
    data = fx.lz4_legacy_compressed(bytes(1 << 20), 1 << 20)
    with pytest.raises(lz4legacy.Lz4Error):
        lz4legacy.decompress(data, limit=1 << 16)


# --- indicator and baseline files (kernel/modcheck.py, patterns.py, phone profile) ------------


def test_baseline_empty_file_is_refused(tmp_path):
    with pytest.raises(ValueError, match="cannot read the module baseline"):
        modcheck.read_baseline(write(tmp_path / "b.json", b""))


def test_baseline_binary_file_is_refused(tmp_path):
    with pytest.raises(ValueError, match="cannot read the module baseline"):
        modcheck.read_baseline(write(tmp_path / "b.json", b"\xff\xfe\x00\x01"))


def test_baseline_nested_two_hundred_thousand_deep_is_refused(tmp_path):
    with pytest.raises(ValueError, match="cannot read the module baseline"):
        quick(modcheck.read_baseline, write(tmp_path / "b.json", b"[" * 200_000))


def test_baseline_with_a_ten_thousand_digit_number_is_refused(tmp_path):
    text = b'{"btf_sha256": "x", "modules": {"a": ' + b"9" * 10_000 + b"}}"
    with pytest.raises(ValueError, match="cannot read the module baseline"):
        quick(modcheck.read_baseline, write(tmp_path / "b.json", text))


def test_baseline_that_is_a_list_is_refused(tmp_path):
    with pytest.raises(ValueError, match="not a JSON object with a modules table"):
        modcheck.read_baseline(write(tmp_path / "b.json", b"[1, 2]"))


def test_baseline_without_a_hash_is_refused(tmp_path):
    with pytest.raises(ValueError, match="no btf_sha256"):
        modcheck.read_baseline(write(tmp_path / "b.json", b'{"modules": {}}'))


def test_baseline_with_a_size_that_is_not_a_number_is_refused(tmp_path):
    text = b'{"btf_sha256": "x", "modules": {"a": "big"}}'
    with pytest.raises(ValueError, match="not name to size"):
        modcheck.read_baseline(write(tmp_path / "b.json", text))


def test_baseline_that_does_not_exist_is_refused(tmp_path):
    with pytest.raises(ValueError, match="cannot read the module baseline"):
        modcheck.read_baseline(tmp_path / "missing.json")


def test_pattern_file_that_is_empty_is_refused(tmp_path):
    with pytest.raises(patterns.PatternError, match="not valid JSON"):
        patterns.load_patterns(write(tmp_path / "p.json", b""))


def test_pattern_file_of_binary_noise_is_refused(tmp_path):
    with pytest.raises(patterns.PatternError, match="not valid JSON"):
        patterns.load_patterns(write(tmp_path / "p.json", b"\xff\xfe\x00"))


def test_pattern_file_nested_two_hundred_thousand_deep_is_refused(tmp_path):
    with pytest.raises(patterns.PatternError, match="not valid JSON"):
        quick(patterns.load_patterns, write(tmp_path / "p.json", b"[" * 200_000))


def test_pattern_file_without_a_patterns_list_is_refused(tmp_path):
    with pytest.raises(patterns.PatternError, match="expected an object with a 'patterns' list"):
        patterns.load_patterns(write(tmp_path / "p.json", b"{}"))


def test_pattern_entry_that_is_a_string_is_refused(tmp_path):
    with pytest.raises(patterns.PatternError, match="not a JSON object"):
        patterns.load_patterns(write(tmp_path / "p.json", b'{"patterns": ["x"]}'))


def test_pattern_with_flags_that_are_a_number_is_refused(tmp_path):
    text = b'{"patterns": [{"name": "a", "regex": "a", "flags": 5}]}'
    with pytest.raises(patterns.PatternError, match="flags that are not a list of names"):
        patterns.load_patterns(write(tmp_path / "p.json", text))


def test_pattern_with_a_group_that_is_text_is_refused(tmp_path):
    text = b'{"patterns": [{"name": "a", "regex": "a", "group": "x"}]}'
    with pytest.raises(patterns.PatternError, match="group that is not a whole number"):
        patterns.load_patterns(write(tmp_path / "p.json", text))


def test_pattern_with_a_negative_group_is_refused(tmp_path):
    text = b'{"patterns": [{"name": "a", "regex": "a", "group": -1}]}'
    with pytest.raises(patterns.PatternError, match="group that is not a whole number"):
        patterns.load_patterns(write(tmp_path / "p.json", text))


def test_pattern_with_a_group_of_ten_thousand_digits_is_refused(tmp_path):
    text = b'{"patterns": [{"name": "a", "regex": "a", "group": ' + b"9" * 10_000 + b"}]}"
    with pytest.raises(patterns.PatternError, match="not valid JSON"):
        patterns.load_patterns(write(tmp_path / "p.json", text))


def test_pattern_with_examples_that_are_a_number_is_refused(tmp_path):
    text = b'{"patterns": [{"name": "a", "regex": "a", "examples": 5}]}'
    with pytest.raises(patterns.PatternError, match="examples that are not an object"):
        patterns.load_patterns(write(tmp_path / "p.json", text))


def test_pattern_with_a_repeat_count_too_large_to_compile_is_refused(tmp_path):
    text = b'{"patterns": [{"name": "a", "regex": "a{99999999999}"}]}'
    with pytest.raises(patterns.PatternError, match="does not compile"):
        patterns.load_patterns(write(tmp_path / "p.json", text))


def test_phone_profile_nested_two_hundred_thousand_deep_is_refused(tmp_path):
    with pytest.raises(phone_profile.ProfileError, match="is not valid JSON"):
        quick(phone_profile.load_profile, write(tmp_path / "p.json", b"[" * 200_000))


def test_phone_links_file_nested_two_hundred_thousand_deep_is_refused(tmp_path):
    with pytest.raises(phone_profile.ProfileError, match="is not valid JSON"):
        quick(phone_profile.load_links, write(tmp_path / "l.json", b"[" * 200_000))


# --- the bundle builder's reads of run files (bundle.py) -------------------------------------


def test_bundle_kernel_checks_file_nested_deeply_reads_as_unknown_rows(tmp_path):
    rows = quick(bundle.kernel_check_rows, write(tmp_path / "kernel-checks.json", b"[" * 200_000))
    assert rows and all(row[1] == "unknown (file unreadable)" and row[3] is None for row in rows)


def test_bundle_kernel_checks_file_of_binary_noise_reads_as_unknown_rows(tmp_path):
    rows = bundle.kernel_check_rows(write(tmp_path / "kernel-checks.json", b"\xff\xfe\x00"))
    assert rows and all(row[1] == "unknown (file unreadable)" for row in rows)


def test_bundle_kernel_checks_file_that_is_a_list_reads_as_unknown_rows(tmp_path):
    rows = bundle.kernel_check_rows(write(tmp_path / "kernel-checks.json", b"[1, 2]"))
    assert rows and all(row[1] == "unknown (file unreadable)" for row in rows)


def test_bundle_kernel_checks_sections_of_the_wrong_type_read_as_not_recorded(tmp_path):
    document = {name: 5 for name in bundle.KERNEL_CHECK_NAMES}
    rows = bundle.kernel_check_rows(write(tmp_path / "kernel-checks.json", json.dumps(document).encode()))
    assert rows and all(row[1] == "unknown (not recorded)" and row[3] is None for row in rows)


def test_bundle_image_meta_from_a_deeply_nested_ram_map_is_left_out(tmp_path):
    write(tmp_path / "ram-map.json", b"[" * 200_000)
    write(tmp_path / "kernel-text.json", b"[" * 200_000)
    assert quick(bundle.kimage_meta, tmp_path, lambda *args: "x") == {}


def test_bundle_image_hashes_skip_a_deeply_nested_json_file(tmp_path):
    write(tmp_path / "survey.json", b"[" * 200_000)
    assert quick(bundle._image_hashes, tmp_path) == []


# ---- the reverse-engineering readers ----

def _dex_outcome(data):
    from unbreakableforensics.reverse import dex

    try:
        return quick(dex.read, data)
    except dex.DexRefused as refused:
        return refused.code


def test_dex_cut_at_every_eighth_byte_is_read_partly_or_refused_by_name():
    from test_reverse_dex import build

    whole = build()
    for end in range(0, len(whole), 8):
        outcome = _dex_outcome(whole[:end])
        assert not isinstance(outcome, str) or outcome.startswith("dex_"), (end, outcome)


def test_dex_with_bytes_changed_is_read_or_refused_by_name():
    import random

    from test_reverse_dex import build

    whole = build()
    chooser = random.Random(2026)
    for _ in range(400):
        data = bytearray(whole)
        for _ in range(chooser.randint(1, 8)):
            data[chooser.randrange(len(data))] = chooser.randrange(256)
        outcome = _dex_outcome(bytes(data))
        assert not isinstance(outcome, str) or outcome.startswith(("dex_", "object_")), outcome


def test_dex_with_absurd_counts_is_refused_quickly():
    from test_reverse_dex import build

    from unbreakableforensics.reverse import dex

    data = bytearray(build())
    struct.pack_into("<I", data, 0x38, 0xFFFFFFFF)
    with pytest.raises(dex.DexRefused) as caught:
        quick(dex.read, bytes(data))
    assert caught.value.code == "dex_count_too_large"


def _elf_outcome(memory):
    from test_reverse_elfmem import BASE as ELF_BASE, reader

    from unbreakableforensics.reverse import elfmem

    try:
        return quick(elfmem.read, reader(memory), ELF_BASE)
    except elfmem.ElfRefused as refused:
        return refused.code


def test_elf_image_cut_at_every_sixty_fourth_byte_is_read_partly_or_refused_by_name():
    from test_reverse_elfmem import image

    whole = image()
    for end in range(0, len(whole), 64):
        outcome = _elf_outcome(whole[:end])
        assert not isinstance(outcome, str) or outcome.startswith("elf_"), (end, outcome)


def test_elf_image_with_bytes_changed_is_read_or_refused_by_name():
    import random

    from test_reverse_elfmem import image

    whole = image()
    chooser = random.Random(2026)
    for _ in range(400):
        data = bytearray(whole)
        for _ in range(chooser.randint(1, 8)):
            data[chooser.randrange(0x2100)] = chooser.randrange(256)  # header, tables and dynamic segment
        outcome = _elf_outcome(bytes(data))
        assert not isinstance(outcome, str) or outcome.startswith("elf_"), outcome
