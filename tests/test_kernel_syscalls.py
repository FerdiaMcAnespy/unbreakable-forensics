"""Tests for the system call table indicator.

Every input is a small synthetic kernel built by the test itself: a flat
buffer for the kernel image, a fake profile with a few symbols and a fake
context for the page-table copy. Nothing here comes from a real capture.
"""

import struct
import types

from unbreakableforensics.kernel import kallsyms
from unbreakableforensics.kernel import syscalls
from unbreakableforensics.kernel.modules import Module

BASE = 0xFFFF800008000000
STEXT = BASE + 0x1000
ETEXT = BASE + 0x9000
TABLE = BASE + 0x10000
COMPAT = BASE + 0x12000
MODULE_BASE = 0xFFFF800010000000
UNMAPPED = 0xFFFF800020000000
FUNCTIONS = 16
LENGTH_61 = 451


class FakeMemory:
    def __init__(self, buffer):
        self.buffer = buffer

    def read(self, address, length):
        if address < 0 or address + length > len(self.buffer):
            raise ValueError("outside the image")
        return bytes(self.buffer[address:address + length])


class FakeCtx:
    def __init__(self, buffer, readable=True):
        self.buffer = buffer
        self.readable = readable

    def read_kva(self, va, length):
        pa = va - BASE
        if not self.readable or pa < 0 or pa + length > len(self.buffer):
            return None
        return bytes(self.buffer[pa:pa + length])


def function_address(index):
    return STEXT + 0x100 + 0x100 * (index % FUNCTIONS)


def make_symbols(extra=None, compat=False, table=True):
    symbols = {"_stext": STEXT, "_etext": ETEXT}
    for i in range(FUNCTIONS):
        symbols[f"__arm64_sys_call{i}"] = function_address(i)
    if table:
        symbols["sys_call_table"] = TABLE
    if compat:
        symbols["compat_sys_call_table"] = COMPAT
    symbols.update(extra or {})
    return symbols


def make_profile(symbols, release="6.1.99-android14", buffer=None):
    buffer = buffer if buffer is not None else bytearray(0x20000)
    table = [kallsyms.Symbol(address, "T", name) for name, address in symbols.items()]
    banner = f"Linux version {release} (build@host) #1 SMP\n".encode()
    return types.SimpleNamespace(
        memory=FakeMemory(buffer), symbols=symbols, image_offset=BASE, banner=banner,
        kallsyms=types.SimpleNamespace(symbols=table),
        image_pa=lambda va: va - BASE), buffer


def write_table(buffer, address, count, targets=None):
    for i in range(count):
        target = (targets or {}).get(i, function_address(i))
        struct.pack_into("<Q", buffer, address - BASE + 8 * i, target)


def clean_kernel(**kwargs):
    profile, buffer = make_profile(make_symbols(**kwargs))
    write_table(buffer, TABLE, LENGTH_61)
    return profile, buffer


def module_list():
    return [Module("evil_mod", 0, MODULE_BASE, 0x4000)]


def test_a_clean_table_in_kernel_text_finds_no_indicator():
    profile, buffer = clean_kernel()
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    native = result["tables"][0]
    assert native["length"] == 451
    assert "6.1" in native["length_basis"]
    assert native["flagged"] == 0
    assert native["weak_flags"] == 0
    assert native["copies_differ"] is False
    assert native["notes"] == []
    assert "This is an indicator to investigate, not proof of compromise." in result["sentences"]
    assert "The capture was taken through the captured system's own kernel; a rootkit could have hidden from it." in result["sentences"]


def test_an_entry_pointing_into_a_module_is_flagged_with_the_module_name():
    profile, buffer = clean_kernel()
    write_table(buffer, TABLE, LENGTH_61, {5: MODULE_BASE + 0x40})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=module_list())
    assert result["status"] == "found an indicator"
    row = result["tables"][0]["rows"][5]
    assert row["classification"] == "module evil_mod"
    assert row["flag"] == "flagged"


def test_an_entry_pointing_at_an_unmapped_address_is_not_explained():
    profile, buffer = clean_kernel()
    write_table(buffer, TABLE, LENGTH_61, {7: UNMAPPED})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=module_list())
    assert result["status"] == "found an indicator"
    row = result["tables"][0]["rows"][7]
    assert row["classification"] == "not explained"
    assert row["flag"] == "flagged"


def test_a_cfi_jump_table_stub_in_kernel_text_is_accepted():
    symbols = make_symbols({"__arm64_sys_read.cfi_jt": STEXT + 0x2000})
    profile, buffer = make_profile(symbols)
    write_table(buffer, TABLE, LENGTH_61, {3: STEXT + 0x2000})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    row = result["tables"][0]["rows"][3]
    assert row["classification"] == "kernel text"
    assert row["flag"] == ""


def test_an_entry_into_the_middle_of_a_syscall_function_is_a_weaker_flag():
    profile, buffer = clean_kernel()
    write_table(buffer, TABLE, LENGTH_61, {3: function_address(3) + 0x40})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    native = result["tables"][0]
    row = native["rows"][3]
    assert row["classification"] == "kernel text"
    assert row["symbol"] == "__arm64_sys_call3+0x40"
    assert row["flag"] == "points inside a function, not at its start"
    assert native["weak_flags"] == 1
    assert native["flagged"] == 0
    assert result["status"] == "none found in what was read"


def test_a_target_equal_to_etext_is_not_kernel_text():
    profile, buffer = clean_kernel()
    write_table(buffer, TABLE, LENGTH_61, {6: ETEXT})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    row = result["tables"][0]["rows"][6]
    assert row["classification"] == "not explained"
    assert row["flag"] == "flagged"
    assert result["status"] == "found an indicator"


def test_a_target_at_the_end_of_a_module_is_not_that_module():
    profile, buffer = clean_kernel()
    write_table(buffer, TABLE, LENGTH_61, {8: MODULE_BASE + 0x4000})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=module_list())
    row = result["tables"][0]["rows"][8]
    assert row["classification"] == "not explained"
    assert row["flag"] == "flagged"


def test_only_the_page_table_copy_unreadable_uses_the_image_copy_and_notes_it():
    profile, buffer = clean_kernel()
    write_table(buffer, TABLE, LENGTH_61, {9: UNMAPPED})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer, readable=False), modules=[])
    native = result["tables"][0]
    assert native["notes"] == ["the page-table copy could not be read; the kernel image copy was used"]
    assert native["length"] == LENGTH_61
    assert native["copies_differ"] is False
    assert native["rows"][9]["classification"] == "not explained"
    assert result["status"] == "found an indicator"


def test_missing_etext_is_unknown():
    symbols = make_symbols()
    del symbols["_etext"]
    profile, buffer = make_profile(symbols)
    write_table(buffer, TABLE, LENGTH_61)
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert result["reason"] == "_stext or _etext is not in the recovered kallsyms"
    assert result["tables"][0]["rows"] == []


def test_release_6_10_does_not_use_the_6_1_length():
    symbols = make_symbols({"after_table": TABLE + 8 * 10})
    profile, buffer = make_profile(symbols, release="6.10.5-android15")
    write_table(buffer, TABLE, 10)
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    native = result["tables"][0]
    assert native["length"] == 10
    assert native["length_basis"] == "gap to the next kallsyms symbol divided by 8"
    assert syscalls.expected_length("6.10.5-android15") is None


def test_a_kernel_text_target_with_an_unexpected_name_is_a_weaker_flag():
    symbols = make_symbols({"hidden_handler": STEXT + 0x3000})
    profile, buffer = make_profile(symbols)
    write_table(buffer, TABLE, LENGTH_61, {2: STEXT + 0x3000})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert result["tables"][0]["rows"][2]["flag"] == "unexpected name"
    assert result["tables"][0]["weak_flags"] == 1
    assert result["status"] == "none found in what was read"


def test_differing_physical_and_translated_copies_are_reported():
    profile, buffer = clean_kernel()
    translated = bytearray(buffer)
    struct.pack_into("<Q", translated, TABLE - BASE + 8 * 4, function_address(9))
    result = syscalls.check_syscall_table(profile, FakeCtx(translated), modules=[])
    native = result["tables"][0]
    assert native["copies_differ"] is True
    assert native["differing_entries"] == [4]
    assert "differ" in result["summary"]


def test_a_missing_compat_table_is_stated():
    profile, buffer = clean_kernel()
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    compat = result["tables"][1]
    assert compat["status"] == "no 32-bit table"
    assert compat["reason"] == "no 32-bit table (kernel built without compat)"
    assert "no 32-bit table (kernel built without compat)" in result["summary"]


def test_padding_after_a_known_length_compat_table_is_not_flagged():
    symbols = make_symbols(compat=True, extra={"after_compat": COMPAT + 8 * (LENGTH_61 + 6)})
    profile, buffer = make_profile(symbols)
    write_table(buffer, TABLE, LENGTH_61)
    write_table(buffer, COMPAT, LENGTH_61)
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    compat = result["tables"][1]
    assert compat["length"] == LENGTH_61
    assert "__NR_compat_syscalls" in compat["length_basis"]
    assert compat["flagged"] == 0
    assert result["status"] == "none found in what was read"


def test_a_compat_table_of_a_known_release_still_flags_a_bad_entry():
    symbols = make_symbols(compat=True)
    profile, buffer = make_profile(symbols)
    write_table(buffer, TABLE, LENGTH_61)
    write_table(buffer, COMPAT, LENGTH_61, {1: UNMAPPED})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert result["tables"][1]["rows"][1]["classification"] == "not explained"
    assert result["status"] == "found an indicator"


def test_a_compat_table_of_an_unknown_release_is_unknown_not_a_guess():
    symbols = make_symbols({"after_compat": COMPAT + 8 * 4}, compat=True)
    profile, buffer = make_profile(symbols, release="6.6.1")
    write_table(buffer, TABLE, 8)
    write_table(buffer, COMPAT, 4)
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    compat = result["tables"][1]
    assert compat["status"] == "unknown"
    assert compat["rows"] == []
    assert compat["reason"] == "32-bit table length not known for this release"
    assert "compat: unknown (32-bit table length not known for this release)" in result["summary"]


def test_a_32_bit_arm_profile_is_unknown_for_both_tables():
    profile, buffer = clean_kernel(compat=True)
    profile.arch = types.SimpleNamespace(name="arm32")
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert result["summary"] == "unknown (this check is written for arm64 phones)"
    assert [t["status"] for t in result["tables"]] == ["unknown", "unknown"]
    assert all(t["rows"] == [] and t["flagged"] == 0 for t in result["tables"])


def test_a_missing_sys_call_table_symbol_is_unknown_with_the_reason():
    profile, buffer = make_profile(make_symbols(table=False))
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert "sys_call_table is not in the recovered kallsyms" in result["reason"]
    assert result["summary"].startswith("unknown (")


def test_unreadable_memory_is_unknown_not_a_guess():
    symbols = make_symbols()
    profile, _ = make_profile(symbols, buffer=bytearray(0x100))
    result = syscalls.check_syscall_table(profile, FakeCtx(bytearray(0x100)), modules=[])
    assert result["status"] == "unknown"
    assert "could not be read" in result["reason"]


def test_a_5_15_kernel_uses_449_entries():
    profile, buffer = make_profile(make_symbols(), release="5.15.123-android13")
    write_table(buffer, TABLE, 449)
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert result["tables"][0]["length"] == 449


def test_another_release_uses_the_gap_and_records_it():
    symbols = make_symbols({"after_table": TABLE + 8 * 10})
    profile, buffer = make_profile(symbols, release="6.6.1")
    write_table(buffer, TABLE, 10)
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    native = result["tables"][0]
    assert native["length"] == 10
    assert native["length_basis"] == "gap to the next kallsyms symbol divided by 8"


def test_result_rows_hold_one_row_per_entry_and_one_per_unchecked_table():
    profile, buffer = clean_kernel()
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    rows = syscalls.result_rows(result)
    assert len(rows) == LENGTH_61 + 1
    assert rows[-1]["table"] == "compat"
    assert rows[-1]["detail"] == "no 32-bit table (kernel built without compat)"
    assert rows[0]["copies_differ"] == "no"


# ---- x86_64 ----

LENGTH_X86_68 = 462


def x86_kernel(targets=None, extra=None, release="6.8.0-147-generic"):
    symbols = {"_stext": STEXT, "_etext": ETEXT, "sys_call_table": TABLE}
    for i in range(FUNCTIONS):
        symbols[f"__x64_sys_call{i}"] = function_address(i)
    symbols.update(extra or {})
    profile, buffer = make_profile(symbols, release=release)
    profile.arch = types.SimpleNamespace(name="x86_64")
    write_table(buffer, TABLE, LENGTH_X86_68 + 2, targets)
    # zero words after the table, as in an earlier session capture; they must not be read as entries
    struct.pack_into("<QQ", buffer, TABLE - BASE + 8 * LENGTH_X86_68, 0, 0)
    return profile, buffer


def put(buffer, address, data):
    buffer[address - BASE:address - BASE + len(data)] = data


def test_a_clean_x86_64_6_8_table_finds_no_indicator():
    profile, buffer = x86_kernel()
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    native = result["tables"][0]
    assert result["status"] == "none found in what was read"
    assert native["length"] == 462
    assert "syscall_64.tbl" in native["length_basis"]
    assert native["flagged"] == 0
    assert native["weak_flags"] == 0
    assert result["tables"][1]["status"] == "no 32-bit table"


def test_one_redirected_x86_64_entry_is_flagged_with_the_module_name():
    profile, buffer = x86_kernel({39: MODULE_BASE + 0x80})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=module_list())
    native = result["tables"][0]
    assert result["status"] == "found an indicator"
    assert native["flagged"] == 1
    row = native["rows"][39]
    assert row["classification"] == "module evil_mod"
    assert row["flag"] == "flagged"


def test_an_x86_64_release_with_no_known_length_is_unknown_not_a_gap():
    profile, buffer = x86_kernel(release="6.9.1", extra={"after": TABLE + 8 * 464})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert result["reason"] == "x86_64 table length not known for this release"


def test_x64_sys_call_is_stated_in_the_notes_and_summary():
    profile, buffer = x86_kernel(extra={"x64_sys_call": STEXT + 0x4000})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    assert syscalls.X86_SWITCH_NOTE in result["notes"]
    assert "not redirect them" in result["summary"]


def test_an_int3_at_an_x86_64_target_start_is_a_weaker_flag():
    profile, buffer = x86_kernel()
    put(buffer, function_address(4), b"\xcc\x1f\x44\x00\x00")
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    row = result["tables"][0]["rows"][4]
    assert row["flag"] == "int3 at the start"
    assert "kprobe" in row["detail"]
    assert result["status"] == "none found in what was read"
    assert result["tables"][0]["weak_flags"] == 462 // FUNCTIONS + 1


def test_a_call_after_endbr64_is_decoded_as_a_weaker_flag():
    profile, buffer = x86_kernel()
    site = function_address(5)
    put(buffer, site, b"\xf3\x0f\x1e\xfa\xe8" + struct.pack("<i", (MODULE_BASE + 0x10) - (site + 9)))
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=module_list())
    row = result["tables"][0]["rows"][5]
    assert row["flag"] == "call at the start"
    assert row["detail"].startswith(f"CALL at +4 to 0x{MODULE_BASE + 0x10:016x} (module evil_mod")
    assert result["status"] == "none found in what was read"


def test_a_jump_out_of_kernel_text_at_a_target_start_is_flagged():
    profile, buffer = x86_kernel()
    site = function_address(6)
    put(buffer, site, b"\xe9" + struct.pack("<i", UNMAPPED - (site + 5)))
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    row = result["tables"][0]["rows"][6]
    assert row["flag"] == "flagged"
    assert row["detail"] == f"JMP at +0 to 0x{UNMAPPED:016x} (not explained)"
    assert result["status"] == "found an indicator"


def test_a_present_ia32_table_is_checked_with_its_own_length():
    profile, buffer = x86_kernel(extra={"ia32_sys_call_table": COMPAT}, release="6.6.30")
    write_table(buffer, TABLE, 454)
    write_table(buffer, COMPAT, 453, {2: UNMAPPED})
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    compat = result["tables"][1]
    assert compat["symbol"] == "ia32_sys_call_table"
    assert compat["length"] == 453
    assert compat["rows"][2]["classification"] == "not explained"
    assert result["status"] == "found an indicator"


def test_a_not_explained_call_destination_is_not_named_after_a_distant_symbol():
    destination = MODULE_BASE + 0x8000
    profile, buffer = x86_kernel(extra={"far_symbol": destination - 0x100})
    site = function_address(7)
    put(buffer, site, b"\xe8" + struct.pack("<i", destination - (site + 5)))
    result = syscalls.check_syscall_table(profile, FakeCtx(buffer), modules=[])
    row = result["tables"][0]["rows"][7]
    assert row["flag"] == "call at the start"
    assert row["detail"].startswith(f"CALL at +0 to 0x{destination:016x} (not explained):")
