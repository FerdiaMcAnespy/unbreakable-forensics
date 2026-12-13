"""The per-build kernel fingerprint: make it from a clean kernel, then check a capture against it.

Every input is synthetic (tests/kernel_text_fixture.py and the standard
kernel of test_kernel_textcmp.py). Expected words are constants written
here, each with the instruction it encodes.
"""

from __future__ import annotations

import json
import struct

import pytest

from unbreakableforensics import cli
from unbreakableforensics.kernel import cleanref, fingerprint
from unbreakableforensics.kernel import profile as profile_mod
from unbreakableforensics.lime import write_lime

import kernel_text_fixture as kt
from test_kernel_textcmp import booted, put, standard


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the minimum count of agreeing names is lowered (cleanref only)."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)


MOVZ_X0_1 = 0xD2800020  # movz x0, #1
NOP = 0xD503201F        # nop
BRK_4 = 0xD4200080      # brk #4 (kprobe)
SCS_PUSH = 0xF800865E   # str x30, [x18], #8
SCS_POP = 0xF85F8E5E    # ldr x30, [x18, #-8], pre-indexed with write-back
MOV_X9_X30 = 0xAA1E03E9  # mov x9, x30 (ftrace entry)
BL_ANYWHERE = 0x94000010  # bl #0x40
# pac_func: PACIASP at 0x1600, AUTIASP at 0x1638 (see test_kernel_textcmp_stage3.PAC_FUNC_FDE)
PAC_FUNC_FDE = ("fde", 0x1600, 0x40, bytes([0x00, 0x44, 0x2D, 0x02, 0x38, 0x2D]))


def made(tmp_path, kernel):
    clean = kernel.load(tmp_path)
    try:
        return fingerprint.make(clean)
    finally:
        clean.close()


def checked(document, kernel, ram, **kwargs):
    profile, reader = kt.capture(kernel, ram, **kwargs)
    return fingerprint.check(document, profile, reader)


def by_name(result) -> dict:
    return {row["name"]: row for row in result["functions"]}


def results(result) -> dict:
    return {row["name"]: row["result"] for row in result["functions"]}


# ---- make, then check ----

def test_an_unchanged_capture_matches_every_function(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    result = checked(document, kernel, booted(kernel))
    assert result["result"] == "compared"
    assert result["slide"] == hex(kt.SLIDE)
    assert result["reference_level"] == 2
    counts = result["counts"]
    assert counts[fingerprint.DIFFERS] == 0
    assert counts[fingerprint.NOT_COMPARED] == 0
    assert counts[fingerprint.MATCH] + counts[fingerprint.MATCH_MASKED] == counts["total"] == 8
    # the functions with relocated literals, the alternative site and the jump label site have masked words
    assert results(result)["literals"] == fingerprint.MATCH_MASKED
    assert results(result)["alt_user"] == fingerprint.MATCH_MASKED
    assert results(result)["plain_func"] == fingerprint.MATCH_MASKED
    assert results(result)["func_a"] == fingerprint.MATCH


def test_the_fingerprint_records_the_build_and_the_masks_from_the_clean_tables(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    assert document["format"] == fingerprint.FORMAT
    assert document["build"]["text_link_address"] == hex(kt.TEXT_VA)
    assert document["build"]["build_id"] == bytes(range(0x10, 0x24)).hex()
    assert [f["role"] for f in document["reference"]["files"]] == ["clean kernel", "System.map"]
    rows = {row["name"]: row for row in document["functions"]}
    assert rows["literals"]["masked"] == {"relocation": [0, 4, 0x10, 0x14, 0x20, 0x24]}
    assert rows["alt_user"]["masked"] == {"alternatives": [0]}
    assert rows["plain_func"]["masked"] == {"jump labels": [4]}
    assert document["mechanisms"]["relocation"]["state"] == fingerprint.MASKED
    assert document["mechanisms"]["dynamic SCS"]["state"] == fingerprint.NOT_BUILT


def test_relocated_words_in_read_only_data_before_rodata_text_are_not_counted(tmp_path):
    # Linux v6.1 puts .rodata.text after .rodata, so the span up to the trampoline holds read-only data whose
    # RELR places are in no compared function; the trampoline's own place is still masked
    kernel = standard()
    kernel.rodata_text = [("__entry_tramp_text_start", "__entry_tramp_text_end", kt.RODATA_TEXT, 0x10)]
    kernel.relr = kernel.relr + [kt.TEXT_VA + kernel.after + 0x300, kt.TEXT_VA + kernel.after + kt.RODATA_TEXT]
    document = made(tmp_path, kernel)
    rows = document["mechanisms"]
    # six words of the literals function (RELA 0x1800, RELR 0x1810 and 0x1820) and two in the trampoline
    assert rows["relocation"]["words"] == 8
    assert document["counts"]["masked_words"] == sum(row["words"] for row in rows.values())
    assert by_name(document)["literals"]["masked"] == {"relocation": [0, 4, 0x10, 0x14, 0x20, 0x24]}


def test_a_planted_change_in_one_function_makes_exactly_that_function_differ(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    ram = booted(kernel)
    put(ram, 0x1108, MOVZ_X0_1)    # inside invoke_syscall, at an unmasked word
    result = checked(document, kernel, ram)
    differs = [name for name, value in results(result).items() if value == fingerprint.DIFFERS]
    assert differs == ["invoke_syscall"]
    assert result["counts"][fingerprint.DIFFERS] == 1
    assert "not explained here" in by_name(result)["invoke_syscall"]["reason"]


def test_a_change_only_at_a_masked_word_is_not_compared_there_and_not_a_full_match(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    ram = booted(kernel)
    put(ram, 0x1504, MOVZ_X0_1)    # the jump label site in plain_func: neither the NOP nor its branch
    result = checked(document, kernel, ram)
    row = by_name(result)["plain_func"]
    assert row["result"] == fingerprint.MATCH_MASKED
    assert row["result"] != fingerprint.MATCH
    assert row["masked_not_compared"] == {"jump labels": ["0x4"]}
    assert result["counts"][fingerprint.DIFFERS] == 0


def test_dynamic_scs_sites_are_masked_from_the_clean_eh_frame(tmp_path):
    kernel = standard(alternative=False, jump=False)
    kernel.eh_frames = [("cie", kt.cie()), PAC_FUNC_FDE]
    document = made(tmp_path, kernel)
    assert document["mechanisms"]["dynamic SCS"]["state"] == fingerprint.MASKED
    ram = booted(kernel)
    put(ram, 0x1600, SCS_PUSH)
    put(ram, 0x1638, SCS_POP)
    result = checked(document, kernel, ram)
    row = by_name(result)["pac_func"]
    assert row["result"] == fingerprint.MATCH_MASKED
    assert row["masked_not_compared"] == {"dynamic SCS": ["0x0", "0x38"]}


def test_ftrace_entries_are_masked_from_the_clean_mcount_loc(tmp_path):
    kernel = standard(alternative=False, jump=False)
    kernel.mcount = [0x1008]       # the two NOPs at func_a + 8 and + 0xc
    document = made(tmp_path, kernel)
    assert document["mechanisms"]["ftrace"]["state"] == fingerprint.MASKED
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30, BL_ANYWHERE)
    result = checked(document, kernel, ram)
    row = by_name(result)["func_a"]
    assert row["result"] == fingerprint.MATCH_MASKED
    assert row["masked_not_compared"] == {"ftrace": ["0x8", "0xc"]}


def test_kprobes_are_not_masked_and_a_difference_says_so(tmp_path):
    kernel = standard()
    kernel.extra_symbols = [("register_kprobe", 0x1A00)]
    document = made(tmp_path, kernel)
    assert document["mechanisms"]["kprobes"]["state"] == fingerprint.NOT_MASKED
    ram = booted(kernel)
    put(ram, 0x1204, BRK_4)        # an armed kprobe would look like this; the fingerprint cannot tell
    result = checked(document, kernel, ram)
    assert results(result)["el0_svc_common"] == fingerprint.DIFFERS
    assert result["unmasked_mechanisms"] == ["kprobes"]
    assert result["differs_where_an_unmasked_mechanism_may_apply"] == 1
    assert "kprobes" in by_name(result)["el0_svc_common"]["reason"]


def test_a_function_whose_bytes_cannot_be_read_is_not_compared(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    result = checked(document, kernel, booted(kernel), hide=[(0x1100, 0x1104)])
    row = by_name(result)["invoke_syscall"]
    assert row["result"] == fingerprint.NOT_COMPARED
    assert "could not be read" in row["reason"]


def test_an_image_with_no_symbols_of_its_own_is_not_fingerprinted(tmp_path):
    kernel = standard()
    kernel.finish()
    image = tmp_path / "Image"
    image.write_bytes(bytes(kernel.data))
    clean = cleanref.load(image)
    try:
        with pytest.raises(fingerprint.FingerprintError, match="no symbols of its own"):
            fingerprint.make(clean)
    finally:
        clean.close()


# ---- refusals ----

def test_a_fingerprint_of_another_build_is_refused(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    ram = booted(kernel)
    note = kernel.after + 0x100 + 16
    ram[note:note + 4] = b"\xaa\xbb\xcc\xdd"    # another build ID in the capture's notes
    result = checked(document, kernel, ram)
    assert result["result"] == "refused"
    assert "build_id: failed" in result["reason"]
    assert result["functions"] == []
    assert result["slide"] is None


def test_a_fingerprint_whose_banner_differs_is_refused(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    profile, reader = kt.capture(kernel, booted(kernel))
    profile.banner = b"Linux version 5.15.0-other\n\0"
    result = fingerprint.check(document, profile, reader)
    assert result["result"] == "refused"
    assert "banner: failed" in result["reason"]
    assert result["functions"] == []


def test_a_damaged_fingerprint_file_is_refused(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    document["functions"][1]["sha256"] = "0" * 64
    path = tmp_path / "damaged.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(fingerprint.FingerprintError, match="changed or damaged"):
        fingerprint.load(path)


def test_a_file_that_is_not_json_is_refused(tmp_path):
    path = tmp_path / "noise.json"
    path.write_bytes(b"\x00\xffnot json")
    with pytest.raises(fingerprint.FingerprintError, match="not a readable fingerprint"):
        fingerprint.load(path)


def test_a_file_of_another_format_is_refused(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    document["format"] = cleanref.FORMAT
    path = tmp_path / "other.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(fingerprint.FingerprintError, match="not a fingerprint in the format"):
        fingerprint.load(path)


def test_a_good_fingerprint_file_loads_back_unchanged(tmp_path):
    kernel = standard()
    document = made(tmp_path, kernel)
    path = tmp_path / "good.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert fingerprint.load(path) == document


# ---- the command line ----

def write_reference(tmp_path, kernel):
    kernel.load(tmp_path).close()
    return tmp_path / "Image", tmp_path / "System.map"


def test_make_refuses_an_out_folder_that_already_exists(tmp_path, capsys):
    image, system_map = write_reference(tmp_path, standard())
    out = tmp_path / "fp"
    out.mkdir()
    code = cli.main(["kernel-fingerprint", "make", "--clean-kernel", str(image), "--clean-system-map",
                     str(system_map), "--out", str(out)])
    assert code == cli.EXIT_USAGE
    assert "already exists" in capsys.readouterr().err
    assert list(out.iterdir()) == []


def test_check_refuses_an_out_folder_that_already_exists(tmp_path, capsys):
    out = tmp_path / "check"
    out.mkdir()
    code = cli.main(["kernel-fingerprint", "check", str(tmp_path / "none.lime"), "--fingerprint",
                     str(tmp_path / "none.json"), "--out", str(out)])
    assert code == cli.EXIT_USAGE
    assert "already exists" in capsys.readouterr().err
    assert list(out.iterdir()) == []


def test_check_refuses_a_damaged_fingerprint_before_reading_the_capture(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text("{}", encoding="utf-8")
    out = tmp_path / "check"
    code = cli.main(["kernel-fingerprint", "check", str(tmp_path / "none.lime"), "--fingerprint", str(path),
                     "--out", str(out)])
    assert code == cli.EXIT_USAGE
    assert "--fingerprint" in capsys.readouterr().err
    assert not out.exists()


def test_make_then_check_on_the_command_line(tmp_path, monkeypatch, capsys):
    kernel = standard()
    image, system_map = write_reference(tmp_path, kernel)
    made_out = tmp_path / "fp"
    assert cli.main(["kernel-fingerprint", "make", "--clean-kernel", str(image), "--clean-system-map",
                     str(system_map), "--out", str(made_out)]) == cli.EXIT_OK
    path = made_out / fingerprint.FILE_NAME
    assert json.loads(path.read_text(encoding="utf-8"))["format"] == fingerprint.FORMAT
    assert (made_out / "case_log.jsonl").exists()

    ram = booted(kernel)
    put(ram, 0x1108, MOVZ_X0_1)
    profile, reader = kt.capture(kernel, ram)
    monkeypatch.setattr(profile_mod, "build", lambda *a, **k: profile)
    monkeypatch.setattr(cleanref, "capture_reader", lambda _profile: reader)
    lime = tmp_path / "plain.lime"
    write_lime(lime, [(0x100000, bytes(4096))])
    check_out = tmp_path / "check"
    assert cli.main(["kernel-fingerprint", "check", str(lime), "--fingerprint", str(path),
                     "--out", str(check_out)]) == cli.EXIT_OK
    printed = capsys.readouterr().out
    assert "1 differ" in printed
    result = json.loads((check_out / fingerprint.CHECK_NAME).read_text(encoding="utf-8"))
    assert result["result"] == "compared"
    assert result["capture"]["integrity"]["unchanged"] is True
    assert result["fingerprint"]["file"]["name"] == fingerprint.FILE_NAME
    assert [r["name"] for r in result["functions"] if r["result"] == fingerprint.DIFFERS] == ["invoke_syscall"]


def test_check_on_the_command_line_refuses_another_build_with_exit_1(tmp_path, monkeypatch, capsys):
    kernel = standard()
    image, system_map = write_reference(tmp_path, kernel)
    made_out = tmp_path / "fp"
    assert cli.main(["kernel-fingerprint", "make", "--clean-kernel", str(image), "--clean-system-map",
                     str(system_map), "--out", str(made_out)]) == cli.EXIT_OK
    ram = booted(kernel)
    note = kernel.after + 0x100 + 16
    struct.pack_into("<I", ram, note, 0xDDCCBBAA)
    profile, reader = kt.capture(kernel, ram)
    monkeypatch.setattr(profile_mod, "build", lambda *a, **k: profile)
    monkeypatch.setattr(cleanref, "capture_reader", lambda _profile: reader)
    lime = tmp_path / "plain.lime"
    write_lime(lime, [(0x100000, bytes(4096))])
    check_out = tmp_path / "check"
    assert cli.main(["kernel-fingerprint", "check", str(lime), "--fingerprint",
                     str(made_out / fingerprint.FILE_NAME), "--out", str(check_out)]) == cli.EXIT_FAIL
    assert "refused" in capsys.readouterr().err
    result = json.loads((check_out / fingerprint.CHECK_NAME).read_text(encoding="utf-8"))
    assert result["result"] == "refused"
    assert result["functions"] == []


def test_check_refuses_a_32_bit_kernel_before_reading_it(tmp_path, monkeypatch, capsys):
    """The clean kernel readers take 64-bit kernels only, so this command still refuses a 32-bit kernel (sessions
    410 and 460)."""
    import types

    def no_reader(_profile):
        raise AssertionError("a 32-bit kernel was read")

    kernel = standard()
    image, system_map = write_reference(tmp_path, kernel)
    made_out = tmp_path / "fp"
    assert cli.main(["kernel-fingerprint", "make", "--clean-kernel", str(image), "--clean-system-map",
                     str(system_map), "--out", str(made_out)]) == cli.EXIT_OK
    monkeypatch.setattr(profile_mod, "build", lambda *a, **k: types.SimpleNamespace(pointer_size=4))
    monkeypatch.setattr(cleanref, "capture_reader", no_reader)
    lime = tmp_path / "plain.lime"
    write_lime(lime, [(0x100000, bytes(4096))])
    code = cli.main(["kernel-fingerprint", "check", str(lime), "--fingerprint",
                     str(made_out / fingerprint.FILE_NAME), "--out", str(tmp_path / "check")])
    assert code != cli.EXIT_OK
    assert "32-bit kernel" in capsys.readouterr().err
