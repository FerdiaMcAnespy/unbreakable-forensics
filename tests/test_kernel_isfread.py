"""Reading a Volatility 3 symbol file as kernel types (unbreakableforensics/kernel/isfread.py).
The BTF and the symbol files here are built by the test and hold no capture data."""
import json

import pytest

from test_kernel import BtfBuilder
from unbreakableforensics.kernel import btf as btf_mod
from unbreakableforensics.kernel import isf as isf_mod
from unbreakableforensics.kernel import isfread
from unbreakableforensics.kernel.kallsyms import Symbol
from unbreakableforensics.kernel.profile import KernelProfile

BANNER = b"Linux version 5.10.0-test (synthetic)\n"


def make_btf():
    b = BtfBuilder()
    int_id = b.int_type("int", 4)
    long_id = b.int_type("long unsigned int", 8)
    char_id = b.int_type("char", 1)
    head = b.struct_type("list_head", 16, [])  # a forward-declared copy, pointed to
    head_ptr = b.pointer(head)
    head2 = b.struct_type("list_head", 16, [("next", head_ptr, 0), ("prev", head_ptr, 8)])
    comm = b.array(char_id, int_id, 16)
    inner = b.struct_type("", 16, [("a", long_id, 0), ("b", long_id, 8)], kind=5)
    task = b.struct_type("task_struct", 0x60, [("pid", int_id, 0x10), ("tasks", head2, 0x20), ("", inner, 0x30),
                                               ("comm", comm, 0x40), ("parent", b.pointer(0), 0x50)])
    b.enum("pageflags", [("PG_locked", 0), ("PG_uptodate", 3), ("PG_dirty", 4)])
    return btf_mod.parse(b.blob()), task


def profile(types):
    return KernelProfile(memory=None, btf=types, btf_address=0, btf_sha256="", btf_copies=[], kallsyms=None,
                         symbols={}, image_offset=0, banner=b"")


def round_trip():
    types, _task = make_btf()
    isf, _notes = isf_mod.build_isf(types, [Symbol(0x1000, "D", "init_task"), Symbol(0x2000, "D", "linux_banner")], BANNER, "synthetic")
    return types, isfread.parse(json.dumps(isf).encode(), "abc")


def test_a_symbol_file_written_from_btf_reads_back_to_the_same_offsets_sizes_and_enums():
    types, symbol_file = round_trip()
    from_btf, from_file = profile(types), profile(symbol_file.btf)
    for field in ("pid", "tasks", "tasks.next", "tasks.prev", "a", "b", "comm"):
        assert from_file.offset("task_struct", field) == from_btf.offset("task_struct", field), field
    assert from_file.size("task_struct") == from_btf.size("task_struct") == 0x60
    assert from_file.enum("pageflags") == from_btf.enum("pageflags")
    assert from_file.field_target("task_struct", "tasks.next") == "list_head"


def test_the_symbols_banner_and_hash_are_kept():
    _types, symbol_file = round_trip()
    assert symbol_file.symbols["init_task"] == 0x1000
    assert symbol_file.banner == BANNER.rstrip(b"\0")
    assert symbol_file.sha256 == "abc"


def test_a_bitfield_keeps_its_bit_position():
    doc = {"base_types": {"unsigned int": {"size": 4, "signed": False, "kind": "int", "endian": "little"}},
           "user_types": {"flags": {"kind": "struct", "size": 8, "fields": {
               "low": {"offset": 4, "type": {"kind": "bitfield", "bit_position": 3, "bit_length": 2,
                                             "type": {"kind": "base", "name": "unsigned int"}}}}}},
           "enums": {}, "symbols": {}}
    item = isfread.parse(json.dumps(doc).encode()).btf.find("STRUCT", "flags")
    assert (item.members[0].bit_offset, item.members[0].bitfield_size) == (35, 2)


def test_untrusted_or_foreign_files_are_refused_by_name():
    with pytest.raises(isfread.IsfError, match="not JSON"):
        isfread.parse(b"{not json")
    with pytest.raises(isfread.IsfError, match="no user_types"):
        isfread.parse(b'{"base_types": {}}')
    opaque = {"base_types": {}, "user_types": {"a": {"kind": "struct", "size": 8, "fields": {
        "b": {"offset": 0, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "opaque"}}}}}}}
    types = isfread.parse(json.dumps(opaque).encode()).btf
    assert types.find("FWD", "opaque") is not None  # declared, never defined: a forward declaration
    missing_base = {"base_types": {}, "user_types": {"a": {"kind": "struct", "size": 8, "fields": {
        "b": {"offset": 0, "type": {"kind": "base", "name": "nowhere"}}}}}}
    with pytest.raises(isfread.IsfError, match="'nowhere' is used but not defined"):
        isfread.parse(json.dumps(missing_base).encode())
    odd = {"base_types": {}, "user_types": {"a": {"kind": "struct", "size": 8, "fields": {
        "b": {"offset": 0, "type": {"kind": "quantum"}}}}}}
    with pytest.raises(isfread.IsfError, match="'quantum'"):
        isfread.parse(json.dumps(odd).encode())


def capture_and_symbol_file(tmp_path, banner=None, shift=None):
    """The synthetic arm64 capture of test_kernel, and a symbol file written from the same BTF and kallsyms."""
    from test_kernel import synthetic_arm64_capture

    path, text, blob, offset, profile_mod = synthetic_arm64_capture(tmp_path)
    symbols = []
    for line in text.splitlines():
        address, kind, name = line.split()
        moved = int(address, 16) + (0x40 if name == shift else 0)
        symbols.append(Symbol(moved, kind, name))
    isf, _notes = isf_mod.build_isf(btf_mod.parse(blob), symbols, banner or b"Linux version 6.1.0-synthetic ",
                                    "synthetic")
    return path, text, blob, offset, profile_mod, isfread.parse(json.dumps(isf).encode(), "feed")


def test_a_profile_from_a_symbol_file_matches_the_profile_from_btf_and_says_where_its_types_came_from(tmp_path):
    from unbreakableforensics.kernel.memory import PhysicalMemory
    from unbreakableforensics.lime import MemoryImage

    path, text, blob, offset, profile_mod, symbol_file = capture_and_symbol_file(tmp_path)
    with PhysicalMemory(MemoryImage(path)) as memory:
        from_btf = profile_mod.build(memory, text, blob)
        from_file = profile_mod.build(memory, text, symbol_file)
    assert from_file.image_offset == from_btf.image_offset == offset
    assert from_file.arch is from_btf.arch
    for field in ("comm", "pid"):
        assert from_file.offset("task_struct", field) == from_btf.offset("task_struct", field)
    checks = {c.name: c.passed for c in from_file.checks}
    assert checks["symbol_file_banner_matches"] and checks["symbol_file_symbols_agree"]
    assert checks["types_from_symbol_file"] and checks["kernel_page_tables_agree"]
    described = from_file.describe()
    assert described["types_source"] == "types from a symbol file, not from the capture"
    assert described["symbol_file"]["sha256"] == "feed"
    assert "types_source" not in from_btf.describe()


def test_a_symbol_file_for_another_kernel_is_refused_by_name(tmp_path):
    from unbreakableforensics.kernel.memory import PhysicalMemory
    from unbreakableforensics.lime import MemoryImage
    from unbreakableforensics.kernel.profile import ProfileError

    path, text, _blob, _offset, profile_mod, other = capture_and_symbol_file(
        tmp_path, banner=b"Linux version 5.4.0-another ")
    with PhysicalMemory(MemoryImage(path)) as memory:
        with pytest.raises(ProfileError) as caught:
            profile_mod.build(memory, text, other)
    assert caught.value.code == "symbol_file_banner_mismatch"

    path, text, _blob, _offset, profile_mod, moved = capture_and_symbol_file((tmp_path / "b").mkdir() or tmp_path / "b", shift="kimage_voffset")
    with PhysicalMemory(MemoryImage(path)) as memory:
        with pytest.raises(ProfileError) as caught:
            profile_mod.build(memory, text, moved)
    assert caught.value.code == "symbol_file_symbols_disagree"


def test_comparing_two_type_tables_counts_agreements_and_names_each_disagreement():
    types, symbol_file = round_trip()
    same = isfread.compare_types(types, symbol_file.btf)
    assert same["structs_in_both"] >= 2 and same["structs_agreeing"] == same["structs_in_both"]
    assert same["fields_agreeing"] == same["fields_compared"] > 0
    assert same["enums_agreeing"] == same["enums_in_both"] == 1 and same["disagreements"] == []
    task = symbol_file.btf.find("STRUCT", "task_struct")
    task.members[0].bit_offset += 8
    task.size += 4
    differs = isfread.compare_types(types, symbol_file.btf)
    assert differs["structs_agreeing"] == differs["structs_in_both"] - 1
    assert any(d.startswith("task_struct: size") for d in differs["disagreements"])
    assert any(".pid: bit offset" in d or "bit offset" in d for d in differs["disagreements"])


def test_every_command_with_btf_takes_a_symbol_file_but_never_both(tmp_path, capsys):
    import contextlib
    import io

    from unbreakableforensics import cli

    path, text, _blob, _offset, _pm, _symbol_file = capture_and_symbol_file(tmp_path)
    (tmp_path / "kernel.json").write_text("{}", encoding="utf-8")
    (tmp_path / "kallsyms").write_text(text, encoding="ascii")
    both = ["--kallsyms", str(tmp_path / "kallsyms"), "--btf", str(tmp_path / "kallsyms"), "--symbol-file",
            str(tmp_path / "kernel.json")]
    assert cli.main(["process-export", str(path), "--pid", "1", "--out", str(tmp_path / "e")] + both) == cli.EXIT_USAGE
    assert "not both" in capsys.readouterr().err
    for command in (["profile", str(path)], ["ram-map", str(path)], ["process-export", str(path), "--pid", "1"],
                    ["allocation", str(path), "--pid", "1"], ["clean-kernel", str(path)],
                    ["kernel-fingerprint", "check", str(path), "--fingerprint", "f"],
                    ["reverse-hook", str(path), "--ram-map", "r"], ["app-memory", str(path)]):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.suppress(SystemExit):
            cli.main(command + ["--out", str(tmp_path / "unused"), "--symbol-file", str(tmp_path / "nothing.json"),
                                "--help"])
        assert "unrecognized arguments" not in stderr.getvalue(), command
        assert "--symbol-file" in capsys.readouterr().out, command


def test_a_malformed_symbol_file_is_a_named_refusal_not_a_traceback(tmp_path):
    # release review of 10 December 2026, point 4: these raised LZMAError, AttributeError, ValueError
    # and RecursionError, which the command line does not catch
    cases = {
        "bad.json.xz": b"not xz at all",
        "shape.json": json.dumps({"user_types": {"a": []}}).encode(),
        "address.json": json.dumps({"user_types": {}, "symbols": {"s": {"address": "zz"}}}).encode(),
        "deep.json": b"[" * 100_000 + b"]" * 100_000,
    }
    for name, data in cases.items():
        path = tmp_path / name
        path.write_bytes(data)
        with pytest.raises(isfread.IsfError):
            isfread.load(path)


def test_an_xz_file_that_expands_past_the_cap_is_refused(tmp_path, monkeypatch):
    import lzma

    monkeypatch.setattr(isfread, "MAX_FILE", 1000)
    path = tmp_path / "big.json.xz"
    path.write_bytes(lzma.compress(b" " * 5000))
    with pytest.raises(isfread.IsfError, match="decompresses past"):
        isfread.load(path)
