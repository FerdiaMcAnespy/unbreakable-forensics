"""app-memory: values read in a process's own address order. Synthetic data only."""

from __future__ import annotations

import json

from unbreakableforensics.cli import main
from unbreakableforensics.kernel import appmem
from unbreakableforensics.kernel.tasks import Process, Region

PAGE = appmem.PAGE


def kinds(values):
    return [(kind, text) for _offset, kind, text in values]


def test_utf8_utf16_and_json_are_found():
    data = (b"\x00\x01" + "caf\u00e9 au lait, s'il vous pla\u00eet".encode() + b"\x01\x02" +
            "Hello Android".encode("utf-16-le") + b"\x00\x00" +
            b'xx{"address": "07700900123", "body": "LRSMS test"}yy' + b"\x00short\x00")
    found = kinds(appmem.find_values(data, 8))
    assert ("utf8", "caf\u00e9 au lait, s'il vous pla\u00eet") in found
    assert ("utf16le", "Hello Android") in found
    assert ("json", '{"address": "07700900123", "body": "LRSMS test"}') in found
    assert not any(text == "short" for _kind, text in found)


def test_json_needs_two_keys_and_valid_syntax():
    found = kinds(appmem.find_values(b'{"only": 1} and {"a": 1, "b": [2, 3]} and {"bad": 1, "x": }', 8))
    assert [text for kind, text in found if kind == "json"] == ['{"a": 1, "b": [2, 3]}']


def test_malformed_utf8_does_not_break_the_search():
    for raw in (b"\xe0\x80\x80abcdefghij", b"\xed\xa0\x80abcdefghij", b"\xf4\x90\x80\x80abcdefghij", bytes(range(256)) * 8):
        values = appmem.find_values(raw, 8)
        assert all(isinstance(text, str) for _o, _k, text in values)
    assert ("utf8", "abcdefghij") in kinds(appmem.find_values(b"\xe0\x80\x80abcdefghij", 8))


def test_runs_join_contiguous_pages_and_stop_at_a_gap():
    mappings = [(0x1000, 0x9000, PAGE), (0x2000, 0x5000, PAGE), (0x4000, 0x7000, 2 * PAGE)]
    assert list(appmem.runs(mappings, 0x1000, 0x6000)) == [(0x1000, [0x9000, 0x5000]), (0x4000, [0x7000, 0x8000])]
    assert list(appmem.runs(mappings, 0x5000, 0x6000)) == [(0x5000, [0x8000])]
    assert list(appmem.runs(mappings, 0x3000, 0x4000)) == []


class FlatMemory:
    def __init__(self, size):
        self.buffer = bytearray(size)

    def read(self, address, length):
        if address + length > len(self.buffer):
            raise ValueError("outside the image")
        return bytes(self.buffer[address:address + length])


def test_text_crossing_a_page_boundary_is_whole_in_address_order():
    memory = FlatMemory(16 * PAGE)
    text = b"LRSMS ABCD1234 meet at the cafe at noon"
    split = 10
    # virtual page 0x10000 is physical page 7, virtual 0x11000 is physical page 3: not contiguous physically
    memory.buffer[8 * PAGE - split:8 * PAGE] = text[:split]
    memory.buffer[3 * PAGE:3 * PAGE + len(text) - split] = text[split:]
    process = Process(pid=4397, ppid=902, comm=".apps.messaging", uid=10120, task=0, mm=1,
                      argv0="com.google.android.apps.messaging")
    process.regions = [Region(0x10000, 0x12000, 0x3, "[anon:scudo:primary]"),
                       Region(0x20000, 0x21000, 0x1, "/system/lib64/libc.so")]
    mappings = [(0x10000, 7 * PAGE, PAGE), (0x11000, 3 * PAGE, PAGE), (0x20000, 5 * PAGE, PAGE)]
    memory.buffer[5 * PAGE:5 * PAGE + 20] = b"read-only text here."
    result = appmem.read_process(memory, process, mappings, 8, keep_values=True)
    assert result.regions_read == 1 and result.pages_read == 2
    whole = [v for v in result.values if v.text == text.decode()]
    assert len(whole) == 1
    assert whole[0].va == 0x11000 - split and whole[0].pa == 8 * PAGE - split
    assert whole[0].region == "[anon:scudo:primary]"
    assert not any("read-only" in v.text for v in result.values)
    # physical order would have cut it: neither half alone is the whole text
    assert text not in bytes(memory.buffer)


def test_counts_without_values():
    memory = FlatMemory(4 * PAGE)
    memory.buffer[PAGE:PAGE + 24] = b"some text that is longer"
    process = Process(pid=1, ppid=0, comm="init", uid=0, task=0, mm=1)
    process.regions = [Region(0x1000, 0x2000, 0x3, "[heap]")]
    result = appmem.read_process(memory, process, [(0x1000, PAGE, PAGE)], 8, keep_values=False)
    assert result.counts["utf8"] == 1 and result.values == []
    row = appmem.summary_rows({"processes": [result]})[0]
    assert row["utf8"] == 1 and row["utf8_unique"] == 1 and row["pid"] == 1


def test_selection_by_pid_or_name():
    process = Process(pid=4397, ppid=902, comm=".apps.messaging", uid=10120, task=0, mm=1,
                      argv0="com.google.android.apps.messaging")
    assert appmem.chosen(process, {4397}, ())
    assert appmem.chosen(process, set(), ("Messaging",))
    assert not appmem.chosen(process, {1}, ("camera",))


def test_show_values_needs_a_selection(tmp_path, capsys):
    out = tmp_path / "out"
    code = main(["app-memory", str(tmp_path / "missing.lime"), "--out", str(out), "--show-values"])
    assert code == 2
    assert "--show-values needs --pid, --name or --keyboards" in capsys.readouterr().err
    assert not out.exists()


def test_markdown_withholds_values_by_default():
    process = appmem.ProcessText(1, "init")
    text = appmem.markdown({"processes": [process], "min_length": 8, "show_values": False}, "x.lime", "0" * 64)
    assert "Values are withheld" in text and "does not show when they were written" in text
    json.dumps(appmem.summary_rows({"processes": [process]}))


def test_keyboards_counts_as_a_selection(tmp_path, capsys):
    out = tmp_path / "out"
    main(["app-memory", str(tmp_path / "missing.lime"), "--out", str(out), "--show-values", "--keyboards"])
    assert "--show-values needs" not in capsys.readouterr().err


def test_keyboard_names_choose_keyboards_of_any_maker():
    from unbreakableforensics.apps import keyboard_names

    names = tuple(keyboard_names())
    for name in ("com.samsung.android.honeyboard", "com.google.android.inputmethod.latin", "com.touchtype.swiftkey",
                 "com.maker.inputmethod.x"):
        process = type("P", (), {"pid": 9, "argv0": name, "comm": name[-15:]})()
        assert appmem.chosen(process, set(), names)
    other = type("P", (), {"pid": 9, "argv0": "com.example.notes", "comm": "le.notes"})()
    assert not appmem.chosen(other, set(), names)
