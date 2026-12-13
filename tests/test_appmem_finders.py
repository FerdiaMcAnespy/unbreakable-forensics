"""app-memory --finders: the SMS-DELIVER and search finders over each process's memory. Synthetic data only."""

from __future__ import annotations

import csv
import datetime as dt
import json

from unbreakableforensics.cli import main
from unbreakableforensics.kernel import appmem
from unbreakableforensics.kernel.tasks import Process, Region
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.search import find_search
from unbreakableforensics.sms_pdu import encode_deliver, find_deliver

PAGE = appmem.PAGE
WHEN = dt.datetime(2026, 3, 14, 15, 9, 26, tzinfo=dt.timezone(dt.timedelta(hours=1)))
SMS_TEXT = "LRSMS FP01 synthetic split across two pages"
SEARCH_URL = b"https://www.google.co.uk/search?q=lrmark+synthetic+split+query&hl=en"


class FlatMemory:
    def __init__(self, size):
        self.buffer = bytearray(size)

    def read(self, address, length):
        if address + length > len(self.buffer):
            raise ValueError("outside the image")
        return bytes(self.buffer[address:address + length])


def messaging(regions):
    process = Process(pid=4397, ppid=902, comm=".apps.messaging", uid=10120, task=0, mm=1,
                      argv0="com.google.android.apps.messaging")
    process.regions = regions
    return process


def split_across(memory, blob, split, first_page, second_page):
    """Put ``blob`` at the end of physical page ``first_page`` and the start of ``second_page``."""
    memory.buffer[(first_page + 1) * PAGE - split:(first_page + 1) * PAGE] = blob[:split]
    memory.buffer[second_page * PAGE:second_page * PAGE + len(blob) - split] = blob[split:]


def straight_line(memory, tmp_path, name):
    path = tmp_path / name
    write_lime(path, [(0, bytes(memory.buffer))])
    return MemoryImage(path)


def sms_layout():
    """A received SMS-DELIVER PDU: virtual 0x10000 is physical page 7, virtual 0x11000 is physical page 3."""
    pdu = encode_deliver("07700900123", SMS_TEXT, WHEN, smsc="+447700900000")
    memory = FlatMemory(16 * PAGE)
    split = 12
    split_across(memory, pdu, split, 7, 3)
    process = messaging([Region(0x10000, 0x12000, 0x3, "[anon:scudo:primary]")])
    mappings = [(0x10000, 7 * PAGE, PAGE), (0x11000, 3 * PAGE, PAGE)]
    return memory, process, mappings, pdu, split


def test_sms_split_across_pages_is_found_per_process():
    memory, process, mappings, pdu, split = sms_layout()
    result = appmem.find_in_process(memory, process, mappings, ("sms",))
    found = [f for f in result.finds if f.finder == "sms" and f.fields["text"] == SMS_TEXT]
    assert len(found) == 1
    assert found[0].fields["sender"] == "07700900123"
    assert found[0].fields["form"] == "binary"


def test_sms_split_across_pages_is_missed_by_the_straight_line_search(tmp_path):
    memory, _process, _mappings, _pdu, _split = sms_layout()
    found = list(find_deliver(straight_line(memory, tmp_path, "sms.lime")))
    assert not any(c.pdu.text == SMS_TEXT for c in found)


def test_sms_candidate_carries_pid_region_and_both_physical_addresses():
    memory, process, mappings, pdu, split = sms_layout()
    result = appmem.find_in_process(memory, process, mappings, ("sms",))
    find = [f for f in result.finds if f.fields["text"] == SMS_TEXT][0]
    assert result.pid == 4397 and result.name == "com.google.android.apps.messaging"
    assert find.region == "[anon:scudo:primary]"
    assert (find.region_start, find.region_end) == (0x10000, 0x12000)
    assert find.va == 0x11000 - split
    assert find.pa_first == 8 * PAGE - split
    assert find.pa_last == 3 * PAGE + len(pdu) - split - 1
    assert find.pages == [7 * PAGE, 3 * PAGE]
    row = list(appmem.find_rows({"finds": [result]}, "sms"))[0]
    assert row["pid"] == 4397 and row["region"] == "[anon:scudo:primary]"
    assert row["physical_first"] == f"{8 * PAGE - split:#x}"
    assert row["physical_last"] == f"{3 * PAGE + len(pdu) - split - 1:#x}"
    assert row["crosses_pages"] == "yes" and row["physical_pages"] == f"{7 * PAGE:#x};{3 * PAGE:#x}"
    assert "file_offset" not in row and "range_index" not in row


def test_a_page_not_present_is_a_gap_and_no_text_is_joined():
    memory = FlatMemory(16 * PAGE)
    split = 30
    # virtual 0x10000 -> page 7, 0x11000 not present, 0x12000 -> page 3
    split_across(memory, SEARCH_URL, split, 7, 3)
    process = messaging([Region(0x10000, 0x13000, 0x3, "[anon:scudo:primary]")])
    mappings = [(0x10000, 7 * PAGE, PAGE), (0x12000, 3 * PAGE, PAGE)]
    result = appmem.find_in_process(memory, process, mappings, ("search", "sms"))
    assert [(g.start, g.end, g.reason) for g in result.gaps] == [(0x11000, 0x12000, "not present")]
    assert result.buffers == 2
    assert result.finds == []
    region_buffers, _gaps = appmem.buffers(memory, mappings, process.regions[0], "[anon:scudo:primary]")
    assert [b.va for b in region_buffers] == [0x10000, 0x12000]
    assert all(len(b.data) == PAGE for b in region_buffers)
    gaps = list(appmem.gap_rows({"finds": [result]}))
    assert gaps[1] == [4397, "com.google.android.apps.messaging", "[anon:scudo:primary]", "0x11000", "0x12000", 1,
                       "not present"]


def test_a_page_that_cannot_be_read_is_a_gap():
    memory = FlatMemory(8 * PAGE)
    split = 30
    split_across(memory, SEARCH_URL, split, 2, 3)
    process = messaging([Region(0x10000, 0x13000, 0x3, "[heap]")])
    # the middle page points outside the image
    mappings = [(0x10000, 2 * PAGE, PAGE), (0x11000, 40 * PAGE, PAGE), (0x12000, 3 * PAGE, PAGE)]
    result = appmem.find_in_process(memory, process, mappings, ("search",))
    assert [(g.start, g.end, g.reason) for g in result.gaps] == [(0x11000, 0x12000, "not readable")]
    assert result.finds == [] and result.buffers == 2 and result.pages_read == 2


def test_google_search_split_across_pages_is_found(tmp_path):
    memory = FlatMemory(16 * PAGE)
    split = 30
    split_across(memory, SEARCH_URL, split, 9, 2)
    process = messaging([Region(0x40000, 0x42000, 0x3, "[anon:dalvik-main space]")])
    mappings = [(0x40000, 9 * PAGE, PAGE), (0x41000, 2 * PAGE, PAGE)]
    result = appmem.find_in_process(memory, process, mappings, ("search",))
    google = [f for f in result.finds if f.fields["kind"] == "google-search"]
    assert len(google) == 1
    assert google[0].fields["value"] == "lrmark synthetic split query"
    assert google[0].va == 0x41000 - split + len(b"https://www.")
    assert google[0].pa_first == 10 * PAGE - split + len(b"https://www.")
    assert google[0].pa_last == 2 * PAGE + len(SEARCH_URL) - len(b"&hl=en") - split - 1
    assert google[0].pages == [9 * PAGE, 2 * PAGE]
    straight = list(find_search(straight_line(memory, tmp_path, "search.lime")))
    assert not any(c.value == "lrmark synthetic split query" for c in straight)


def test_utf16_search_last_byte_is_exact():
    memory = FlatMemory(16 * PAGE)
    blob = SEARCH_URL.decode("ascii").encode("utf-16-le")
    split = 40
    split_across(memory, blob, split, 5, 1)
    process = messaging([Region(0x40000, 0x42000, 0x3, "[anon:dalvik-main space]")])
    mappings = [(0x40000, 5 * PAGE, PAGE), (0x41000, 1 * PAGE, PAGE)]
    result = appmem.find_in_process(memory, process, mappings, ("search",))
    google = [f for f in result.finds if f.fields["form"] == "text-utf16le"]
    assert len(google) == 1
    assert google[0].fields["value"] == "lrmark synthetic split query"
    matched = len("google.co.uk/search?q=lrmark+synthetic+split+query")
    assert google[0].pa_first == 6 * PAGE - split + 2 * len("https://www.")
    assert google[0].pa_last == google[0].pa_first - 6 * PAGE + PAGE + 2 * matched - 1


def test_unknown_finder_is_refused():
    memory, process, mappings, _pdu, _split = sms_layout()
    try:
        appmem.find_in_process(memory, process, mappings, ("calls",))
    except ValueError as error:
        assert "calls" in str(error)
    else:
        raise AssertionError("an unknown finder was accepted")


def test_cli_refuses_an_unknown_finder(tmp_path, capsys):
    out = tmp_path / "out"
    code = main(["app-memory", str(tmp_path / "missing.lime"), "--out", str(out), "--finders", "sms,calls"])
    assert code == 2
    assert "unknown finder(s) calls" in capsys.readouterr().err
    assert not out.exists()


def canned(finders):
    memory, process, mappings, _pdu, _split = sms_layout()
    processes = [appmem.read_process(memory, process, mappings, 8, False)]
    result = {"kernel": {"checks": {}}, "processes": processes, "min_length": 8, "show_values": False,
              "selection": {"pids": [], "names": []}}
    if finders:
        result["finders"] = list(finders)
        result["finds"] = [appmem.find_in_process(memory, process, mappings, finders)]
    return result


def run_cli(tmp_path, monkeypatch, name, extra):
    seen = {}

    def fake_analyse(image, **kwargs):
        seen.update(kwargs)
        return canned(kwargs.get("finders", ()))

    monkeypatch.setattr(appmem, "analyse", fake_analyse)
    image = tmp_path / "image.lime"
    if not image.exists():
        write_lime(image, [(0, bytes(PAGE))])
    out = tmp_path / name
    code = main(["app-memory", str(image), "--out", str(out), "--quiet", *extra])
    return code, out, seen


def test_straight_line_app_memory_output_is_unchanged(tmp_path, monkeypatch):
    code, out, seen = run_cli(tmp_path, monkeypatch, "plain", [])
    assert code == 0
    assert "finders" not in seen
    assert sorted(p.name for p in out.iterdir()) == ["app-memory.csv", "app-memory.json", "app-memory.md", "case_log.jsonl"]
    document = json.loads((out / "app-memory.json").read_text(encoding="utf-8"))
    assert "finders" not in document
    assert list(document) == ["tool", "created_utc", "case", "image_name", "image_sha256", "integrity",
                              "kernel_checks", "min_length", "selection", "show_values", "processes", "process_list"]


def test_cli_finders_write_one_csv_per_finder_and_the_gaps(tmp_path, monkeypatch):
    code, out, seen = run_cli(tmp_path, monkeypatch, "finders", ["--finders", "sms,search"])
    assert code == 0
    assert seen["finders"] == ("sms", "search")
    for name in ("app-memory-sms.csv", "app-memory-search.csv", "app-memory-gaps.csv"):
        assert (out / name).exists()
    with open(out / "app-memory-sms.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    assert rows[0]["pid"] == "4397" and rows[0]["crosses_pages"] == "yes" and rows[0]["text"] == ""
    assert list(rows[0])[:len(appmem.FIND_FIELDS)] == appmem.FIND_FIELDS
    document = json.loads((out / "app-memory.json").read_text(encoding="utf-8"))
    assert document["finders"] == {"sms": {"candidates": 1, "crossing_pages": 1},
                                   "search": {"candidates": 0, "crossing_pages": 0}}


def two_processes():
    """Two processes; the SMS page pair is mapped by the first, and the second maps physical page 7 only."""
    memory, first, mappings, pdu, split = sms_layout()
    second = Process(pid=5100, ppid=902, comm="other", uid=10121, task=0, mm=2, argv0="com.example.other")
    second.regions = [Region(0x70000, 0x71000, 0x3, "[heap]")]
    return memory, first, mappings, second, [(0x70000, 7 * PAGE, PAGE)]


def test_finder_values_are_empty_without_show_values(tmp_path, monkeypatch):
    code, out, _seen = run_cli(tmp_path, monkeypatch, "withheld", ["--finders", "sms,search"])
    assert code == 0
    with open(out / "app-memory-sms.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    for name in appmem.VALUE_FIELDS["sms"]:
        assert rows[0][name] == ""
    assert rows[0]["pid"] == "4397" and rows[0]["virtual_address"] and rows[0]["timestamp"]
    assert SMS_TEXT not in (out / "app-memory-sms.csv").read_text(encoding="utf-8")


def test_search_values_are_empty_for_a_process_that_was_not_chosen():
    memory = FlatMemory(16 * PAGE)
    split_across(memory, SEARCH_URL, 30, 9, 2)
    process = messaging([Region(0x40000, 0x42000, 0x3, "[anon:dalvik-main space]")])
    mappings = [(0x40000, 9 * PAGE, PAGE), (0x41000, 2 * PAGE, PAGE)]
    result = appmem.find_in_process(memory, process, mappings, ("search",))
    rows = list(appmem.find_rows({"finds": [result]}, "search"))
    assert len(rows) == 1
    assert rows[0]["value"] == "" and rows[0]["matched"] == ""
    assert rows[0]["kind"] == "google-search" and rows[0]["virtual_address"]


def test_values_are_written_only_for_the_chosen_process():
    memory, first, mappings, second, second_mappings = two_processes()
    chosen_one = appmem.find_in_process(memory, first, mappings, ("sms",), True)
    other = appmem.find_in_process(memory, first, mappings, ("sms",), False)
    other.pid = 5100
    rows = list(appmem.find_rows({"finds": [chosen_one, other]}, "sms"))
    by_pid = {row["pid"]: row for row in rows}
    assert by_pid[4397]["text"] == SMS_TEXT and by_pid[4397]["sender"] == "07700900123"
    assert by_pid[5100]["text"] == "" and by_pid[5100]["pdu_hex"] == "" and by_pid[5100]["sender"] == ""


def test_cli_with_show_values_and_pid_writes_values_and_says_so(tmp_path, monkeypatch, capsys):
    def fake_analyse(image, **kwargs):
        memory, process, mappings, _pdu, _split = sms_layout()
        result = canned(())
        result["show_values"] = True
        result["finders"] = ["sms"]
        result["finds"] = [appmem.find_in_process(memory, process, mappings, ("sms",), True)]
        return result

    monkeypatch.setattr(appmem, "analyse", fake_analyse)
    image = tmp_path / "image.lime"
    write_lime(image, [(0, bytes(PAGE))])
    out = tmp_path / "shown"
    code = main(["app-memory", str(image), "--out", str(out), "--quiet", "--pid", "4397", "--show-values",
                 "--finders", "sms"])
    assert code == 0
    with open(out / "app-memory-sms.csv", newline="", encoding="utf-8") as handle:
        assert list(csv.DictReader(handle))[0]["text"] == SMS_TEXT
    assert "values written for the chosen processes" in capsys.readouterr().out


def test_cli_says_values_are_withheld_when_they_are(tmp_path, monkeypatch, capsys):
    run_cli(tmp_path, monkeypatch, "says", ["--finders", "sms"])
    assert "values withheld" in capsys.readouterr().out


def long_layout():
    """Ten virtual pages over reversed physical pages, with a search URL across the virtual page 3 and 4 boundary."""
    memory = FlatMemory(16 * PAGE)
    frames = [12 - n for n in range(10)]
    split = 30
    split_across(memory, SEARCH_URL, split, frames[3], frames[4])
    process = messaging([Region(0x10000, 0x1a000, 0x3, "[heap]")])
    mappings = [(0x10000 + n * PAGE, frames[n] * PAGE, PAGE) for n in range(10)]
    return memory, process, mappings, split, frames


def test_a_record_across_a_window_edge_is_found_once_with_the_right_address():
    memory, process, mappings, split, frames = long_layout()
    whole = appmem.find_in_process(memory, process, mappings, ("search",))
    cut = appmem.find_in_process(memory, process, mappings, ("search",), limit=4 * PAGE, overlap=PAGE)
    assert len(whole.finds) == 1
    assert len(cut.finds) == 1
    assert cut.finds[0].va == whole.finds[0].va == 0x14000 - split + len(b"https://www.")
    assert cut.finds[0].pa_first == whole.finds[0].pa_first
    assert cut.finds[0].pages == [frames[3] * PAGE, frames[4] * PAGE]
    assert cut.pages_read == 10 and cut.buffers == 1


def test_windows_overlap_and_cover_every_page_once_as_owned():
    memory, process, mappings, _split, _frames = long_layout()
    windows, gaps = appmem.buffers(memory, mappings, process.regions[0], "[heap]", limit=4 * PAGE, overlap=PAGE)
    assert gaps == []
    assert [w.va for w in windows] == [0x10000, 0x13000, 0x16000, 0x19000]
    assert sum(w.own_end for w in windows) == 10 * PAGE
    assert all(len(w.data) <= 4 * PAGE for w in windows)


def test_buffers_are_yielded_one_at_a_time():
    memory, process, mappings, _split, _frames = long_layout()
    gaps = []
    stream = appmem.iter_buffers(memory, mappings, process.regions[0], "[heap]", gaps, 4 * PAGE, PAGE)
    assert next(stream).va == 0x10000
    assert next(stream).va == 0x13000


def test_a_page_mapped_by_two_processes_is_counted_for_each():
    memory, first, mappings, second, second_mappings = two_processes()
    results = [appmem.find_in_process(memory, first, mappings, ("sms",)),
               appmem.find_in_process(memory, second, second_mappings, ("sms",))]
    appmem.count_sharing(results)
    rows = list(appmem.find_rows({"finds": results}, "sms"))
    assert [row["pid"] for row in rows] == [4397]
    assert rows[0]["processes_mapping_page"] == 2
    assert "processes_mapping_page" in appmem.FIND_FIELDS
