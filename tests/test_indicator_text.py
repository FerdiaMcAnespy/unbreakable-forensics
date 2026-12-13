"""The text matcher and app-memory --indicators (invented values only; nothing here is a real indicator)."""

from __future__ import annotations

import csv
import hashlib
import inspect
import json

from unbreakableforensics import __version__, indicator_file, indicator_outputs, indicator_text
from unbreakableforensics.cli import main
from unbreakableforensics.kernel import appmem
from unbreakableforensics.kernel.tasks import Process, Region
from unbreakableforensics.lime import write_lime

PAGE = appmem.PAGE
DOMAIN = "invented-tracer.example"
# a documentation-range address, joined from parts so that no address is written in the file
NET = ("192", "0", "2")
ADDRESS = ".".join(NET + ("77",))


class FlatMemory:
    def __init__(self, size):
        self.buffer = bytearray(size)

    def read(self, address, length):
        if address + length > len(self.buffer):
            raise ValueError("outside the image")
        return bytes(self.buffer[address:address + length])


def stix_bytes(patterns):
    objects = [{"type": "indicator", "id": "indicator--%04d" % n, "pattern": pattern, "pattern_type": "stix"}
               for n, pattern in enumerate(patterns, 1)]
    objects.append({"type": "malware", "id": "malware--0001", "name": "Invented family"})
    objects.append({"type": "relationship", "id": "relationship--0001", "relationship_type": "indicates",
                    "source_ref": "indicator--0001", "target_ref": "malware--0001"})
    return json.dumps({"type": "bundle", "id": "bundle--0001", "objects": objects}).encode("utf-8")


def default_patterns():
    return ["[domain-name:value='%s']" % DOMAIN, "[ipv4-addr:value='%s']" % ADDRESS, "[app:id='com.invented.tracer']"]


def index_for(patterns=None):
    parsed = indicator_file.parse_indicator_bytes(stix_bytes(patterns or default_patterns()), "list.stix2")
    return indicator_text.build_index([parsed])


def process_with(regions, pid=4400):
    process = Process(pid=pid, ppid=900, comm="tracer", uid=10130, task=0, mm=1, argv0="com.invented.tracer")
    process.regions = regions
    return process


def one_page(blob, offset=100):
    memory = FlatMemory(8 * PAGE)
    memory.buffer[3 * PAGE + offset:3 * PAGE + offset + len(blob)] = blob
    process = process_with([Region(0x10000, 0x11000, 0x3, "[anon:scudo:primary]")])
    return memory, process, [(0x10000, 3 * PAGE, PAGE)]


def run_text(blob, index=None, offset=100):
    memory, process, mappings = one_page(blob, offset)
    return appmem.indicator_text_in_process(memory, process, mappings, index or index_for())


def test_a_planted_domain_is_found_in_single_byte_text():
    result = run_text(b"GET http://" + DOMAIN.encode() + b"/a HTTP/1.1")
    assert [(f.hit.kind, f.hit.basis, f.hit.encoding) for f in result.finds] == \
        [("domain-name:value", "exact host", "single-byte")]
    find = result.finds[0]
    assert find.va == 0x10000 + 100 + len("GET http://") and find.pa_first == 3 * PAGE + 100 + len("GET http://")
    assert find.pa_last == find.pa_first + len(DOMAIN) - 1
    assert find.hit.listed == "listed in list.stix2 under Invented family"


def test_a_planted_domain_is_found_in_utf16le_text_at_either_alignment():
    blob = ("see " + DOMAIN + " now").encode("utf-16-le")
    for offset in (100, 101):
        result = run_text(blob, offset=offset)
        assert [(f.hit.basis, f.hit.encoding) for f in result.finds] == [("exact host", "UTF-16LE")], offset
        assert result.finds[0].va == 0x10000 + offset + 2 * len("see ")
        assert result.finds[0].pa_last == result.finds[0].pa_first + 2 * len(DOMAIN) - 1


def test_the_domain_is_matched_without_regard_to_case():
    result = run_text(b" " + DOMAIN.upper().encode() + b" ")
    assert [f.hit.basis for f in result.finds] == ["exact host"]


def test_the_domain_inside_a_longer_word_is_not_a_hit():
    for text in ("not" + DOMAIN, DOMAIN + ".uk", "a_" + DOMAIN, DOMAIN + "_x", "x-" + DOMAIN, "-" + DOMAIN,
                 "e" + DOMAIN + "z"):
        result = run_text(b" " + text.encode() + b" ")
        assert result.finds == [], text
    utf16 = run_text(("not" + DOMAIN).encode("utf-16-le"))
    assert utf16.finds == []


def test_a_domain_right_after_a_tagged_pointer_is_found():
    # Pixel 6a ground truth: a tagged heap pointer (top byte 0xb4) stored just before the name.
    pointer = (0xb400007a12345678).to_bytes(8, "little")
    for blob in (pointer + DOMAIN.encode() + b"\x00", b"\x00\xff" + DOMAIN.encode(),
                 b"\x00\xe2\x80" + DOMAIN.encode()):
        result = run_text(blob)
        assert [(f.hit.basis, f.hit.encoding) for f in result.finds] == [("exact host", "single-byte")], blob
        assert result.finds[0].va == 0x10000 + 100 + len(blob) - len(DOMAIN) - (1 if blob.endswith(b"\x00") else 0)


def test_the_domain_after_a_utf8_letter_or_inside_a_word_with_high_bytes_is_not_a_hit():
    # the high byte is a boundary only where it does not end a UTF-8 character and the bytes before it are no word
    for text in ("caf\u00e9" + DOMAIN, "\u00e9" + DOMAIN, "\u20ac" + DOMAIN, "\U0001f600" + DOMAIN):
        result = run_text(b" " + text.encode("utf-8") + b" ")
        assert result.finds == [], text
    for blob in (b" abc\xb4" + DOMAIN.encode() + b" ", b" x_\xb4" + DOMAIN.encode() + b" "):
        assert run_text(blob).finds == [], blob


def test_a_sentence_end_or_ellipsis_around_the_domain_still_matches():
    for text in (DOMAIN + ".", "..." + DOMAIN, "(" + DOMAIN + ")", DOMAIN + ","):
        result = run_text(b" " + text.encode() + b" ")
        assert [f.hit.basis for f in result.finds] == ["exact host"], text


def test_a_subdomain_of_the_indicator_is_a_hit_with_its_own_basis():
    result = run_text(b" cdn.eu." + DOMAIN.encode() + b" ")
    assert [f.hit.basis for f in result.finds] == ["subdomain of the indicator"]
    assert result.finds[0].hit.token == "cdn.eu." + DOMAIN


def test_ipv4_is_found_as_four_numbers_and_an_invalid_one_is_ignored():
    texts = [".".join(("192", "000", "2", "077")), ".".join(NET + ("78",)), ".".join(NET + ("256",)),
             ADDRESS + ".5", "1" + ADDRESS]
    blob = b"".join(b" " + text.encode() + b" " for text in texts)
    result = run_text(blob)
    assert [(f.hit.kind, f.hit.basis, f.hit.token) for f in result.finds] == \
        [("ipv4-addr:value", "IPv4 address", texts[0])]


def test_ipv4_is_found_in_utf16le_text():
    result = run_text(("peer " + ADDRESS).encode("utf-16-le"))
    assert [(f.hit.kind, f.hit.encoding) for f in result.finds] == [("ipv4-addr:value", "UTF-16LE")]


def test_a_domain_across_two_pages_that_are_not_next_to_each_other_in_the_image_is_found_whole():
    memory = FlatMemory(16 * PAGE)
    blob = (" " + DOMAIN + " ").encode()
    split = 8
    memory.buffer[(7 + 1) * PAGE - split:(7 + 1) * PAGE] = blob[:split]
    memory.buffer[3 * PAGE:3 * PAGE + len(blob) - split] = blob[split:]
    process = process_with([Region(0x10000, 0x12000, 0x3, "[heap]")])
    mappings = [(0x10000, 7 * PAGE, PAGE), (0x11000, 3 * PAGE, PAGE)]
    result = appmem.indicator_text_in_process(memory, process, mappings, index_for())
    assert len(result.finds) == 1 and result.finds[0].pages == [7 * PAGE, 3 * PAGE]
    assert len(result.finds[0].pages) == 2


def test_a_domain_behind_a_gap_is_not_found_and_the_gap_is_counted():
    memory = FlatMemory(16 * PAGE)
    blob = (" " + DOMAIN + " ").encode()
    split = 8
    memory.buffer[(7 + 1) * PAGE - split:(7 + 1) * PAGE] = blob[:split]
    memory.buffer[3 * PAGE:3 * PAGE + len(blob) - split] = blob[split:]
    process = process_with([Region(0x10000, 0x14000, 0x3, "[heap]")])
    # virtual 0x11000 is not present; 0x12000 holds the rest of the name; 0x13000 points outside the image
    mappings = [(0x10000, 7 * PAGE, PAGE), (0x12000, 3 * PAGE, PAGE), (0x13000, 99 * PAGE, PAGE)]
    result = appmem.indicator_text_in_process(memory, process, mappings, index_for())
    assert result.finds == []
    assert [(g.start, g.end, g.reason) for g in result.gaps] == [(0x11000, 0x12000, "not present"),
                                                                 (0x13000, 0x14000, "not readable")]
    assert result.gap_pages() == 2 and result.pages_read == 2


def test_a_read_only_region_is_not_read_and_is_counted():
    memory = FlatMemory(8 * PAGE)
    memory.buffer[3 * PAGE:3 * PAGE + len(DOMAIN)] = DOMAIN.encode()
    process = process_with([Region(0x10000, 0x11000, 0x1, "/system/lib64/libx.so")])
    result = appmem.indicator_text_in_process(memory, process, [(0x10000, 3 * PAGE, PAGE)], index_for())
    assert result.finds == [] and result.regions_read == 0 and result.regions_not_read == 1


def test_a_name_across_a_window_edge_is_reported_once():
    memory = FlatMemory(16 * PAGE)
    blob = (" " + DOMAIN + " ").encode()
    memory.buffer[3 * PAGE - 10:3 * PAGE - 10 + len(blob)] = blob
    process = process_with([Region(0x10000, 0x16000, 0x3, "[heap]")])
    mappings = [(0x10000 + n * PAGE, (1 + n) * PAGE, PAGE) for n in range(6)]
    result = appmem.indicator_text_in_process(memory, process, mappings, index_for(), limit=3 * PAGE, overlap=PAGE)
    assert result.buffers == 1 and len(result.finds) == 1
    whole = appmem.indicator_text_in_process(memory, process, mappings, index_for())
    assert [f.va for f in result.finds] == [f.va for f in whole.finds]


def test_the_text_matcher_uses_no_regular_expression_and_no_network():
    source = inspect.getsource(indicator_text)
    for word in ("import re", "re.compile", "socket", "urllib", "http.client", "requests", "subprocess"):
        assert word not in source


def test_many_indicators_do_not_change_what_is_found_or_need_a_scan_each():
    patterns = ["[domain-name:value='host%d.example']" % n for n in range(3000)] + default_patterns()[:1]
    index = index_for(patterns)
    assert len(index.domains) == 3001
    result = run_text(b" " + DOMAIN.encode() + b" host2999.example ", index)
    assert sorted(f.hit.value for f in result.finds) == sorted([DOMAIN, "host2999.example"])


# ---- the command ------------------------------------------------------------------------------

def canned_result(blob=None, subdomain=False):
    text = b" visit cdn." + DOMAIN.encode() + b" " if subdomain else b" visit " + DOMAIN.encode() + b" "
    memory, process, mappings = one_page(text if blob is None else blob)
    index = index_for()
    processes = [appmem.read_process(memory, process, mappings, 8, False)]
    return {"kernel": {"checks": {}}, "processes": processes, "min_length": 8, "show_values": False,
            "selection": {"pids": [], "names": []},
            "indicator_text": [appmem.indicator_text_in_process(memory, process, mappings, index)]}


def run_cli(tmp_path, monkeypatch, name, extra, canned=None):
    seen = {}

    def fake_analyse(image, **kwargs):
        seen.update(kwargs)
        result = canned_result() if canned is None else canned
        if "indicators" not in kwargs:
            result = {k: v for k, v in result.items() if k != "indicator_text"}
        return result

    monkeypatch.setattr(appmem, "analyse", fake_analyse)
    image = tmp_path / "image.lime"
    if not image.exists():
        write_lime(image, [(0, bytes(PAGE))])
    out = tmp_path / name
    code = main(["app-memory", str(image), "--out", str(out), "--quiet", *extra])
    return code, out, seen, image


def listed_file(tmp_path, patterns=None):
    target = tmp_path / "list.stix2"
    target.write_bytes(stix_bytes(patterns or default_patterns()))
    return target


def read_json(out):
    return json.loads((out / "indicator-matches.json").read_text(encoding="utf-8"))


def read_rows(out):
    with open(out / "indicator-matches.csv", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def test_the_command_writes_the_hit_with_the_wording_and_the_region(tmp_path, monkeypatch):
    listed = listed_file(tmp_path)
    code, out, seen, _ = run_cli(tmp_path, monkeypatch, "with", ["--indicators", str(listed)])
    assert code == 0 and seen["indicators"]
    rows = read_rows(out)
    assert len(rows) == 1
    row = rows[0]
    assert (row["pid"], row["kind"], row["basis"], row["encoding"]) == ("4400", "domain-name:value", "exact host",
                                                                       "single-byte")
    assert row["matched_text"] == DOMAIN and row["region"] == "[anon:scudo:primary]"
    assert row["wording"].startswith("An indicator to investigate, not proof.")
    assert "That does not show who wrote them" in row["wording"]
    document = read_json(out)
    assert document["format"] == "unbreakableforensics-indicator-matches/1" and document["hits"] == 1
    assert document["text_kinds_searched"] == ["domain-name:value", "ipv4-addr:value"]


def test_a_subdomain_token_is_withheld_without_show_values(tmp_path, monkeypatch):
    listed = listed_file(tmp_path)
    code, out, _, _ = run_cli(tmp_path, monkeypatch, "sub", ["--indicators", str(listed)],
                              canned=canned_result(subdomain=True))
    row = read_rows(out)[0]
    assert row["basis"] == "subdomain of the indicator" and row["value"] == DOMAIN and row["matched_text"] == ""
    assert "cdn." + DOMAIN not in (out / "indicator-matches.csv").read_text(encoding="utf-8")


def test_gaps_are_counted_in_the_output_and_no_hit_is_never_called_clean(tmp_path, monkeypatch):
    memory = FlatMemory(8 * PAGE)
    process = process_with([Region(0x10000, 0x13000, 0x3, "[heap]"), Region(0x20000, 0x21000, 0x1, "/lib/x.so")])
    mappings = [(0x10000, 3 * PAGE, PAGE)]
    canned = {"kernel": {"checks": {}}, "processes": [appmem.read_process(memory, process, mappings, 8, False)],
              "min_length": 8, "show_values": False, "selection": {"pids": [], "names": []},
              "indicator_text": [appmem.indicator_text_in_process(memory, process, mappings, index_for())]}
    listed = listed_file(tmp_path)
    code, out, _, _ = run_cli(tmp_path, monkeypatch, "gaps", ["--indicators", str(listed)], canned=canned)
    assert code == 0 and read_rows(out) == []
    document = read_json(out)
    assert document["hits"] == 0
    assert document["gaps"]["gap_pages"] == 2 and document["gaps"]["gap_ranges"] == 1
    assert document["gaps"]["pages_read"] == 1 and document["gaps"]["regions_not_read_not_writable"] == 1
    assert document["gaps"]["by_process"][0]["gap_reasons"] == {"not present": 2}
    assert "not a clean result" in document["summary"] and "2 page(s) were gaps" in document["summary"]
    assert "zram is not decompressed" in document["summary"]
    assert any("zram" in limit for limit in document["limits"])
    states = {k["kind"]: k for k in document["kinds"]}
    assert states["app:id"]["state"] == "not checked" and states["domain-name:value"]["state"] == "checked"


def test_a_refused_file_is_recorded_and_stops_nothing_else(tmp_path, monkeypatch):
    bad = tmp_path / "broken.stix2"
    bad.write_text("{not json", encoding="utf-8")
    code, out, seen, _ = run_cli(tmp_path, monkeypatch, "refused", ["--indicators", str(bad)])
    assert code == 0 and "indicators" not in seen
    for name in ("app-memory.csv", "app-memory.json", "app-memory.md", "case_log.jsonl"):
        assert (out / name).is_file()
    document = read_json(out)
    refused = document["header"]["refused_files"]
    assert [r["file_name"] for r in refused] == ["broken.stix2"] and refused[0]["code"] == "not_json"
    assert document["hits"] == 0 and "not a clean result and not a no-hit result" in document["summary"]
    assert read_rows(out) == []
    assert "broken.stix2" in (out / "case_log.jsonl").read_text(encoding="utf-8")


def test_a_file_with_no_text_kind_says_nothing_was_searched(tmp_path, monkeypatch):
    listed = listed_file(tmp_path, ["[app:id='com.invented.tracer']"])
    code, out, seen, _ = run_cli(tmp_path, monkeypatch, "notext", ["--indicators", str(listed)])
    assert code == 0 and "indicators" not in seen
    document = read_json(out)
    assert document["text_kinds_searched"] == []
    assert document["summary"].startswith("The indicator files hold no domain or IPv4 indicator")


def test_every_existing_output_is_unchanged_with_and_without_the_option(tmp_path, monkeypatch):
    listed = listed_file(tmp_path)
    _, plain, seen_plain, _ = run_cli(tmp_path, monkeypatch, "plain-run", [])
    _, option, _, _ = run_cli(tmp_path, monkeypatch, "option-run", ["--indicators", str(listed)])
    assert "indicators" not in seen_plain
    assert sorted(p.name for p in plain.iterdir()) == ["app-memory.csv", "app-memory.json", "app-memory.md",
                                                       "case_log.jsonl"]
    for name in ("app-memory.csv", "app-memory.md"):
        assert (plain / name).read_bytes() == (option / name).read_bytes(), name
    first = json.loads((plain / "app-memory.json").read_text(encoding="utf-8"))
    second = json.loads((option / "app-memory.json").read_text(encoding="utf-8"))
    first.pop("created_utc")
    second.pop("created_utc")
    assert first == second


def test_the_header_records_the_reproducibility_fields(tmp_path, monkeypatch):
    listed = listed_file(tmp_path)
    code, out, _, image = run_cli(tmp_path, monkeypatch, "header", ["--indicators", str(listed), "--pid", "4400",
                                                                    "--show-values"])
    header = read_json(out)["header"]
    assert header["image_sha256"] == hashlib.sha256(image.read_bytes()).hexdigest()
    assert header["image_sha256_after"] == header["image_sha256"] and header["image_unchanged"] is True
    assert header["tool"].endswith(__version__) and header["commit"]
    assert header["options"]["show_values"] is False  # the canned result chose no process
    assert header["options"]["pids"] == [4400] and header["options"]["names"] == []
    assert header["options"]["memory_read"] == "writable regions only"
    assert header["options"]["encodings"] == ["single-byte", "UTF-16LE"]
    assert header["options"]["indicator_files"] == ["list.stix2"]
    entry = header["indicator_files"][0]
    assert entry["file_name"] == "list.stix2" and entry["size"] == listed.stat().st_size
    assert entry["sha256"] == hashlib.sha256(listed.read_bytes()).hexdigest()
    assert entry["counts_by_kind"]["domain-name:value"] == 1 and entry["indicators_loaded"] == 3
    rows = read_rows(out)
    assert {r["image_sha256"] for r in rows} == {header["image_sha256"]}
    assert {r["indicator_file_sha256"] for r in rows} == {entry["sha256"]}


def test_two_runs_give_the_same_matches(tmp_path, monkeypatch):
    listed = listed_file(tmp_path)
    _, one, _, _ = run_cli(tmp_path, monkeypatch, "one", ["--indicators", str(listed)])
    _, two, _, _ = run_cli(tmp_path, monkeypatch, "two", ["--indicators", str(listed)])
    assert (one / "indicator-matches.csv").read_bytes() == (two / "indicator-matches.csv").read_bytes()


def test_the_output_module_text_part_imports_nothing_that_opens_a_connection():
    source = inspect.getsource(indicator_outputs)
    for word in ("socket", "urllib", "http", "requests", "subprocess"):
        assert "import " + word not in source


def window_edge_run(text, encoding):
    """``text`` planted so that its fourth character is the first byte of the second window of one run."""
    memory = FlatMemory(16 * PAGE)
    lead = text[:3].encode(encoding)
    blob = text.encode(encoding)
    memory.buffer[3 * PAGE - len(lead):3 * PAGE - len(lead) + len(blob)] = blob
    process = process_with([Region(0x10000, 0x16000, 0x3, "[heap]")])
    mappings = [(0x10000 + n * PAGE, (1 + n) * PAGE, PAGE) for n in range(6)]
    windowed = appmem.indicator_text_in_process(memory, process, mappings, index_for(), limit=3 * PAGE, overlap=PAGE)
    whole = appmem.indicator_text_in_process(memory, process, mappings, index_for())
    return windowed, whole


def test_the_end_of_a_longer_word_at_the_start_of_a_window_is_not_a_hit():
    # "not" + DOMAIN is one token and no hit; the second window starts exactly at DOMAIN.
    windowed, whole = window_edge_run("not" + DOMAIN + " ", "ascii")
    assert whole.finds == []
    assert windowed.finds == []


def test_the_end_of_a_longer_word_at_the_start_of_a_window_is_not_a_hit_in_utf16le():
    windowed, whole = window_edge_run("not" + DOMAIN + " ", "utf-16-le")
    assert whole.finds == []
    assert windowed.finds == []


def test_a_subdomain_cut_by_a_window_edge_is_reported_once_with_its_own_basis():
    windowed, whole = window_edge_run("ab." + DOMAIN + " ", "ascii")
    assert [(f.va, f.hit.basis) for f in whole.finds] == [(0x10000 + 2 * PAGE - 3, indicator_text.BASIS_SUBDOMAIN)]
    assert [(f.va, f.hit.basis) for f in windowed.finds] == [(f.va, f.hit.basis) for f in whole.finds]


def test_a_name_that_starts_exactly_at_a_window_edge_is_found_once_at_the_same_place():
    windowed, whole = window_edge_run("   " + DOMAIN + " ", "ascii")
    assert [(f.va, f.hit.basis) for f in whole.finds] == [(0x10000 + 2 * PAGE, indicator_text.BASIS_EXACT)]
    assert [(f.va, f.pa_first, f.hit.offset) for f in windowed.finds] == [(0x10000 + 2 * PAGE, 3 * PAGE, 0)]
