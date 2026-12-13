"""Bundle format /6: the clean kernel comparison in the viewer bundle, the run report and the explanation.

Synthetic data only. The rows imitate what kernel/textcmp.py writes; nothing here was read from a device.
"""

from __future__ import annotations

import csv
import json
import sqlite3

from unbreakableforensics import bundle, runreport

from test_bundle import make_run as make_bundle_run
from test_kernel_checks_bundle import CHECKS
from test_kernel_checks_outputs import GOOD, kernel_item

HOOK_ADDRESS = 0xFFFFFFC008123450
TEXT_START = 0xFFFFFFC008010000
TEXT_END = 0xFFFFFFC009000000
VOFFSET = 0xFFFFFFC008000000 - 0x80000000

COLUMNS = ("region", "address", "physical_address", "length", "symbol", "symbol_offset", "at_function_start",
           "result", "kind", "mechanism_note", "clean_hex", "predicted_hex", "ram_hex", "ram_sha256",
           "hook_shape", "hook_target", "hook_target_class", "page_table_copy_differs")

HOOK_ROW = {"region": "kernel text", "address": f"0x{HOOK_ADDRESS:016x}", "physical_address": "0x80123450",
            "length": 16, "symbol": "invoke_syscall", "symbol_offset": 0, "at_function_start": "yes",
            "result": "possible inline hook", "kind": "changed", "mechanism_note": "literal jump to a module",
            "clean_hex": "fd7bbfa9fd030091f30b00f9f40300aa", "predicted_hex": "fd7bbfa9fd030091f30b00f9f40300aa",
            "ram_hex": "5100005820021fd600104000c0ffffff", "ram_sha256": "ab" * 32,
            "hook_shape": "literal jump", "hook_target": "0xffffffc000401000",
            "hook_target_class": "module evil", "page_table_copy_differs": "no"}
OTHER_ROW = dict(HOOK_ROW, address="0xffffffc008200000", physical_address="0x80200000", length=4,
                 symbol="do_thing", symbol_offset=8, at_function_start="no",
                 result="not explained (mechanism not yet modelled: alternatives)", kind="changed",
                 mechanism_note="at a site of alternatives, which this version does not predict",
                 clean_hex="1f2003d5", predicted_hex="1f2003d5", ram_hex="ff4203d5", hook_shape="",
                 hook_target="", hook_target_class="")

TEXT_SECTION = {"status": "found an indicator", "reason": "",
                "result": "found an indicator: 1 possible inline hook",
                "summary": "found an indicator: 1 possible inline hook (invoke_syscall+0x0)",
                "indicators": [{"address": f"0x{HOOK_ADDRESS:016x}", "symbol": "invoke_syscall",
                                "symbol_offset": 0, "result": "possible inline hook",
                                "hook_shape": "literal jump", "hook_target": "0xffffffc000401000",
                                "hook_target_class": "module evil"}],
                "counts": {"identical": 10, "possible_inline_hook": 4}, "rows_total": 2,
                "file": "kernel-text.json", "notes": []}

VECTORS = {"status": "found an indicator", "reason": "", "summary": "found an indicator: CPU 2",
           "indicators": [{"part": "per-CPU vector pointer", "cpu": 2, "target": "0xffffffc008abc000",
                           "symbol": "", "where": "not explained", "detail": ""}]}


def write_rows(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def write_json(path, value):
    with open(path, "w", newline="\n", encoding="utf-8") as handle:
        handle.write(json.dumps(value))


def build_with(tmp_path, checks, rows=None, ram_map=None, text_json=None, syscall_rows=None):
    run = make_bundle_run(tmp_path)
    folder = run / "04-ram-map"
    write_json(folder / "kernel-checks.json", checks)
    if rows is not None:
        write_rows(folder / "kernel-text-differences.csv", rows)
    if ram_map is not None:
        write_json(folder / "ram-map.json", ram_map)
    if text_json is not None:
        write_json(folder / "kernel-text.json", text_json)
    if syscall_rows is not None:
        with open(folder / "syscall-table.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=["table", "index", "target", "classification", "symbol",
                                                         "flag", "copies_differ", "detail"])
            writer.writeheader()
            for row in syscall_rows:
                writer.writerow(row)
    bundle.build(run, tmp_path / "out")
    db = sqlite3.connect(tmp_path / "out" / "viewer.sqlite")
    try:
        checks_rows = db.execute("SELECT check_name, state, indicators, address, address_what FROM kernel_checks "
                                 "ORDER BY rowid").fetchall()
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        text_rows = []
        if "kernel_text_rows" in tables:
            db.row_factory = sqlite3.Row
            text_rows = [dict(r) for r in db.execute("SELECT * FROM kernel_text_rows ORDER BY rowid")]
            db.row_factory = None
        meta = dict(db.execute("SELECT key, value FROM meta"))
        sources = dict(db.execute("SELECT path, kind FROM sources"))
    finally:
        db.close()
    return checks_rows, text_rows, meta, sources


def test_the_bundle_format_is_8():
    assert bundle.FORMAT == "unbreakableforensics-viewer/12"


def test_a_bundle_without_a_clean_kernel_keeps_seven_check_rows(tmp_path):
    checks_rows, text_rows, _meta, _ = build_with(tmp_path, CHECKS)
    assert [r[0] for r in checks_rows] == list(bundle.KERNEL_CHECK_NAMES)
    assert len(checks_rows) == 7
    assert text_rows == []


def test_a_kernel_text_section_adds_an_eighth_row_with_its_count(tmp_path):
    checks_rows, _rows, _meta, _ = build_with(tmp_path, dict(CHECKS, kernel_text=TEXT_SECTION))
    assert len(checks_rows) == 8
    name, state, count, address, what = checks_rows[7]
    assert name == "kernel_text" and state == "found an indicator" and count == 1
    assert address == f"0x{HOOK_ADDRESS:016x}"
    assert "possible inline hook" in what


def test_an_unknown_kernel_text_section_has_no_count(tmp_path):
    section = {"status": "unknown", "reason": "no clean kernel reference given", "indicators": []}
    checks_rows, _rows, _meta, _ = build_with(tmp_path, dict(CHECKS, kernel_text=section))
    row = checks_rows[7]
    assert row[1] == "unknown (no clean kernel reference given)" and row[2] is None and row[3] is None


def test_the_differences_csv_becomes_kernel_text_rows(tmp_path):
    _checks, rows, _meta, sources = build_with(tmp_path, dict(CHECKS, kernel_text=TEXT_SECTION),
                                               rows=[HOOK_ROW, OTHER_ROW])
    assert len(rows) == 2
    first = rows[0]
    assert first["address"] == f"0x{HOOK_ADDRESS:016x}"
    assert first["physical_address"] == 0x80123450
    assert first["length"] == 16 and first["symbol"] == "invoke_syscall" and first["symbol_offset"] == 0
    assert first["result"] == "possible inline hook"
    assert first["hook_shape"] == "literal jump" and first["hook_target"] == "0xffffffc000401000"
    assert first["hook_target_class"] == "module evil"
    assert first["clean_hex"] == HOOK_ROW["clean_hex"] and first["ram_hex"] == HOOK_ROW["ram_hex"]
    assert first["predicted_hex"] == HOOK_ROW["predicted_hex"]
    assert first["mechanism_note"] == "literal jump to a module"
    assert first["source"].endswith("kernel-text-differences.csv")
    assert sources[first["source"]] == "kernel-text"
    assert rows[1]["result"].startswith("not explained")


def test_a_bundle_without_the_differences_csv_has_an_empty_kernel_text_rows_table(tmp_path):
    _checks, rows, _meta, _ = build_with(tmp_path, CHECKS)
    assert rows == []


def test_exception_vector_and_syscall_rows_name_an_address(tmp_path):
    flagged = {"table": "native", "index": "5", "target": "0xffffffc000402000", "classification": "module evil",
               "symbol": "", "flag": "flagged", "copies_differ": "no", "detail": ""}
    fine = dict(flagged, index="4", target="0xffffffc008100000", classification="kernel text", flag="")
    checks_rows, _rows, _meta, _ = build_with(tmp_path, dict(CHECKS, exception_vectors=VECTORS),
                                              syscall_rows=[fine, flagged])
    by_name = {r[0]: r for r in checks_rows}
    assert by_name["exception_vectors"][3] == "0xffffffc008abc000"
    assert "CPU 2" in by_name["exception_vectors"][4]
    assert by_name["syscall_table"][3] == "0xffffffc000402000"
    assert "entry 5" in by_name["syscall_table"][4]
    assert by_name["selinux"][3] is None and by_name["selinux"][4] in (None, "")


def test_the_meta_records_kimage_voffset_and_the_text_bounds(tmp_path):
    ram_map = {"kernel": {"kernel_image": {"virtual_minus_physical": VOFFSET,
                                           "text_virtual": 0xFFFFFFC008000000}}}
    text_json = {"format": "unbreakableforensics-kernel-text/1",
                 "regions": [{"name": "kernel text", "start": f"0x{TEXT_START:016x}", "end": f"0x{TEXT_END:016x}"}]}
    _checks, _rows, meta, sources = build_with(tmp_path, dict(CHECKS, kernel_text=TEXT_SECTION), ram_map=ram_map,
                                               text_json=text_json)
    assert meta["kimage_voffset"] == f"0x{VOFFSET:x}"
    assert "ram-map.json" in meta["kimage_voffset_basis"]
    assert meta["kernel_text_start"] == f"0x{TEXT_START:x}"
    assert meta["kernel_text_end"] == f"0x{TEXT_END:x}"
    assert any(path.endswith("ram-map.json") for path in sources)
    assert any(path.endswith("kernel-text.json") for path in sources)


def test_the_meta_records_the_kernel_image_bounds_with_or_without_a_clean_comparison(tmp_path):
    ram_map = {"kernel": {"kernel_image": {"virtual_minus_physical": VOFFSET, "text_virtual": TEXT_START - 0x1000,
                                           "end_virtual": TEXT_END + 0x4000}}}
    _checks, _rows, meta, _ = build_with(tmp_path, CHECKS, ram_map=ram_map)
    assert meta["kernel_image_start"] == f"0x{TEXT_START - 0x1000:x}"
    assert meta["kernel_image_end"] == f"0x{TEXT_END + 0x4000:x}"
    assert "ram-map.json" in meta["kernel_image_bounds_basis"]
    assert "kernel_text_start" not in meta


def test_the_kernel_image_bounds_are_left_out_when_ram_map_does_not_record_both(tmp_path):
    ram_map = {"kernel": {"kernel_image": {"virtual_minus_physical": VOFFSET, "text_virtual": TEXT_START,
                                           "end_virtual": None}}}
    _checks, _rows, meta, _ = build_with(tmp_path, CHECKS, ram_map=ram_map)
    assert "kernel_image_start" not in meta and "kernel_image_end" not in meta
    assert meta["kimage_voffset"] == f"0x{VOFFSET:x}"


def test_the_kernel_image_bounds_are_left_out_when_the_end_is_not_above_the_start(tmp_path):
    ram_map = {"kernel": {"kernel_image": {"virtual_minus_physical": VOFFSET, "text_virtual": TEXT_START,
                                           "end_virtual": TEXT_START}}}
    _checks, _rows, meta, _ = build_with(tmp_path, CHECKS, ram_map=ram_map)
    assert "kernel_image_start" not in meta


def test_no_ram_map_json_means_no_kimage_voffset(tmp_path):
    _checks, _rows, meta, _ = build_with(tmp_path, CHECKS)
    assert "kimage_voffset" not in meta and "kernel_text_start" not in meta


def test_a_ram_map_json_without_the_offset_adds_nothing(tmp_path):
    _checks, _rows, meta, _ = build_with(tmp_path, CHECKS, ram_map={"kernel": {"kernel_image": {}}})
    assert "kimage_voffset" not in meta


def text_checks(section):
    return dict(GOOD, kernel_text=section)


def test_the_explanation_shows_the_kernel_text_result_with_its_caveat():
    text = kernel_item(text_checks(TEXT_SECTION))["text"]
    assert "Kernel code (clean comparison): found an indicator: 1 possible inline hook" in text
    assert "shape" in text and "not proof" in text
    assert "unknown is expected wherever" in text


def test_the_explanation_says_when_no_clean_kernel_was_compared():
    text = kernel_item(GOOD)["text"]
    assert "Kernel code (clean comparison): not compared (no clean kernel was given)" in text


def test_the_run_report_shows_the_kernel_text_result_with_its_caveat(tmp_path):
    from test_explain import SUMMARY, add_ram_map
    from test_process_indicators_outputs import PROCESSES
    from test_runreport import make_run, row

    summary = dict(SUMMARY)
    summary["kernel_checks"] = text_checks(TEXT_SECTION)
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), processes=PROCESSES, summary=summary)
    out = run / "report-test"
    runreport.build(run, out)
    page = (out / "run-report.html").read_text(encoding="utf-8")
    assert "Kernel code (clean comparison): found an indicator: 1 possible inline hook" in page
    assert "a shape, not proof" in page
    assert "unknown is expected wherever" in page
    assert not (out / "run-report-redacted.html").exists()

