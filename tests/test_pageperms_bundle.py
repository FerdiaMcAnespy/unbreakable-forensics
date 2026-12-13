"""Bundle format /11: the kernel page-permission rows in the viewer bundle.

Synthetic data only. The rows are what kernel/pageperms.py writes for planted page tables; nothing here was read
from a device.
"""

from __future__ import annotations

import csv
import sqlite3

from unbreakableforensics import bundle
from unbreakableforensics.kernel import pageperms

from test_bundle import make_run as make_bundle_run
from test_kernel_checks_bundle import CHECKS
from test_kernel_pageperms import arm64_check, arm64_image
from test_kernel_text_bundle import write_json


def planted():
    """The check section and rows for the planted arm64 tables with one writable and executable block."""
    tables, root = arm64_image(wx_block=True)
    return arm64_check(tables, root)


def write_rows(folder, rows):
    with open(folder / pageperms.FILE, "w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(pageperms.csv_rows(rows))


def bundled(tmp_path, checks, rows=None):
    run = make_bundle_run(tmp_path)
    write_json(run / "04-ram-map" / "kernel-checks.json", checks)
    if rows is not None:
        write_rows(run / "04-ram-map", rows)
    bundle.build(run, tmp_path / "out")
    db = sqlite3.connect(tmp_path / "out" / "viewer.sqlite")
    db.row_factory = sqlite3.Row
    try:
        meta = {r[0]: r[1] for r in db.execute("SELECT key, value FROM meta")}
        sources = {r[0]: r[1] for r in db.execute("SELECT path, kind FROM sources")}
        checks_rows = [dict(r) for r in db.execute("SELECT * FROM kernel_checks ORDER BY rowid")]
        perm_rows = [dict(r) for r in db.execute("SELECT * FROM kernel_page_permissions ORDER BY rowid")]
        return perm_rows, checks_rows, meta, sources
    finally:
        db.close()


def test_the_bundle_format_is_11():
    assert bundle.FORMAT == "unbreakableforensics-viewer/12"


def test_every_row_reaches_the_bundle_in_the_file_order_with_its_fields(tmp_path):
    section, rows = planted()
    perm_rows, checks_rows, meta, sources = bundled(tmp_path, dict(CHECKS, kernel_page_permissions=section), rows)
    assert meta["format"] == bundle.FORMAT
    assert [r["result"] for r in perm_rows] == [r["result"] for r in rows]
    first, wanted = perm_rows[0], rows[0]
    assert first["result"] == pageperms.WRITABLE_EXECUTABLE
    assert first["virtual_start"] == f"0x{int(wanted['virtual_start'], 16):016x}"
    assert first["virtual_end"] == f"0x{int(wanted['virtual_end'], 16):016x}"
    assert first["physical_address"] == f"0x{int(wanted['physical_address'], 16):016x}"
    assert (first["bytes"], first["mappings"], first["level"]) == (wanted["bytes"], wanted["mappings"],
                                                                   wanted["level"])
    assert (first["writable"], first["executable"]) == ("yes", "yes")
    assert first["reason"] == wanted["reason"] and first["ram_map_class"] == "kernel_image"
    assert first["source"] == "04-ram-map/" + pageperms.FILE
    assert sources["04-ram-map/" + pageperms.FILE] == "kernel-page-permissions"
    assert any(r["section"] and r["expected"] for r in perm_rows)


def test_the_check_row_counts_every_indicator_row_not_only_the_listed_200(tmp_path):
    section, rows = planted()
    section = dict(section, counts=dict(section["counts"], writable_and_executable=250, differs=3),
                   indicators=section["indicators"][:1])
    _perm, checks_rows, _meta, _sources = bundled(tmp_path, dict(CHECKS, kernel_page_permissions=section), rows)
    row = checks_rows[-1]
    assert row["check_name"] == "kernel_page_permissions"
    assert row["state"] == "found an indicator" and row["indicators"] == 253


def test_an_unknown_check_has_no_count_and_a_run_without_the_check_keeps_its_rows(tmp_path):
    unknown = pageperms._unknown("no kernel mapping was read")
    _perm, checks_rows, _meta, _sources = bundled(tmp_path, dict(CHECKS, kernel_page_permissions=unknown), [])
    assert checks_rows[-1]["indicators"] is None and checks_rows[-1]["state"].startswith("unknown")
    perm_rows, checks_rows, _meta, _sources = bundled(tmp_path / "old", CHECKS)
    assert perm_rows == []
    assert [r["check_name"] for r in checks_rows] == list(bundle.KERNEL_CHECK_NAMES)


def test_an_unreadable_row_or_a_guarded_cell_is_kept_without_inventing_values(tmp_path):
    _section, rows = planted()
    bad = dict(rows[0], virtual_start="not an address", physical_address="", bytes=str(1 << 70), section="'=cmd")
    perm_rows, _checks, _meta, _sources = bundled(tmp_path, CHECKS, [bad])
    row = perm_rows[0]
    assert row["virtual_start"] == "" and row["physical_address"] == "" and row["bytes"] is None
    assert row["section"] == "'=cmd"  # a text cell keeps the writer's guard, as in every other table
