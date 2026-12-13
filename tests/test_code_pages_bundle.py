"""Bundle format /10: the changed code pages and the bytes around them in the viewer bundle.

Synthetic data only. The rows are what kernel/codepages.py writes; nothing here was read from a device.
"""

from __future__ import annotations

import csv
import sqlite3

from unbreakableforensics import bundle
from unbreakableforensics.kernel import codepages

from test_bundle import make_run as make_bundle_run
from test_kernel_checks_bundle import CHECKS
from test_kernel_text_bundle import write_json

ROW = {"pid": 700, "process": "app", "file": "/data/app/x/lib/libx.so", "file_offset": 0x101000,
       "address": 0x11000, "state": codepages.COPY, "ksm": False, "explanation": codepages.NOT_EXPLAINED,
       "zygote": codepages.OWN, "reasons": "", "arch": "arm64", "window_offset": 0x1C0,
       "before_source": codepages.FROM_ZYGOTE, "before_hex": "1f2003d5" * 64, "after_hex": "00000014" * 64}


def write_code_pages(folder, rows):
    with open(folder / "code-pages.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        for line in codepages.csv_rows(rows, True):
            writer.writerow(line)


def code_rows(tmp_path, rows):
    run = make_bundle_run(tmp_path)
    write_json(run / "04-ram-map" / "kernel-checks.json", CHECKS)
    write_code_pages(run / "04-ram-map", rows)
    bundle.build(run, tmp_path / "out")
    db = sqlite3.connect(tmp_path / "out" / "viewer.sqlite")
    db.row_factory = sqlite3.Row
    try:
        meta = {r[0]: r[1] for r in db.execute("SELECT key, value FROM meta")}
        sources = {r[0]: r[1] for r in db.execute("SELECT path, kind FROM sources")}
        return [dict(r) for r in db.execute("SELECT * FROM code_pages ORDER BY rowid")], meta, sources
    finally:
        db.close()


def test_the_bundle_format_is_11():
    assert bundle.FORMAT == "unbreakableforensics-viewer/12"


def test_a_changed_page_and_its_bytes_reach_the_bundle(tmp_path):
    rows, meta, sources = code_rows(tmp_path, [ROW])
    assert meta["format"] == bundle.FORMAT
    assert len(rows) == 1
    row = rows[0]
    assert row["pid"] == 700 and row["address"] == "0x0000000000011000" and row["arch"] == "arm64"
    assert row["window_offset"] == 0x1C0 and row["before_source"] == codepages.FROM_ZYGOTE
    assert row["before_hex"] == ROW["before_hex"] and row["after_hex"] == ROW["after_hex"]
    assert any(kind == "code-pages" for kind in sources.values())


def test_a_run_without_changed_pages_has_an_empty_table(tmp_path):
    rows, _meta, _sources = code_rows(tmp_path, [])
    assert rows == []


def test_hex_that_is_too_long_or_not_hex_is_left_out(tmp_path):
    long = dict(ROW, before_hex="00" * (codepages.WINDOW + 1), after_hex="zz")
    rows, _meta, _sources = code_rows(tmp_path, [long])
    assert rows[0]["before_hex"] == "" and rows[0]["after_hex"] == ""
    assert bundle.WINDOW_HEX == 2 * codepages.WINDOW
