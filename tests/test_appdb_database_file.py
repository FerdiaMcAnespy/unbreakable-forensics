"""The database file behind each app database row, from the kernel's page records. Synthetic data only."""

from __future__ import annotations

from unbreakableforensics import bundle, runreport
from unbreakableforensics.report_owners import NOT_EXPLAINED, database_file
from unbreakableforensics.report_wifi import PageOwners

from test_bundle import query
from test_report_appdb import add_appdb, appdb_row
from test_report_wifi import add_wifi
from test_runreport import make_run, row

BUGLE = "/data/data/com.google.android.apps.messaging/databases/bugle_db"
OTHER = "/data/data/com.example.notes/databases/notes.db"
RUNS = [["0xca000000", "0xca001000", "1", "file", BUGLE],
        ["0xca001000", "0xca002000", "1", "file", OTHER],
        ["0xca002000", "0xca003000", "1", "anon", "4242 com.google.android.apps.messaging"],
        ["0xca003000", "0xca004000", "1", "free_buddy", ""],
        ["0xca004000", "0xca005000", "1", "file", "file with no path"]]
OWNERS = PageOwners([(int(a, 16), int(b, 16), c, d) for a, b, _n, c, d in RUNS])


def test_a_file_cache_page_names_its_database_file():
    assert database_file({"address_hex": "0xca000404"}, OWNERS) == BUGLE


def test_a_page_with_no_owner_record_is_not_explained():
    found = database_file({"address_hex": "0xdd000000"}, OWNERS)
    assert found.startswith(NOT_EXPLAINED) and "/" not in found


def test_no_ram_map_or_no_address_is_not_explained():
    assert database_file({"address_hex": "0xca000404"}, PageOwners([])).startswith(NOT_EXPLAINED)
    assert database_file({"address_hex": ""}, OWNERS).startswith(NOT_EXPLAINED)


def test_an_anonymous_page_names_the_process_never_a_file():
    found = database_file({"address_hex": "0xca002010"}, OWNERS)
    assert found == "not explained (anonymous memory of 4242 com.google.android.apps.messaging)"
    assert "bugle_db" not in found and "notes.db" not in found


def test_a_free_page_and_a_file_page_with_no_path_are_not_explained():
    free = database_file({"address_hex": "0xca003000"}, OWNERS)
    nameless = database_file({"address_hex": "0xca004000"}, OWNERS)
    assert free.startswith(NOT_EXPLAINED) and "bugle_db" not in free and "notes.db" not in free
    assert nameless.startswith(NOT_EXPLAINED) and "/" not in nameless


def test_adjacent_pages_of_different_files_each_get_their_own_file():
    assert database_file({"address_hex": "0xca000fff"}, OWNERS) == BUGLE
    assert database_file({"address_hex": "0xca001000"}, OWNERS) == OTHER


def appdb_run(tmp_path):
    run = add_wifi(make_run(tmp_path, [row()]), [], page_runs=RUNS)
    add_appdb(run, [appdb_row(value="row in bugle", address=0xCA000FF0),
                    appdb_row(value="row in notes", address=0xCA001000),
                    appdb_row(value="row in heap", address=0xCA002010)])
    return run


def test_the_run_report_shows_each_rows_database_file(tmp_path):
    run = appdb_run(tmp_path)
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    section = full.split("id='s-app-database-rows'")[1].split("</details>\n")[0]
    assert "File the page belongs to" in section
    bugle = section.split("row in bugle")[1].split("</tr>")[0]
    notes = section.split("row in notes")[1].split("</tr>")[0]
    heap = section.split("row in heap")[1].split("</tr>")[0]
    assert BUGLE in bugle and "notes.db" not in bugle
    assert OTHER in notes and "bugle_db" not in notes
    assert "not explained (anonymous memory of 4242 com.google.android.apps.messaging)" in heap
    assert "bugle_db" not in heap and "notes.db" not in heap
    assert not (run / "out" / "run-report-redacted.html").exists()


def test_the_bundle_stores_each_rows_database_file(tmp_path):
    run = appdb_run(tmp_path)
    bundle.build(run, tmp_path / "b")
    path = tmp_path / "b" / bundle.BUNDLE_NAME
    rows = dict(query(path, "SELECT f.value, p.database_file FROM findings f JOIN provenance p "
                            "ON p.finding_id = f.id WHERE f.finder = 'appdb'"))
    assert rows["row in bugle"] == BUGLE
    assert rows["row in notes"] == OTHER
    assert rows["row in heap"] == "not explained (anonymous memory of 4242 com.google.android.apps.messaging)"
    others = query(path, "SELECT p.database_file FROM findings f JOIN provenance p "
                         "ON p.finding_id = f.id WHERE f.finder != 'appdb'")
    assert others and all(value is None for (value,) in others)
    assert dict(query(path, "SELECT key, value FROM meta"))["format"] == bundle.FORMAT


def test_a_known_value_in_the_database_file_name_is_not_found_in_the_row():
    from unbreakableforensics import report_known
    rows = [{"value": "hello", "_database_file": "/data/data/com.whatsapp/databases/msgstore.db"}]
    result = report_known.check(["com.whatsapp"], [("App database", rows, "App database rows")])
    assert result[0]["result"] == report_known.NOT_FOUND


def test_the_run_report_keeps_the_database_file_out_of_known_value_matching(tmp_path):
    run = add_wifi(make_run(tmp_path, [row()]), [], page_runs=RUNS)
    add_appdb(run, [appdb_row(value="hello", address=0xCA000FF0)])
    summary = runreport.build(run, run / "out", known_values=["bugle_db"])
    assert [r["result"] for r in summary["known_values"]] == [runreport.report_known.NOT_FOUND]
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert BUGLE in full


def test_the_column_title_does_not_call_every_file_a_database(tmp_path):
    run = appdb_run(tmp_path)
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "File the page belongs to (kernel page record)" in full
    assert "Database file (kernel page record)" not in full
