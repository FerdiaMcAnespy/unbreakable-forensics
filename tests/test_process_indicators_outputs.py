"""Process indicators in the ram-map outputs, the explanation, the run report and the bundle (synthetic data)."""

from __future__ import annotations

import csv
import json
import sqlite3

from unbreakableforensics import bundle, cli, explain, runreport
from unbreakableforensics.kernel import rammap
from unbreakableforensics.lime import write_lime

from test_bundle import make_run as make_bundle_run
from test_bundle import write_csv as write_bundle_csv
from test_explain import MESSAGES, OPEN_FILES, RUNS, SUMMARY, add_ram_map
from test_runreport import make_run, row

ROOTED = "com.secret.rooter"
FULL = "0x1ffffffffff"


def full_process(pid, ppid, name, uid, euid=None, caps="0x0"):
    return {"pid": str(pid), "ppid": str(ppid), "name": name, "uid": str(uid), "state": "S", "threads": "3",
            "start_seconds": "44.0", "kernel_thread": "0", "resident_pages": "100", "sockets": "0",
            "open_files": "0", "euid": str(uid if euid is None else euid), "real_cred_differs": "0",
            "real_cred_uid": str(uid), "cap_effective": caps, "cap_permitted": caps}


PROCESSES = [
    full_process(1, 0, "/system/bin/init", 0),
    full_process(500, 1, "zygote64", 0),
    full_process(4397, 500, ".apps.messaging", 10120),
    full_process(9000, 500, ROOTED, 0, caps=FULL),
]


def old_processes():
    old = []
    for process in PROCESSES:
        old.append({k: v for k, v in process.items() if k not in
                    ("euid", "real_cred_differs", "real_cred_uid", "cap_effective", "cap_permitted")})
    return old


def stub_ram_map(monkeypatch, names):
    processes = []
    for name, uid in names:
        processes.append({"pid": len(processes) + 10, "ppid": 500, "name": name, "comm": name,
                          "uid": uid, "state": "S", "threads": 1, "start_seconds": 1.0, "kernel_thread": False,
                          "regions": 0, "resident_pages": 0, "only_this_process": 0, "page_classes": {},
                          "open_files": 0, "sockets": {}, "binder": [], "euid": uid, "real_cred_differs": False,
                          "real_cred_uid": uid, "cap_effective": 0, "cap_permitted": 0})
    processes.insert(0, {"pid": 500, "ppid": 1, "name": "zygote64", "comm": "zygote64", "uid": 0, "state": "S",
                         "threads": 1, "start_seconds": 1.0, "kernel_thread": False, "regions": 0,
                         "resident_pages": 0, "only_this_process": 0, "page_classes": {}, "open_files": 0,
                         "sockets": {}, "binder": [], "euid": 0, "real_cred_differs": False, "real_cred_uid": 0,
                         "cap_effective": 0, "cap_permitted": 0})
    result = {"processes": processes, "pages": {"frames": 1, "explained_frames": 1, "partly_explained_frames": 0,
                                               "not_explained_frames": 0}, "seconds": 0.1, "_runs": []}
    monkeypatch.setattr(rammap, "analyse", lambda *a, **k: result)
    monkeypatch.setattr(rammap, "region_rows", lambda r: iter([["pid"]]))
    monkeypatch.setattr(rammap, "open_file_rows", lambda r: iter([["pid"]]))
    monkeypatch.setattr(rammap, "markdown", lambda *a, **k: "# stub")


def run_ram_map(tmp_path, monkeypatch, names):
    stub_ram_map(monkeypatch, names)
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    return out


def test_ram_map_writes_the_indicator_files_beside_processes_csv(tmp_path, monkeypatch):
    out = run_ram_map(tmp_path, monkeypatch, [("com.example.app", 0)])
    assert (out / "processes.csv").is_file()
    with open(out / "process-indicators.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [r["rule"] for r in rows] == ["root_app"]
    document = json.loads((out / "process-indicators.json").read_text(encoding="utf-8"))
    assert document["format"] == "unbreakableforensics-process-indicators/1"
    assert document["counts_by_rule"]["root_app"] == 1 and document["counts_by_kind"]["indicator"] == 1
    assert document["rules"] and document["columns_missing"] == [] and "unchecked" in document
    log = (out / "case_log.jsonl").read_text(encoding="utf-8")
    assert "process-indicators.csv" in log and "process-indicators.json" in log


def test_a_formula_cell_in_process_indicators_csv_is_guarded(tmp_path, monkeypatch):
    # The name must look like a package (a dot, no slash) for a uid-0 zygote child to be an app.
    out = run_ram_map(tmp_path, monkeypatch, [("=SUM(1).example", 0)])
    with open(out / "process-indicators.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows and rows[0]["name"] == "'=SUM(1).example"


def analysis_for(processes):
    ram = {"processes": processes, "open_files": OPEN_FILES, "summary": SUMMARY}
    return explain.analyse({"sms": [row(address=0xCA092404)]}, None, ram, "2026-11-08T00:41:00Z")


def test_the_explanation_has_a_process_finding_that_names_the_process():
    result = analysis_for(PROCESSES)
    items = {i["title"]: i for i in explain.findings(result)}
    item = items["Processes with root or credential indicators"]
    assert item["strength"] == explain.STRENGTH_SIGNS
    assert ROOTED in item["text"] and "not proof of compromise" in item["text"]
    assert item["not_shown"] == "That the phone was compromised."
    assert "a process:" not in item["text"]


def test_the_process_finding_says_so_when_the_columns_are_missing():
    result = analysis_for(old_processes())
    item = [i for i in explain.findings(result) if i["title"] == "Processes with root or credential indicators"][0]
    assert "before the tool read effective user IDs and capabilities" in item["text"]
    assert "only the parent rules were checked" in item["text"]


def test_the_run_report_has_a_process_panel_with_the_names(tmp_path):
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), runs=RUNS, processes=PROCESSES)
    out = run / "report-test"
    runreport.build(run, out)
    full = (out / "run-report.html").read_text(encoding="utf-8")
    assert "Process indicators: 1" in full and ROOTED in full
    assert "fixed rules over user IDs, credentials, capabilities and parents" in full
    assert not (out / "run-report-redacted.html").exists()


def test_the_bundle_has_the_process_indicators_table_and_the_new_format(tmp_path):
    run = make_bundle_run(tmp_path)
    fields = ["pid", "ppid", "name", "uid", "state", "threads", "kernel_thread", "euid", "real_cred_differs",
              "real_cred_uid", "cap_effective", "cap_permitted"]
    write_bundle_csv(run / "04-ram-map" / "processes.csv", fields, [
        {"pid": "500", "ppid": "1", "name": "zygote64", "uid": "0", "state": "S", "threads": "1",
         "kernel_thread": "0", "euid": "0", "real_cred_differs": "0", "real_cred_uid": "0",
         "cap_effective": "0x0", "cap_permitted": "0x0"},
        {"pid": "4242", "ppid": "500", "name": "com.android.messaging", "uid": "0", "state": "S", "threads": "1",
         "kernel_thread": "0", "euid": "0", "real_cred_differs": "0", "real_cred_uid": "0",
         "cap_effective": "0x0", "cap_permitted": "0x0"}])
    bundle.build(run, tmp_path / "out")
    db = sqlite3.connect(tmp_path / "out" / "viewer.sqlite")
    try:
        columns = [c[1] for c in db.execute("PRAGMA table_info(process_indicators)")]
        found = db.execute("SELECT pid, ppid, name, rule, kind, strength FROM process_indicators").fetchall()
        meta = dict(db.execute("SELECT key, value FROM meta"))
    finally:
        db.close()
    assert columns == ["pid", "ppid", "name", "rule", "kind", "strength", "what", "baseline", "source"]
    assert (4242, 500, "com.android.messaging", "root_app", "indicator", "high") in found
    assert meta["format"] == bundle.FORMAT == "unbreakableforensics-viewer/12"
