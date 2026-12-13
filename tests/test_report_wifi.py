"""The run report's Wi-Fi section and page owners, on synthetic run folders only."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from unbreakableforensics import report_wifi, runreport
from unbreakableforensics.report_wifi import PageOwners
from unbreakableforensics.wifi import CSV_FIELDS

from test_runreport import make_run, row, snapshot

AP = "02:a1:b2:c3:d4:01"
OWN = "02:5e:00:00:00:99"
IP = ".".join(["192", "0", "2", "44"])  # TEST-NET-1 documentation range


def wifi_row(kind="wifi-status", ssid="Labyrinth-Lab", bssid=AP, state="COMPLETED", address=0xCA092404, **extra):
    base = {key: "" for key in CSV_FIELDS}
    base.update(address_hex=f"0x{address:x}", address=str(address), file_offset=str(address - 0x80000000),
                range_index="3", form="text", kind=kind, ssid=ssid, bssid=bssid, state=state, length="40",
                matched=f'SSID: "{ssid}", BSSID: {bssid}')
    base.update(extra)
    return base


def add_wifi(run: Path, rows, status="completed", page_runs=None):
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    folder = run / "05-wifi"
    record["steps"].append({"key": "wifi", "title": "Wi-Fi network candidates", "kind": "command", "status": status,
                            "detail": "", "out": str(folder)})
    if page_runs is not None:
        ram = run / "07-ram-map"
        ram.mkdir()
        with open(ram / "page-runs.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["first_physical_address", "end_physical_address", "pages", "class", "detail"])
            writer.writerows(page_runs)
        record["steps"].append({"key": "ram-map", "title": "Page-by-page RAM map", "kind": "command",
                                "status": "completed", "out": str(ram)})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    if rows is not None:
        folder.mkdir()
        with open(folder / "wifi_candidates.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        (folder / "wifi_candidates.json").write_text(json.dumps(
            {"candidates": len(rows), "integrity": {"unchanged": True},
             "limitations": ["Only the layouts listed are recognised."]}), encoding="utf-8")
    return run


RUNS = [["0xca000000", "0xcb000000", "4096", "anon", "4242 com.android.systemui"],
        ["0xcb000000", "0xcb001000", "1", "file", "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml"]]


def build(run):
    out = run / "report-test"
    summary = runreport.build(run, out)
    assert not (out / "run-report-redacted.html").exists()
    return summary, (out / "run-report.html").read_text(encoding="utf-8")


def test_wifi_section_lists_networks_with_what_each_layout_shows(tmp_path):
    rows = [wifi_row(), wifi_row(kind="signal-poll", bssid="", state="", address=0xCA100000),
            wifi_row(kind="beacon", ssid="Cafe Theseus", bssid="", state="", form="binary", channel="6",
                     frequency_mhz="2437", address=0xCB000010)]
    run = add_wifi(make_run(tmp_path, [row()]), rows, page_runs=RUNS)
    summary, page = build(run)
    assert summary["wifi_state"] == report_wifi.STATE_FOUND and summary["wifi_occurrences"] == 3
    assert summary["page_owners"] == "page-runs.csv in 07-ram-map" and summary["sources"]["page-runs.csv"]
    assert "Wi-Fi network candidates" in page and "<h3>Networks: 2 names, 3 occurrences</h3>" in page
    assert "Labyrinth-Lab" in page and "Cafe Theseus" in page and AP in page
    assert "supplicant state COMPLETED" in page and "which is not a connection" in page
    assert "process 4242 com.android.systemui (anonymous memory)" in page
    assert "WifiConfigStore.xml" in page and report_wifi.OWNER_NOTE in page
    # The SMS occurrences get the same page owner column.
    assert page.count("Page owner (not validated)") >= 2
    assert report_wifi.WIFI_LIMITATION in page


def test_the_report_shows_names_addresses_and_paths_in_full(tmp_path):
    rows = [wifi_row(device_mac=OWN, ip=IP)]
    run = add_wifi(make_run(tmp_path, [row()]), rows, page_runs=RUNS)
    _, page = build(run)
    for value in ("Labyrinth-Lab", AP, OWN, IP, "com.android.systemui"):
        assert value in page
    assert "(network 1)" not in page and "[redacted in this copy]" not in page


def test_wifi_not_selected_and_failed_states(tmp_path):
    run = make_run(tmp_path, [row()])
    summary, page = build(run)
    assert summary["wifi_state"] == report_wifi.STATE_NOT_SELECTED
    assert "Wi-Fi step: <span class='state'>not selected" in page and "Networks: " not in page
    run2 = add_wifi(make_run(tmp_path / "b", [row()]), None, status="failed")
    summary2, page2 = build(run2)
    assert summary2["wifi_state"] == report_wifi.STATE_FAILED and "Wi-Fi step: <span class='state'>failed" in page2


def test_the_report_changes_no_file_it_reads(tmp_path):
    run = add_wifi(make_run(tmp_path, [row()]), [wifi_row()], page_runs=RUNS)
    before = snapshot(run)
    build(run)
    after = {k: v for k, v in snapshot(run).items() if k.startswith("report-test") is False}
    assert after == before


def test_page_owner_lookup_edges():
    owners = PageOwners([(0x1000, 0x2000, "anon", "7 init"), (0x3000, 0x4000, "slab", "")])
    assert owners.describe("0x1000") == "process 7 init (anonymous memory)"
    assert owners.describe(str(0x1FFF)) == "process 7 init (anonymous memory)"
    assert owners.describe("0x2000") == "not in the RAM map"
    assert owners.describe("0x3500") == "slab"
    assert owners.describe("nonsense") == "" and PageOwners([]).describe("0x1000") == ""
