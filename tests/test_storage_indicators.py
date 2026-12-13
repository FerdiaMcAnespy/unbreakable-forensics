"""combine --indicators: the indicator file over the phone's storage copy, linked to RAM both ways.

Synthetic folders and invented values only; nothing here is a real indicator, capture or phone.
"""

from __future__ import annotations

import csv
import json

from test_indicator_ram_map import stix_file
from test_phone import ROWS, phone_tree, sms_db

from unbreakableforensics.cli import main
from unbreakableforensics.phone import combined_report, process, storage_indicators

SMS_PHONE = "/data/data/com.android.providers.telephony/databases/mmssms.db"
SMS_RAM = "/data/user/0/com.android.providers.telephony/databases/mmssms.db"
DROPPER = "/data/local/tmp/invented-dropper/run.sh"
PLANTED_DOMAIN = "invented.example"


def phone_run(tmp_path, body="see invented.example soon", plain=True):
    src = phone_tree(tmp_path / "src")
    db = src / SMS_PHONE.lstrip("/")
    db.unlink()
    if plain:
        sms_db(db, ROWS + [(4, 3, "+447700900444", 1793600000000, 0, 1, 1, body)])
    else:
        db.write_bytes(b"\x8f" * 4096)   # not plain SQLite, as an encrypted database would look
    out = tmp_path / "phone"
    process.process(src, out, report=False)
    return out


def ram_run(tmp_path, matches=False):
    run = tmp_path / "processing-20261204-120000"
    folder = run / "05-ram-map"
    folder.mkdir(parents=True)
    with open(folder / "processes.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["pid", "name", "exe_path"])
        writer.writerow([1234, "com.android.providers.telephony", "/system/bin/app_process64"])
        writer.writerow([1300, "com.invented.other", "/system/bin/app_process64"])
    with open(folder / "open-files.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["pid", "process", "fd", "kind", "name"])
        writer.writerow([1234, "com.android.providers.telephony", 40, "file", SMS_RAM])
        writer.writerow([1300, "com.invented.other", 7, "file", DROPPER])
        writer.writerow([1300, "com.invented.other", 8, "file", "/data/data/com.invented.other/[name withheld]"])
    if matches:
        with open(folder / "indicator-matches.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["pid", "process", "kind", "value", "basis", "where_found", "matched_text"])
            writer.writerow([1300, "com.invented.other", "process:name", "com.invented.other", "exact", "comm",
                             "com.invented.other"])
    return run


def rows_of(document, side):
    return [r for r in document["rows"] if r["side"] == side]


def test_a_planted_domain_on_storage_links_to_the_process_holding_the_file_open(tmp_path):
    indicators = stix_file(tmp_path, ["[domain-name:value='%s']" % PLANTED_DOMAIN])
    document = storage_indicators.run(ram_run(tmp_path), phone_run(tmp_path), [indicators])
    hits = rows_of(document, "storage")
    assert len(hits) == 1
    hit = hits[0]
    assert hit["value"] == PLANTED_DOMAIN and hit["matched_text"] == PLANTED_DOMAIN
    assert hit["source"].startswith("storage file " + SMS_PHONE)
    assert hit["pid"] == "1234" and "held open in RAM by PID 1234" in hit["link"]
    assert hit["wording"].startswith("An indicator to investigate, not proof.")


def test_a_ram_hit_on_an_open_file_points_to_its_copy_in_storage(tmp_path):
    indicators = stix_file(tmp_path, ["[file:name='mmssms.db']"])
    document = storage_indicators.run(ram_run(tmp_path), phone_run(tmp_path), [indicators])
    ram = rows_of(document, "RAM")
    assert len(ram) == 1 and ram[0]["pid"] == 1234
    assert "05-ram-map/open-files.csv" in ram[0]["source"]
    assert ram[0]["link"].startswith("in the storage copy: " + SMS_PHONE)
    storage = rows_of(document, "storage")
    assert len(storage) == 1 and storage[0]["matched_text"] == SMS_PHONE and storage[0]["pid"] == "1234"


def test_a_ram_hit_with_no_stored_file_says_so_without_saying_deleted(tmp_path):
    indicators = stix_file(tmp_path, ["[file:path='/data/local/tmp/invented-dropper']"])
    document = storage_indicators.run(ram_run(tmp_path), phone_run(tmp_path), [indicators])
    ram = rows_of(document, "RAM")
    assert len(ram) == 1 and ram[0]["matched_text"] == DROPPER
    assert ram[0]["link"].startswith("not in the storage copy")
    assert "deleted" not in json.dumps(document)


def test_ram_map_indicator_matches_are_carried_over(tmp_path):
    indicators = stix_file(tmp_path, ["[domain-name:value='nothing.invalid']"])
    document = storage_indicators.run(ram_run(tmp_path, matches=True), phone_run(tmp_path), [indicators])
    ram = rows_of(document, "RAM")
    assert len(ram) == 1 and "indicator-matches.csv" in ram[0]["source"]
    assert ram[0]["link"].startswith("not linked")


def test_withheld_and_encrypted_files_are_listed_as_not_read(tmp_path):
    indicators = stix_file(tmp_path, ["[domain-name:value='%s']" % PLANTED_DOMAIN])
    document = storage_indicators.run(ram_run(tmp_path), phone_run(tmp_path, plain=False), [indicators])
    assert document["hits"] == 0
    assert "not a clean result" in document["summary"]
    texts = [r["source"] for r in rows_of(document, "not read")]
    assert any("withheld" in t for t in texts)
    assert any(SMS_PHONE in t and "may be encrypted" in t for t in texts)


def test_a_ram_run_without_ram_map_tables_is_not_read(tmp_path):
    run = tmp_path / "processing-20261204-130000"
    run.mkdir()
    indicators = stix_file(tmp_path, ["[domain-name:value='%s']" % PLANTED_DOMAIN])
    document = storage_indicators.run(run, phone_run(tmp_path), [indicators])
    assert any("no ram-map processes.csv" in t for t in document["not_read"])
    assert rows_of(document, "storage")[0]["link"].startswith("no process")


def test_a_token_across_a_chunk_edge_is_found_once_and_whole(tmp_path, monkeypatch):
    monkeypatch.setattr(storage_indicators, "CHUNK", 64)
    monkeypatch.setattr(storage_indicators, "LEAD", 32)
    data = b"x" * 50 + b" a.invented.example " + b"y" * 100 + b" invented.example"
    target = tmp_path / "blob"
    target.write_bytes(data)
    from unbreakableforensics import indicator_file, indicator_text

    parsed = indicator_file.load_indicator_file(str(stix_file(tmp_path, ["[domain-name:value='%s']"
                                                                         % PLANTED_DOMAIN])))
    hits = storage_indicators.scan_file(target, indicator_text.build_index([parsed]))
    assert [(h.token, h.basis) for h in hits] == [("a.invented.example", "subdomain of the indicator"),
                                                   ("invented.example", "exact host")]


def test_hit_offsets_are_bytes_in_the_file_not_in_the_chunk(tmp_path, monkeypatch):
    monkeypatch.setattr(storage_indicators, "CHUNK", 64)
    monkeypatch.setattr(storage_indicators, "LEAD", 32)
    data = b"x" * 50 + b" a.invented.example " + b"y" * 100 + b" invented.example"
    target = tmp_path / "blob"
    target.write_bytes(data)
    from unbreakableforensics import indicator_file, indicator_text

    parsed = indicator_file.load_indicator_file(str(stix_file(tmp_path, ["[domain-name:value='%s']"
                                                                         % PLANTED_DOMAIN])))
    hits = storage_indicators.scan_file(target, indicator_text.build_index([parsed]))
    assert [h.offset for h in hits] == [data.find(b"a.invented.example"), data.rfind(b" invented.example") + 1]


def test_a_refused_indicator_file_is_not_a_clean_result(tmp_path):
    bad = tmp_path / "bad.stix2"
    bad.write_text("not json", encoding="utf-8")
    document = storage_indicators.run(ram_run(tmp_path), phone_run(tmp_path), [bad])
    assert document["refused_files"] and document["hits"] == 0
    assert "not a clean result" in document["summary"]


def test_cli_combine_with_indicators_writes_both_files(tmp_path, capsys):
    run = ram_run(tmp_path)
    phone = phone_run(tmp_path)
    indicators = stix_file(tmp_path, ["[domain-name:value='%s']" % PLANTED_DOMAIN])
    out = tmp_path / "combined"
    assert main(["combine", str(run), str(phone), "--out", str(out), "--indicators", str(indicators)]) == 0
    assert "indicators: 1 hit(s)" in capsys.readouterr().out
    lines = (out / "storage-indicators.csv").read_text(encoding="utf-8").splitlines()
    assert lines[0].startswith("side,kind,value") and len(lines) > 1
    assert json.loads((out / "combined.json").read_text(encoding="utf-8"))["storage_indicators"].startswith("1 hit")


def test_combine_without_indicators_writes_no_indicator_file(tmp_path):
    out = tmp_path / "combined"
    combined_report.build(ram_run(tmp_path), phone_run(tmp_path), out)
    assert not (out / "storage-indicators.csv").exists()
    assert json.loads((out / "combined.json").read_text(encoding="utf-8"))["storage_indicators"] == "not run"


def test_a_file_hash_indicator_matches_the_stored_copy_and_links_to_ram(tmp_path):
    from unbreakableforensics.phone.process import read_files

    phone = phone_run(tmp_path)
    sms = [f for f in read_files(phone) if f["phone_path"] == SMS_PHONE][0]
    indicators = stix_file(tmp_path, ["[file:hashes.'SHA-256' = '%s']" % sms["sha256"].upper(),
                                      "[file:hashes.sha256='%s']" % ("0" * 64)])
    document = storage_indicators.run(ram_run(tmp_path), phone, [indicators])
    hits = [r for r in rows_of(document, "storage") if r["kind"] == "file:hashes.sha256"]
    assert len(hits) == 1 and hits[0]["matched_text"] == sms["sha256"]
    assert SMS_PHONE in hits[0]["source"] and "1234" in hits[0]["pid"]
    assert "not proof" in hits[0]["wording"]


def test_the_combined_report_shows_the_indicator_rows_only_when_indicators_were_given(tmp_path):
    indicators = stix_file(tmp_path, ["[domain-name:value='%s']" % PLANTED_DOMAIN])
    out = tmp_path / "with"
    combined_report.build(ram_run(tmp_path), phone_run(tmp_path), out, indicators=[indicators])
    html = (out / "combined-report.html").read_text(encoding="utf-8")
    assert "Indicators in RAM and on storage" in html and PLANTED_DOMAIN in html and "not proof" in html
    other = tmp_path / "second"
    other.mkdir()
    plain = tmp_path / "without"
    combined_report.build(ram_run(other), phone_run(other), plain)
    assert "Indicators in RAM and on storage" not in (plain / "combined-report.html").read_text(encoding="utf-8")
