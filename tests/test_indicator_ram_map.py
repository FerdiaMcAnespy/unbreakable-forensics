"""ram-map --indicators on a synthetic result (invented values only; nothing here is a real indicator)."""

from __future__ import annotations

import csv
import hashlib
import inspect
import json
from types import SimpleNamespace

from unbreakableforensics import __version__, cli, indicator_outputs
from unbreakableforensics.indicator_match import package_folders
from unbreakableforensics.kernel import rammap, tasks
from unbreakableforensics.lime import write_lime

PLANTED_PACKAGE = "com.invented.tracer"
PLANTED_FOLDER = "/data/local/tmp/invented-dropper"
PLANTED_FILE = "note123456.db"
CODE_PATH = "/data/app/~~Zx-9_q==/" + PLANTED_PACKAGE + "-Ab-c==/base.apk"
NOTE_PATH = "/data/data/com.safe.app/files/" + PLANTED_FILE
DROPPER_PATH = PLANTED_FOLDER + "/run.sh"

OUTPUT_NAMES = ("page-runs.csv", "processes.csv", "regions.csv", "open-files.csv", "process-indicators.csv",
                "process-indicators.json", "syscall-table.csv", "kernel-checks.json", "ram-map.md")


def process_row(pid, name, comm=None, exe=""):
    return {"pid": pid, "ppid": 1, "name": name, "comm": comm or name, "exe_path": exe, "uid": 10100,
            "state": "S", "threads": 1, "start_seconds": 1.0, "kernel_thread": False, "regions": 1,
            "resident_pages": 1, "only_this_process": 0, "page_classes": {}, "open_files": 0, "sockets": {},
            "binder": [], "euid": 10100, "real_cred_differs": False, "real_cred_uid": 10100,
            "cap_effective": 0, "cap_permitted": 0}


def synthetic_result(planted):
    safe = SimpleNamespace(pid=20, comm="safe", argv0="com.safe.app", kernel_thread=False)
    other = SimpleNamespace(pid=21, comm="other", argv0="com.other.app", kernel_thread=False)
    processes = [process_row(20, "com.safe.app"), process_row(21, "com.other.app")]
    regions = [(safe, tasks.Region(0x1000, 0x2000, 1, "/system/lib64/libc.so")),
               (other, tasks.Region(0x1000, 0x2000, 1, "/system/lib64/libm.so"))]
    files = [(safe, tasks.OpenFile(3, "file", "/data/data/com.safe.app/files/plain.txt"))]
    if planted:
        regions.append((safe, tasks.Region(0x3000, 0x4000, 1, CODE_PATH)))
        files.append((safe, tasks.OpenFile(4, "file", NOTE_PATH)))
        files.append((other, tasks.OpenFile(5, "file", DROPPER_PATH)))
    return {"tool": "synthetic", "processes": processes, "_regions": regions, "_files": files,
            "show_paths": False, "show_values": False,
            "pages": {"frames": 1, "explained_frames": 1, "partly_explained_frames": 0, "not_explained_frames": 0},
            "seconds": 0.1, "_runs": []}


def stub(monkeypatch, planted):
    result = synthetic_result(planted)

    def analyse(image, show_paths=False, show_values=False, **kwargs):
        result["show_paths"] = show_paths
        result["show_values"] = show_values
        return result

    monkeypatch.setattr(rammap, "analyse", analyse)
    monkeypatch.setattr(rammap, "markdown", lambda *a, **k: "# stub")


def stix_file(folder, patterns, name="list.stix2"):
    objects = [{"type": "indicator", "id": "indicator--%04d" % n, "pattern": pattern, "pattern_type": "stix"}
               for n, pattern in enumerate(patterns, 1)]
    objects.append({"type": "malware", "id": "malware--0001", "name": "Invented family"})
    objects.append({"type": "relationship", "id": "relationship--0001", "relationship_type": "indicates",
                    "source_ref": "indicator--0001", "target_ref": "malware--0001"})
    target = folder / name
    target.write_text(json.dumps({"type": "bundle", "id": "bundle--0001", "objects": objects}), encoding="utf-8")
    return target


def patterns():
    return ["[app:id='%s']" % PLANTED_PACKAGE, "[file:path='%s']" % PLANTED_FOLDER,
            "[file:name='%s']" % PLANTED_FILE, "[domain-name:value='invented.example']"]


def run_map(tmp_path, monkeypatch, planted, extra=(), folder="map"):
    stub(monkeypatch, planted)
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    out = tmp_path / folder
    code = cli.main(["ram-map", str(image), "--out", str(out), "--quiet"] + list(extra))
    assert code == 0
    return out, image


def read_rows(out):
    with open(out / "indicator-matches.csv", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def read_json(out):
    return json.loads((out / "indicator-matches.json").read_text(encoding="utf-8"))


def test_a_planted_package_and_path_are_found(tmp_path, monkeypatch):
    listed = stix_file(tmp_path, patterns())
    out, _ = run_map(tmp_path, monkeypatch, True, ["--indicators", str(listed)])
    rows = read_rows(out)
    kinds = sorted((r["pid"], r["kind"], r["basis"]) for r in rows)
    assert ("20", "app:id", "package folder in a path") in kinds
    assert ("21", "file:path", "folder the path is inside") in kinds
    assert ("20", "file:name", "file name") in kinds
    assert all(r["wording"].startswith("An indicator to investigate, not proof.") for r in rows)
    assert any("Invented family" in r["listed"] for r in rows)
    document = read_json(out)
    assert document["format"] == "unbreakableforensics-indicator-matches/1"
    assert document["hits"] == len(rows) and "investigate" in document["hit_wording"]


def test_the_same_image_without_the_planted_values_gives_no_hit(tmp_path, monkeypatch):
    listed = stix_file(tmp_path, patterns())
    out, _ = run_map(tmp_path, monkeypatch, False, ["--indicators", str(listed)])
    assert read_rows(out) == []
    document = read_json(out)
    assert document["hits"] == 0
    assert document["summary"].startswith("No indicator from this file matched what the tool could read.")
    assert "not a clean result" in document["summary"] and "zram is not decompressed" in document["summary"]


def test_a_kind_that_is_not_checked_is_listed_with_its_reason_and_the_zram_limit(tmp_path, monkeypatch):
    listed = stix_file(tmp_path, patterns())
    out, _ = run_map(tmp_path, monkeypatch, False, ["--indicators", str(listed)])
    document = read_json(out)
    states = {k["kind"]: k for k in document["kinds"]}
    assert states["domain-name:value"]["state"] == "not checked" and states["domain-name:value"]["reason"]
    assert states["app:id"]["state"] == "checked"
    assert document["not_checked_kinds"] == 1
    assert any("zram" in limit for limit in document["limits"])


def test_a_withheld_path_still_matches_and_is_shown_withheld(tmp_path, monkeypatch):
    listed = stix_file(tmp_path, patterns())
    out, _ = run_map(tmp_path, monkeypatch, True, ["--indicators", str(listed)])
    row = [r for r in read_rows(out) if r["kind"] == "file:name"][0]
    assert row["value"] == PLANTED_FILE
    assert row["matched_text"].endswith("/[name withheld]")
    assert PLANTED_FILE not in row["matched_text"]


def test_show_paths_shows_the_matched_path(tmp_path, monkeypatch):
    listed = stix_file(tmp_path, patterns())
    out, _ = run_map(tmp_path, monkeypatch, True, ["--indicators", str(listed), "--show-paths"])
    row = [r for r in read_rows(out) if r["kind"] == "file:name"][0]
    assert row["matched_text"] == NOTE_PATH


def test_a_refused_file_is_recorded_by_name_and_stops_nothing_else(tmp_path, monkeypatch):
    bad = tmp_path / "broken.stix2"
    bad.write_text("{not json", encoding="utf-8")
    out, _ = run_map(tmp_path, monkeypatch, True, ["--indicators", str(bad)])
    document = read_json(out)
    refused = document["header"]["refused_files"]
    assert [r["file_name"] for r in refused] == ["broken.stix2"] and refused[0]["code"] == "not_json"
    assert document["hits"] == 0 and "not a clean result and not a no-hit result" in document["summary"]
    assert read_rows(out) == []
    for name in OUTPUT_NAMES:
        assert (out / name).is_file()
    log = (out / "case_log.jsonl").read_text(encoding="utf-8")
    assert "broken.stix2" in log and "not_json" in log


def test_a_refused_file_beside_a_good_one_leaves_the_good_one_working(tmp_path, monkeypatch):
    bad = tmp_path / "broken.stix2"
    bad.write_text("[]", encoding="utf-8")
    good = stix_file(tmp_path, patterns())
    out, _ = run_map(tmp_path, monkeypatch, True, ["--indicators", str(bad), "--indicators", str(good)])
    document = read_json(out)
    assert [r["file_name"] for r in document["header"]["refused_files"]] == ["broken.stix2"]
    assert document["hits"] > 0


def test_every_existing_output_is_unchanged_with_and_without_the_option(tmp_path, monkeypatch):
    listed = stix_file(tmp_path, patterns())
    plain, _ = run_map(tmp_path, monkeypatch, True, folder="plain-run")
    with_option, _ = run_map(tmp_path, monkeypatch, True, ["--indicators", str(listed)], folder="option-run")
    assert not (plain / "indicator-matches.csv").exists() and not (plain / "indicator-matches.json").exists()
    for name in OUTPUT_NAMES:
        assert (plain / name).read_bytes() == (with_option / name).read_bytes(), name
    first = json.loads((plain / "ram-map.json").read_text(encoding="utf-8"))
    second = json.loads((with_option / "ram-map.json").read_text(encoding="utf-8"))
    first.pop("created_utc")
    second.pop("created_utc")
    assert first == second


def test_the_header_records_the_reproducibility_fields(tmp_path, monkeypatch):
    listed = stix_file(tmp_path, patterns())
    out, image = run_map(tmp_path, monkeypatch, True, ["--indicators", str(listed), "--show-values"])
    header = read_json(out)["header"]
    assert header["image_sha256"] == hashlib.sha256(image.read_bytes()).hexdigest()
    assert header["image_sha256_after"] == header["image_sha256"] and header["image_unchanged"] is True
    assert header["tool"].endswith(__version__) and header["commit"]
    assert header["options"]["show_values"] is True and header["options"]["show_paths"] is False
    assert header["options"]["indicator_files"] == ["list.stix2"]
    entry = header["indicator_files"][0]
    assert entry["file_name"] == "list.stix2" and entry["size"] == listed.stat().st_size
    assert entry["sha256"] == hashlib.sha256(listed.read_bytes()).hexdigest()
    assert entry["counts_by_kind"]["app:id"] == 1 and entry["indicators_loaded"] == 4
    rows = read_rows(out)
    assert {r["image_sha256"] for r in rows} == {header["image_sha256"]}
    assert {r["indicator_file_sha256"] for r in rows} == {entry["sha256"]}


def test_two_runs_give_the_same_matches(tmp_path, monkeypatch):
    listed = stix_file(tmp_path, patterns())
    first, _ = run_map(tmp_path, monkeypatch, True, ["--indicators", str(listed)], folder="one")
    second, _ = run_map(tmp_path, monkeypatch, True, ["--indicators", str(listed)], folder="two")
    assert (first / "indicator-matches.csv").read_bytes() == (second / "indicator-matches.csv").read_bytes()


def test_the_documented_app_folder_layouts_name_the_package():
    assert package_folders(CODE_PATH) == [PLANTED_PACKAGE]
    assert package_folders("/data/app/%s-1/base.apk" % PLANTED_PACKAGE) == [PLANTED_PACKAGE]
    assert package_folders("/data/data/%s/files/a" % PLANTED_PACKAGE) == [PLANTED_PACKAGE]
    assert package_folders("/data/user/10/%s/files/a" % PLANTED_PACKAGE) == [PLANTED_PACKAGE]
    assert package_folders("/data/user_de/0/%s/cache" % PLANTED_PACKAGE) == [PLANTED_PACKAGE]


def test_a_random_folder_or_a_split_file_is_not_taken_for_a_package():
    assert package_folders("/data/app/~~ab-cd==/other.pkg-1/split_config-en.apk") == ["other.pkg"]
    assert package_folders("/data/app/other.pkg-1/split_config-en.apk") == ["other.pkg"]
    assert package_folders("/data/app/~~ab-cd==") == []
    assert package_folders("/mnt/expand/1234/user/0/%s" % PLANTED_PACKAGE) == []


def test_the_new_module_imports_nothing_that_opens_a_connection():
    source = inspect.getsource(indicator_outputs)
    for word in ("socket", "urllib", "http", "requests", "subprocess"):
        assert "import " + word not in source
