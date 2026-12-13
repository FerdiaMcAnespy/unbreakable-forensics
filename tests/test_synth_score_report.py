import csv
import json
from pathlib import Path

import pytest

from unbreakableforensics.integrity import hash_file
from unbreakableforensics.lime import MemoryImage
from unbreakableforensics.report import HitCsvWriter, build_markdown, csv_safe, md_code, write_reports
from unbreakableforensics.scanner import Hit
from unbreakableforensics.score import append_results_csv, load_manifest, score_image, score_markdown
from unbreakableforensics.synth import build_fixture, to_padded, to_raw


def test_fixture_is_deterministic(tmp_path, fixture_image):
    again = tmp_path / "again.lime"
    manifest = build_fixture(again, seed=2026)
    assert manifest["image_sha256"] == fixture_image[1]["image_sha256"]
    other = build_fixture(tmp_path / "other.lime", seed=7)
    assert other["image_sha256"] != manifest["image_sha256"]
    assert (tmp_path / "again.lime.sha256").read_text(encoding="utf-8").strip() == manifest["image_sha256"]
    assert load_manifest(tmp_path / "again.lime.manifest.json")["trial"] == "SYN-2026"


def test_every_seed_is_where_the_manifest_says(fixture_image):
    path, manifest = fixture_image
    image = MemoryImage(path)
    assert len(manifest["artefacts"]) == 26
    for item in manifest["artefacts"]:
        encoded = item["value"].encode("ascii" if item["encoding"] == "ascii" else "utf-16-le")
        assert image.read(item["address"], item["length"]) == encoded, item["id"]
        assert image.find_range(item["address"]).index == item["range_index"]
    for decoy in manifest["decoys"]:
        assert decoy["value"] not in {a["value"] for a in manifest["artefacts"]}


def test_fixture_argument_checks(tmp_path):
    with pytest.raises(ValueError):
        build_fixture(tmp_path / "x.lime", ranges=((0, 0x40000),))
    with pytest.raises(ValueError):
        build_fixture(tmp_path / "x.lime", ranges=((0, 0x40000), (0x100000, 1000)))
    blank = build_fixture(tmp_path / "blank.lime", blank=True)
    assert blank["artefacts"] == [] and blank["images"] == []


def test_padded_and_raw_conversions(tmp_path):
    ranges = ((0x10000, 0x40000), (0x60000, 0x30000))
    manifest = build_fixture(tmp_path / "low.lime", ranges=ranges)
    to_padded(tmp_path / "low.lime", tmp_path / "low.padded")
    to_raw(tmp_path / "low.lime", tmp_path / "low.raw")
    assert (tmp_path / "low.padded").stat().st_size == 0x60000 + 0x30000
    assert (tmp_path / "low.raw").stat().st_size == 0x40000 + 0x30000
    padded = MemoryImage(tmp_path / "low.padded", fmt="padded")
    item = manifest["artefacts"][0]
    assert padded.read(item["address"], item["length"]) == MemoryImage(tmp_path / "low.lime").read(item["address"], item["length"])


def test_score_perfect_on_the_fixture(fixture_image, tmp_path):
    path, manifest = fixture_image
    result = score_image(MemoryImage(path), manifest)
    s = result["summary"]
    assert s["recall"] == 1.0 and s["pattern_recall"] == 1.0
    assert s["decoys_found"] == 0 and s["false_positive_hits"] == 0
    markdown = score_markdown(result)
    assert "26/26" in markdown and "Decoys found" in markdown
    results_csv = tmp_path / "results.csv"
    append_results_csv(result, results_csv, "abc")
    append_results_csv(result, results_csv, "abc")
    with results_csv.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 52 and rows[0]["image_sha256"] == "abc"


def test_score_detects_a_leaked_decoy(fixture_image, tmp_path):
    path, manifest = fixture_image
    data = bytearray(path.read_bytes())
    decoy = manifest["decoys"][0]["value"].encode()
    # Overwrite part of a zero page in range 2 (file offset well inside it).
    offset = data.rindex(bytes(len(decoy) + 2)) + 1
    data[offset : offset + len(decoy)] = decoy
    leaked = tmp_path / "leaked.lime"
    leaked.write_bytes(bytes(data))
    s = score_image(MemoryImage(leaked), manifest)["summary"]
    assert s["decoys_found"] == 1


def test_score_rejects_other_json(tmp_path):
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"schema": "something-else"}))
    with pytest.raises(ValueError):
        load_manifest(other)


def test_csv_safe_blocks_formulas():
    assert csv_safe("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")"
    assert csv_safe("+447700900123") == "'+447700900123"
    assert csv_safe("-1") == "'-1" and csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert csv_safe("plain") == "plain" and csv_safe(None) == ""
    assert csv_safe("a\x00b") == "a\\x00b"


def test_md_code_survives_tables():
    assert md_code("a|b") == "`a\\|b`"
    assert md_code("x`y") == "`` x`y ``"


def test_csv_writer_and_markdown(tmp_path, fixture_image):
    path, _ = fixture_image
    image = MemoryImage(path)
    hit = Hit("url", "web", "ascii", 0x80000010, 0x30, 5, "=evil", None, 0)
    with HitCsvWriter(tmp_path / "hits.csv") as writer:
        writer.write(hit)
    with (tmp_path / "hits.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows[0][0] == "pattern" and rows[1][8] == "'=evil"
    hashes = hash_file(path)
    analysis = {
        "tool": "unbreakableforensics test",
        "generated_utc": "2026-11-04T00:00:00Z",
        "case": "T1",
        "examiner": "tester",
        "command": "unbreakableforensics scan x",
        "image": image.describe(),
        "integrity": {"before": hashes, "after": hashes, "unchanged": True, "sidecars": []},
        "quality": None,
        "parameters": {"patterns": [], "encodings": ["ascii"], "chunk_size": 1, "overlap": 0},
        "summary": {"total_hits": 0, "patterns": {}},
        "contexts": {},
        "carving": None,
        "timing": {"seconds": 0.1, "mib_per_second": 5.0},
        "outputs": {"hits_csv": "hits.csv"},
    }
    text = build_markdown(analysis)
    for heading in ("## Exhibit and integrity", "## Memory ranges (3)", "## Findings summary", "## Limitations"):
        assert heading in text
    assert "No pattern or keyword matched." in text and "none found next to the image" in text
    written = write_reports(analysis, tmp_path / "rep")
    assert json.loads(Path(written["json"]).read_text(encoding="utf-8"))["case"] == "T1"


def test_score_counts_gsm7_only_when_searched(tmp_path):
    from unbreakableforensics.synth_sms import build_sms_fixture

    manifest = build_sms_fixture(tmp_path / "sms.lime")
    image = MemoryImage(tmp_path / "sms.lime")
    plain = score_image(image, manifest, with_patterns=False)
    assert {row["count_gsm7"] for row in plain["artefacts"]} == {None}
    # "found" is decided by value: message 1 is planted three ways (packed, hex text, UTF-8), so its
    # UTF-8 copy makes all three rows "found". The per-representation measure is at_expected_address.
    assert plain["summary"]["found"] == 3 and plain["summary"]["at_expected_address"] == 1
    packed = score_image(image, manifest, with_patterns=False, encodings=("ascii", "utf-16le", "gsm7", "gsm7-hex", "gsm7-hex-utf16le"))
    s = packed["summary"]
    assert s["found"] == s["planted"] == s["at_expected_address"] == 13 and s["decoys_found"] == 0
    by_id = {row["id"]: row for row in packed["artefacts"]}
    assert by_id["G01"]["count_gsm7"] == 1 and by_id["G01"]["count_gsm7_hex"] == 0
    assert by_id["G11"]["count_gsm7_hex"] == 1 and by_id["G11"]["count_ascii"] == 1
    markdown = score_markdown(packed)
    assert "| GSM 7-bit | GSM hex |" in markdown and "n/a" in score_markdown(plain)


def test_results_csv_refuses_a_different_header(tmp_path, fixture_image):
    path, manifest = fixture_image
    result = score_image(MemoryImage(path), manifest)
    old = tmp_path / "old_results.csv"
    old.write_text("trial,kind,seed\nSYN-1,synthetic,1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="different columns"):
        append_results_csv(result, old)
    assert old.read_text(encoding="utf-8") == "trial,kind,seed\nSYN-1,synthetic,1\n"
    empty = tmp_path / "empty.csv"
    empty.write_text("", encoding="utf-8")
    append_results_csv(result, empty)
    with empty.open(encoding="utf-8", newline="") as handle:
        header = next(csv.reader(handle))
    assert "count_gsm7" in header and "count_gsm7_hex" in header
