"""Measured accuracy per finder: the scorer's counts, the tables and the command."""

import csv
import hashlib
import json

import pytest

from unbreakableforensics import corpus, score
from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage


def _label(ident, role, start, value=None, length=10):
    return {"id": ident, "role": role, "layout": "test", "encoding": "ascii", "invalid": "", "value": value,
            "address": start, "start": start, "length": length}


# Five labels and five reports, counted by hand:
#   A planted at 100: reported at 100 with its value                    -> right
#   B planted at 200: a report inside it with another value             -> wrong
#   C planted at 300: nothing                                           -> silent
#   N1 near miss at 400: a report inside it                             -> near miss reported
#   N2 near miss at 500: nothing                                        -> not reported
#   two reports at 900 and 950 touch no label                           -> extra 2; one of them holds a decoy
LABELS = [_label("A", "planted", 100, "a"), _label("B", "planted", 200, "b"), _label("C", "split", 300, "c"),
          _label("N1", "near-miss", 400), _label("N2", "near-miss", 500)]
REPORTS = [(100, 10, "a"), (205, 3, "zzz"), (402, 2, "n"), (900, 4, "x"), (950, 2, "has d1 in it")]


def test_the_scorer_counts_a_known_set():
    row = score.score_finder(REPORTS, LABELS, ["d1", "d2"])
    assert (row["planted"], row["right"], row["wrong"], row["silent"], row["extra"]) == (3, 1, 1, 1, 2)
    assert (row["near_misses"], row["near_misses_reported"]) == (2, 1)
    assert (row["decoys"], row["decoys_reported"]) == (2, 1)
    # false positives: 1 wrong + 2 extra + 1 near miss reported; false negatives: 1 wrong + 1 silent
    assert (row["true_positives"], row["false_positives"], row["false_negatives"]) == (1, 4, 2)
    assert row["precision"] == 0.2 and row["recall"] == 0.3333
    assert [item["outcome"] for item in row["items"]] == ["right", "wrong", "silent", "reported", "not reported"]


def test_a_right_value_at_the_wrong_address_is_wrong_and_nothing_planted_gives_no_share():
    row = score.score_finder([(101, 9, "a")], [_label("A", "planted", 100, "a")], [])
    assert (row["right"], row["wrong"], row["extra"]) == (0, 1, 0)
    empty = score.score_finder([], [], [])
    assert empty["precision"] is None and empty["recall"] is None


def test_the_tables_hold_the_hand_computed_numbers(tmp_path):
    result = {"tool": "unbreakableforensics test", "commit": "abc1234", "generated_utc": "2026-12-11T00:00:00Z",
              "kind": "synthetic", "seed": 1, "limits": score.ACCURACY_LIMITS,
              "finders": {"wifi": score.score_finder(REPORTS, LABELS, ["d1", "d2"])}}
    score.write_accuracy(result, tmp_path)
    with open(tmp_path / "accuracy.csv", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows == [{"finder": "wifi", "planted": "3", "right": "1", "wrong": "1", "silent": "1", "extra": "2",
                     "near_misses": "2", "near_misses_reported": "1", "decoys": "2", "decoys_reported": "1",
                     "true_positives": "1", "false_positives": "4", "false_negatives": "2", "precision": "0.2",
                     "recall": "0.3333"}]
    text = (tmp_path / "accuracy.md").read_text(encoding="utf-8")
    assert "| Wi-Fi | 3 | 1 | 1 | 1 | 2 | 1/2 | 1/2 | 1/5 (20.0%) | 1/3 (33.3%) |" in text
    assert "commit abc1234" in text and "Evidence class: synthetic" in text
    assert "I wrote both the corpus and the finders" in text
    with open(tmp_path / "accuracy_items.csv", encoding="utf-8", newline="") as handle:
        items = list(csv.DictReader(handle))
    assert [(row["id"], row["outcome"]) for row in items] == [("A", "right"), ("B", "wrong"), ("C", "silent"),
                                                              ("N1", "reported"), ("N2", "not reported")]


def test_a_planted_near_miss_is_not_reported(tmp_path):
    manifest = corpus.build_finder_image(tmp_path / "sms.lime", "sms", seed=11)
    found = list(score.FINDERS["sms"](MemoryImage(tmp_path / "sms.lime")))
    near = [item for item in manifest["artefacts"] if item["role"] == "near-miss"]
    assert len(near) == 4
    for item in near:
        assert not any(a < item["start"] + item["length"] and item["start"] < a + n for a, n, _value in found), item["invalid"]
    row = score.score_finder(found, manifest["artefacts"], [d["value"] for d in manifest["decoys"]])
    assert row["near_misses_reported"] == 0 and row["right"] == row["planted"] == 4


def test_a_finder_that_reports_nothing_is_all_silent_with_no_extra(tmp_path):
    corpus.build_corpus(tmp_path, seed=11, finders=("wifi",))
    row = score.score_corpus(tmp_path, {"wifi": lambda image: iter(())})["finders"]["wifi"]
    assert row["planted"] > 0 and row["silent"] == row["planted"]
    assert (row["right"], row["wrong"], row["extra"], row["near_misses_reported"]) == (0, 0, 0, 0)
    assert row["recall"] == 0.0 and row["precision"] is None


def test_a_broken_copy_of_a_finder_scores_worse_than_the_real_one(tmp_path):
    from unbreakableforensics.wifi import find_wifi

    def text_only(image):  # a copy that has lost its UTF-16LE and beacon readers
        for c in find_wifi(image, forms=("text",)):
            yield c.address, c.length, c.ssid

    def one_byte_late(image):  # a copy that reports every address one byte late
        for address, length, value in score.FINDERS["wifi"](image):
            yield address + 1, length, value

    corpus.build_corpus(tmp_path, seed=11, finders=("wifi",))
    real = score.score_corpus(tmp_path, {"wifi": score.FINDERS["wifi"]})["finders"]["wifi"]
    lost = score.score_corpus(tmp_path, {"wifi": text_only})["finders"]["wifi"]
    late = score.score_corpus(tmp_path, {"wifi": one_byte_late})["finders"]["wifi"]
    assert real["right"] == real["planted"]
    assert 0 < lost["right"] < real["right"] and lost["silent"] > 0
    assert late["right"] == 0 and late["wrong"] == real["planted"]


def test_the_measured_table_for_seed_2026(tmp_path):
    """The table recorded in the project records (and an earlier session after five finder changes). A finder change that moves a number must be recorded
    there with the counts before and after, and this test changed with it."""
    corpus.build_corpus(tmp_path, seed=2026)
    result = score.score_corpus(tmp_path)
    assert list(result["finders"]) == list(score.FINDERS) == list(corpus.FINDER_NAMES)
    measured = {name: (row["planted"], row["right"], row["wrong"], row["silent"], row["extra"], row["near_misses_reported"],
                       row["near_misses"], row["decoys_reported"])
                for name, row in result["finders"].items()}
    assert measured == {
        "sms": (4, 4, 0, 0, 0, 0, 4, 0),
        "wifi": (4, 4, 0, 0, 0, 0, 4, 0),
        "bluetooth": (5, 5, 0, 0, 0, 0, 3, 0),       # was 3 right, 2 silent: Name not the first entry of the section
        "cell": (3, 3, 0, 0, 0, 0, 3, 0),            # was 1 near miss reported: a country code of two digits
        "keyboard": (9, 9, 0, 0, 0, 0, 5, 0),
        "location": (12, 12, 0, 0, 0, 0, 5, 0),      # was 8 right, 4 silent: NMEA as UTF-16LE; no accuracy
        "search": (5, 5, 0, 0, 0, 0, 3, 0),
        "camera": (5, 5, 0, 0, 0, 0, 4, 0),
        "appdb": (7, 7, 0, 0, 0, 0, 4, 0),
        "messaging": (9, 9, 0, 0, 0, 0, 3, 0),       # was 8 right, 1 silent: a t.me address as UTF-16LE
        "email": (5, 5, 0, 0, 0, 0, 3, 0),
        "carve": (3, 3, 0, 0, 0, 0, 3, 0),
        "patterns": (17, 17, 0, 0, 0, 0, 5, 0),
    }


def test_the_accuracy_command_writes_the_tables_with_version_and_commit(tmp_path, capsys):
    out = tmp_path / "acc"
    assert main(["accuracy", "--out", str(out), "--seed", "5"]) == 0
    printed = capsys.readouterr().out
    assert "synthetic corpus, seed 5" in printed and "not a detection rate for a phone" in printed
    result = json.loads((out / "accuracy.json").read_text(encoding="utf-8"))
    assert result["tool"].startswith("unbreakableforensics ") and result["commit"] and result["seed"] == 5
    assert result["kind"] == "synthetic" and result["integrity"] == {"corpus_images_unchanged": True}
    assert set(result["finders"]) == set(corpus.FINDER_NAMES)
    for name in ("accuracy.md", "accuracy.csv", "accuracy_items.csv", "case_log.jsonl", "corpus/sms.lime", "corpus/sms.lime.manifest.json"):
        assert (out / name).is_file(), name
    # outputs are never overwritten: a second run into the same folder is refused
    assert main(["accuracy", "--out", str(out)]) == 2
    assert "already holds files" in capsys.readouterr().err


# ---- the sealed seeds ----

COMMIT = "0123456789abcdef0123456789abcdef01234567"  # a made-up hash, not a commit of this repository


def test_the_sealed_seeds_follow_the_written_rule():
    seeds = score.seeds_from_commit(COMMIT)
    assert score.SEALED_SEEDS == 10 and len(seeds) == len(set(seeds)) == 10
    assert seeds == [int.from_bytes(hashlib.sha256(f"{COMMIT}:{i}".encode("ascii")).digest()[:8], "big")
                     for i in range(10)]
    # worked out apart from the tool, with hashlib in a separate Python session:
    assert seeds[:3] == [13330870004945070313, 17901500898057865874, 15605855477520398151]
    assert score.seeds_from_commit(COMMIT.upper()) == seeds  # the hash is put in lower case before it is used
    assert "first 8 bytes" in score.SEALED_RULE and "SHA-256" in score.SEALED_RULE and "0 to 9" in score.SEALED_RULE


def test_a_commit_hash_that_is_not_40_hex_characters_is_refused():
    for bad in ("", "abc1234", "g" * 40, "0" * 39, "0" * 41, " " + "0" * 40, "0" * 40 + "\n", None, 12345):
        with pytest.raises(ValueError, match="40 hexadecimal characters"):
            score.seeds_from_commit(bad)


def test_the_accuracy_command_takes_its_seeds_from_a_commit_hash_and_records_both(tmp_path, capsys):
    out = tmp_path / "sealed"
    assert main(["accuracy", "--out", str(out), "--seeds-from-commit", COMMIT]) == 0
    printed = capsys.readouterr().out
    assert f"10 sealed seeds from commit {COMMIT}" in printed and "not a detection rate for a phone" in printed
    result = json.loads((out / "accuracy.json").read_text(encoding="utf-8"))
    seeds = score.seeds_from_commit(COMMIT)
    assert result["sealed_seeds"]["commit"] == COMMIT and result["sealed_seeds"]["seeds"] == seeds
    assert result["sealed_seeds"]["count"] == 10 and result["sealed_seeds"]["rule"] == score.SEALED_RULE
    assert result["sealed_seeds"]["commit_is_the_running_code"] in ("no", "unknown")  # the hash is made up
    assert result["seed"] is None and result["kind"] == "synthetic"
    assert [run["seed"] for run in result["per_seed"]] == seeds
    assert result["integrity"] == {"corpus_images_unchanged": True}
    for name in corpus.FINDER_NAMES:  # counts are added up over the seeds, never averaged
        for key in ("planted", "right", "wrong", "silent", "extra", "near_misses", "near_misses_reported"):
            assert result["finders"][name][key] == sum(run["finders"][name][key] for run in result["per_seed"])
    assert result["finders"]["sms"]["planted"] == 40
    assert len(result["finders"]["sms"]["items"]) == 80 and result["finders"]["sms"]["items"][0]["id"].startswith("seed ")
    for name in ("accuracy.md", "accuracy.csv", "accuracy_items.csv", "seed-00/corpus/sms.lime", "seed-09/accuracy.json"):
        assert (out / name).is_file(), name
    one = json.loads((out / "seed-03" / "accuracy.json").read_text(encoding="utf-8"))
    assert one["seed"] == seeds[3]
    text = (out / "accuracy.md").read_text(encoding="utf-8")
    assert COMMIT in text and "10 sealed seeds" in text and str(seeds[9]) in text
    entries = [json.loads(line) for line in (out / "case_log.jsonl").read_text(encoding="utf-8").splitlines()]
    assert entries[0]["seeds_from_commit"] == COMMIT and entries[0]["seeds"] == seeds


def test_the_accuracy_command_refuses_a_bad_commit_hash_and_both_kinds_of_seed(tmp_path, capsys):
    out = tmp_path / "refused"
    assert main(["accuracy", "--out", str(out), "--seeds-from-commit", "abc1234"]) == 2
    assert "40 hexadecimal characters" in capsys.readouterr().err
    assert main(["accuracy", "--out", str(out), "--seeds-from-commit", COMMIT, "--seed", "5"]) == 2
    assert "--seed" in capsys.readouterr().err
    assert not out.exists()


def test_the_accuracy_criterion_counts_what_ac_05_s2_names():
    def row(**changes):
        base = {"wrong": 0, "extra": 0, "near_misses_reported": 0, "decoys_reported": 0,
                "items": [{"role": "planted", "outcome": "right"}, {"role": "split", "outcome": "silent"},
                          {"role": "near-miss", "outcome": "not reported"}]}
        return dict(base, **changes)

    met, detail = score.accuracy_criterion({"finders": {"a": row(), "b": row()}})
    assert met and "2 of 2 finders" in detail and "2 silent among the artefacts split across pages" in detail
    for change in ({"wrong": 1}, {"extra": 2}, {"near_misses_reported": 1}, {"decoys_reported": 1},
                   {"items": [{"role": "planted", "outcome": "silent"}]}):
        met, detail = score.accuracy_criterion({"finders": {"a": row(), "b": row(**change)}})
        assert not met and "b:" in detail and "a:" not in detail, change
    assert score.accuracy_criterion({"finders": {}}) == (False, "no finder was scored")
