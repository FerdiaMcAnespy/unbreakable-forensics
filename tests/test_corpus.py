"""The labelled synthetic corpus: deterministic, labelled, and built apart from the finders."""

import ast
import json
from pathlib import Path

import pytest

from unbreakableforensics import corpus
from unbreakableforensics.lime import MemoryImage
from unbreakableforensics.score import load_manifest

FIXTURE = Path(__file__).parent / "fixtures" / "accuracy_labels_seed2026.json"
# The modules the finders live in. The builder must not import any of them.
FINDER_MODULES = {"sms_pdu", "gsm7", "wifi", "bluetooth", "cell", "keyboard", "location", "search", "camera", "appdb",
                  "messaging", "mail", "carve", "patterns", "scanner", "score"}


def test_the_corpus_is_the_same_for_the_same_seed(tmp_path):
    first = corpus.build_corpus(tmp_path / "a", seed=7)
    second = corpus.build_corpus(tmp_path / "b", seed=7)
    assert set(first) == set(corpus.FINDER_NAMES)
    for finder in corpus.FINDER_NAMES:
        assert (tmp_path / "a" / f"{finder}.lime").read_bytes() == (tmp_path / "b" / f"{finder}.lime").read_bytes()
        assert first[finder]["artefacts"] == second[finder]["artefacts"]
        assert first[finder]["decoys"] == second[finder]["decoys"]


def test_another_seed_gives_another_corpus(tmp_path):
    first = corpus.build_finder_image(tmp_path / "a.lime", "wifi", seed=7)
    second = corpus.build_finder_image(tmp_path / "b.lime", "wifi", seed=8)
    assert first["image_sha256"] != second["image_sha256"]
    assert [item["value"] for item in first["artefacts"]] != [item["value"] for item in second["artefacts"]]


def test_the_labels_for_seed_2026_match_the_committed_fixture(tmp_path):
    built = corpus.labels(corpus.build_corpus(tmp_path, seed=2026))
    assert built == json.loads(FIXTURE.read_text(encoding="ascii"))


def test_the_builder_does_not_import_a_finder():
    tree = ast.parse(Path(corpus.__file__).read_text(encoding="ascii"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[-1])
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[-1] for alias in node.names)
    assert imported & FINDER_MODULES == set()
    assert "synth" in imported  # the image writer and background pages are reused


def test_every_finder_has_planted_split_near_miss_cut_and_decoys(tmp_path):
    for finder, manifest in corpus.build_corpus(tmp_path, seed=3).items():
        roles = [item["role"] for item in manifest["artefacts"]]
        assert roles.count("planted") >= 1 and roles.count("split") >= 1 and roles.count("near-miss") >= 3, finder
        assert len(manifest["decoys"]) == 2 and manifest["sources"], finder
        end_of_first_range = manifest["ranges"][0]["end"] + 1
        cut = [item for item in manifest["artefacts"] if item["start"] + item["length"] == end_of_first_range]
        assert len(cut) == 1 and cut[0]["role"] == "near-miss" and "end of the range" in cut[0]["invalid"], finder
        for item in manifest["artefacts"]:
            assert item["planted"] is (item["role"] != "near-miss")
            assert (item["value"] is None) is (item["role"] == "near-miss")
            assert item["start"] <= item["address"] < item["start"] + item["length"]
        planted_values = [item["value"] for item in manifest["artefacts"] if item["planted"]]
        assert not any(decoy["value"] in value for decoy in manifest["decoys"] for value in planted_values), finder


def test_the_bytes_at_each_label_are_in_the_image_and_split_items_cross_a_page_edge(tmp_path):
    manifest = corpus.build_finder_image(tmp_path / "bt.lime", "bluetooth", seed=3)
    image = MemoryImage(tmp_path / "bt.lime")
    assert load_manifest(tmp_path / "bt.lime.manifest.json")["schema"] == "limereport-manifest/1"
    assert len(image.ranges) == 2 and image.ranges[1].start != image.ranges[0].end + 1
    first = manifest["artefacts"][0]
    assert image.read(first["start"], 4) == b"[02:"
    split = [item for item in manifest["artefacts"] if item["role"] == "split"][0]
    assert split["start"] // 4096 != (split["start"] + split["length"] - 1) // 4096


def test_an_unknown_finder_is_refused(tmp_path):
    with pytest.raises(ValueError):
        corpus.build_finder_image(tmp_path / "x.lime", "nothing", seed=1)
    assert not (tmp_path / "x.lime").exists()
