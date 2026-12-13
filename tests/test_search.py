"""Search candidates on synthetic images."""

import json

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.search import (
    CSV_FIELDS,
    KINDS,
    LIMITATIONS,
    _unquote,
    find_search,
)

BASE = 0x30000000

GOOGLE_URL = "https://www.google.co.uk/search?q=leeds+ram+forensics&rlz=1"
YT_SEARCH_URL = "https://www.youtube.com/results?search_query=pixel+6a+review"
YT_VIDEO_URL = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
YT_SHORT_URL = "https://youtu.be/abcdefghijk"
QUERY_XML = 'query="weather in leeds today"'
QUERY_JSON = '{"searchQuery": "train times leeds"}'

KNOWN = [GOOGLE_URL, YT_SEARCH_URL, YT_VIDEO_URL, YT_SHORT_URL, QUERY_XML, QUERY_JSON]

# Addresses and fields that must not be reported.
DECOYS = [
    "https://www.google.co.uk/search?q=%s",                      # placeholder
    "https://www.youtube.com/results?search_query=%s",           # placeholder
    'query="{0}"',                                               # placeholder
    "https://www.youtube.com/watch?v=short",                     # not an 11-letter ID
    "https://www.youtube.com/watch?v=dQw4w9WgXcQExtra",          # ID longer than 11
    "query=unquoted value",                                     # not quoted
    "searchTerm=\"not a query field\"",                         # wrong label
    "https://www.google.co.uk/search?q=%1$s#Intent;S.com.google.opa.QUERY=%1$s;end",   # Intent template
    "https://www.google.co.uk/search?q=Sports;B.ZeroState=true;end",                    # Intent fragment
]


def fixture(tmp_path, pieces, size=0x40000, name="search.lime"):
    import random

    rng = random.Random(17)
    data = bytearray(rng.randbytes(size))
    at = 0x1000
    for label, blob in pieces:
        data[at : at + len(blob)] = blob.encode("utf-8") if isinstance(blob, str) else blob
        data[at + len(blob)] = 0
        at += len(blob) + 0x800
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path)


def by_kind(found):
    out = {}
    for c in found:
        out.setdefault(c.kind, []).append(c)
    return out


def test_every_layout_is_found(tmp_path):
    image = fixture(tmp_path, [(f"p{i}", text) for i, text in enumerate(KNOWN)])
    kinds = by_kind(list(find_search(image, ("text",))))
    assert [c.value for c in kinds["google-search"]] == ["leeds ram forensics"]
    assert [c.value for c in kinds["youtube-search"]] == ["pixel 6a review"]
    assert {c.value for c in kinds["youtube-video"]} == {"dQw4w9WgXcQ", "abcdefghijk"}
    assert {c.value for c in kinds["query-field"]} == {"weather in leeds today", "train times leeds"}
    assert all(c.form == "text" for found in kinds.values() for c in found)


def test_percent_decoding():
    assert _unquote(b"leeds+ram") == "leeds ram"
    assert _unquote(b"%41%42") == "AB"
    assert _unquote(b"100%") == "100%"
    assert _unquote(b"leeds%20ram") == "leeds ram"
    assert _unquote(b"50%") == "50%"


def test_decoys_are_rejected(tmp_path):
    image = fixture(tmp_path, [(f"d{i}", text) for i, text in enumerate(DECOYS)])
    assert list(find_search(image, ("text",))) == []


def test_utf16le_layout_is_found(tmp_path):
    image = fixture(tmp_path, [("g", GOOGLE_URL.encode("utf-16-le")), ("q", QUERY_XML.encode("utf-16-le"))])
    found = list(find_search(image, ("text-utf16le",)))
    assert sorted((c.kind, c.value) for c in found) == [
        ("google-search", "leeds ram forensics"),
        ("query-field", "weather in leeds today"),
    ]


def test_match_across_a_chunk_edge_is_reported_once(tmp_path):
    data = bytearray(2 * 1024 * 1024)
    edge = 1024 * 1024 - 40
    blob = GOOGLE_URL.encode("utf-8")
    data[edge : edge + len(blob)] = blob
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    found = list(find_search(MemoryImage(path), ("text",), chunk_size=1024 * 1024, overlap=64 * 1024))
    assert [(c.address, c.kind) for c in found] == [(BASE + edge + GOOGLE_URL.index("google."), "google-search")]


def test_bad_forms_are_rejected():
    with pytest.raises(ValueError):
        list(find_search(None, ("binary",)))


def test_cli_writes_outputs_and_keeps_the_image(tmp_path, capsys):
    image = fixture(tmp_path, [("a", GOOGLE_URL), ("d", DECOYS[0])])
    path = image.path
    assert main(["search", path, "--out", str(tmp_path / "run"), "--quiet"]) == 0
    data = json.loads((tmp_path / "run" / "search_candidates.json").read_text(encoding="utf-8"))
    assert data["candidates"] == 1 and data["by_kind"] == {"google-search": 1}
    assert data["limitations"] == LIMITATIONS and set(KINDS) <= set(KINDS)
    assert data["integrity"]["unchanged"] is True
    rows = (tmp_path / "run" / "search_candidates.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].split(",")[:5] == CSV_FIELDS[:5]
    out = capsys.readouterr().out
    assert "search candidates" in out and "Wrote" in out
    with pytest.raises(SystemExit):
        main(["search", path, "--out", str(tmp_path / "run"), "--forms", "binary"])


def test_a_query_with_x_0_or_a_backslash_is_kept(tmp_path):
    image = fixture(tmp_path, [("q", ' query="box 10 next\to"'), ("j", ' "searchQuery": "xbox 2020"')])
    found = list(find_search(image, ("text",)))
    assert sorted(c.value for c in found if c.kind == "query-field") == ["box 10 next\to", "xbox 2020"]


def google_values(tmp_path, text, form="text"):
    blob = text.encode("utf-16-le") if form == "text-utf16le" else text
    image = fixture(tmp_path, [("g", blob)])
    return [c.value for c in find_search(image, (form,)) if c.kind == "google-search"]


def test_google_query_stops_at_a_fragment(tmp_path):
    assert google_values(tmp_path, "https://www.google.com/search?q=red+kites#ip=1") == ["red kites"]


def test_google_query_is_q_not_oq(tmp_path):
    assert google_values(tmp_path, "https://www.google.com/search?oq=dogs&q=cats") == ["cats"]


def test_google_query_stops_at_a_json_escaped_ampersand(tmp_path):
    assert google_values(tmp_path, "https://www.google.com/search?q=barn+owls\\u0026oq=barn") == ["barn owls"]


def test_google_query_stops_at_a_single_quote(tmp_path):
    assert google_values(tmp_path, "<a href='https://www.google.com/search?q=barn+owls'>x</a>") == ["barn owls"]


def test_google_query_stops_at_a_fragment_in_utf16le(tmp_path):
    assert google_values(tmp_path, "https://www.google.com/search?q=red+kites#ip=1", "text-utf16le") == ["red kites"]


def test_json_query_field_keeps_escaped_quotes(tmp_path):
    image = fixture(tmp_path, [("j", '{"query": "say \\"hi\\" now"}')])
    values = [c.value for c in find_search(image, ("text",)) if c.kind == "query-field"]
    assert values == ['say "hi" now']
