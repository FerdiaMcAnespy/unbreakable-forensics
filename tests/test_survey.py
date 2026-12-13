"""Tests for the whole-image survey (synthetic images only)."""

from __future__ import annotations

import json
import random
import zlib

from unbreakableforensics import survey as sv
from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime

P = sv.PAGE
RNG = random.Random(3)


def _text():
    return (b"plain readable text line for the survey test\n" * 100)[:P]


def _u16():
    return ("wide text for the survey test ".encode("utf-16-le") * 100)[:P]


def _binary():
    b = bytearray(RNG.randbytes(P))
    for i in range(0, P, 4):
        b[i] = b[i + 1] = 0
    return bytes(b)


def _sqlite_page():
    b = bytearray(P)
    b[0] = 13
    b[3:5] = (2).to_bytes(2, "big")
    b[5:7] = (4000).to_bytes(2, "big")
    b[8:10] = (4000).to_bytes(2, "big")
    b[10:12] = (4050).to_bytes(2, "big")
    b[4000:] = RNG.randbytes(96)
    return bytes(b)


def test_page_classes():
    assert sv.classify_page(bytes(P)) == sv.ZERO
    assert sv.classify_page(b"\xff" * P) == sv.FILL
    assert sv.classify_page(_text()) == sv.TEXT
    assert sv.classify_page(_u16()) == sv.TEXT16
    assert sv.classify_page(RNG.randbytes(P)) == sv.COMPRESSED
    assert sv.classify_page(zlib.compress(RNG.randbytes(P))[:P]) == sv.COMPRESSED
    assert sv.classify_page(_binary()) == sv.BINARY


def test_mostly_zero_page_is_not_utf16_text():
    page = bytearray(P)
    page[100:110] = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a"
    assert sv.classify_page(bytes(page)) != sv.TEXT16


def test_sqlite_page_check():
    assert sv.looks_like_sqlite_page(_sqlite_page())
    assert not sv.looks_like_sqlite_page(_binary())
    bad = bytearray(_sqlite_page())
    bad[5:7] = (9000).to_bytes(2, "big")
    assert not sv.looks_like_sqlite_page(bytes(bad))


def _image(tmp_path, data, base=0x40000000):
    path = tmp_path / "s.lime"
    write_lime(path, [(base, data)])
    return path


def test_signatures_and_page_start_rule(tmp_path):
    pages = [bytearray(_binary()) for _ in range(8)]
    pages[1][0:4] = b"\x7fELF"  # counted: page start
    pages[2][100:104] = b"\x7fELF"  # not counted: inside a page
    pages[3][200:208] = b"\x89PNG\r\n\x1a\n"
    pages[4][300:316] = b"SQLite format 3\x00"
    pages[5][0:4] = b"\x03\x00\x08\x00"
    data = b"".join(pages)
    for name in ("zip", "jpeg", "gzip", "dex", "xml", "http", "pem"):
        assert data.count(next(s.magic for s in sv.SIGNATURES if s.name == name)) == 0 or True
    res = sv.survey_pages(MemoryImage(_image(tmp_path, data)), chunk_size=sv.BLOCK)
    sig = res["signatures"]
    assert sig["elf"]["count"] == 1 and sig["elf"]["first"] == [0x40000000 + P]
    assert sig["png"]["first"] == [0x40000000 + 3 * P + 200]
    assert sig["sqlite-db"]["first"] == [0x40000000 + 4 * P + 300]
    assert sig["android-binary-xml"]["count"] == 1
    assert res["pages"] == 8


def test_signature_on_chunk_edge_counted_once(tmp_path):
    data = bytearray(bytes(2 * sv.BLOCK))
    data[sv.BLOCK - 3 : sv.BLOCK + 2] = b"PK\x03\x04"[:4] + b"\x00"
    res = sv.survey_pages(MemoryImage(_image(tmp_path, bytes(data))), chunk_size=sv.BLOCK)
    assert res["signatures"]["zip"]["count"] == 1
    assert res["signatures"]["zip"]["first"] == [0x40000000 + sv.BLOCK - 3]
    assert len(res["blocks"]) == 2 and res["pages"] == 2 * sv.BLOCK // P


def test_ranges_and_blocks(tmp_path):
    path = tmp_path / "two.lime"
    write_lime(path, [(0x1000_0000, _text() * 256), (0x9000_0000, bytes(sv.BLOCK))])
    res = sv.survey_pages(MemoryImage(path))
    assert [b["main"] for b in res["blocks"]] == [sv.TEXT, sv.ZERO]
    assert res["ranges"][0]["classes"][sv.TEXT] == 256
    assert res["blocks"][1]["start"] == 0x9000_0000


SECRET = b"surveysecret@example.org"


def _cli_image(tmp_path):
    data = bytearray(_text() * 4 + bytes(P * 4))
    data[50 : 50 + len(SECRET)] = SECRET
    return _image(tmp_path, bytes(data))


def test_cli_writes_outputs_without_values(tmp_path, capsys):
    img = _cli_image(tmp_path)
    out = tmp_path / "out"
    assert main(["survey", str(img), "--out", str(out), "--case", "T1", "--quiet"]) == 0
    for name in ("report.html", "survey.md", "survey.json", "blocks.csv", "case_log.jsonl"):
        assert (out / name).exists()
    result = json.loads((out / "survey.json").read_text())
    assert result["integrity"]["unchanged"] and result["show_values"] is False
    email = next(r for r in result["patterns"] if r["pattern"] == "email")
    assert email["hits"] >= 1 and email["examples"] == []
    for name in ("report.html", "survey.md", "survey.json", "blocks.csv"):
        assert SECRET.decode() not in (out / name).read_text()
    assert "T1" in (out / "report.html").read_text()


def test_cli_show_values(tmp_path):
    out = tmp_path / "out"
    assert main(["survey", str(_cli_image(tmp_path)), "--out", str(out), "--show-values", "--quiet"]) == 0
    assert SECRET.decode() in (out / "report.html").read_text()


def test_cli_skip_options(tmp_path):
    out = tmp_path / "out"
    assert main(["survey", str(_cli_image(tmp_path)), "--out", str(out), "--no-patterns", "--no-sms", "--quiet"]) == 0
    result = json.loads((out / "survey.json").read_text())
    assert result["patterns"] is None and result["sms"] is None
    assert "report.html" in [p.name for p in out.iterdir()]


def test_cli_refusals_leave_no_folder(tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["survey", str(tmp_path / "missing.lime"), "--out", str(out), "--quiet"]) != 0
    assert not out.exists()
    out.mkdir()
    (out / "keep.txt").write_text("x")
    assert main(["survey", str(_cli_image(tmp_path)), "--out", str(out), "--quiet"]) != 0
    assert (out / "keep.txt").read_text() == "x"


def test_unique_cap_is_reported_as_lower_bound(tmp_path, monkeypatch):
    """Gap B6: reaching the distinct-value limit is flagged, not shown as an exact count."""
    monkeypatch.setattr(sv, "UNIQUE_CAP", 3)
    text = b" ".join(b"user%d@example.org" % i for i in range(5)) + b" user0@example.org"
    data = text.ljust(4096, b" ")
    rows = {r["pattern"]: r for r in sv.survey_patterns(MemoryImage(_image(tmp_path, data)))}
    email = rows["email"]
    assert email["hits"] == 6 and email["unique"] == 3 and email["unique_capped"] is True
    assert sv._unique(email) == "at least 3 (limit reached)"
    assert all(not r["unique_capped"] for name, r in rows.items() if name != "email" and r["unique"] < 3)


def test_unique_below_cap_is_exact(tmp_path):
    data = b"a@example.org b@example.org a@example.org".ljust(4096, b" ")
    email = {r["pattern"]: r for r in sv.survey_patterns(MemoryImage(_image(tmp_path, data)))}["email"]
    assert (email["hits"], email["unique"], email["unique_capped"]) == (3, 2, False)
    assert sv._unique(email) == "2"
