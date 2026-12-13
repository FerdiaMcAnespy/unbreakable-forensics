"""The real DEX fixture (tests/fixtures/dex/classes.dex.hex, built by javac and d8; see its README) read whole."""
import hashlib
from pathlib import Path

from unbreakableforensics.reverse import dex, sensitive_apis

FIXTURE = Path(__file__).parent / "fixtures" / "dex" / "classes.dex.hex"
SHA256 = "fb7d9f326ba39d24e29bede65623224da51ebbc30b9c9259abf6387b262b21a0"


def classes_dex():
    return bytes.fromhex(FIXTURE.read_text(encoding="ascii"))


def test_the_fixture_is_the_one_the_readme_describes():
    assert hashlib.sha256(classes_dex()).hexdigest() == SHA256


def test_the_reader_reads_the_real_dex_whole():
    found = dex.read(classes_dex())
    assert found.whole and found.version == "035" and found.not_present == {}
    assert found.classes == ["Luk/uf/fixture/Hello;"]
    assert {"UF-FIXTURE-DEX", "https://invented.example/uf-fixture"} <= set(found.strings)
    assert ("Ljava/net/URL;", "<init>") in found.imports
    assert ("Luk/uf/fixture/Hello;", "main", True) in found.methods


def test_the_sensitive_api_list_finds_the_runtime_exec_reference():
    rows = sensitive_apis.match(dex.read(classes_dex()))
    assert [(r["class"], r["member"], r["basis"]) for r in rows] == [("Ljava/lang/Runtime;", "exec", "identifier list")]
