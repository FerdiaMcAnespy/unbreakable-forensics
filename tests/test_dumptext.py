"""Indicator matching over a process export or a strings-only dump (importers/dumptext.py)."""
import json

from unbreakableforensics import cli
from unbreakableforensics.importers import dumptext, procdump

from test_indicator_ram_map import stix_file
from test_procdump import fridump_folder

# a documentation-range address, joined from parts so that no address is written in the file
ADDRESS = ".".join(("192", "0", "2", "77"))
PATTERNS = ["[domain-name:value='invented.example']", "[ipv4-addr:value='%s']" % ADDRESS,
            "[app:id='com.invented.app']"]


def test_a_strings_only_dump_is_matched_and_everything_else_is_not_analysed(tmp_path, capsys):
    strings = tmp_path / "strings.txt"
    strings.write_text("connect to api.invented.example now\nnotinvented.example\n%s\n" % ADDRESS, encoding="utf-8")
    out = tmp_path / "out"
    assert cli.main(["match-dump-indicators", str(strings), "--indicators", str(stix_file(tmp_path, PATTERNS)),
                     "--out", str(out)]) == 0
    document = json.loads((out / "dump-indicators.json").read_text(encoding="utf-8"))
    found = {(hit["value"], hit["basis"]) for hit in document["hits"]}
    assert found == {("invented.example", "subdomain of the indicator"), (ADDRESS, "IPv4 address")}
    assert document["source"]["kind"] == "strings-only dump"
    assert document["not_analysed"] == {"everything but text": dumptext.STRINGS_NOT_ANALYSED}
    states = {state["kind"]: state["state"] for state in document["kinds"]}
    assert states["app:id"] == "not checked" and states["domain-name:value"] == "checked"
    assert "match-dump-indicators" in (out / "case_log.jsonl").read_text(encoding="utf-8")


def test_an_imported_process_dump_is_scanned_run_by_run(tmp_path):
    folder = fridump_folder(tmp_path)
    (folder / "0x7f00020000_dump.data").write_bytes(b"\0\0invented.example\0" + b"\0" * 64)
    export = tmp_path / "export"
    procdump.import_dump(folder, export, "tool", None)
    from unbreakableforensics import indicator_file

    files = [indicator_file.load_indicator_file(str(stix_file(tmp_path, PATTERNS)))]
    document = dumptext.match(export, files)
    assert document["source"]["kind"] == "process export"
    assert [(hit["source_file"], hit["value"]) for hit in document["hits"]] == [
        ("0x7f00020000-0x7f00020053.bin", "invented.example")]


def test_a_folder_without_runs_is_refused_and_nothing_is_written(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    out = tmp_path / "out"
    assert cli.main(["match-dump-indicators", str(empty), "--indicators", str(stix_file(tmp_path, PATTERNS)),
                     "--out", str(out)]) == cli.EXIT_USAGE
    assert not out.exists() and "runs" in capsys.readouterr().err
