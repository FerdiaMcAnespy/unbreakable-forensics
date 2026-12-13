"""Extracted native libraries against their APK entries (unbreakableforensics/collect/nativelibs.py).
Hand-built APKs and pull folders only."""
import csv
import zipfile

from unbreakableforensics import cli
from unbreakableforensics.collect import nativelibs

APP = "/data/app/~~abc==/org.example-xyz=="
LIB = b"\x7fELF" + bytes(range(200)) * 10


def pull_folder(tmp_path, files, results=None):
    """A pull folder holding ``files`` ({phone path: bytes}), each recorded as a consistent read."""
    folder = tmp_path / "pull"
    (folder / "files").mkdir(parents=True)
    with open(folder / "pull.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["phone_path", "local_path", "result"])
        writer.writeheader()
        for number, (path, data) in enumerate(files.items()):
            (folder / "files" / f"f{number}").write_bytes(data)
            writer.writerow({"phone_path": path, "local_path": f"files/f{number}",
                             "result": (results or {}).get(path, "match")})
    return folder


def apk(entries, compression=zipfile.ZIP_DEFLATED):
    import io
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_an_extracted_library_is_compared_with_its_entry_and_a_replaced_one_differs(tmp_path):
    folder = pull_folder(tmp_path, {
        f"{APP}/base.apk": apk({"lib/arm64-v8a/libgood.so": LIB, "lib/arm64-v8a/libswapped.so": LIB}),
        f"{APP}/lib/arm64/libgood.so": LIB,
        f"{APP}/lib/arm64/libswapped.so": LIB[:-1] + b"\x00",
    })
    document = nativelibs.compare(folder)
    results = {r["library"]: r for r in document["rows"]}
    assert results["libgood.so"]["result"] == nativelibs.MATCH
    assert results["libgood.so"]["apk_entry"] == "lib/arm64-v8a/libgood.so"
    assert results["libgood.so"]["entry_stored"] == "compressed"
    assert results["libswapped.so"]["result"] == nativelibs.DIFFERS
    assert document["counts"] == {"libraries": 2, "match": 1, "differs": 1, "not_compared": 0}


def test_a_split_apk_holds_the_entry_and_an_unpulled_apk_is_named(tmp_path):
    other = "/data/app/~~def==/org.other-uvw=="
    folder = pull_folder(tmp_path, {
        f"{APP}/base.apk": apk({"classes.dex": b"dex"}),
        f"{APP}/split_config.arm64_v8a.apk": apk({"lib/arm64-v8a/libgood.so": LIB}, zipfile.ZIP_STORED),
        f"{APP}/lib/arm64/libgood.so": LIB,
        f"{APP}/lib/arm64/libmissing.so": LIB,
        f"{other}/lib/arm/libalone.so": LIB,
    })
    results = {r["library"]: r for r in nativelibs.compare(folder)["rows"]}
    assert results["libgood.so"]["apk"] == "split_config.arm64_v8a.apk"
    assert results["libgood.so"]["entry_stored"] == "stored" and results["libgood.so"]["result"] == nativelibs.MATCH
    assert results["libmissing.so"]["result"] == nativelibs.NO_ENTRY
    assert results["libalone.so"]["result"] == nativelibs.NO_APK and results["libalone.so"]["apk_entry"] == (
        "lib/armeabi-v7a/libalone.so")


def test_hostile_apks_are_reported_not_trusted(tmp_path, monkeypatch):
    big = b"\x00" * 4096
    folder = pull_folder(tmp_path, {
        f"{APP}/base.apk": b"PK\x03\x04 not really a zip",
        f"{APP}/split_big.apk": apk({"lib/arm64-v8a/libbig.so": big}),
        f"{APP}/lib/arm64/libbig.so": big,
        f"{APP}/lib/arm64/libgone.so": LIB,
    }, results={f"{APP}/lib/arm64/libgone.so": "differs (the file may have changed)"})
    monkeypatch.setattr(nativelibs, "MAX_ENTRY", 1024)
    rows = {r["library"]: r for r in nativelibs.compare(folder)["rows"]}
    assert rows["libbig.so"]["result"].startswith("not compared: the entry says 4,096 bytes")
    assert "libgone.so" not in rows  # a file the pull did not read consistently is not used
    damaged = pull_folder(tmp_path / "d", {f"{APP}/base.apk": b"PK\x03\x04 broken", f"{APP}/lib/arm64/liba.so": LIB})
    only = nativelibs.compare(damaged)["rows"][0]
    assert only["result"].startswith("not compared: the APK could not be read") and "base.apk" in only["result"]


def test_a_cell_that_starts_like_a_formula_is_written_safely(tmp_path):
    # release review of 10 December 2026, point 7: native-libs.csv was written without csv_safe
    row = {name: "" for name in nativelibs.FIELDS}
    row[nativelibs.FIELDS[0]] = "=HYPERLINK(1)"
    nativelibs.write({"format": nativelibs.FORMAT, "rows": [row]}, tmp_path / "out")
    with open(tmp_path / "out" / "native-libs.csv", newline="", encoding="utf-8") as handle:
        written = next(csv.DictReader(handle))
    assert written[nativelibs.FIELDS[0]] == "'=HYPERLINK(1)"


def test_the_command_writes_a_new_folder_with_sums_and_refuses_an_existing_one(tmp_path, capsys):
    folder = pull_folder(tmp_path, {f"{APP}/base.apk": apk({"lib/arm64-v8a/liba.so": LIB}),
                                    f"{APP}/lib/arm64/liba.so": LIB})
    out = tmp_path / "out"
    assert cli.main(["native-libs", str(folder), "--out", str(out)]) == cli.EXIT_OK
    assert "1 match their APK entry" in capsys.readouterr().out
    assert "native-libs.csv" in (out / "SHA256SUMS").read_text(encoding="utf-8")
    assert (out / "case_log.jsonl").is_file()
    assert cli.main(["native-libs", str(folder), "--out", str(out)]) == cli.EXIT_USAGE
    empty = pull_folder(tmp_path / "e", {f"{APP}/base.apk": apk({"classes.dex": b"d"})})
    document = nativelibs.compare(empty)
    assert document["rows"] == [] and any("nothing to compare" in n for n in document["notes"])
