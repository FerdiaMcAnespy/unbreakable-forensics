"""Extracted native libraries against their entries in the APK.

When an app is installed with its native libraries extracted, the installer copies each ``lib/<ABI>/<name>.so``
entry of the APK to ``lib/<folder>/<name>.so`` in the app's install folder. Comparing the two copies, both pulled by
``pull``, catches a library replaced on storage after install. It is a storage check: it says nothing about RAM.

Only files the pull read consistently (result ``match``) are used. An APK from a phone is hostile input: it is read
with the standard ``zipfile``, an entry larger than ``MAX_ENTRY`` (by its header or by what decompresses) is not
compared, and a damaged archive is reported, not trusted. Standard library only.
"""

from __future__ import annotations

import csv
import hashlib
import json
import lzma
import re
import zipfile
import zlib
from pathlib import Path

FORMAT = "unbreakableforensics-native-libs/1"
MAX_ENTRY = 256 * 1024 * 1024
MAX_ENTRIES = 100_000
# The install folder's lib/<folder> name against the ABI folder inside the APK.
ABI = {"arm64": "arm64-v8a", "arm": "armeabi-v7a", "x86_64": "x86_64", "x86": "x86"}
LIBRARY = re.compile(r"^(/data/app/.+)/lib/([^/]+)/([^/]+\.so)$")
FIELDS = ["app_folder", "library", "abi_folder", "apk", "apk_entry", "entry_stored", "library_sha256",
          "entry_sha256", "result"]
MATCH, DIFFERS = "match", "differs: the extracted library is not the APK's entry"
NO_APK = "not compared: no APK of this app folder was pulled consistently"
NO_ENTRY = "not compared: no pulled APK of this app folder has this entry"


def _pulled(pull_dir: Path) -> dict[str, Path]:
    """{phone path: local file} for the files the pull read consistently."""
    table = pull_dir / "pull.csv"
    if not table.is_file():
        raise ValueError(f"{pull_dir} has no pull.csv")
    found = {}
    inside = Path(pull_dir).resolve()
    try:
        with open(table, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                local = pull_dir / row.get("local_path", "") if row.get("local_path") else None
                # pull.csv is read back from disk: a local_path that leaves the pull folder is not followed
                if (row.get("result") == "match" and local is not None and row.get("phone_path")
                        and inside in local.resolve().parents and local.is_file()):
                    found[row["phone_path"]] = local
    except (csv.Error, UnicodeDecodeError) as error:
        raise ValueError(f"{table} cannot be read as CSV: {error}") from None
    return found


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def entry_sha256(apk: Path, name: str) -> tuple[str | None, str, str]:
    """(SHA-256 of the entry's bytes or None, "stored" or "compressed" or "", why it was not read)."""
    try:
        with zipfile.ZipFile(apk) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ENTRIES:
                return None, "", f"not compared: the APK lists {len(infos):,} entries, above {MAX_ENTRIES:,}"
            info = next((i for i in infos if i.filename == name), None)
            if info is None:
                return None, "", ""
            stored = "stored" if info.compress_type == zipfile.ZIP_STORED else "compressed"
            if info.file_size > MAX_ENTRY:
                return None, stored, f"not compared: the entry says {info.file_size:,} bytes, above {MAX_ENTRY:,}"
            digest, total = hashlib.sha256(), 0
            with archive.open(info) as handle:
                for block in iter(lambda: handle.read(1 << 20), b""):
                    total += len(block)
                    if total > MAX_ENTRY:
                        return None, stored, f"not compared: the entry decompresses past {MAX_ENTRY:,} bytes"
                    digest.update(block)
            return digest.hexdigest(), stored, ""
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, EOFError, OSError, ValueError,
            zlib.error, lzma.LZMAError, RuntimeError) as error:  # RuntimeError: an entry marked encrypted
        return None, "", f"not compared: the APK could not be read ({type(error).__name__})"


def compare(pull_dir: Path) -> dict:
    """Each extracted library in a pull against the same entry in a pulled APK of its app folder."""
    pull_dir = Path(pull_dir)
    pulled = _pulled(pull_dir)
    apks: dict[str, list[tuple[str, Path]]] = {}
    for phone_path, local in pulled.items():
        folder, _, name = phone_path.rpartition("/")
        if name.endswith(".apk"):
            apks.setdefault(folder, []).append((name, local))
    rows = []
    for phone_path, local in sorted(pulled.items()):
        match = LIBRARY.match(phone_path)
        if not match:
            continue
        folder, abi_folder, name = match.groups()
        entry = f"lib/{ABI.get(abi_folder, abi_folder)}/{name}"
        row = {"app_folder": folder, "library": name, "abi_folder": abi_folder, "apk": "", "apk_entry": entry,
               "entry_stored": "", "library_sha256": _sha256(local), "entry_sha256": "", "result": NO_APK}
        candidates = sorted(apks.get(folder, []))
        if candidates:
            row["result"] = NO_ENTRY
        for apk_name, apk_local in candidates:
            digest, stored, why = entry_sha256(apk_local, entry)
            if digest is None and not why:
                continue  # not in this APK; a split APK may hold it
            if digest is None and not stored:
                row["result"] = f"{why}: {apk_name}"  # this APK could not be searched; another may hold it
                continue
            row.update(apk=apk_name, entry_stored=stored)
            if digest is None:
                row["result"] = why
            else:
                row["entry_sha256"] = digest
                row["result"] = MATCH if digest == row["library_sha256"] else DIFFERS
            break
        rows.append(row)
    counts = {"libraries": len(rows), "match": sum(r["result"] == MATCH for r in rows),
              "differs": sum(r["result"] == DIFFERS for r in rows),
              "not_compared": sum(r["result"].startswith("not compared") for r in rows)}
    notes = ["A storage check: an extracted library against its entry in the APK it was installed from. It says "
             "nothing about the library's pages in RAM (see code-against-files).",
             "Both files were read on the live phone, whose kernel a rootkit could have changed."]
    if not rows:
        notes.append("No extracted native library is in this pull: an app whose libraries are stored uncompressed "
                     "in its APK loads them from the APK, and there is nothing to compare.")
    return {"format": FORMAT, "pull": pull_dir.name, "counts": counts, "notes": notes, "rows": rows}


def write(document: dict, out: Path) -> list[str]:
    from ..report import csv_safe_row

    out = Path(out)
    if out.exists():
        raise ValueError(f"{out} already exists; choose a new folder (there is no --overwrite)")
    out.mkdir(parents=True)
    with open(out / "native-libs.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        # paths come from the phone: a cell starting = + - @ is not run as a formula (release review point 7)
        writer.writerows(csv_safe_row(row) for row in document["rows"])
    (out / "native-libs.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    names = ["native-libs.csv", "native-libs.json"]
    (out / "SHA256SUMS").write_text("".join(f"{_sha256(out / n)}  {n}\n" for n in names), encoding="utf-8",
                                    newline="\n")
    return names
