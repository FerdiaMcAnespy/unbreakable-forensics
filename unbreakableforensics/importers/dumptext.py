"""Indicator matching over a single-app dump or a strings-only dump.

The text matcher of milestone 2.5a (``indicator_text.scan``) finds domain names and IPv4 addresses as whole tokens
in bytes, single-byte and UTF-16LE, with the rules written there. This module runs it over:

- every ``runs/*.bin`` file of a process export, including one made by ``import-process-dump``; or
- a strings-only dump: text already extracted from a process's memory, for example the Android Process Memory
  String Dumps dataset (https://su.figshare.com/articles/dataset/Android_Process_Memory_String_Dumps_Dataset/4989773).

Every other result is "not analysed": a strings-only dump has no addresses, regions or bytes beyond the text, and
neither kind of dump has a kernel. Indicator kinds the text matcher does not check are listed with the reason, as
``indicator_text.kind_states`` gives them. A hit says bytes with that value were there; it never says the name was
contacted. Standard library only.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from .. import indicator_text

MAX_BYTES = 4 * 1024 ** 3
STRINGS_NOT_ANALYSED = ("not analysed: only strings were given (no addresses, regions, code, kernel or process "
                        "records)")


def sources(path: Path) -> tuple[str, list[Path]]:
    """("process export" | "strings-only dump", the files to scan)."""
    if path.is_dir():
        runs = sorted((path / "runs").glob("*.bin")) if (path / "runs").is_dir() else []
        if not runs:
            raise ValueError(f"{path.name} has no runs/*.bin; give a process export folder or a strings file")
        return "process export", runs
    if path.is_file():
        return "strings-only dump", [path]
    raise ValueError(f"{path} is neither a folder nor a file")


def match(path, indicator_files) -> dict:
    """The hits of every indicator file over the source at ``path``, with what was and was not checked."""
    path = Path(path)
    kind, files = sources(path)
    total = sum(f.stat().st_size for f in files)
    if total > MAX_BYTES:
        raise ValueError(f"{total:,} bytes is above the limit of {MAX_BYTES:,}")
    index = indicator_text.build_index(indicator_files)
    hits, inputs = [], []
    for file in files:
        data = file.read_bytes()
        inputs.append({"file": file.name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        for hit in indicator_text.scan(data, index):
            hits.append({"source_file": file.name, "offset": hit.offset, "kind": hit.kind, "value": hit.value,
                         "basis": hit.basis, "encoding": hit.encoding, "listed": hit.listed})
    return {"source": {"kind": kind, "name": path.name, "inputs": inputs},
            "kinds": indicator_text.kind_states(index), "hits": hits,
            "note": indicator_text.HIT_TEXT_NOTE,
            "not_analysed": ({"everything but text": STRINGS_NOT_ANALYSED} if kind == "strings-only dump"
                             else {"kernel-based results": "not analysed: no kernel in a process export"})}


def csv_rows(document: dict):
    yield ["source_file", "offset", "kind", "value", "basis", "encoding", "listed"]
    for hit in document["hits"]:
        yield [hit[name] for name in ("source_file", "offset", "kind", "value", "basis", "encoding", "listed")]
