"""The capture's own footprint, read from the image's RAM map.

The acquirer runs on the phone while it copies, so the image holds the acquirer itself. This counts the pages
the kernel's own records give to the acquirer's process, to adbd (which carries the stream) and to the page
cache of the acquirer's file on the phone, from a ``ram-map.json`` that already exists. Every figure is "at
least": memory the kernel used on the acquirer's behalf without recording an owner (eBPF maps, socket buffers,
page tables) is not in it and is stated as not measured. A figure that cannot be read is "not measured", never 0.
Standard library only.
"""

from __future__ import annotations

FORMAT = "unbreakableforensics-footprint/1"
ACQUIRER_FILE = "/data/local/tmp/lemon"
AT_LEAST = ("at least: only pages the kernel's records give to these processes and this file; memory the kernel "
            "used on their behalf without recording an owner is not counted")
UNOWNED = ("not measured: kernel memory used on the acquirer's behalf with no recorded owner (eBPF maps, socket "
           "buffers, page tables)")


def _count(value) -> int | None:
    """A whole number of zero or more from the file, or None (hostile-input review, open item O6)."""
    if isinstance(value, bool) or not isinstance(value, (int, str, type(None))):
        return None
    try:
        number = int(value or 0)
    except ValueError:
        return None
    return number if number >= 0 else None


def _objects(value, skipped: list) -> list[dict]:
    """The rows that are JSON objects; every other one is counted in skipped."""
    rows = [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []
    skipped[0] += (len(value) if isinstance(value, list) else 0) - len(rows)
    return rows


def _processes(rows: list[dict], comm: str, exe_path: str | None, skipped: list) -> dict | str:
    found = [row for row in rows
             if row.get("comm") == comm or row.get("name") == comm or (exe_path and row.get("exe_path") == exe_path)]
    counted = [(_count(row.get("resident_pages")), _count(row.get("only_this_process"))) for row in found]
    good = [pair for pair in counted if None not in pair]
    skipped[0] += len(counted) - len(good)
    if not found:
        return f"not measured: no process named {comm} is in the RAM map"
    if not good:
        return f"not measured: the counts of every process named {comm} in the RAM map are not whole numbers"
    return {"processes": len(good), "resident_pages": sum(pair[0] for pair in good),
            "only_this_process_pages": sum(pair[1] for pair in good)}


def from_ram_map(document: dict, acquirer_file: str = ACQUIRER_FILE) -> dict:
    """The footprint figures from a loaded ram-map.json. A row that is not an object, or whose count is not a
    whole number of zero or more, is left out and counted in rows_not_read, never read as 0."""
    if not isinstance(document, dict):
        raise ValueError("ram-map.json is not a JSON object, so no footprint can be read from it")
    skipped = [0]
    rows = document.get("processes")
    comm = acquirer_file.rsplit("/", 1)[-1]
    if not isinstance(rows, list):
        missing = "not measured: the RAM map holds no process table"
        acquirer, adbd = missing, missing
    else:
        rows = _objects(rows, skipped)
        acquirer, adbd = _processes(rows, comm, acquirer_file, skipped), _processes(rows, "adbd", None, skipped)
    cached = [row for row in _objects(document.get("file_cache"), skipped) if row.get("path") == acquirer_file]
    pages = [_count(row.get("pages")) for row in cached]
    skipped[0] += pages.count(None)
    pages = [number for number in pages if number is not None]
    file_pages = (sum(pages) if pages else
                  "not measured: the acquirer's file is not among the cached files the RAM map lists (it lists "
                  "the largest only, and withholds some names)")
    return {"format": FORMAT, "basis": AT_LEAST, "acquirer_file": acquirer_file, "acquirer_process": acquirer,
            "adbd_process": adbd, "acquirer_file_cache_pages": file_pages, "kernel_memory_without_owner": UNOWNED,
            "rows_not_read": skipped[0]}
