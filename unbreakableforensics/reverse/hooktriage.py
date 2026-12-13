"""The hook triage, first part.

For each possible inline hook that a RAM map's kernel text comparison listed (``kernel-text-differences.csv``, result
"possible inline hook"), following :

1. the whole function that holds the row is read from the capture through the kernel's page tables, its bounds from
   the symbol table (the next symbol's address ends it, at most 64 KiB);
2. the hook target is followed: the tool names what holds it (kernel text, a listed module by name, a vmalloc area
   with its recorded caller, or "not explained") and reads the target's bytes, up to 64 KiB;
3. if those bytes begin with a shape ``kernel/hookshape.py`` recognises, the next target is followed the same way,
   up to 4 hops. A hop that is not a recognised shape ends the chain: "the chain ends here: no recognised jump
   shape", a statement about shapes and not about where control goes. A target that cannot be read ends it with
   that reason.

With the clean kernel (``--clean-kernel``), the function is also written as the clean kernel has it and as
predicted (clean with relocations and the other modelled mechanisms applied), cut from the images the kernel text
comparison builds (``kernel/textcmp.py``), so the three sides line up byte for byte. Without it, or when the
comparison refuses the reference, ``hook.json`` says why those two sides are absent. It does not decide that a hook
exists, name who placed it, or follow a computed branch. Standard library only.
"""

from __future__ import annotations

import bisect
import csv
import hashlib
import json
from pathlib import Path

from ..kernel import hookshape

HOOK = "possible inline hook"
MAX_HOPS = 4
MAX_BYTES = 64 * 1024
CHAIN_ENDS = "the chain ends here: no recognised jump shape"
NOT_READABLE = "the chain ends here: the target could not be read through the kernel's page tables"
NO_REFERENCE = "not written: no clean kernel was given (--clean-kernel)"
WRITTEN = "written: clean.bin and predicted.bin, from the kernel text comparison's images"
OUTSIDE = "not written: the function lies outside the compared kernel text"


def hook_rows(ram_map: Path) -> list[dict]:
    """The possible inline hooks of a RAM map's kernel text comparison."""
    table = Path(ram_map) / "kernel-text-differences.csv"
    if not table.is_file():
        raise ValueError(f"{Path(ram_map).name} has no kernel-text-differences.csv (run ram-map with --clean-kernel, "
                         "or from the RAM alone where the comparison ran)")
    try:
        with open(table, newline="", encoding="utf-8") as handle:
            rows = [row for row in csv.DictReader(handle) if row.get("result") == HOOK]
    except (csv.Error, UnicodeDecodeError) as error:
        raise ValueError(f"{table.name} cannot be read as CSV: {error}") from None
    return [row for row in rows if _hex64(row.get("address")) and (not row.get("hook_target")
                                                                  or _hex64(row.get("hook_target")))]


def _hex64(text) -> bool:
    """Whether a CSV cell is a hexadecimal number below 2**64 (a row that is not is left out)."""
    try:
        return 0 <= int(text, 16) < 1 << 64
    except (TypeError, ValueError):
        return False


class Owners:
    """Who holds a kernel address: kernel text, a module, a vmalloc area, or nothing listed."""

    def __init__(self, profile, modules, areas):
        self.text = (profile.symbols.get("_stext"), profile.symbols.get("_etext"))
        self.modules = [(base, base + size, module.name) for module in modules
                        for _kind, base, size in (module.regions or [("core", module.core_base, module.core_size)])
                        if size]
        self.areas = sorted((area.start, area.end, area.caller) for area in areas)

    def name(self, address: int) -> str:
        start, end = self.text
        if start is not None and end is not None and start <= address < end:
            return "kernel text"
        for base, end, name in self.modules:
            if base <= address < end:
                return f"module {name}"
        for base, end, caller in self.areas:
            if base <= address < end:
                return f"vmalloc area (caller {caller or 'not recorded'})"
        return "not explained"


def _function(symbols: dict, address: int) -> tuple[int, int, str]:
    """(start, end, name) of the function holding ``address``, from the sorted symbol addresses."""
    ordered = sorted((value, name) for name, value in symbols.items() if value)
    values = [value for value, _ in ordered]
    index = bisect.bisect_right(values, address) - 1
    if index < 0:
        return address, address + 4, ""
    start, name = ordered[index]
    end = next((value for value in values[index + 1:] if value > start), start + MAX_BYTES)
    return start, min(end, start + MAX_BYTES), name


def _read(ctx, address: int, length: int) -> bytes | None:
    """Bytes from ``address`` up to the first page that cannot be read, or None when none can."""
    out = bytearray()
    while len(out) < length:
        step = min(length - len(out), 4096 - ((address + len(out)) % 4096))
        piece = ctx.read_kva(address + len(out), step)
        if piece is None:
            break
        out += piece
    return bytes(out) if out else None


def _pages(ctx, address: int, length: int) -> list[list]:
    """[virtual page, physical page or None] for each 4 KiB page the bytes at address .. address + length touch."""
    first = address & ~0xFFF
    return [[f"{va:#018x}", None if pa is None else f"{pa:#x}"]
            for va in range(first, address + max(length, 1), 4096) for pa in [ctx.kva(va)]]


def sides(text, start: int, end: int) -> tuple[bytes, bytes] | None:
    """(clean, predicted) bytes of the capture addresses start .. end, or None outside the comparison's images."""
    images, slide = text["images"], text["slide"]
    offset = start - slide - images["start"]  # capture address = link address + slide
    if offset < 0 or offset + (end - start) > len(images["clean"]):
        return None
    return images["clean"][offset:offset + end - start], images["predicted"][offset:offset + end - start]


def follow(ctx, owners: Owners, target: int) -> list[dict]:
    """The hops from ``target``: each with its owner, the bytes read and the shape that leads on, if any."""
    hops, seen = [], set()
    while len(hops) < MAX_HOPS and target not in seen:
        seen.add(target)
        data = _read(ctx, target, MAX_BYTES)
        hop = {"address": f"{target:#018x}", "owner": owners.name(target), "bytes": data or b"",
               "shape": "", "next": "", "ends": "", "pages": _pages(ctx, target, len(data or b""))}
        hops.append(hop)
        if data is None:
            hop["ends"] = NOT_READABLE
            break
        shape = hookshape.find(data, 0, target, direct=True)
        if shape is None or shape.target is None:
            hop["ends"] = CHAIN_ENDS
            break
        hop["shape"], hop["next"] = shape.name, f"{shape.target:#018x}"
        target = shape.target
    if hops and not hops[-1]["ends"] and len(hops) == MAX_HOPS:
        hops[-1]["ends"] = f"the chain is not followed further: {MAX_HOPS} hops is the limit"
    return hops


def triage(ctx, profile, modules, areas, rows: list[dict], text: dict | None = None) -> list[dict]:
    """One record per possible hook, with its function's RAM bytes and the chain from its target.

    ``text`` is the kernel text comparison's result (``textcmp.run``) when a clean kernel was given."""
    if text is None:
        absent = NO_REFERENCE
    elif "images" not in text:
        absent = "not written: the kernel text comparison refused the reference (" + str(
            text["document"]["verification"]["reason"]) + ")"
    else:
        absent = None
    owners = Owners(profile, modules, areas)
    records = []
    for row in rows:
        address = int(row["address"], 16)
        start, end, name = _function(profile.symbols, address)
        ram = _read(ctx, start, end - start) or b""
        both = sides(text, start, end) if absent is None else None
        state = absent or (WRITTEN if both else OUTSIDE)
        target = int(row["hook_target"], 16) if row.get("hook_target") else None
        records.append({"address": row["address"], "symbol": row.get("symbol") or name, "shape": row.get("hook_shape", ""),
                        "function": {"start": f"{start:#018x}", "end": f"{end:#018x}", "name": name, "ram": ram,
                                     "clean": both[0] if both else b"", "predicted": both[1] if both else b"",
                                     "clean_and_predicted": state,
                                     "pages": _pages(ctx, start, len(ram))},
                        "hops": follow(ctx, owners, target) if target is not None else []})
    return records


def write(records: list[dict], out: Path, info: dict) -> list[str]:
    """The hook folder: per hook, the function's RAM bytes and each hop's bytes; hook.json; SHA256SUMS."""
    out = Path(out)
    if out.exists():
        raise ValueError(f"{out} already exists; choose a new folder (there is no --overwrite)")
    out.mkdir(parents=True)
    names, document = [], dict(info, hooks=[])
    for number, record in enumerate(records, 1):
        folder = f"hook-{number:03d}"
        (out / folder).mkdir()
        files = {}
        function = record["function"]
        if function["ram"]:
            name = f"{folder}/function-ram.bin"
            (out / name).write_bytes(function["ram"])
            files["function_ram"] = name
        for side in ("clean", "predicted"):
            if function[side]:
                name = f"{folder}/{side}.bin"
                (out / name).write_bytes(function[side])
                files[f"function_{side}"] = name
        hops = []
        for index, hop in enumerate(record["hops"], 1):
            entry = {key: hop[key] for key in ("address", "owner", "shape", "next", "ends", "pages")}
            if hop["bytes"]:
                name = f"{folder}/hop-{index}.bin"
                (out / name).write_bytes(hop["bytes"])
                entry["file"], entry["bytes"] = name, len(hop["bytes"])
            hops.append(entry)
        names += list(files.values()) + [h["file"] for h in hops if "file" in h]
        document["hooks"].append({"address": record["address"], "symbol": record["symbol"], "shape": record["shape"],
                                  "function": {k: v for k, v in function.items() if k not in ("ram", "clean", "predicted")}
                                  | {"ram_bytes": len(function["ram"])}, "files": files, "hops": hops})
    (out / "hook.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    names.append("hook.json")
    lines = "".join(f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}\n" for n in sorted(names))
    (out / "SHA256SUMS").write_text(lines, encoding="utf-8", newline="\n")
    return names + ["SHA256SUMS"]
