"""Reading a Volatility 3 symbol file (Intermediate Symbol Format, JSON) as kernel types and symbols.

The reverse of `kernel/isf.py`, which writes such a file from BTF.

Some Android kernels (Google's android12-5.10, and Linux 5.4 on phones that launched with it) are built without
BTF, so a capture holds no description of the kernel's structures. For those the types can come from a symbol
file made for that exact kernel, as Volatility 3 uses: JSON written by Volatility's ``dwarf2json`` from the
kernel's own debug build. This module reads such a file with the standard ``json`` module and turns it into the
same type table the BTF parser gives (``btf.Btf``), so every reader that uses the profile works unchanged.

What is read: ``base_types``, ``user_types`` (structs and unions with their fields at byte offsets, bit fields
with their bit position), ``enums`` and ``symbols`` (addresses, and the ``linux_banner`` constant used to check
that the file belongs to the capture). The format is described by Volatility 3's schema
(volatility3/schemas/schema-6.2.0.json in https://github.com/volatilityfoundation/volatility3). A symbol file
comes from outside the capture, so every result built on it must say so; the caller records the file's SHA-256.
A file is untrusted input: its size is capped, and a type that refers to a missing type is refused by name.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from . import btf as btf_mod
from .. import jsonfile

MAX_FILE = 1024 * 1024 * 1024  # a full kernel's symbol file is a few hundred MB uncompressed
MAX_DEPTH = 64


class IsfError(ValueError):
    """The file is not a symbol file this reader understands; the message says why."""


class SymbolFile:
    """The types (as ``btf.Btf``), symbol addresses, banner and SHA-256 of one symbol file."""

    def __init__(self, types: btf_mod.Btf, symbols: dict, banner: bytes, sha256: str, producer: str):
        self.btf, self.symbols, self.banner, self.sha256, self.producer = types, symbols, banner, sha256, producer


def _builder(doc: dict):
    """Turn the file's type descriptors into ``BtfType`` records, numbered from 1 as BTF does."""
    types: list = [None]
    named: dict[tuple[str, str], int] = {}
    anonymous: dict[str, int] = {}
    pending: list = []  # structs numbered but whose fields are not filled yet (a queue, not recursion)

    def add(item: btf_mod.BtfType) -> int:
        item.id = len(types)
        types.append(item)
        return item.id

    base_types = doc.get("base_types") or {}
    user_types = doc.get("user_types") or {}
    enums = doc.get("enums") or {}

    def base(name: str) -> int:
        key = ("base", name)
        if key not in named:
            info = base_types.get(name)
            if info is None:
                raise IsfError(f"base type {name!r} is used but not defined")
            if name == "void":
                named[key] = 0
            else:
                named[key] = add(btf_mod.BtfType(0, "INT", name, size=int(info.get("size", 0)),
                                                 encoding=btf_mod.INT_SIGNED if info.get("signed") else 0,
                                                 bits=8 * int(info.get("size", 0))))
        return named[key]

    def user(name: str, kind: str) -> int:
        key = ("user", name)
        if key not in named:
            info = user_types.get(name)
            if info is None:
                # Declared but never defined in this kernel (an opaque type used only through pointers), as
                # dwarf2json writes them: a forward declaration, as BTF has, with no size and no fields.
                named[key] = add(btf_mod.BtfType(0, "FWD", name))
                return named[key]
            item = btf_mod.BtfType(0, "UNION" if info.get("kind") == "union" else "STRUCT", name,
                                   size=int(info.get("size", 0)))
            named[key] = add(item)  # numbered before its fields, so a struct can point to itself
            pending.append((item, info))
        return named[key]

    def fill() -> None:
        while pending:
            item, info = pending.pop()
            for field_name, field in (info.get("fields") or {}).items():
                descriptor = field.get("type") or {}
                bit_offset, bit_size = 8 * int(field.get("offset", 0)), 0
                if descriptor.get("kind") == "bitfield":
                    bit_offset += int(descriptor.get("bit_position", 0))
                    bit_size = int(descriptor.get("bit_length", 0))
                    descriptor = descriptor.get("type") or {}
                item.members.append(btf_mod.Member(field_name if not field.get("anonymous") else "",
                                                   resolve(descriptor, 0), bit_offset, bit_size))
            item.vlen = len(item.members)

    def enum(name: str) -> int:
        key = ("enum", name)
        if key not in named:
            info = enums.get(name)
            if info is None:
                named[key] = add(btf_mod.BtfType(0, "FWD", name))
                return named[key]
            named[key] = add(btf_mod.BtfType(0, "ENUM", name, size=int(info.get("size", 4)),
                                             values=[(k, int(v)) for k, v in (info.get("constants") or {}).items()]))
        return named[key]

    def resolve(descriptor: dict, depth: int) -> int:
        if depth > MAX_DEPTH:
            raise IsfError("a type nests more than 64 levels deep")
        kind = descriptor.get("kind")
        name = descriptor.get("name", "")
        if kind == "base":
            return base(name)
        if kind in ("struct", "union", "class"):
            return user(name, kind)
        if kind == "enum":
            return enum(name)
        key = json.dumps(descriptor, sort_keys=True)
        if key in anonymous:
            return anonymous[key]
        if kind == "pointer":
            item = btf_mod.BtfType(0, "PTR", "")
            anonymous[key] = add(item)
            item.ref = resolve(descriptor.get("subtype") or {"kind": "base", "name": "void"}, depth + 1)
        elif kind == "array":
            item = btf_mod.BtfType(0, "ARRAY", "", nelems=int(descriptor.get("count", 0)))
            anonymous[key] = add(item)
            item.elem = resolve(descriptor.get("subtype") or {}, depth + 1)
        elif kind == "function":
            anonymous[key] = add(btf_mod.BtfType(0, "FUNC_PROTO", ""))
        elif kind == "bitfield":
            anonymous[key] = resolve(descriptor.get("type") or {}, depth + 1)
        else:
            raise IsfError(f"type kind {kind!r} is not one this reader understands")
        return anonymous[key]

    return types, user, enum, fill


def parse(data: bytes, sha256: str = "") -> SymbolFile:
    """Read a symbol file's bytes. Anything malformed is an ``IsfError`` with a reason, never a traceback
    (release review of 10 December 2026, finding 14 of 9 December 2026)."""
    try:
        doc = jsonfile.loads(data)
    except (ValueError, UnicodeDecodeError, RecursionError) as error:
        raise IsfError(f"not JSON: {type(error).__name__}") from None
    try:
        return _parse(doc, sha256)
    except IsfError:
        raise
    except (AttributeError, TypeError, ValueError, KeyError, IndexError, RecursionError, OverflowError) as error:
        raise IsfError(f"malformed symbol file: {type(error).__name__}: {str(error)[:200]}") from None


def _parse(doc, sha256: str) -> SymbolFile:
    if not isinstance(doc, dict) or not isinstance(doc.get("user_types"), dict):
        raise IsfError("not a Volatility 3 symbol file: no user_types")
    if "void" not in (doc.get("base_types") or {}):
        (doc.setdefault("base_types", {}))["void"] = {"size": 0, "signed": False, "kind": "void"}
    types, user, enum, fill = _builder(doc)
    for name in sorted(doc["user_types"]):
        user(name, "struct")
        fill()
    for name in sorted(doc.get("enums") or {}):
        enum(name)
    symbols, banner = {}, b""
    for name, info in (doc.get("symbols") or {}).items():
        if isinstance(info, dict) and "address" in info:
            symbols[name] = int(info["address"])
        if name == "linux_banner" and isinstance(info, dict) and info.get("constant_data"):
            banner = base64.b64decode(info["constant_data"]).rstrip(b"\0")
    producer = json.dumps((doc.get("metadata") or {}).get("producer") or {}, sort_keys=True)
    header = btf_mod.BtfHeader(0, 0, 0, 0)
    return SymbolFile(btf_mod.Btf(types, header), symbols, banner, sha256, producer)


def load(path: Path) -> SymbolFile:
    """Read a symbol file (``.json`` or ``.json.xz``), refusing one above ``MAX_FILE``."""
    path = Path(path)
    if path.stat().st_size > MAX_FILE:
        raise IsfError(f"{path.name} is above {MAX_FILE:,} bytes")
    raw = path.read_bytes()
    if path.suffix == ".xz":
        import lzma

        sha256 = hashlib.sha256(raw).hexdigest()
        try:
            decompressor = lzma.LZMADecompressor()
            # the output is capped, not only the decoder's memory: a small file cannot expand without limit
            raw = decompressor.decompress(raw, max_length=MAX_FILE + 1)
        except lzma.LZMAError as error:
            raise IsfError(f"{path.name} is not a readable .xz file: {error}") from None
        if len(raw) > MAX_FILE or not decompressor.eof:
            raise IsfError(f"{path.name} decompresses past {MAX_FILE:,} bytes or is cut short")
        return parse(raw, sha256)
    return parse(raw, hashlib.sha256(raw).hexdigest())


def compare_types(first: btf_mod.Btf, second: btf_mod.Btf) -> dict:
    """ check that two type tables describe the same kernel: every named struct and union in both
    with its size and the bit offset of each named field, and every named enum with its values. Returns counts
    and the first disagreements (at most 50), so a symbol file can be compared with the BTF of the same build."""
    def named(types, kinds):
        out = {}
        for item in types.types[1:]:
            if item is not None and item.kind in kinds and item.name and item.name not in out:
                out[item.name] = item
        return out

    result = {"structs_in_both": 0, "structs_agreeing": 0, "fields_compared": 0, "fields_agreeing": 0,
              "enums_in_both": 0, "enums_agreeing": 0, "only_in_first": 0, "only_in_second": 0, "disagreements": []}
    a, b = named(first, ("STRUCT", "UNION")), named(second, ("STRUCT", "UNION"))
    result["only_in_first"], result["only_in_second"] = len(a.keys() - b.keys()), len(b.keys() - a.keys())
    for name in sorted(a.keys() & b.keys()):
        x, y = a[name], b[name]
        result["structs_in_both"] += 1
        same = x.size == y.size
        if not same and len(result["disagreements"]) < 50:
            result["disagreements"].append(f"{name}: size {x.size} against {y.size}")
        fields_b = {m.name: m.bit_offset for m in y.members if m.name}
        for member in x.members:
            if not member.name or member.name not in fields_b:
                continue
            result["fields_compared"] += 1
            if member.bit_offset == fields_b[member.name]:
                result["fields_agreeing"] += 1
            else:
                same = False
                if len(result["disagreements"]) < 50:
                    result["disagreements"].append(f"{name}.{member.name}: bit offset {member.bit_offset} against "
                                                   f"{fields_b[member.name]}")
        result["structs_agreeing"] += same
    ea, eb = named(first, ("ENUM", "ENUM64")), named(second, ("ENUM", "ENUM64"))
    for name in sorted(ea.keys() & eb.keys()):
        result["enums_in_both"] += 1
        if dict(ea[name].values) == dict(eb[name].values):
            result["enums_agreeing"] += 1
        elif len(result["disagreements"]) < 50:
            result["disagreements"].append(f"enum {name}: values differ")
    return result
