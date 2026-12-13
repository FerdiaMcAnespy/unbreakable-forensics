"""Build a Volatility 3 symbol file (ISF, format 6.2.0) from BTF and kallsyms.

The output follows the ISF schema shipped with Volatility 3
(``volatility3/schemas/schema-6.2.0.json``): ``base_types``, ``user_types``,
``enums`` and ``symbols``, with typedefs and qualifiers resolved away.

A symbol gets a type when BTF holds a VAR record with the same name (the type
is resolved to the ISF form of struct, union, pointer, array, enum or base).
A name that two VAR records give different types is typed only when a DATASEC
entry puts exactly one of them at the symbol address. A name that kallsyms
lists more than once is typed only when a DATASEC entry confirms the address the
symbol file keeps for it (the first listed). Some kernels encode only
per-CPU variables in BTF, so for the few anchor symbols Volatility needs
``SYMBOL_TYPES`` lists the type from the kernel source declaration; every
other symbol without a VAR record is written with its address only and no
type. The same approach is used by EURECOM's ``btf2json`` (LEMON project).
Symbol entries follow ``element_symbol`` and ``type_descriptor`` in the schema
(https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/schemas/schema-6.2.0.json).
"""

from __future__ import annotations

import base64
import bisect
import collections
import datetime
import hashlib

from .. import __version__
from .btf import INT_BOOL, INT_CHAR, INT_SIGNED, Btf, BtfError

ISF_FORMAT = "6.2.0"


def _struct(name):
    return {"kind": "struct", "name": name}


def _ptr(sub):
    return {"kind": "pointer", "subtype": sub}


def _base(name):
    return {"kind": "base", "name": name}


def _array(count, sub):
    return {"kind": "array", "count": count, "subtype": sub}


ULONG = _base("long unsigned int")

# Types of anchor symbols, from their declarations in the Linux v6.1 source.
SYMBOL_TYPES = {
    "init_task": _struct("task_struct"),  # init/init_task.c
    "init_mm": _struct("mm_struct"),  # mm/init-mm.c
    "init_files": _struct("files_struct"),  # fs/file.c
    "init_net": _struct("net"),  # net/core/net_namespace.c
    "init_pid_ns": _struct("pid_namespace"),  # kernel/pid.c
    "modules": _struct("list_head"),  # kernel/module/main.c
    "net_namespace_list": _struct("list_head"),
    "mod_tree": _struct("mod_tree_root"),
    "module_kset": _ptr(_struct("kset")),
    "super_blocks": _struct("list_head"),  # fs/super.c
    "iomem_resource": _struct("resource"),  # kernel/resource.c
    "vmemmap_base": ULONG,  # arch/x86/kernel/head64.c
    "page_offset_base": ULONG,
    "vmalloc_base": ULONG,
    "phys_base": ULONG,
    "max_pfn": ULONG,  # mm/memblock.c
    "max_low_pfn": ULONG,
    "min_low_pfn": ULONG,
    "mem_section": _ptr(_ptr(_struct("mem_section"))),  # SPARSEMEM_EXTREME
    "contig_page_data": _struct("pglist_data"),
    "prb": _ptr(_struct("printk_ringbuffer")),  # kernel/printk/printk.c
    "log_buf": _ptr(_base("char")),
    "log_buf_len": _base("unsigned int"),
    "socket_file_ops": _struct("file_operations"),  # net/socket.c
    "sockfs_dentry_operations": _struct("dentry_operations"),
    "tty_drivers": _struct("list_head"),
    "prog_idr": _struct("idr"),  # kernel/bpf/syscall.c
    "cap_last_cap": _base("int"),
    "binder_procs": _struct("hlist_head"),  # drivers/android/binder.c
    "_text": _array(0, _base("char")),
    "_stext": _array(0, _base("char")),
    "_etext": _array(0, _base("char")),
}
# Arrays whose length depends on the kernel configuration: sized from the gap to
# the next symbol, which is an upper bound and is reported as an estimate.
SIZED_FROM_GAP = {
    "__per_cpu_offset": (ULONG, 8),
    "vm_zone_stat": (_struct("atomic_long_t"), 8),
    "vm_node_stat": (_struct("atomic_long_t"), 8),
    "idt_table": (_struct("gate_struct"), 16),
}
ENUM_BASES = {
    (1, False): "unsigned char", (1, True): "signed char",
    (2, False): "short unsigned int", (2, True): "short int",
    (4, False): "unsigned int", (4, True): "int",
    (8, False): "long unsigned int", (8, True): "long int",
}


class IsfBuilder:
    """Convert BTF types into ISF ``base_types``, ``user_types`` and ``enums``."""

    def __init__(self, btf: Btf):
        self.btf = btf
        self.names: dict[int, str] = {}
        self.aliases: dict[int, list[str]] = collections.defaultdict(list)
        self.base_types: dict[str, dict] = {}
        self.user_types: dict[str, dict] = {}
        self.enums: dict[str, dict] = {}
        self.var_types: dict[str, dict] = {}
        # name -> [(descriptor, DATASEC offset or None)] for every VAR record
        self.var_candidates: dict[str, list[tuple[dict, int | None]]] = collections.defaultdict(list)
        self.stats: collections.Counter = collections.Counter()
        self._name_types()

    def _name_types(self) -> None:
        types = self.btf.types
        typedef_name: dict[int, str] = {}
        for item in types[1:]:
            if item.kind == "TYPEDEF" and item.name:
                target = self.btf.strip(item.ref)
                if target and types[target].kind in ("STRUCT", "UNION", "ENUM", "ENUM64"):
                    if types[target].name:
                        self.aliases[target].append(item.name)
                    else:
                        typedef_name.setdefault(target, item.name)
        used: dict[tuple[str, str], int] = {}
        for item in types[1:]:
            if item.kind not in ("STRUCT", "UNION", "ENUM", "ENUM64"):
                continue
            name = item.name or typedef_name.get(item.id) or f"unnamed_{item.kind.lower()}_{item.id}"
            space = "enum" if item.kind.startswith("ENUM") else "user"
            if (space, name) in used:
                self.stats["duplicate_names_renamed"] += 1
                name = f"{name}__btf{item.id}"
            used[(space, name)] = item.id
            self.names[item.id] = name

    def _base_name(self, item) -> str:
        if item.name not in self.base_types:
            if item.kind == "FLOAT":
                kind, signed = "float", True
            else:
                signed = bool(item.encoding & INT_SIGNED)
                if item.encoding & INT_BOOL or item.name == "_Bool":
                    kind = "bool"
                elif item.encoding & INT_CHAR or item.name in ("char", "signed char", "unsigned char"):
                    kind = "char"
                else:
                    kind = "int"
            self.base_types[item.name] = {"size": item.size, "signed": signed, "kind": kind, "endian": "little"}
        return item.name

    def describe(self, type_id: int, depth: int = 0) -> dict:
        """ISF type descriptor for a BTF type ID."""
        if depth > 64:
            raise BtfError(f"BTF type {type_id}: pointers and arrays nested more than 64 deep")
        type_id = self.btf.strip(type_id)
        if not type_id:
            return _base("void")
        item = self.btf.types[type_id]
        kind = item.kind
        if kind == "PTR":
            target = self.btf.strip(item.ref)
            if target and self.btf.types[target].kind == "FUNC_PROTO":
                return _ptr({"kind": "function"})
            return _ptr(self.describe(item.ref, depth + 1))
        if kind == "ARRAY":
            return _array(item.nelems, self.describe(item.elem, depth + 1))
        if kind in ("INT", "FLOAT"):
            return _base(self._base_name(item))
        if kind in ("STRUCT", "UNION"):
            return {"kind": kind.lower(), "name": self.names[type_id]}
        if kind in ("ENUM", "ENUM64"):
            return {"kind": "enum", "name": self.names[type_id]}
        if kind == "FWD":
            return {"kind": "union" if item.kind_flag else "struct", "name": item.name}
        if kind in ("FUNC_PROTO", "FUNC"):
            return {"kind": "function"}
        raise BtfError(f"cannot describe BTF type {type_id} ({kind})")

    def _user_type(self, item) -> dict:
        fields: dict[str, dict] = {}
        unnamed = 0
        for member in item.members:
            target = self.btf.strip(member.type_id)
            target_item = self.btf.types[target] if target else None
            if not member.name:
                if target_item is not None and target_item.kind in ("STRUCT", "UNION"):
                    fields[f"unnamed_field_{unnamed}"] = {
                        "type": {"kind": target_item.kind.lower(), "name": self.names[target]},
                        "offset": member.bit_offset // 8,
                        "anonymous": True,
                    }
                    unnamed += 1
                else:
                    self.stats["unnamed_padding_skipped"] += 1
                continue
            bit_offset, bit_length = member.bit_offset, member.bitfield_size
            if not item.kind_flag and target_item is not None and target_item.kind == "INT":
                if target_item.bits != (target_item.size or 0) * 8 or target_item.int_offset:
                    bit_length = target_item.bits
                    bit_offset += target_item.int_offset
            if bit_length:
                unit = self.btf.size_of(target) or 1
                start = (bit_offset // (unit * 8)) * unit
                position = bit_offset - start * 8
                if position + bit_length > unit * 8:
                    start, position = bit_offset // 8, bit_offset % 8
                    self.stats["bitfields_straddling_unit"] += 1
                fields[member.name] = {
                    "type": {"kind": "bitfield", "bit_position": position, "bit_length": bit_length,
                             "type": self.describe(member.type_id)},
                    "offset": start,
                }
            else:
                if bit_offset % 8:
                    self.stats["members_not_byte_aligned"] += 1
                fields[member.name] = {"type": self.describe(member.type_id), "offset": bit_offset // 8}
        return {"kind": item.kind.lower(), "size": item.size, "fields": fields}

    def build(self) -> None:
        types = self.btf.types
        self.base_types["void"] = {"size": 0, "signed": False, "kind": "void", "endian": "little"}
        for item in types[1:]:
            if item.kind in ("INT", "FLOAT"):
                self._base_name(item)
        for item in types[1:]:
            if item.kind in ("STRUCT", "UNION"):
                self.user_types[self.names[item.id]] = self._user_type(item)
        for item in types[1:]:
            if item.kind in ("ENUM", "ENUM64"):
                signed = any(value < 0 for _, value in item.values) or (item.kind_flag and item.kind == "ENUM")
                base = ENUM_BASES.get((item.size, bool(signed)), "long int" if signed else "long unsigned int")
                if base not in self.base_types:
                    self.base_types[base] = {"size": item.size, "signed": bool(signed),
                                             "kind": "char" if item.size == 1 else "int", "endian": "little"}
                self.enums[self.names[item.id]] = {
                    "size": item.size, "base": base, "constants": {name: value for name, value in item.values}}
        for target, alias_names in self.aliases.items():
            if types[target].kind not in ("STRUCT", "UNION"):
                continue
            for alias in alias_names:
                if alias not in self.user_types:
                    self.user_types[alias] = self.user_types[self.names[target]]
                    self.stats["typedef_aliases"] += 1
        # Names Volatility 3 casts to directly; clang-built kernels may only have "unsigned long".
        for name in ("pointer", "long unsigned int"):
            self.base_types.setdefault(name, {"size": 8, "signed": False, "kind": "int", "endian": "little"})
        datasec_offset: dict[int, int] = {}
        for item in types[1:]:
            if item.kind == "DATASEC":
                for var_id, offset, _size in item.sections:
                    datasec_offset.setdefault(var_id, offset)
        for item in types[1:]:
            if item.kind == "VAR" and item.name:
                self.var_candidates[item.name].append((self.describe(item.ref), datasec_offset.get(item.id)))
        for name, candidates in self.var_candidates.items():
            if all(descriptor == candidates[0][0] for descriptor, _ in candidates):
                self.var_types[name] = candidates[0][0]


# Data symbols whose type name the kernel source fixes, for kernels whose BTF has no VAR record for
# them. Linux 6.1 declares "static struct cpuinfo_arm64 boot_cpu_data;" in
# https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/cpuinfo.c (line 34); the
# struct is defined in https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/cpu.h.
# Used only when that struct is among the BTF types; the name is never guessed from anything else.
KNOWN_DATA_SYMBOL_STRUCTS = {"boot_cpu_data": "cpuinfo_arm64"}


# The arm64 Volatility 3 fork reads this symbol's address as the number of virtual address bits and,
# when it is absent, guesses the number from the banner's address. Source at commit 225103f:
# https://raw.githubusercontent.com/eurecom-s3/volatility3-arm64/225103ffbe9ea485434ddb14273cc404905bd4c8/volatility3/framework/automagic/linux.py
# (lines 363 to 365 read the symbol; lines 367 to 377 guess; line 391 builds the candidates).
VA_BITS_SYMBOL = "__lemon_va_bits"


def build_isf(btf: Btf, symbols: list, banner: bytes, source_note: str, va_bits=None) -> tuple[dict, dict]:
    """Return ``(isf, notes)``. ``symbols`` are ``kallsyms.Symbol`` objects.

    ``va_bits`` is the virtual address size the profile established (39 or 48 on arm64), or None.
    Only then is ``__lemon_va_bits`` written, and never over a symbol the kernel list already has."""
    builder = IsfBuilder(btf)
    builder.build()
    table: dict[str, dict] = {}
    duplicates = 0
    duplicate_names: set[str] = set()
    for symbol in symbols:
        if symbol.name in table:
            duplicates += 1
            duplicate_names.add(symbol.name)
            continue
        table[symbol.name] = {"address": symbol.address}
    addresses = sorted({entry["address"] for entry in table.values()})

    def gap(name):
        address = table[name]["address"]
        index = bisect.bisect_right(addresses, address)
        return addresses[index] - address if index < len(addresses) else 0

    typed, missing, estimated = [], [], {}
    for name, descriptor in SYMBOL_TYPES.items():
        if name in table:
            table[name]["type"] = descriptor
            typed.append(name)
        else:
            missing.append(name)
    for name, (element, unit) in SIZED_FROM_GAP.items():
        if name in table:
            count = gap(name) // unit
            table[name]["type"] = _array(count, element)
            estimated[name] = count
    from_vars, ambiguous, duplicate_untyped = 0, [], []
    for name, descriptor in builder.var_types.items():
        if name in duplicate_names:
            continue  # more than one address in kallsyms: typed below only if a DATASEC confirms it
        if name in table and "type" not in table[name]:
            table[name]["type"] = descriptor
            from_vars += 1
    for name, candidates in builder.var_candidates.items():
        if (name in builder.var_types and name not in duplicate_names) or name not in table \
                or "type" in table[name]:
            continue
        at_address = [d for d, offset in candidates if offset == table[name]["address"]]
        if at_address and all(d == at_address[0] for d in at_address):
            table[name]["type"] = at_address[0]
            from_vars += 1
        elif name in duplicate_names and name in builder.var_types:
            duplicate_untyped.append(name)
        else:
            ambiguous.append(name)
    known_typed, known_skipped = [], {}
    for name, struct_name in KNOWN_DATA_SYMBOL_STRUCTS.items():
        if name not in table:
            known_skipped[name] = "symbol is not in the symbol list"
        elif "type" in table[name]:
            known_skipped[name] = "already typed from BTF"
        elif name in duplicate_names:
            known_skipped[name] = "name is duplicated in kallsyms and no BTF DATASEC entry confirms its address"
        elif builder.user_types.get(struct_name, {}).get("kind") != "struct":
            known_skipped[name] = f"struct {struct_name} is not among the BTF types"
        else:
            table[name]["type"] = {"kind": "struct", "name": struct_name}
            known_typed.append(name)
    va_bits_note = "not written: the profile did not establish the virtual address size"
    if va_bits:
        if VA_BITS_SYMBOL in table:
            va_bits_note = "not written: the kernel symbol list already has this name"
        else:
            table[VA_BITS_SYMBOL] = {"address": int(va_bits)}
            va_bits_note = f"written with value {int(va_bits)}, the size the profile established"
    if "linux_banner" in table:
        table["linux_banner"]["type"] = _array(len(banner), _base("char"))
        table["linux_banner"]["constant_data"] = base64.b64encode(banner).decode("ascii")
    map_text = "".join(f"{s.address:016x} {s.type} {s.name}\n" for s in sorted(symbols, key=lambda s: (s.address, s.name)))
    isf = {
        "metadata": {
            "format": ISF_FORMAT,
            "producer": {"name": "unbreakableforensics", "version": __version__,
                         "datetime": datetime.datetime.now(datetime.timezone.utc).isoformat()},
            "linux": {"symbols": [{"kind": "system-map", "name": source_note, "hash_type": "sha256",
                                   "hash_value": hashlib.sha256(map_text.encode()).hexdigest()}]},
        },
        "base_types": builder.base_types,
        "user_types": builder.user_types,
        "enums": builder.enums,
        "symbols": table,
    }
    notes = {
        "user_types": len(builder.user_types), "enums": len(builder.enums),
        "base_types": len(builder.base_types), "symbols": len(table),
        "duplicate_symbol_names_skipped": duplicates, "typed_anchor_symbols": len(typed),
        "anchor_symbols_missing": missing, "array_lengths_estimated_from_gap": estimated,
        "per_cpu_variable_types_from_btf": sum(1 for n in builder.var_types if n in table),
        "symbols_typed_from_btf_vars": from_vars,
        "symbols_typed_total": sum(1 for entry in table.values() if "type" in entry),
        "symbols_without_type": sum(1 for entry in table.values() if "type" not in entry),
        "var_names_with_conflicting_types_left_untyped": sorted(ambiguous),
        "duplicate_names_left_untyped": sorted(duplicate_untyped),
        "known_data_symbols_typed_by_name": known_typed,
        "known_data_symbols_skipped": known_skipped,
        "va_bits_symbol": {"name": VA_BITS_SYMBOL, "status": va_bits_note},
        "boot_cpu_data_type": table.get("boot_cpu_data", {}).get("type"),
        "builder_stats": dict(builder.stats),
    }
    return isf, notes
