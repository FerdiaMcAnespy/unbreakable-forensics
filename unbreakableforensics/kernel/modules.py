"""List loaded kernel modules and their symbols.

Follows ``struct module`` and ``struct mod_kallsyms`` in
``include/linux/module.h`` at Linux v6.1: loaded modules are linked through
``module.list`` from the ``modules`` list head; ``module.kallsyms`` points to
the module's ELF symbol table (``Elf64_Sym``, 24 bytes each: name offset,
info, other, section index, value, size) and string table, with values
already relocated to the module's load address.

From Linux 6.4 ``core_layout`` and ``init_layout`` are replaced by
``struct module_memory mem[MOD_MEM_NUM_TYPES]``, one ``{base, size}`` per
memory type, each allocated on its own: MOD_TEXT, MOD_DATA, MOD_RODATA and
MOD_RO_AFTER_INIT are the core, MOD_INIT_TEXT, MOD_INIT_DATA and
MOD_INIT_RODATA the init memory
(https://raw.githubusercontent.com/torvalds/linux/v6.6/include/linux/module.h
lines 324-335, 362-369 and 460). There ``core_base`` and ``core_size`` are
the MOD_TEXT region, so a code pointer is accepted only inside the module's
text, and ``regions`` lists every region with its type, so that each
allocation can be matched. Before 6.4 ``regions`` holds the core and init
layouts. The type numbers are read from the BTF's ``enum mod_mem_type``.
"""

from __future__ import annotations

import bisect
import re
import struct
from dataclasses import dataclass, field

ELF64_SYM = struct.Struct("<IBBHQQ")
MAX_MODULES = 4096
MAX_SYMBOLS = 200_000
# symbols read over every module of one list: each module's own cap times MAX_MODULES allowed 819 million reads,
# and every module could name one shared table (open item O1 of the hostile-input review)
MAX_SYMBOLS_IN_ALL = 1_000_000


@dataclass
class Module:
    name: str
    address: int  # struct module
    core_base: int
    core_size: int
    symbols: list[tuple[int, int, str]] = field(default_factory=list)  # (value, size, name)
    init_base: int = 0  # init_layout.base (or MOD_INIT_TEXT's base from 6.4), where the BTF has the field
    regions: list[tuple[str, int, int]] = field(default_factory=list)  # (type, base, size), non-empty ones
    symbols_not_read: str = ""  # why this module's symbol table was not read, when a bound stopped it


CORE_TYPES = ("MOD_TEXT", "MOD_DATA", "MOD_RODATA", "MOD_RO_AFTER_INIT")
INIT_TYPES = ("MOD_INIT_TEXT", "MOD_INIT_DATA", "MOD_INIT_RODATA")


class ModuleList(list):
    """The modules in list order, and whether the walk came back to the ``modules`` list head."""

    complete: bool = True
    incomplete_reason: str = ""


def list_modules(ctx) -> ModuleList:
    """``ctx`` is a ``pages.PageContext``. Returns modules in list order."""
    p = ctx.p
    if "modules" not in p.symbols:
        return ModuleList()
    list_off = p.offset("module", "list")
    name_off = p.offset("module", "name")
    read_regions = _region_reader(ctx, p)
    kallsyms_off = p.offset("module", "kallsyms")
    symtab_off = p.offset("mod_kallsyms", "symtab")
    num_off = p.offset("mod_kallsyms", "num_symtab")
    strtab_off = p.offset("mod_kallsyms", "strtab")
    head = p.symbol("modules")
    node = ctx.u64(head)
    found = ModuleList()
    seen = set()
    tables: dict[int, str] = {}  # symbol table address -> the module that read it
    symbols_left = MAX_SYMBOLS_IN_ALL
    while node and node != head and node not in seen and len(found) < MAX_MODULES:
        seen.add(node)
        address = node - list_off
        raw = ctx.read_kva(address + name_off, 56) or b""
        name = raw.split(b"\0")[0].decode("ascii", "replace")
        regions = read_regions(address)
        core = next((r for r in regions if r[0] in ("core", "MOD_TEXT")), None)
        init = next((r for r in regions if r[0] in ("init", "MOD_INIT_TEXT")), None)
        module = Module(name, address, core[1] if core else 0, core[2] if core else 0,
                        init_base=init[1] if init else 0, regions=[r for r in regions if r[1] and r[2]])
        kallsyms = ctx.u64(address + kallsyms_off)
        if kallsyms:
            symtab = ctx.u64(kallsyms + symtab_off)
            num_raw = ctx.read_kva(kallsyms + num_off, 4)
            strtab = ctx.u64(kallsyms + strtab_off)
            count = struct.unpack("<I", num_raw)[0] if num_raw else 0
            if symtab and symtab in tables:
                module.symbols_not_read = f"its symbol table is the one module {tables[symtab]} names: not read again"
                count = 0
            elif count > symbols_left:
                module.symbols_not_read = (f"{count:,} symbols would pass the limit of {MAX_SYMBOLS_IN_ALL:,} "
                                           "symbols for all modules: not read")
                count = 0
            if symtab and strtab and 0 < count < MAX_SYMBOLS:
                tables[symtab] = name
                symbols_left -= count
                table = ctx.read_kva(symtab, count * ELF64_SYM.size)
                if table:
                    for index in range(count):
                        st_name, _info, _other, _shndx, value, size = ELF64_SYM.unpack_from(table, index * ELF64_SYM.size)
                        if st_name and value:
                            symbol_name = ctx.cstring(strtab + st_name, 128)
                            if symbol_name:
                                module.symbols.append((value, size, symbol_name))
        found.append(module)
        node = ctx.u64(node)
    if node != head:
        found.complete = False
        found.incomplete_reason = ("the module list ended at an unreadable or repeated link"
                                   if node is None or node in seen else
                                   "the module list did not return to its head")
    return found


def _region_reader(ctx, p):
    """A function giving a module's [(type, base, size)]: "core" and "init" before 6.4, mod_mem_type names after."""
    def u32(address):
        raw = ctx.read_kva(address, 4)
        return struct.unpack("<I", raw)[0] if raw else 0

    if p.has_field("module", "core_layout.base"):
        layouts = [("core", p.offset("module", "core_layout.base"), p.offset("module", "core_layout.size"))]
        if p.has_field("module", "init_layout.base"):
            layouts.append(("init", p.offset("module", "init_layout.base"),
                            p.offset("module", "init_layout.size") if p.has_field("module", "init_layout.size")
                            else None))
        return lambda address: [(kind, ctx.u64(address + base) or 0, u32(address + size) if size is not None else 0)
                                for kind, base, size in layouts]
    mem = p.offset("module", "mem")  # raises ProfileError naming the field when neither layout is in the BTF
    stride, base_in, size_in = (p.size("module_memory"), p.offset("module_memory", "base"),
                                p.offset("module_memory", "size"))
    numbers = p.enum("mod_mem_type")
    kinds = [(name, numbers[name]) for name in CORE_TYPES + INIT_TYPES if name in numbers]
    return lambda address: [(name, ctx.u64(address + mem + index * stride + base_in) or 0,
                             u32(address + mem + index * stride + size_in)) for name, index in kinds]


# ARM ELF mapping symbols ("$x" code, "$d" data, "$a"/"$t" 32-bit code, with an
# optional ".N" suffix) mark where code or data starts; they are not names.
# arm64 modules keep them in their symbol table, often at the same address as
# the real symbol (on the Pixel 6a, "$d.214" and "zsmalloc_mops").
_MAPPING_SYMBOL = re.compile(r"\$[xdat](\..*)?$")


def is_mapping_symbol(name: str) -> bool:
    return bool(_MAPPING_SYMBOL.match(name))


class SymbolLookup:
    """Name the kernel or module symbol that contains an address."""

    def __init__(self, kernel_symbols: dict[str, int], modules: list[Module]):
        rows = [(address, name, "kernel") for name, address in kernel_symbols.items()
                if address >= 0xFFFF_8000_0000_0000 and not is_mapping_symbol(name)]
        for module in modules:
            rows.extend((value, name, module.name) for value, _size, name in module.symbols
                        if not is_mapping_symbol(name))
        rows.sort()
        self._addresses = [row[0] for row in rows]
        self._rows = rows

    def name(self, address: int) -> str | None:
        index = bisect.bisect_right(self._addresses, address) - 1
        if index < 0:
            return None
        value, name, owner = self._rows[index]
        delta = address - value
        if delta > 1 << 20:
            return None
        where = "" if owner == "kernel" else f" [{owner}]"
        return f"{name}{'+' + hex(delta) if delta else ''}{where}"

    def exact(self, address: int) -> str | None:
        index = bisect.bisect_left(self._addresses, address)
        if index < len(self._addresses) and self._addresses[index] == address:
            value, name, owner = self._rows[index]
            return name if owner == "kernel" else f"{name} [{owner}]"
        return None
