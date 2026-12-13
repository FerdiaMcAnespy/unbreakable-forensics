"""Find the kernel's types and symbols in one capture and cross-check them.

Nothing here needs a copy of the kernel, a symbol file or network access: the
type information (BTF) and the symbol table (kallsyms) are both read from the
capture, then checked against each other before anything is built on them.

Checks (each recorded with its result):

1. a complete BTF blob parses;
2. exactly one kallsyms table decodes (identical copies count as one);
3. the BTF length equals ``__stop_BTF - __start_BTF`` from kallsyms;
4. a single kernel-image offset (virtual minus physical) places
   ``__start_BTF`` on a BTF copy, ``linux_banner`` on a ``Linux version``
   string and ``init_task`` on a task whose ``comm`` is ``swapper/0`` and
   whose ``pid`` is 0 (offsets taken from the BTF);
5. the kernel's own page tables translate ``init_task`` to the physical
   address found in check 4. This needs a page-table walker for the
   kernel's architecture (``arch``); where there is none yet, the check is
   recorded as not passed with the reason, rather than left out. On arm64
   the virtual-address size (39 or 48 bits) is chosen by this check, and
   ``kimage_voffset`` read from the image must equal the offset of check 4.

The image search reads two kallsyms layouts (``kallsyms.LAYOUTS``): A, as
mainline 5.10 to 6.1 writes it, and B, with ``kallsyms_seqs_of_names``
between the markers and the token table, as the Pixel 6a's android14-6.1
kernel and mainline 6.2 and 6.3 write it. Layout B is tested on synthetic
tables only; whether it decodes the Pixel 6a's table has not yet been run.
``profile.json`` records the layout found and each check it passed.

Some kernels keep their symbol table in a form the image search does not
decode (the Pixel 6a's arm64 kernel was one before layout B, and may still
be until that run). For those, the ``kallsyms`` and
``btf_symb`` files saved beside the capture (``acquire lemon
--profile-inputs``) can be given instead. They are not trusted on their own:
the BTF file must be found byte for byte in the image at ``__start_BTF``, and
checks 3 to 5 are applied to the file's symbols exactly as to recovered ones.

Every refusal is a ``ProfileError`` with a ``code`` from ``REFUSALS``, so a
damaged image is refused by name (for example ``kallsyms_truncated`` or
``btf_header_damaged``), not only by message.

When the image's own tables and the saved files are both absent or refused,
``build`` takes a clean kernel (``cleanref.CleanKernel``) as the fallback of
section 3.3: its banner and BTF
place it in the image at a page-aligned ``_text``, the slide is read from
``kimage_voffset`` and ``kallsyms_relative_base`` (which must agree) and
confirmed by ``swapper_pg_dir``, exactly one place must pass, and the build ID
in the image must equal the clean kernel's. The clean symbols then pass the
same checks as saved files. The profile records ``source: clean kernel
fallback`` with the evidence; a profile from the first two sources is never
changed by giving a clean kernel. arm64 only; tested on synthetic images only.
"""

from __future__ import annotations

import collections
import hashlib
import struct
from dataclasses import dataclass, field

from . import arch as arch_mod
from . import btf as btf_mod
from . import kallsyms as kallsyms_mod
from .memory import PhysicalMemory

BANNER_PREFIX = b"Linux version "
PAGE = 4096


class ProfileError(RuntimeError):
    """The capture does not contain what the kernel analysis needs.

    ``code`` names the refusal (one of ``REFUSALS``), so that a damaged image is
    refused with a reason a reader can look up; the message gives the detail.
    """

    def __init__(self, message: str, code: str = ""):
        super().__init__(message)
        self.code = code


# Named refusals: code -> what it means. Every ProfileError raised by build() carries one of these.
REFUSALS = {
    "kallsyms_file_unusable": "the saved kallsyms file cannot be read as kallsyms",
    "kallsyms_not_found": "no kallsyms token table was found in the image",
    "kallsyms_truncated": "a kallsyms token table starts in the image but the captured range ends inside it",
    "kallsyms_damaged": "a kallsyms token table was found but no layout fits it (for example damaged markers)",
    "kallsyms_ambiguous": "more than one kallsyms reading or table fits; the tool refuses to choose",
    "kallsyms_missing_symbol": "the symbol table lacks a symbol the profile needs",
    "btf_file_unusable": "the saved BTF file is not usable BTF",
    "btf_file_not_in_image": "the saved BTF file is not in the image byte for byte",
    "btf_not_found": "no BTF header was found in the image",
    "btf_header_damaged": "a BTF header was found but its section offsets and lengths do not fit together",
    "btf_length_mismatch": "no BTF header has the length __stop_BTF - __start_BTF",
    "btf_unparsable": "the BTF of the right length does not parse",
    "anchors_disagree": "the BTF, linux_banner and init_task do not line up with one kernel offset",
    "forced_fallback_needs_clean_kernel": "the validation option --test-clean-fallback was given without a clean kernel",
    "clean_kernel_unusable": "the clean kernel lacks a symbol, the banner or the BTF the fallback needs",
    "clean_kernel_banner_not_in_image": "the clean kernel's banner is not in the image",
    "clean_kernel_btf_not_in_image": "the clean kernel's banner is in the image but its BTF is not beside it",
    "slide_not_found": "no place of the clean kernel in the image gives a slide that every check confirms",
    "slide_ambiguous": "more than one place in the image gives a confirmed slide; the tool refuses to choose",
    "clean_kernel_build_mismatch": "the build ID in the image differs from the clean kernel's",
    "clean_kernel_build_not_confirmed": "the build ID could not be compared, so the build is not confirmed",
}
FALLBACK_SOURCE = "clean kernel fallback"
TWO_MIB = 0x200000


@dataclass
class Check:
    name: str
    passed: bool
    detail: str


@dataclass
class KernelProfile:
    memory: PhysicalMemory
    btf: btf_mod.Btf
    btf_address: int
    btf_sha256: str
    btf_copies: list[int]
    kallsyms: kallsyms_mod.KallsymsTable
    symbols: dict[str, int]
    image_offset: int  # kernel image virtual address minus physical address
    banner: bytes
    checks: list[Check] = field(default_factory=list)
    _layouts: dict = field(default_factory=dict)
    arch: arch_mod.Architecture = arch_mod.UNKNOWN
    fallback: dict | None = None  # the evidence, only when the symbols and BTF came from the clean kernel
    symbol_file: dict | None = None  # set when the types came from a symbol file, not the capture
    page_size: dict | None = None  # set by rammap.supported from kernel/pagesize.py

    @property
    def pointer_size(self) -> int | None:
        """Bytes in a kernel pointer: the size of ``long`` in the kernel's own types (8 on a 64-bit kernel, 4 on a
        32-bit one; Linux's ``long`` is pointer-sized on both), or None when the types do not name it. 
        recorded in every description; a 32-bit kernel's results carry the label arch.experimental gives."""
        # BTF names it "long" (a OnePlus 11 capture); DWARF and symbol files name it "long int"
        for name in ("long", "unsigned long", "long int", "long unsigned int"):
            item = self.btf.find("INT", name)
            if item is not None and item.size in (4, 8):
                return item.size
        return None

    # ---- structure layout, from BTF ----
    def struct(self, name: str):
        item = self._layouts.get(name)
        if item is None:
            found = None
            for candidate in self.btf.types[1:]:
                if candidate.kind in ("STRUCT", "UNION") and candidate.name == name:
                    found = candidate
                    break
            if found is None:
                # anonymous struct named by a typedef, for example atomic_long_t
                for candidate in self.btf.types[1:]:
                    if candidate.kind == "TYPEDEF" and candidate.name == name:
                        target = self.btf.strip(candidate.ref)
                        if target and self.btf.types[target].kind in ("STRUCT", "UNION"):
                            found = self.btf.types[target]
                            break
            if found is None:
                raise ProfileError(f"type {name!r} is not in the BTF")
            item = self._layouts[name] = found
        return item

    def offset(self, struct_name: str, field_path: str) -> int:
        """Byte offset of ``field_path`` (dotted, anonymous members searched) in a struct."""
        total = 0
        current = self.struct(struct_name)
        for part in field_path.split("."):
            found = self._member(current, part)
            if found is None:
                raise ProfileError(f"{struct_name} has no field {field_path!r}")
            offset, type_id = found
            total += offset
            target = self.btf.strip(type_id)
            current = self.btf.types[target] if target else None
        return total

    def has_type(self, name: str) -> bool:
        """True when a struct, union or typedef-named struct called ``name`` is in the BTF."""
        try:
            self.struct(name)
        except ProfileError:
            return False
        return True

    def has_field(self, struct_name: str, field_path: str) -> bool:
        """True when ``field_path`` exists in the struct; a missing struct is False, not an error."""
        try:
            self.offset(struct_name, field_path)
        except ProfileError:
            return False
        return True

    def _pointee(self, struct_name: str, field_path: str):
        """The BTF type a pointer field points to, or None if absent, not a pointer or void."""
        if not self.has_field(struct_name, field_path):
            return None
        current = self.struct(struct_name)
        type_id = 0
        for part in field_path.split("."):
            found = self._member(current, part)
            type_id = found[1]
            target = self.btf.strip(type_id)
            current = self.btf.types[target] if target else None
        if current is None or current.kind != "PTR" or not current.ref:
            return None
        pointee = self.btf.strip(current.ref)
        return self.btf.types[pointee] if pointee else None

    def field_target(self, struct_name: str, field_path: str) -> str | None:
        """Name of the struct a pointer field points to; None if it is not a pointer to a struct."""
        pointee = self._pointee(struct_name, field_path)
        if pointee is None or pointee.kind not in ("STRUCT", "UNION"):
            return None
        return pointee.name or None

    def _member(self, item, name, depth: int = 0):
        if depth > 64:
            raise ProfileError("anonymous members nested more than 64 deep in the BTF")
        for member in item.members:
            if member.name == name:
                return member.bit_offset // 8, member.type_id
            if not member.name:
                target = self.btf.strip(member.type_id)
                inner = self.btf.types[target] if target else None
                if inner is not None and inner.kind in ("STRUCT", "UNION"):
                    found = self._member(inner, name, depth + 1)
                    if found is not None:
                        return member.bit_offset // 8 + found[0], found[1]
        return None

    def size(self, struct_name: str) -> int:
        return self.struct(struct_name).size

    def enum(self, name: str) -> dict[str, int]:
        for item in self.btf.types[1:]:
            if item.kind in ("ENUM", "ENUM64") and item.name == name:
                return dict(item.values)
        raise ProfileError(f"enum {name!r} is not in the BTF")

    # ---- addresses ----
    def symbol(self, name: str) -> int:
        try:
            return self.symbols[name]
        except KeyError:
            raise ProfileError(f"symbol {name!r} is not in the recovered kallsyms") from None

    def image_pa(self, va: int) -> int:
        return va - self.image_offset

    def u64_symbol(self, name: str) -> int:
        return self.memory.u64(self.image_pa(self.symbol(name)))

    def describe(self) -> dict:
        table = self.kallsyms
        return {
            "banner": self.banner.rstrip(b"\n\0").decode("ascii", "replace"),
            "architecture": self.arch.name,
            "va_bits": getattr(self.arch, "va_bits", None) or (48 if self.arch.name == "x86_64" else None),
            "walk_page_size": getattr(self.arch, "page_size", None) if self.arch.name == "arm64" else None,
            "pointer_size": self.pointer_size,
            "btf": {"physical_address": self.btf_address, "size": self.btf.header.total,
                    "sha256": self.btf_sha256, "types": len(self.btf), "copies_found": len(self.btf_copies)},
            "kallsyms": {"source": FALLBACK_SOURCE if self.fallback is not None
                         else "file" if not table.token_table_address else "image",
                         "token_table_physical": table.token_table_address,
                         "offsets_physical": table.offsets_address, "num_syms": table.num_syms,
                         "relative_base": table.relative_base, "absolute_percpu": table.absolute_percpu,
                         "layout": table.layout,
                         "layout_meaning": kallsyms_mod.LAYOUTS.get(table.layout) if table.layout else None,
                         "seqs_physical": table.seqs_address, "layout_checks": list(table.checks)},
            "kernel_image": {"virtual_minus_physical": self.image_offset,
                             "text_virtual": self.symbols.get("_text"),
                             "end_virtual": self.symbols.get("_end"),
                             "text_physical": self.image_pa(self.symbols["_text"]) if "_text" in self.symbols else None},
            "checks": [{"name": c.name, "passed": c.passed, "detail": c.detail} for c in self.checks],
            # Accepted or not, and on what evidence (kernel/releases.py): every output that describes the kernel
            # carries it, so a result on an experimental release says so.
            "release_support": _release_support(self.banner),
            **self._fallback_description(),
            **({"types_source": SYMBOL_FILE_SOURCE, "symbol_file": self.symbol_file} if self.symbol_file else {}),
            **({"page_size": self.page_size} if self.page_size is not None else {}),
            # Only for a kernel accepted without a real capture (16 KiB arm64, 32-bit ARM, 32-bit x86): the label
            # every output shows. Absent otherwise, so other descriptions are unchanged.
            **({"experimental": arch_mod.experimental(self.arch)} if arch_mod.experimental(self.arch) else {}),
        }

    def _fallback_description(self) -> dict:
        """Extra keys for a profile from the clean kernel; none at all otherwise, so other profiles are unchanged."""
        if self.fallback is None:
            return {}
        return {"source": FALLBACK_SOURCE, "clean_kernel_fallback": self.fallback}


def _release_support(banner: bytes) -> dict:
    """releases.support for the release in a kernel banner ("Linux version <release> ...")."""
    from .releases import support

    parts = banner.split(b" ")
    return support(parts[2].decode("ascii", "replace") if len(parts) > 2 else "unknown")


def expected_regions_shape(release: str) -> str | None:
    """The memory region structure of an accepted release ("maple" or "list"), from kernel/releases.py; None
    for any other release."""
    from .releases import find

    row = find(release)
    return row[1] if row else None


def layout_shape(profile: KernelProfile) -> dict:
    """Which structure shapes this kernel's BTF has. Anything not shown by the BTF stays None."""
    regions = None
    if profile.has_field("mm_struct", "mm_mt"):
        regions = "maple"
    elif profile.has_field("mm_struct", "mmap") and profile.has_field("vm_area_struct", "vm_next"):
        regions = "list"
    anon_name = None
    if profile.has_field("vm_area_struct", "anon_name"):
        if profile.field_target("vm_area_struct", "anon_name") == "anon_vma_name":
            anon_name = "struct"
        else:
            pointee = profile._pointee("vm_area_struct", "anon_name")
            if pointee is not None and pointee.kind == "INT" and pointee.name == "char":
                anon_name = "user_string"
    return {
        "regions": regions,
        "slab_owner": "slab" if profile.has_type("slab") else "page",
        "anon_name": anon_name,
    }


def _btf_candidates(memory: PhysicalMemory):
    """``(found, damaged)``: every plausible BTF header as ``(address, header)``, largest first, and the
    addresses whose header prefix is there but whose section offsets and lengths do not fit together."""
    found, damaged = [], []
    for address in memory.find_all(btf_mod.HEADER_PREFIX):
        try:
            header = btf_mod.plausible_header(memory.read(address, btf_mod.HEADER_SIZE))
        except ValueError:
            continue
        if header is not None:
            found.append((address, header))
        else:
            damaged.append(address)
    found.sort(key=lambda pair: -pair[1].total)
    return found, damaged


def _btf_file_candidates(memory: PhysicalMemory, data: bytes):
    """Where the saved BTF file appears in the image, byte for byte."""
    cause = (" The file contains CRLF line endings, so it was probably saved through a terminal that turned "
             "every LF into CRLF (CRLF was seen with APatch's su; the cause is not tested); it is binary and is not repaired. Save it again with "
             "this version of acquire lemon --profile-inputs." if b"\r\n" in data else "")
    try:
        header = btf_mod.read_header(data[: btf_mod.HEADER_SIZE])
    except btf_mod.BtfError as error:
        raise ProfileError(f"the BTF file has no valid header ({error}).{cause}", "btf_file_unusable") from None
    if header.total != len(data):
        raise ProfileError(f"the BTF file is {len(data):,} bytes but its header says {header.total:,}.{cause}",
                           "btf_file_unusable")
    found = []
    for address in memory.find_all(data[:4096]):
        try:
            if memory.read(address, len(data)) == data:
                found.append((address, header))
        except ValueError:
            continue
    return found


SYMBOL_FILE_SOURCE = "types from a symbol file, not from the capture"
SYMBOL_AGREEMENT = 0.99  # share of the symbols in both the file and kallsyms that must sit at the same slide


def build(memory: PhysicalMemory, kallsyms_text: str | None = None, btf_data=None,
          clean=None, force_fallback: bool = False) -> KernelProfile:
    """The profile from the image's own tables, or from the saved files when they are given.

    ``btf_data`` is the saved BTF file's bytes, or a ``isfread.SymbolFile`` for a kernel built
    without BTF: the types then come from the symbol file, after its banner is found in the capture and its
    symbol addresses agree with the capture's kallsyms; the profile says so in every description.

    ``clean`` (a ``cleanref.CleanKernel``) is the fallback: it is used only when that first attempt is
    refused, and the profile then records its source as "clean kernel fallback" with the evidence for the
    slide. A profile that the image's own tables or the saved files give is never changed by ``clean``.

    ``force_fallback`` is for validating the fallback against a normal profile, not for casework: the image's
    own tables and the saved files are not tried at all, and the evidence records ``forced_for_validation``.
    It needs ``clean``.
    """
    if force_fallback:
        if clean is None:
            raise ProfileError("--test-clean-fallback needs --clean-kernel", "forced_fallback_needs_clean_kernel")
        forced = ProfileError("the image's own tables and any saved files were not used: the fallback was "
                              "forced for validation", "forced_for_validation")
        profile = _build_from_clean(memory, clean, forced)
        profile.fallback["forced_for_validation"] = True
        return profile
    if btf_data is not None and not isinstance(btf_data, (bytes, bytearray)):
        return _build_with_symbol_file(memory, kallsyms_text, btf_data)
    try:
        return _build_from_tables(memory, kallsyms_text, btf_data)
    except ProfileError as error:
        if clean is None:
            raise
        first = error
    return _build_from_clean(memory, clean, first)


def _build_from_tables(memory: PhysicalMemory, kallsyms_text: str | None, btf_data: bytes | None) -> KernelProfile:
    table, checks = _symbol_table(memory, kallsyms_text)
    return _finish(memory, table, checks, btf_data)


def _symbol_table(memory: PhysicalMemory, kallsyms_text: str | None):
    """The kallsyms table, from the saved file or recovered from the image, and the checks that say which."""
    checks: list[Check] = []
    if kallsyms_text is not None:
        try:
            table = kallsyms_mod.parse_text(kallsyms_text)
        except kallsyms_mod.KallsymsFileError as error:
            raise ProfileError(str(error), "kallsyms_file_unusable") from None
        skipped = getattr(table, "module_symbols_skipped", 0)
        checks.append(Check("kallsyms_unique", True,
                            f"read from the saved kallsyms file: {table.num_syms} kernel symbols "
                            f"({skipped} module symbols left out); checked against the image below"))
    else:
        tables, reasons = kallsyms_mod.recover_with_reasons(memory)
        if not tables:
            raise ProfileError("no complete kallsyms table found" + "".join(f": {reason}" for reason in reasons[:1])
                               + (f" (and {len(reasons) - 1} other token table(s) refused)" if len(reasons) > 1 else ""),
                               kallsyms_mod.reason_code(reasons[0]) if reasons else "kallsyms_not_found")
        distinct = {tuple((s.address, s.name) for s in t.symbols) for t in tables}
        if len(distinct) > 1:
            raise ProfileError(f"{len(distinct)} different kallsyms tables found; refusing to choose",
                               "kallsyms_ambiguous")
        table = tables[0]
        checks.append(Check("kallsyms_unique", True, f"{len(tables)} matching table(s), {table.num_syms} symbols, "
                                                     f"layout {table.layout}"))
    return table, checks


def _build_with_symbol_file(memory: PhysicalMemory, kallsyms_text: str | None, symbol_file) -> KernelProfile:
    """types from a symbol file made for this kernel, checked against the capture three ways: the
    file's banner is found in the image at the place kallsyms gives linux_banner, init_task reads as swapper/0
    with pid 0 through the file's types, and the file's symbol addresses sit at one slide from kallsyms."""
    table, checks = _symbol_table(memory, kallsyms_text)
    symbols = {name: sym.address for name, sym in table.by_name().items()}
    for name in ("linux_banner", "init_task"):
        if name not in symbols:
            raise ProfileError(f"kallsyms has no {name}", "kallsyms_missing_symbol")
    banner = symbol_file.banner
    if not banner.startswith(BANNER_PREFIX):
        raise ProfileError("the symbol file has no linux_banner text, so it cannot be checked against the capture",
                           "symbol_file_no_banner")
    probe = KernelProfile(memory, symbol_file.btf, 0, "", [], table, symbols, 0, b"")
    try:
        comm, pid = probe.offset("task_struct", "comm"), probe.offset("task_struct", "pid")
    except ProfileError as error:
        raise ProfileError(f"the symbol file lacks a type the profile needs: {error}", "symbol_file_unusable") from None
    places = memory.find_all(banner[:64], limit=64)
    chosen = None
    for place in places:
        offset = symbols["linux_banner"] - place
        try:
            if memory.read(place, len(banner)) != banner:
                continue
            task_comm = memory.read(symbols["init_task"] - offset + comm, 16)
            task_pid = int.from_bytes(memory.read(symbols["init_task"] - offset + pid, 4), "little", signed=True)
        except ValueError:
            continue
        if task_comm.startswith(b"swapper/0\0") and task_pid == 0:
            chosen = offset
            break
    if chosen is None:
        if not places:
            raise ProfileError("the symbol file's banner is not in the capture: the file was made for another kernel",
                               "symbol_file_banner_mismatch")
        raise ProfileError("the symbol file's banner is in the capture, but init_task does not read as swapper/0 "
                           "with pid 0 through its types", "symbol_file_anchors_disagree")
    checks.append(Check("symbol_file_banner_matches", True, "the symbol file's linux_banner is in the image where "
                        "kallsyms puts linux_banner"))
    # A name the kernel uses more than once (static functions in different files) has one address in each list,
    # not necessarily the same one, so only names listed once in kallsyms are compared.
    listed = collections.Counter(sym.name for sym in table.symbols)
    common = [n for n in symbol_file.symbols if n in symbols and listed[n] == 1]
    slide = symbols["linux_banner"] - symbol_file.symbols.get("linux_banner", symbols["linux_banner"])
    agreeing = sum(1 for n in common if symbols[n] - symbol_file.symbols[n] == slide)
    share = agreeing / len(common) if common else 0.0
    checks.append(Check("symbol_file_symbols_agree", share >= SYMBOL_AGREEMENT,
                        f"{agreeing:,} of {len(common):,} symbols in both the file and kallsyms (names listed once) "
                        f"sit at the slide {slide:#x}"))
    if share < SYMBOL_AGREEMENT:
        raise ProfileError(f"only {agreeing:,} of {len(common):,} symbol addresses in the symbol file agree with "
                           "the capture's kallsyms: the file does not belong to this kernel", "symbol_file_symbols_disagree")
    checks.append(Check("types_from_symbol_file", True, f"{SYMBOL_FILE_SOURCE}: {len(symbol_file.btf):,} types, "
                        f"sha256 {symbol_file.sha256}"))
    arch = arch_mod.detect(symbols)
    if arch is arch_mod.ARM64:
        arch = _arm64_size(memory, symbols, chosen)
    profile = KernelProfile(memory, symbol_file.btf, 0, f"symbol file {symbol_file.sha256}", [], table, symbols,
                            chosen, banner + b"\0", checks, arch=arch,
                            symbol_file={"sha256": symbol_file.sha256, "types": len(symbol_file.btf),
                                         "symbols_agreeing": agreeing, "symbols_in_both": len(common)})
    decide_32_bit_walk(profile)
    checks.append(page_table_check(profile))
    return profile


def _finish(memory: PhysicalMemory, table, checks: list[Check], btf_data: bytes | None) -> KernelProfile:
    """Checks 1 and 3 to 5 on a symbol table, whichever source gave it."""
    symbols = {name: sym.address for name, sym in table.by_name().items()}
    for name in ("__start_BTF", "__stop_BTF", "linux_banner", "init_task"):
        if name not in symbols:
            raise ProfileError(f"kallsyms has no {name}", "kallsyms_missing_symbol")
    expected_len = symbols["__stop_BTF"] - symbols["__start_BTF"]

    damaged: list[int] = []
    if btf_data is not None:
        try:
            candidates = _btf_file_candidates(memory, btf_data)
        except btf_mod.BtfError as error:
            raise ProfileError(f"the BTF file is not BTF: {error}", "btf_file_unusable") from None
        if not candidates:
            raise ProfileError("the saved BTF file is not in the image byte for byte; "
                               "it may come from another boot or another device", "btf_file_not_in_image")
    else:
        candidates, damaged = _btf_candidates(memory)
    if not candidates and damaged:
        raise ProfileError(f"no usable BTF header: {len(damaged)} BTF header(s) were found (the first at "
                           f"{damaged[0]:#x}) but their section offsets and lengths do not fit together; the "
                           "header is damaged", "btf_header_damaged")
    if not candidates:
        raise ProfileError("no BTF header found: the kernel may lack CONFIG_DEBUG_INFO_BTF", "btf_not_found")
    sized = [(a, h) for a, h in candidates if h.total == expected_len]
    checks.append(Check("btf_length_matches_symbols", bool(sized),
                        f"{len(sized)} of {len(candidates)} BTF headers have the length "
                        f"__stop_BTF - __start_BTF = {expected_len}"))
    parsed: dict[str, btf_mod.Btf | None] = {}
    copies: dict[str, list[int]] = {}
    chosen = None
    for address, header in sized:
        try:
            data = memory.read(address, header.total)
        except ValueError:
            continue
        digest = hashlib.sha256(data).hexdigest()
        copies.setdefault(digest, []).append(address)
        if digest not in parsed:
            try:
                parsed[digest] = btf_mod.parse(data)
            except btf_mod.BtfError:
                parsed[digest] = None
        btf = parsed[digest]
        if btf is None or chosen is not None:
            continue
        probe = KernelProfile(memory, btf, address, digest, [], table, symbols, 0, b"")
        try:
            comm = probe.offset("task_struct", "comm")
            pid = probe.offset("task_struct", "pid")
        except ProfileError:
            continue
        offset = symbols["__start_BTF"] - address
        try:
            banner_raw = memory.read(symbols["linux_banner"] - offset, 512)
            task_comm = memory.read(symbols["init_task"] - offset + comm, 16)
            task_pid = int.from_bytes(memory.read(symbols["init_task"] - offset + pid, 4), "little", signed=True)
        except ValueError:
            continue
        if banner_raw.startswith(BANNER_PREFIX) and task_comm.startswith(b"swapper/0\0") and task_pid == 0:
            chosen = (btf, digest, address, offset, banner_raw[: banner_raw.index(b"\0") + 1])
    if chosen is None:
        checks.append(Check("anchors_agree", False, "no BTF copy and kernel-image offset satisfy all anchors"))
        if not sized:
            raise ProfileError(f"BTF, banner and init_task do not line up with the recovered symbols: none of the "
                               f"{len(candidates)} BTF header(s) has the length __stop_BTF - __start_BTF = "
                               f"{expected_len}", "btf_length_mismatch")
        if parsed and all(value is None for value in parsed.values()):
            raise ProfileError(f"BTF, banner and init_task do not line up with the recovered symbols: the BTF of "
                               f"{expected_len} bytes does not parse", "btf_unparsable")
        raise ProfileError("BTF, banner and init_task do not line up with the recovered symbols", "anchors_disagree")
    btf, digest, address, offset, banner = chosen
    checks.insert(0, Check("btf_parses", True, f"{len(btf)} types, {btf.header.total} bytes, sha256 {digest}"))
    checks.append(Check("anchors_agree", True,
                        f"offset {offset:#x} puts __start_BTF on the BTF, linux_banner on the banner "
                        "and init_task on swapper/0 with pid 0"))
    arch = arch_mod.detect(symbols)
    if arch is arch_mod.ARM64:
        arch = _arm64_size(memory, symbols, offset)
    profile = KernelProfile(memory, btf, address, digest, copies[digest], table, symbols, offset, banner, checks,
                            arch=arch)
    decide_32_bit_walk(profile)
    if arch.name == "arm64" and arch.walker:
        try:
            voffset = profile.u64_symbol("kimage_voffset")
        except (ProfileError, ValueError):
            voffset = None
        checks.append(Check("kimage_voffset_agrees", voffset == offset,
                            f"kimage_voffset in the image is {voffset:#x}" if voffset is not None
                            else "kimage_voffset could not be read from the image"))
    checks.append(page_table_check(profile))
    return profile


# ---- the fallback: symbols and BTF from the clean kernel, the slide found in the image ----

def _u64(memory: PhysicalMemory, address: int) -> int | None:
    try:
        return memory.u64(address)
    except (ValueError, KeyError, struct.error):
        return None


def _slide_evidence(memory: PhysicalMemory, clean, physical_text: int) -> dict:
    """The slide for the clean kernel placed with ``_text`` at ``physical_text``: read from kimage_voffset and
    from kallsyms_relative_base (where each can be read), which must agree, then confirmed by the kernel's own
    page tables. ``slide`` stays None, with ``reason``, unless every check holds."""
    symbols = clean.symbols
    text = symbols["_text"]

    def pa(name):
        return physical_text + symbols[name] - text

    methods = []
    if "kimage_voffset" in symbols:
        voffset = _u64(memory, pa("kimage_voffset"))
        if voffset:
            methods.append({"method": "kimage_voffset", "result": "found", "slide": physical_text + voffset - text,
                            "detail": f"kimage_voffset in the image is {voffset:#x}; physical _text plus it, minus "
                                      "the link _text"})
        else:
            methods.append({"method": "kimage_voffset", "result": "not compared", "slide": None,
                            "detail": "kimage_voffset could not be read in the image, or is zero"})
    if "kallsyms_relative_base" in symbols:
        try:
            link = int.from_bytes(clean.read(symbols["kallsyms_relative_base"], 8), "little")
        except ValueError:
            link = 0
        runtime = _u64(memory, pa("kallsyms_relative_base"))
        if link and runtime:
            methods.append({"method": "kallsyms_relative_base", "result": "found", "slide": runtime - link,
                            "detail": f"kallsyms_relative_base is {runtime:#x} in the image and {link:#x} in the "
                                      "clean kernel"})
        else:
            methods.append({"method": "kallsyms_relative_base", "result": "not compared", "slide": None,
                            "detail": "the clean kernel holds no value there (its relocation is applied at boot)"
                                      if not link else "kallsyms_relative_base could not be read in the image"})
    evidence = {"physical_text": physical_text, "methods": methods, "slide": None, "reason": ""}
    values = sorted({m["slide"] for m in methods if m["slide"] is not None})
    if not values:
        evidence["reason"] = "neither kimage_voffset nor kallsyms_relative_base gives a slide"
        return evidence
    if len(values) > 1:
        evidence["reason"] = "the ways of finding the slide disagree: " + ", ".join(
            f"{m['method']} {m['slide']:#x}" for m in methods if m["slide"] is not None)
        return evidence
    slide = values[0]
    if slide < 0 or slide % PAGE:
        evidence["reason"] = f"the slide {slide:#x} is negative or not a multiple of 4 KiB"
        return evidence
    if (text + slide - physical_text) % TWO_MIB:
        evidence["reason"] = (f"virtual minus physical ({text + slide - physical_text:#x}) is not a multiple of "
                              "2 MiB, as arm64 places its kernel")
        return evidence
    agree = []
    for size in arch_mod.ARM64_SIZES:
        try:
            walked = size.translate(memory, pa("swapper_pg_dir"), symbols["init_task"] + slide)
        except (ValueError, KeyError, struct.error, arch_mod.ArchitectureError):
            walked = None
        if walked == pa("init_task"):
            agree.append(f"{size.va_bits}-bit, {size.page_size // 1024} KiB pages")
    methods.append({"method": "page tables", "result": "agrees" if agree else "disagrees", "slide": None,
                    "detail": (f"swapper_pg_dir translates init_task plus the slide to the physical init_task "
                               f"({', '.join(agree)} virtual addresses)") if agree else
                              "swapper_pg_dir does not translate init_task plus the slide to the physical init_task"})
    if not agree:
        evidence["reason"] = f"the slide {slide:#x} is not confirmed by the kernel's own page tables"
        return evidence
    evidence["slide"] = slide
    return evidence


def _build_from_clean(memory: PhysicalMemory, clean, first: ProfileError) -> KernelProfile:
    """Symbols and BTF from the clean kernel, placed by its banner and BTF found in the image (section 3.3 of
    ); refused with a named reason unless exactly one slide is confirmed
    and the build ID in the image equals the clean kernel's."""
    from . import cleanref
    from .kread import KernelReader

    def refuse(code: str, text: str):
        raise ProfileError(f"{first}; the clean kernel fallback was refused: {text}", code)

    symbols = clean.symbols
    needed = ("_text", "linux_banner", "init_task", "swapper_pg_dir", "__start_BTF", "__stop_BTF")
    missing = [name for name in needed if name not in symbols]
    if missing:
        refuse("clean_kernel_unusable", f"the clean kernel has no unique {', '.join(missing)}")
    if clean.banner is None:
        refuse("clean_kernel_unusable", "the clean kernel's linux_banner cannot be read")
    text = symbols["_text"]
    try:
        btf_bytes = bytes(clean.read(symbols["__start_BTF"], symbols["__stop_BTF"] - symbols["__start_BTF"]))
    except ValueError as error:
        refuse("clean_kernel_unusable", f"the clean kernel's BTF cannot be read: {error}")
    if not btf_bytes:
        refuse("clean_kernel_unusable", "the clean kernel's __start_BTF .. __stop_BTF is empty")
    hits = memory.find_all(clean.banner + b"\0")
    if not hits:
        refuse("clean_kernel_banner_not_in_image",
               "the clean kernel's banner is not in the image, so it is not this capture's build (or the banner's "
               "page was not captured)")
    places = []
    for hit in hits:
        physical_text = hit - (symbols["linux_banner"] - text)
        if physical_text % PAGE:
            continue
        try:
            beside = memory.read(physical_text + symbols["__start_BTF"] - text, len(btf_bytes))
        except ValueError:
            continue
        if beside == btf_bytes:
            places.append(physical_text)
    if not places:
        refuse("clean_kernel_btf_not_in_image",
               f"the clean kernel's banner is in the image {len(hits)} time(s) but its BTF is not at the same "
               "page-aligned distance from _text beside any of them")
    tried = [_slide_evidence(memory, clean, place) for place in places]
    confirmed = [item for item in tried if item["slide"] is not None]
    if not confirmed:
        refuse("slide_not_found", "no slide is confirmed: " + "; ".join(
            f"_text at {item['physical_text']:#x}: {item['reason']}" for item in tried))
    if len(confirmed) > 1:
        refuse("slide_ambiguous", f"{len(confirmed)} places in the image hold the clean kernel with a confirmed "
                                  "slide (" + ", ".join(f"_text at {item['physical_text']:#x}, slide "
                                                        f"{item['slide']:#x}" for item in confirmed)
               + "); refusing to choose")
    chosen = confirmed[0]
    slide = chosen["slide"]
    text_names = {name for _start, _end, name in clean.functions}
    listed = sorted((address + slide, "T" if name in text_names else "D", name) for name, address in symbols.items())
    table = kallsyms_mod.KallsymsTable(0, 0, len(listed), text + slide, False,
                                       [kallsyms_mod.Symbol(*row) for row in listed])
    checks = [Check("symbols_from_clean_kernel", True,
                    f"{len(listed):,} unique symbols from the clean kernel's {clean.symbol_source} with the slide "
                    f"{slide:#x} added; used because the image's own tables were refused ({first.code})")]
    try:
        profile = _finish(memory, table, checks, btf_bytes)
    except ProfileError as error:
        refuse(error.code, f"the clean kernel's symbols and BTF do not pass the profile checks: {error}")
    if profile.image_offset != text + slide - chosen["physical_text"]:
        refuse("slide_not_found", f"the anchors put the kernel at offset {profile.image_offset:#x}, not "
                                  f"{text + slide - chosen['physical_text']:#x} as the slide does")
    reader = KernelReader(profile, None)
    build_checks = [cleanref._banner_check(clean, profile), cleanref._build_id_check(clean, {}, reader, slide)]
    banner_check, build_id = build_checks
    if build_id.result == "failed":
        refuse("clean_kernel_build_mismatch", f"the clean kernel is not this capture's build: {build_id.detail}")
    if build_id.result != "passed":
        refuse("clean_kernel_build_not_confirmed", "the build ID was not compared, so the clean kernel is not "
                                                   f"shown to be this capture's build: {build_id.detail}")
    if banner_check.failed:
        refuse("clean_kernel_build_mismatch", f"the clean kernel is not this capture's build: {banner_check.detail}")
    checks.append(Check("clean_kernel_slide", True, f"slide {slide:#x}, physical _text {chosen['physical_text']:#x}: "
                        + "; ".join(f"{m['method']}: {m['result']}" for m in chosen["methods"])))
    checks.append(Check("clean_kernel_build_id", True, build_id.detail))
    profile.fallback = {
        "image_tables_refused": {"code": first.code, "reason": str(first)},
        "clean_kernel_files": list(clean.files),
        "clean_kernel_symbol_source": clean.symbol_source,
        "banner_hits": len(hits),
        "places_with_banner_and_btf": len(places),
        "physical_text": chosen["physical_text"],
        "slide": slide,
        "slide_evidence": [dict(m) for m in chosen["methods"]],
        "build_checks": [{"name": c.name, "result": c.result, "detail": c.detail} for c in build_checks],
    }
    return profile


def _arm64_size(memory, symbols, offset):
    """The arm64 virtual-address size whose walk puts init_task where the anchors did, else ARM64."""
    root = symbols["swapper_pg_dir"] - offset
    target = symbols["init_task"] - offset
    agree = [a for a in arch_mod.ARM64_SIZES if a.translate(memory, root, symbols["init_task"]) == target]
    return agree[0] if len(agree) == 1 else arch_mod.ARM64


def decide_32_bit_walk(profile: KernelProfile) -> None:
    """Give a 32-bit kernel the page-table walk its own configuration names: short
    descriptors or LPAE on 32-bit ARM, with or without PAE on 32-bit x86, each with the kernel's start. The
    configuration is read from the capture (kernel/pagesize.py) and kept as ``page_size``. Where it cannot be read,
    or is another architecture's, the walk stays undecided and check 5 records why."""
    from . import pagesize

    builders = {id(arch_mod.ARM32_UNDECIDED): ("lpae", arch_mod.arm32_for),
                id(arch_mod.X86_32_UNDECIDED): ("pae", arch_mod.x86_32_for)}
    if id(profile.arch) not in builders:
        return
    key, builder = builders[id(profile.arch)]
    record = pagesize.read(profile)
    if key not in record:
        return
    try:
        profile.arch = builder(record)
    except arch_mod.ArchitectureError:
        return
    profile.page_size = record


def page_table_check(profile: KernelProfile) -> Check:
    """Check 5: the kernel's own page tables put ``init_task`` where check 4 found it."""
    arch = profile.arch
    if not arch.walker:
        detail = (f"not checked: page-table walking for {arch.name} is not implemented yet" if arch.name != "arm64"
                  else "arm64: swapper_pg_dir does not translate init_task to the anchored address with 39-bit "
                       "or 48-bit virtual addresses (4 KiB pages) or 47-bit or 48-bit (16 KiB pages), or more "
                       "than one of these does")
        if arch.name in ("arm32", "x86_32"):
            detail = (f"not checked: the paging mode and the kernel's start of this {arch.name} kernel were not read "
                      "from its own configuration in the capture (CONFIG_IKCONFIG), so no walk was chosen")
        return Check("kernel_page_tables_agree", False, detail)
    root = profile.image_pa(profile.symbol(arch.page_table_root))
    walked = arch.translate(profile.memory, root, profile.symbol("init_task"))
    return Check("kernel_page_tables_agree", walked == profile.image_pa(profile.symbol("init_task")),
                 f"{arch.page_table_root} translates init_task to the same physical address")
