"""Recover the kernel's own symbol table (kallsyms) from physical memory.

The table layout follows ``scripts/kallsyms.c`` and ``kernel/kallsyms.c`` at
Linux v6.1, with ``CONFIG_KALLSYMS_BASE_RELATIVE`` (the default on 64-bit):

    kallsyms_offsets       one 32-bit offset per symbol
    kallsyms_relative_base 64-bit base address (relocated at boot, so it
                           already includes any KASLR shift)
    kallsyms_num_syms      32-bit symbol count
    kallsyms_names         per symbol: a length (one byte, or two bytes when
                           the first has bit 7 set) then that many token indices
    kallsyms_markers       32-bit offset into kallsyms_names of every 256th symbol
    kallsyms_token_table   256 NUL-terminated tokens
    kallsyms_token_index   256 16-bit offsets into the token table

Each label is aligned to 8 bytes. The first character of an expanded name is
the symbol type letter (``T``, ``t``, ``D`` and so on).

With ``CONFIG_KALLSYMS_ABSOLUTE_PERCPU`` (x86_64 SMP) a non-negative offset is
an absolute value (per-CPU variables) and a negative offset ``o`` means
``relative_base - 1 - o``. Without it every offset is unsigned and added to
the base. Which mode applies is decided from the data and reported.

The search is anchored on the token table: its entries for the digit
characters are the strings ``"0"`` to ``"9"`` in order, and every candidate
is then checked against the token index, the markers and the names before it
is accepted. A table is only returned if every one of these checks passes.

Two layouts are read (``LAYOUTS``). Layout A is the order above. Layout B
adds ``kallsyms_seqs_of_names`` between ``kallsyms_markers`` and
``kallsyms_token_table``: 3 bytes per symbol, most significant first, giving
the symbols' table positions in name order. The Pixel 6a's kernel tag writes
it there (https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/scripts/kallsyms.c#595
to #611; read back by ``get_symbol_seq``,
https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/kernel/kallsyms.c#200),
as mainline does in 6.2 and 6.3. Layout B is checked further: the seqs must be
a permutation of 0 to num_syms - 1, and unsigned offsets (no absolute
per-CPU, as on arm64) must start at 0 and never fall, because the build takes
the lowest address as ``relative_base`` and sorts by address
(scripts/kallsyms.c at that tag, #511 to #513, #816 to #853 and #872 to #885).
A table is kept only when exactly one reading fits; otherwise it is refused
with the reason, never guessed.

Layout C is the order mainline has written since at least 6.12, found on a
real Debian 6.12 kernel under QEMU:
``kallsyms_num_syms``, the names, the markers, the token table and its index,
then ``kallsyms_offsets``, ``kallsyms_relative_base`` and
``kallsyms_seqs_of_names`` after the index
(https://github.com/torvalds/linux/blob/v6.12/scripts/kallsyms.c#L370 to
#L496). Before layout C was read, a 6.12 table was taken as layout A with a
base and offsets read from whatever lay before the count. Layout A now also
needs unsigned offsets to start at 0 and never fall, as layout B does,
because the build takes the lowest address as the base and sorts by address.

A 32-bit kernel writes the same labels aligned to 4 bytes, with a 4-byte
``kallsyms_relative_base`` (``ALGN`` and ``PTR`` in the same file, lines 359
to 366). Every layout is read with either word size; Debian's 32-bit x86 6.1.176
kernel writes layout B with 4-byte labels (stable v6.1.176 scripts/kallsyms.c,
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/scripts/kallsyms.c?h=v6.1.176#n595
to #n611). A table that reads both ways is refused.
"""

from __future__ import annotations

import array
import re
import struct
import sys
from dataclasses import dataclass, field

DIGITS = b"".join(bytes([c, 0]) for c in range(0x30, 0x3A))
MAX_BODY_ATTEMPTS = 64  # slots that look like a symbol count but whose names do not fit, per token table
MAX_CANDIDATES = 64  # token tables decoded in one image; the rest are counted
SEARCH_BACK = 16 * 1024 * 1024  # how far before the markers to look for kallsyms_num_syms
SEARCH_FORWARD = 4 * 1024 * 1024  # bytes read after the token index for layout C (7 bytes a symbol at most)
LAYOUTS = {
    "A": "markers end at the token table (mainline 5.10 to 6.1)",
    "B": "kallsyms_seqs_of_names between the markers and the token table (Android android14-6.1, mainline 6.2 and 6.3)",
    "C": "offsets, base and kallsyms_seqs_of_names after the token index (mainline 6.12)",
}


@dataclass
class Symbol:
    address: int
    type: str
    name: str


@dataclass
class KallsymsTable:
    token_table_address: int  # physical
    offsets_address: int  # physical
    num_syms: int
    relative_base: int
    absolute_percpu: bool
    symbols: list[Symbol] = field(default_factory=list)
    layout: str | None = None  # "A", "B" or "C" (see LAYOUTS); None for a saved file
    seqs_address: int | None = None  # physical address of kallsyms_seqs_of_names (layout B)
    checks: list[str] = field(default_factory=list)  # what each step of the decode confirmed
    word: int = 8  # the label alignment and base size: 8 on a 64-bit kernel, 4 on a 32-bit one

    def by_name(self) -> dict[str, Symbol]:
        """First symbol of each name (static symbols can share a name)."""
        result: dict[str, Symbol] = {}
        for symbol in self.symbols:
            result.setdefault(symbol.name, symbol)
        return result

    def system_map(self) -> str:
        """``System.map``-style text: address, type letter, name, sorted by address."""
        rows = sorted(self.symbols, key=lambda s: (s.address, s.name))
        return "".join(f"{s.address:016x} {s.type} {s.name}\n" for s in rows)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _token_table(buf: bytes, digit0: int, word: int = 8):
    """``digit0`` is the index of the ``"0"`` token. Return (start, tokens, index_start) or None."""
    position = digit0
    for _ in range(0x30, 256):  # walk tokens 48..255 to find the table end
        end = buf.find(b"\0", position, position + 256)
        if end == -1:
            return None
        position = end + 1
    index_start = _align(position, word)
    if index_start + 512 > len(buf):
        return None
    index = struct.unpack_from("<256H", buf, index_start)
    if index[0] != 0:
        return None
    start = digit0 - index[0x30]
    if start < 0 or start % word:
        return None
    tokens: list[bytes] = []
    cursor = start
    for i in range(256):
        if cursor - start != index[i]:
            return None
        end = buf.find(b"\0", cursor, cursor + 256)
        if end == -1:
            return None
        tokens.append(buf[cursor:end])
        cursor = end + 1
    if cursor != position:
        return None
    return start, tokens, index_start


def _markers(buf: bytes, table_start: int, word: int = 8):
    """Walk back from the token table over the strictly increasing markers to marker 0."""
    position = table_start - 4
    if position < 4:
        return None
    if word == 8 and struct.unpack_from("<I", buf, position)[0] == 0 and \
            struct.unpack_from("<I", buf, position - 4)[0] != 0:
        position -= 4  # alignment padding after an odd number of markers
    values: list[int] = []
    while position >= 0:
        value = struct.unpack_from("<I", buf, position)[0]
        values.append(value)
        if value == 0:
            values.reverse()
            return position, values
        if position < 4 or struct.unpack_from("<I", buf, position - 4)[0] >= value:
            return None
        position -= 4
    return None


def _names(buf: bytes, start: int, count: int, markers: list[int], tokens: list[bytes], limit: int):
    offset = start
    names: list[bytes] = []
    for i in range(count):
        if i & 0xFF == 0 and offset - start != markers[i >> 8]:
            return None
        if offset >= limit:
            return None
        length = buf[offset]
        offset += 1
        if length & 0x80:
            length = (length & 0x7F) | (buf[offset] << 7)
            offset += 1
        if length == 0 or offset + length > limit:
            return None
        names.append(b"".join(tokens[b] for b in buf[offset : offset + length]))
        offset += length
    return names, offset


def _at_slot(buf: bytes, slot: int, num: int, markers: list[int], tokens: list[bytes], markers_start: int,
             word: int = 8, before: bool = True):
    """Read the table whose ``kallsyms_num_syms`` (``num``) is at ``buf[slot]``.

    Return (num, names, relative_base, offsets, offsets_at), "stop" when the
    names fit but the offsets would start before ``buf``, or None. With
    ``before`` False (layout C) the base and offsets are not before the count,
    so they are returned as None and 0 for the caller to read.
    """
    decoded = _names(buf, slot + word, num, markers, tokens, markers_start)
    if not decoded or markers_start - decoded[1] >= word:
        return None
    if not before:
        return num, decoded[0], None, None, 0
    relative_base_at = slot - word
    offsets_at = relative_base_at - _align(num * 4, word)
    if offsets_at < 0:
        return "stop"
    relative_base = struct.unpack_from("<Q" if word == 8 else "<I", buf, relative_base_at)[0]
    offsets = struct.unpack_from(f"<{num}i", buf, offsets_at)
    return num, decoded[0], relative_base, offsets, offsets_at


def _body(buf: bytes, markers_start: int, markers: list[int], tokens: list[bytes], want: int | None = None,
          word: int = 8, before: bool = True):
    """Find ``kallsyms_num_syms``, the names, the base and the offsets before the markers.

    Walk back over the 8-byte slots for a count that fits the markers and
    whose names end at them. ``want`` is the count layout B already fixes;
    then only slots holding it are tried, found with ``rfind``. Return
    (num, names, relative_base, offsets, offsets_at) or None.
    """
    count_markers = len(markers)
    position = (markers_start - word) & ~(word - 1)
    low = max(2 * word if before else 0, markers_start - SEARCH_BACK)
    if want is not None:
        pattern = struct.pack("<I", want)
        end = position + 4
        while True:
            slot = buf.rfind(pattern, low, end)
            if slot < 0:
                return None
            end = slot + 3
            if slot % word == 0:
                found = _at_slot(buf, slot, want, markers, tokens, markers_start, word, before)
                if found:
                    return None if found == "stop" else found
    attempts = 0
    while position >= low:
        num = struct.unpack_from("<I", buf, position)[0]
        if (count_markers - 1) * 256 < num <= count_markers * 256:
            found = _at_slot(buf, position, num, markers, tokens, markers_start, word, before)
            if found:
                return None if found == "stop" else found
            attempts += 1
            if attempts >= MAX_BODY_ATTEMPTS:  # each failed slot decodes names up to the markers
                return None
        position -= word
    return None


def _symbols(names, relative_base: int, offsets, absolute_percpu: bool, word: int = 8) -> list[Symbol]:
    symbols = []
    mask = (1 << (8 * word)) - 1
    for value, name in zip(offsets, names):
        if absolute_percpu:
            address = value if value >= 0 else relative_base - 1 - value
        else:
            address = relative_base + (value & 0xFFFFFFFF)
        symbols.append(Symbol(address & mask, chr(name[0]),
                              name[1:].decode("ascii", "backslashreplace")))
    return symbols


def _words(buf: bytes, length: int):
    """The first ``length`` bytes of ``buf`` as little-endian 32-bit words, without a copy where possible."""
    if sys.byteorder == "little":
        return memoryview(buf)[:length].cast("I")
    words = array.array("I", bytes(buf[:length]))
    words.byteswap()
    return words


def _rising(offsets) -> bool:
    """Unsigned offsets start at 0 and never fall: without --absolute-percpu the build takes the lowest address
    as the base and sorts the symbols by address."""
    return bool(offsets) and offsets[0] == 0 and all(offsets[i] >= offsets[i - 1] for i in range(1, len(offsets)))


def _layout_a(buf: bytes, table_start: int, tokens: list[bytes], base_address: int, word: int = 8):
    """Layout A (mainline 5.10 to 6.1): the markers end at the token table. Return (table, reason)."""
    marked = _markers(buf, table_start, word)
    if not marked:
        return None, "no rising markers end at the token table"
    markers_start, markers = marked
    body = _body(buf, markers_start, markers, tokens, word=word)
    if not body:
        return None, f"no kallsyms_num_syms and names fit the {len(markers)} marker(s) before the token table"
    num, names, relative_base, offsets, offsets_at = body
    absolute_percpu = sum(1 for value in offsets if value < 0) > num // 2
    checks = [f"{len(markers)} marker(s) end at the token table, all at their names"]
    if not absolute_percpu:
        if not _rising(offsets):
            return None, "the unsigned offsets before kallsyms_num_syms do not start at 0 and rise"
        checks.append("the unsigned offsets start at 0 and never fall")
    table = KallsymsTable(
        token_table_address=base_address + table_start,
        offsets_address=base_address + offsets_at,
        num_syms=num,
        relative_base=relative_base,
        absolute_percpu=absolute_percpu,
        symbols=_symbols(names, relative_base, offsets, absolute_percpu, word),
        layout="A",
        checks=checks,
        word=word,
    )
    return table, None


def _layout_c(buf: bytes, table_start: int, index_start: int, tokens: list[bytes], base_address: int,
              word: int = 8):
    """Layout C (mainline 6.12): count, names and markers end at the token table as in layout A, and the
    offsets, the base and kallsyms_seqs_of_names follow the token index. Return (table, reason)."""
    marked = _markers(buf, table_start, word)
    if not marked:
        return None, "no rising markers end at the token table"
    markers_start, markers = marked
    body = _body(buf, markers_start, markers, tokens, word=word, before=False)
    if not body:
        return None, f"no kallsyms_num_syms and names fit the {len(markers)} marker(s) before the token table"
    num, names = body[0], body[1]
    offsets_at = _align(index_start + 512, word)
    base_at = _align(offsets_at + 4 * num, word)
    seqs_at = base_at + word
    if seqs_at + 3 * num > len(buf):
        return None, "the offsets and kallsyms_seqs_of_names after the token index run past the data read"
    offsets = struct.unpack_from(f"<{num}i", buf, offsets_at)
    relative_base = struct.unpack_from("<Q" if word == 8 else "<I", buf, base_at)[0]
    absolute_percpu = sum(1 for value in offsets if value < 0) > num // 2
    if not absolute_percpu and not _rising(offsets):
        return None, "the unsigned offsets after the token index do not start at 0 and rise"
    problem = _seq_problem(buf, seqs_at, num)
    if problem:
        return None, problem
    symbols = _symbols(names, relative_base, offsets, absolute_percpu, word)
    rising, pairs = _names_in_order(buf, seqs_at, symbols)
    checks = [f"{len(markers)} marker(s) end at the token table, all at their names",
              f"kallsyms_offsets, kallsyms_relative_base and kallsyms_seqs_of_names follow the token index "
              f"({word}-byte labels)",
              f"kallsyms_seqs_of_names is a permutation of 0 to {num - 1}",
              f"names in kallsyms_seqs_of_names order rise in {rising} of {pairs} adjacent pairs"]
    if not absolute_percpu:
        checks.append("the unsigned offsets start at 0 and never fall")
    return KallsymsTable(
        token_table_address=base_address + table_start,
        offsets_address=base_address + offsets_at,
        num_syms=num,
        relative_base=relative_base,
        absolute_percpu=absolute_percpu,
        symbols=symbols,
        layout="C",
        seqs_address=base_address + seqs_at,
        checks=checks,
        word=word,
    ), None


def _seq_problem(buf: bytes, seqs_at: int, num: int):
    """Why ``kallsyms_seqs_of_names`` at ``buf[seqs_at]`` is not a permutation of 0 to num - 1, or None.

    Each entry is 3 bytes, most significant first (scripts/kallsyms.c writes
    ``seq >> 16``, ``seq >> 8``, ``seq`` and get_symbol_seq reads them back in
    that order).
    """
    if seqs_at + 3 * num > len(buf):
        return "kallsyms_seqs_of_names runs past the end of the data read"
    seen = bytearray(num)
    raw = buf[seqs_at:seqs_at + 3 * num]
    for i in range(num):
        value = (raw[3 * i] << 16) | (raw[3 * i + 1] << 8) | raw[3 * i + 2]
        if value >= num:
            return f"kallsyms_seqs_of_names entry {i} is {value}, not below {num}"
        if seen[value]:
            return f"kallsyms_seqs_of_names holds symbol number {value} more than once"
        seen[value] = 1
    return None


def _names_in_order(buf: bytes, seqs_at: int, symbols: list[Symbol]) -> tuple[int, int]:
    """How many adjacent pairs rise when the names are taken in ``kallsyms_seqs_of_names`` order.

    The build sorts by the name without its type letter, cut at ``.llvm.``
    when built with Clang LTO. This is recorded only; it refuses nothing.
    """
    order = []
    for i in range(len(symbols)):
        at = seqs_at + 3 * i
        order.append(symbols[(buf[at] << 16) | (buf[at + 1] << 8) | buf[at + 2]].name.split(".llvm.")[0])
    rising = sum(1 for left, right in zip(order, order[1:]) if left <= right)
    return rising, max(0, len(order) - 1)


SEQS_REACH = _align(3 * (1 << 24), 8)  # the most a 3-byte index can address


ZERO_RUN = re.compile(b"\\0{4,}")


def _b_candidates(buf: bytes, table_start: int, word: int = 8):
    """Yield (gap, num, count_markers, markers_start) for every layout B reading whose marker 0 is a zero word.

    ``gap`` is ``align8(3 * num)``, the bytes kallsyms_seqs_of_names and its
    padding take before the token table; the markers (``count_markers`` of
    them, padded to 8 bytes) end where it starts. With one marker every gap up
    to 768 bytes is tried. With two or more, marker 0 is 0 and marker 1 is
    not, so marker 0 is the last 8-byte aligned word of a run of zero bytes;
    the runs are found with one regular-expression pass instead of a Python
    step for every 8 bytes, and each fixes the gap to within a few counts.
    """
    for gap in range(word, min(768, table_start) + 1, word):
        for num in range(max(1, (gap - word + 3) // 3), min(256, gap // 3) + 1):
            yield gap, num, 1, table_start - gap - _align(4, word)
    low = max(0, table_start - SEQS_REACH - _align(4 * (1 << 16), 8))
    for run in ZERO_RUN.finditer(buf, low, table_start):
        start, end = run.span()
        markers_start = (end - 4) & ~(word - 1)
        if markers_start < start or markers_start + 8 <= end:
            continue  # no aligned zero word here followed by a word that is not zero
        span = table_start - markers_start
        for count_markers in range(max(2, (span - 14) // 772), (span + 768) // 772 + 2):
            gap = span - _align(4 * count_markers, word)
            if gap < word or gap > SEQS_REACH:
                continue
            for num in range(max((count_markers - 1) * 256 + 1, (gap - word + 3) // 3),
                             min(count_markers * 256, gap // 3) + 1):
                yield gap, num, count_markers, markers_start


def _layout_b(buf: bytes, table_start: int, tokens: list[bytes], base_address: int, word: int = 8):
    """Layout B (Android android14-6.1, mainline 6.2 and 6.3): seqs_of_names between markers and token table.

    The symbol count N fixes the gap, ``align8(3 * N)``, between the markers
    and the token table, and the number of markers, M = ceil(N / 256)
    (``_b_candidates``). Return (tables, reason): every reading that passes
    all the checks, or the furthest step any reading reached.
    """
    words = _words(buf, table_start)
    found: list[KallsymsTable] = []
    reason = "no rising markers end at a kallsyms_seqs_of_names gap before the token table"
    reached = 0
    for gap, num, count_markers, markers_start in _b_candidates(buf, table_start, word):
        seqs_at = table_start - gap
        if markers_start < 8 or words[markers_start >> 2] != 0:
            continue
        first = markers_start >> 2
        if any(words[first + k] >= words[first + k + 1] for k in range(count_markers - 1)):
            continue
        markers = list(words[first:first + count_markers])
        if reached < 1:
            reached, reason = 1, (f"{count_markers} rising marker(s) end at a kallsyms_seqs_of_names gap "
                                  f"of {gap} bytes, but no kallsyms_num_syms of {num} and names fit them")
        body = _body(buf, markers_start, markers, tokens, want=num, word=word)
        if not body:
            continue
        _num, names, relative_base, offsets, offsets_at = body
        problem = _seq_problem(buf, seqs_at, num)
        if problem:
            if reached < 2:
                reached, reason = 2, problem
            continue
        absolute_percpu = sum(1 for value in offsets if value < 0) > num // 2
        if not absolute_percpu:
            # Without --absolute-percpu (arm64) relative_base is the lowest address and the
            # symbols are sorted by address, so the offsets start at 0 and never fall.
            if offsets[0] != 0 or any(offsets[i] < offsets[i - 1] for i in range(1, num)):
                if reached < 3:
                    reached, reason = 3, "the unsigned offsets do not start at 0 and rise"
                continue
        symbols = _symbols(names, relative_base, offsets, absolute_percpu, word)
        rising, pairs = _names_in_order(buf, seqs_at, symbols)
        checks = [f"{count_markers} marker(s) end {gap} bytes before the token table, all at their names",
                  f"kallsyms_seqs_of_names is a permutation of 0 to {num - 1}",
                  f"names in kallsyms_seqs_of_names order rise in {rising} of {pairs} adjacent pairs"]
        if not absolute_percpu:
            checks.append("the unsigned offsets start at 0 and never fall")
        found.append(KallsymsTable(
            token_table_address=base_address + table_start,
            offsets_address=base_address + offsets_at,
            num_syms=num,
            relative_base=relative_base,
            absolute_percpu=absolute_percpu,
            symbols=symbols,
            layout="B",
            seqs_address=base_address + seqs_at,
            checks=checks,
            word=word,
        ))
    return found, (None if found else reason)


TRUNCATED = "the kallsyms token table is cut off"
REASON_CODES = (("fits more than one layout", "kallsyms_ambiguous"), (TRUNCATED, "kallsyms_truncated"))


def reason_code(reason: str) -> str:
    """The named refusal for a reason from ``recover_with_reasons``: truncated, ambiguous or damaged."""
    for marker, code in REASON_CODES:
        if marker in reason:
            return code
    return "kallsyms_damaged"


def _cut_off(buf: bytes, digit0: int) -> bool:
    """True when the tokens after ``"0"`` or the token index run past the end of ``buf``.

    Only meaningful when ``buf`` ends where the captured range ends: the table
    was not refused for its contents but because the rest of it is not there.
    """
    position = digit0
    for _ in range(0x30, 256):
        end = buf.find(b"\0", position, position + 256)
        if end == -1:
            return position + 256 > len(buf)
        position = end + 1
    return _align(position, 8) + 512 > len(buf)


def decode_with_reason(buf: bytes, digit0: int, base_address: int = 0):
    """Decode the table around the ``"0"`` token at ``buf[digit0]``; return (table, None) or (None, reason).

    Layouts A, B and C are all tried, A and C with 8-byte and with 4-byte labels (a 32-bit kernel). A table is
    kept only when exactly one reading fits; two readings that both pass every check are refused as ambiguous,
    never chosen between.
    """
    readings: list[KallsymsTable] = []
    reasons: dict[str, str] = {}
    where = None
    for word in (8, 4):
        found = _token_table(buf, digit0, word)
        if not found:
            continue
        table_start, tokens, index_start = found
        where = f"0x{base_address + table_start:x}"
        try:
            table_a, reason_a = _layout_a(buf, table_start, tokens, base_address, word)
            tables_b, reason_b = _layout_b(buf, table_start, tokens, base_address, word)
            table_c, reason_c = _layout_c(buf, table_start, index_start, tokens, base_address, word)
        except (struct.error, IndexError, ValueError, TypeError) as error:
            return None, f"a kallsyms token table was found at {where} but reading it failed: {error}"
        readings += ([table_a] if table_a else []) + tables_b + ([table_c] if table_c else [])
        for name, reason in (("A", reason_a), ("B", reason_b), ("C", reason_c)):
            if reason:
                reasons.setdefault(name, f"{reason} ({word}-byte labels)" if word == 4 else reason)
    if where is None:
        return None, None  # not a token table: no reason worth reporting
    if len(readings) == 1:
        return readings[0], None
    if readings:
        named = ", ".join(f"layout {t.layout} with {t.num_syms} symbols" + (" (32-bit)" if t.word == 4 else "")
                          for t in readings)
        return None, (f"the kallsyms token table at {where} fits more than one layout ({named}); "
                      "refusing to choose")
    return None, (f"a kallsyms token table was found at {where} but no layout fits it: "
                  + "; ".join(f"layout {name}: {reason}" for name, reason in sorted(reasons.items())))


def decode_at(buf: bytes, digit0: int, base_address: int = 0) -> KallsymsTable | None:
    """Try to decode a complete table around the ``"0"`` token at ``buf[digit0]``.

    ``buf`` must hold the whole table contiguously and start at an 8-byte
    aligned address (alignment is checked relative to ``buf``);
    ``base_address`` is the physical address of ``buf[0]``.
    """
    return decode_with_reason(buf, digit0, base_address)[0]


def recover_with_reasons(memory, window: int = 64 * 1024 * 1024) -> tuple[list[KallsymsTable], list[str]]:
    """Every complete kallsyms table found in ``memory``, and why each token table that did not decode was refused.

    For each digit-token candidate a window of physical memory ending just
    after the candidate is decoded, so the whole table must be physically
    contiguous, as it is inside the kernel image.
    """
    tables: list[KallsymsTable] = []
    reasons: list[str] = []
    cut: list[str] = []
    seen: set[int] = set()
    candidates = 0
    bounds = memory.range_bounds()
    for hit in memory.find_all(DIGITS):
        for low_bound, high_bound in bounds:
            if low_bound <= hit < high_bound:
                break
        else:
            continue
        end = min(high_bound, hit + 8192)
        quick_start = max(low_bound, (hit - 4096) & ~0xFFF)
        quick = memory.read(quick_start, end - quick_start)
        if not (_token_table(quick, hit - quick_start) or _token_table(quick, hit - quick_start, 4)):
            if end == high_bound and _cut_off(quick, hit - quick_start):
                text = (f"{TRUNCATED} at the end of the captured range ({high_bound:#x}): the digit tokens at "
                        f"{hit:#x} are there but the rest of the token table or its index is not")
                if text not in cut:
                    cut.append(text)
            continue  # cheap check before reading the large window
        candidates += 1
        if candidates > MAX_CANDIDATES:
            continue  # counted below; each candidate re-reads a window of up to 64 MiB
        start = max(low_bound, (hit - window) & ~0xFFF)
        buf = memory.read(start, min(high_bound, end + SEARCH_FORWARD) - start)  # layout C lies after the index
        table, reason = decode_with_reason(buf, hit - start, start)
        if table and table.token_table_address not in seen:
            seen.add(table.token_table_address)
            tables.append(table)
        elif reason and reason not in reasons:
            reasons.append(reason)
    if candidates > MAX_CANDIDATES:
        reasons.append(f"{candidates - MAX_CANDIDATES:,} more token tables were found and not tried: only the first "
                       f"{MAX_CANDIDATES} are decoded")
    return tables, reasons + cut


def recover(memory, window: int = 64 * 1024 * 1024) -> list[KallsymsTable]:
    """Return every complete kallsyms table found in ``memory`` (a ``PhysicalMemory``)."""
    return recover_with_reasons(memory, window)[0]


class KallsymsFileError(ValueError):
    """A saved ``/proc/kallsyms`` file cannot be used."""


def parse_text(text: str) -> KallsymsTable:
    """Read a ``/proc/kallsyms`` listing saved beside a capture.

    Each line is ``address type name`` with an optional ``[module]``. Module
    symbols are left out: they live in module memory, not the kernel image,
    and are not needed for the profile. A listing whose addresses are all zero
    (``kptr_restrict`` was not 0 when it was read) is refused, because every
    address in it would be wrong.
    """
    symbols: list[Symbol] = []
    modules = bad = 0
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) >= 4 and parts[3].startswith("["):
            modules += 1
            continue
        if len(parts) != 3 or len(parts[1]) != 1:
            bad += 1
            continue
        try:
            address = int(parts[0], 16)
        except ValueError:
            bad += 1
            continue
        symbols.append(Symbol(address, parts[1], parts[2]))
    if not symbols:
        raise KallsymsFileError("the kallsyms file has no kernel symbols")
    if not any(s.address for s in symbols):
        raise KallsymsFileError("every address in the kallsyms file is zero (kptr_restrict was not 0 when it was read)")
    if bad:
        raise KallsymsFileError(f"{bad} line(s) of the kallsyms file are not 'address type name'")
    table = KallsymsTable(0, 0, len(symbols), 0, False, symbols)
    table.module_symbols_skipped = modules  # type: ignore[attr-defined]
    return table
