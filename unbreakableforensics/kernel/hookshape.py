"""arm64 inline hook shapes, tested on kernel text bytes that the clean kernel does not explain.

Stage 2. A shape
is a statement about the form of the bytes and gives a decoded target. It is
not a finding that a hook exists: the comparison only calls a run a possible
inline hook when the target also lies outside kernel text, on kernel text
bytes that are themselves not explained, or on kernel text that was not
compared (see textcmp for the exception at sites of later mechanisms).

Shapes: a literal jump (``LDR Xn, #8``, ``#12`` or ``#16``, then BR, BLR, RET
or an authenticated BR or BLR through Xn, then the 8-byte literal), the same
after a BTI landing pad, a direct B or BL (alone or after a BTI) where the
caller allows it, and an address built with MOVZ/MOVK, ADRP/ADD or ADRP
alone, then BR or BLR through the same register.

Encodings (mask, value) are those of the kernel's own instruction helpers at
Linux v6.1, https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/insn.h:
ADRP line 330, LDR (literal) line 349, ADD (immediate) line 360, MOVZ line 367,
MOVK line 369, B line 399, BL line 400, BRK line 409, HINT line 411, BR line
412, BR with pointer authentication (``br_auth``, mask 0xFEFFF800) line 413,
BLR line 414, BLR with pointer authentication (``blr_auth``) line 415, RET
line 416; the BTI hint numbers at lines 70 to 73. Within the authenticated
forms, bit 24 set is the two-register form (BRAA Xn, Xm) and clear the zero
modifier form (BRAAZ Xn), and bit 10 selects key B; the names were checked
against llvm-objdump 18 on the words the tests use.

The shapes follow KernelPatch's hook writer,
https://raw.githubusercontent.com/bmax121/KernelPatch/b51197aaba8f2272dd8a3e30c85698a29aa928c9/kernel/base/hook.c:
``branch_absolute`` (lines 309 to 317: LDR X17, #8; BR X17; then the 64-bit
address), its BTI JC prefix when the original first instruction was PACIASP or
PACIBSP (lines 561 to 566), and ``branch_relative`` (lines 298 to 306: B, then
NOP). Any register is accepted, not only X17. The literal may also sit 12 or
16 bytes after the load (``LDR Xn, #12`` or ``#16``), with filler words before
it.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

NOP = 0xD503201F        # hint #0
PACIASP = 0xD503233F
AUTIASP = 0xD50323BF
# brk #4: KPROBES_BRK_IMM is 0x004 at line 22 of
# https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/brk-imm.h
BRK_KPROBE = 0xD4200080
SCS_PUSH = 0xF800865E    # str x30, [x18], #8 (the dynamic SCS rewrite of PACIASP)
SCS_POP = 0xF85F8E5E     # ldr x30, [x18, #-8], pre-indexed with write-back (the dynamic SCS rewrite of AUTIASP)
FTRACE_MOV = 0xAA1E03E9  # mov x9, x30 (the first ftrace entry word once initialised)

BTI = {0xD503245F: "BTI C", 0xD503249F: "BTI J", 0xD50324DF: "BTI JC"}
INDIRECT = ((0xD61F0000, "BR"), (0xD63F0000, "BLR"), (0xD65F0000, "RET"))
AUTHENTICATED = ((0xD61F0800, "BR"), (0xD63F0800, "BLR"))   # br_auth and blr_auth, mask 0xFEFFF800
LITERAL_OFFSETS = (8, 12, 16)
MAX_MOVES = 4


@dataclass
class Shape:
    name: str
    offset: int    # byte offset of the shape's first word in the buffer it was found in
    length: int    # bytes the shape covers, the literal included
    target: int    # decoded 64-bit target


def _word(data, offset: int) -> int | None:
    if offset < 0 or offset + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, offset)[0]


def is_b(word: int) -> bool:
    return word & 0xFC000000 == 0x14000000


def is_bl(word: int) -> bool:
    return word & 0xFC000000 == 0x94000000


def branch_offset(word: int) -> int:
    """The byte offset of B or BL: imm26, sign-extended, times 4."""
    imm = word & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    return imm * 4


def literal_load(word: int) -> tuple[int, int] | None:
    """(register, byte offset) of ``LDR Xn, #8``, ``#12`` or ``#16`` (64-bit literal load), or None."""
    if word & 0xFF000000 != 0x58000000:
        return None
    offset = ((word >> 5) & 0x7FFFF) * 4
    if offset not in LITERAL_OFFSETS:
        return None
    return word & 0x1F, offset


def indirect(word: int) -> tuple[str, int] | None:
    """(BR, BLR, RET or an authenticated BR or BLR form, register), or None."""
    for value, name in INDIRECT:
        if word & 0xFFFFFC1F == value:
            return name, (word >> 5) & 0x1F
    for value, name in AUTHENTICATED:
        if word & 0xFEFFF800 == value:
            key = "B" if word & 0x400 else "A"
            zero = "" if word & 0x01000000 else "Z"
            return f"{name}A{key}{zero}", (word >> 5) & 0x1F
    return None


def _movz(word: int):
    if word & 0xFF800000 == 0xD2800000:   # 64-bit MOVZ
        return word & 0x1F, (word >> 21) & 3, (word >> 5) & 0xFFFF
    return None


def _movk(word: int):
    if word & 0xFF800000 == 0xF2800000:   # 64-bit MOVK
        return word & 0x1F, (word >> 21) & 3, (word >> 5) & 0xFFFF
    return None


def _adrp(word: int):
    if word & 0x9F000000 != 0x90000000:
        return None
    immlo = (word >> 29) & 3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & 0x100000:
        imm -= 0x200000
    return word & 0x1F, imm << 12


def _add_imm64(word: int):
    if word & 0xFF800000 not in (0x91000000, 0x91400000):   # 64-bit ADD (immediate), shift 0 or 12
        return None
    imm = (word >> 10) & 0xFFF
    if word & 0x00400000:
        imm <<= 12
    return word & 0x1F, (word >> 5) & 0x1F, imm


def _literal(data, offset: int, prefix: str = "") -> Shape | None:
    load = literal_load(_word(data, offset) or 0)
    if load is None:
        return None
    register, at = load
    following = _word(data, offset + 4)
    branch = indirect(following) if following is not None else None
    if branch is None or branch[1] != register:
        return None
    if offset + at + 8 > len(data):
        return None
    target = struct.unpack_from("<Q", data, offset + at)[0]
    name = f"literal jump{prefix} (LDR X{register}, #{at}; {branch[0]} X{register})"
    return Shape(name, offset, at + 8, target)


def _built(data, offset: int, address: int) -> Shape | None:
    first = _word(data, offset)
    if first is None:
        return None
    moved = _movz(first)
    if moved is not None:
        register, shift, value = moved
        target = value << (16 * shift)
        position = offset + 4
        for _ in range(MAX_MOVES - 1):
            word = _word(data, position)
            keep = _movk(word) if word is not None else None
            if keep is None or keep[0] != register:
                break
            mask = 0xFFFF << (16 * keep[1])
            target = (target & ~mask) | (keep[2] << (16 * keep[1]))
            position += 4
        word = _word(data, position)
        branch = indirect(word) if word is not None else None
        if branch is not None and branch[0] != "RET" and branch[1] == register and position > offset + 4:
            return Shape(f"built address (MOVZ/MOVK X{register}; {branch[0]} X{register})", offset,
                         position + 4 - offset, target & 0xFFFFFFFFFFFFFFFF)
        return None
    page = _adrp(first)
    if page is None:
        return None
    register, delta = page
    second, third = _word(data, offset + 4), _word(data, offset + 8)
    alone = indirect(second) if second is not None else None
    if alone is not None and alone[0] != "RET" and alone[1] == register:
        target = ((address & ~0xFFF) + delta) & 0xFFFFFFFFFFFFFFFF
        return Shape(f"built address (ADRP X{register}; {alone[0]} X{register})", offset, 8, target)
    add = _add_imm64(second) if second is not None else None
    branch = indirect(third) if third is not None else None
    if add is None or add[0] != register or add[1] != register or branch is None:
        return None
    if branch[0] == "RET" or branch[1] != register:
        return None
    target = ((address & ~0xFFF) + delta + add[2]) & 0xFFFFFFFFFFFFFFFF
    return Shape(f"built address (ADRP/ADD X{register}; {branch[0]} X{register})", offset, 12, target)


def _direct(word: int, address: int, prefix: str = "") -> tuple[str, int] | None:
    if not (is_b(word) or is_bl(word)):
        return None
    target = (address + branch_offset(word)) & 0xFFFFFFFFFFFFFFFF
    return f"direct branch{prefix} ({'B' if is_b(word) else 'BL'})", target


def find(data, offset: int, address: int, direct: bool) -> Shape | None:
    """The hook shape starting at ``data[offset]``, whose capture address is ``address``; or None.

    ``direct`` says whether a direct branch (B or BL, alone or after a BTI)
    may count here. The caller allows it only within the first two words of a
    run (design section 6.2: a changed first word, or a changed word and then
    the branch), and never on a word whose difference is a slid pointer.
    """
    word = _word(data, offset)
    if word is None:
        return None
    if word in BTI:
        shape = _literal(data, offset + 4, f" after {BTI[word]}")
        if shape is not None:
            return Shape(shape.name, offset, shape.length + 4, shape.target)
        following = _word(data, offset + 4)
        branch = _direct(following, address + 4, f" after {BTI[word]}") if direct and following is not None \
            else None
        if branch is not None:
            return Shape(branch[0], offset, 8, branch[1])
    shape = _literal(data, offset)
    if shape is not None:
        return shape
    shape = _built(data, offset, address)
    if shape is not None:
        return shape
    branch = _direct(word, address) if direct else None
    if branch is not None:
        return Shape(branch[0], offset, 4, branch[1])
    return None
