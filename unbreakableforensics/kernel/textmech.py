"""Shared pieces of the boot-time text mechanisms that the clean-kernel comparison models.

Stages 3 and 4. Each
modelled mechanism (``alternatives``, ``jumplabels``, ``dynscs``,
``kprobesites``, ``ftracesites``, ``hyprelocs``) returns a ``Prediction``:
the words it wrote into the predicted image, the words it allows as toggled
states, the notes for its sites, the sites where it could not decide and why,
the words at its sites that its records say should not be there, and the
forms of word that only it writes. A mechanism never explains a word by
default: a site it cannot decide is reported with one of the statuses below.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field

WORD = 4
NOT_YET = "not yet modelled"
UNAVAILABLE = "record unavailable"
DISAGREE = "conditions disagree"
CALLBACK = "callback not modelled"
OPPOSITE = "disagrees with its key"


@dataclass
class Prediction:
    """What one mechanism predicts for kernel text (offsets are from the start of the compared range)."""

    state: dict
    resolved: bool
    written: set = field(default_factory=set)          # word offsets this mechanism wrote into the model
    allowed: dict = field(default_factory=dict)        # word offset -> (allowed words, expected word or None, note)
    notes: dict = field(default_factory=dict)          # word offset -> note at a site it decided
    unresolved: dict = field(default_factory=dict)     # word offset -> (status, note) at a site it could not decide
    keys: dict = field(default_factory=dict)           # jump labels: word offset -> the keys read, at a site
                                                       # whose expected word is known
    alternates: dict = field(default_factory=dict)     # word offset -> {word: (status, note)}: a word the
                                                       # mechanism writes at that site in another state, which its
                                                       # records say is not the state now; never explained
    forms: list = field(default_factory=list)          # (test(clean word, capture word), status or "", note,
                                                       # capture words, clean words): a form of word only this
                                                       # mechanism writes, found where it has no site; the test runs
                                                       # only where the capture word or the clean word is in the
                                                       # given sets, which keeps the common case cheap
    sites: set = field(default_factory=set)            # word offsets of every site this mechanism located


def word_offsets(va: int, length: int, start: int, end: int) -> list[int]:
    """Offsets from ``start`` of the 4-byte words that ``va .. va + length`` touches inside ``start .. end``."""
    low, high = max(va, start), min(va + length, end)
    if high <= low:
        return []
    first = low - start
    first -= first % WORD
    return list(range(first, high - start, WORD))


def read_capture(reader, va: int, length: int):
    """Bytes from the capture at kernel virtual address ``va``, or None; never raises."""
    try:
        data = reader.read(va, length, image=True)
    except Exception:  # noqa: BLE001 - an unreadable record is a state, never a failure
        return None
    if data is None or len(data) != length:
        return None
    return bytes(data)


class CaptureRecords:
    """Records read from the capture by kallsyms name, with sizes from the reference or the gap to the next name.

    ``duplicates`` are names that occur more than once in the capture's kallsyms or the reference: ``unique``
    gives no address for them, so a record with a common name (``tag_lsb``, ``va_mask``) is never read from the
    wrong variable. ``type_size(struct)`` gives a structure's size from the profile's BTF, or raises.

    ``image_offset`` is the kernel image's virtual minus physical offset that the profile found independently of
    ``kimage_voffset`` (its anchors: the BTF, the banner and init_task), or None when not known; ``va_bits`` is the
    virtual address size the profile's page-table walk chose (39 or 48), or None.
    """

    def __init__(self, reader, symbols: dict, sizes: dict, slide: int, field_offset=None, duplicates=(),
                 type_size=None, image_offset=None, va_bits=None):
        self.reader = reader
        self.symbols = dict(symbols or {})
        self.sizes = dict(sizes or {})
        self.slide = slide
        self.field_offset = field_offset
        self.duplicates = set(duplicates or ())
        self.type_size = type_size
        self.image_offset = image_offset
        self.va_bits = va_bits if va_bits in (39, 48) else None
        self._addresses = None

    def address(self, name: str):
        return self.symbols.get(name)

    def unique(self, name: str):
        """The capture address of ``name`` when it is listed once only, else None."""
        if name in self.duplicates:
            return None
        return self.symbols.get(name)

    def size(self, name: str):
        """The symbol's size from the reference (vmlinux), else the gap to the next capture symbol."""
        if self.sizes.get(name):
            return int(self.sizes[name]), "the reference's symbol size"
        address = self.symbols.get(name)
        if address is None:
            return None, ""
        if self._addresses is None:
            self._addresses = sorted(set(self.symbols.values()))
        index = bisect.bisect_right(self._addresses, address)
        if index >= len(self._addresses):
            return None, ""
        return self._addresses[index] - address, "the gap to the next symbol in the capture's kallsyms"

    def read(self, va: int, length: int):
        return read_capture(self.reader, va, length)

    def kimage_voffset(self):
        """(value, "") when ``kimage_voffset`` is listed once, readable and equal to the profile's independently
        found image offset; else (None, status, reason) with the status UNAVAILABLE or DISAGREE."""
        address = self.unique("kimage_voffset")
        if address is None:
            listed = self.address("kimage_voffset") is not None
            return None, UNAVAILABLE, ("kimage_voffset is listed more than once" if listed else
                                       "kimage_voffset is not among the capture's symbols")
        value = self.u(address, 8)
        if value is None:
            return None, UNAVAILABLE, "kimage_voffset could not be read"
        if self.image_offset is None:
            return None, UNAVAILABLE, ("the profile's own kernel image offset is not known, so kimage_voffset "
                                       f"{value:#x} cannot be checked against it")
        if value != self.image_offset & 0xFFFFFFFFFFFFFFFF:
            return None, DISAGREE, (f"kimage_voffset {value:#x} is not the kernel image offset "
                                    f"{self.image_offset & 0xFFFFFFFFFFFFFFFF:#x} that the profile found from its "
                                    "anchors")
        return value, "", ""

    def read_mapped(self, va: int, length: int):
        """Bytes at a kernel virtual address through the page tables only (heap and slab records), or None.

        The kernel image fallback is not used: it is right only for addresses inside the kernel image.
        """
        try:
            data = self.reader.read(va, length)
        except Exception:  # noqa: BLE001 - an unreadable record is a state, never a failure
            return None
        if data is None or len(data) != length:
            return None
        return bytes(data)

    def u(self, va: int, size: int, mapped: bool = False):
        """An unsigned little-endian value of ``size`` bytes (1, 2, 4 or 8), or None."""
        data = self.read_mapped(va, size) if mapped else self.read(va, size)
        return None if data is None else int.from_bytes(data, "little")

    def read_named(self, name: str, length: int, offset: int = 0):
        address = self.symbols.get(name)
        if address is None:
            return None
        return self.read(address + offset, length)

    def s32(self, va: int):
        data = self.read(va, 4)
        return None if data is None else struct.unpack("<i", data)[0]

    def offset(self, struct_name: str, field_path: str):
        if self.field_offset is None:
            return None
        try:
            value = self.field_offset(struct_name, field_path)
        except Exception:  # noqa: BLE001 - a field the profile cannot place is a state, never a failure
            return None
        return None if value is None else int(value)

    def size_of(self, struct_name: str):
        if self.type_size is None:
            return None
        try:
            value = self.type_size(struct_name)
        except Exception:  # noqa: BLE001 - a type the profile cannot size is a state, never a failure
            return None
        return None if not value else int(value)
