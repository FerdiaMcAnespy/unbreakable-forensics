"""Android Binary XML (ABX): read it, and write it for synthetic test files.

From Android 12 many system XML files (for example ``settings_secure.xml``)
are written by ``BinaryXmlSerializer`` instead of as text. A file starts with
the four bytes ``ABX`` and a zero byte. Every token is one byte: the low four
bits are the event (start tag, end tag, attribute, text and so on) and the high
four bits are the type of the value that follows. Names are interned: the
first use writes 0xFFFF and the string, later uses write the string's index.
Numbers are big-endian. This follows AOSP's
``frameworks/base/core/java/com/android/internal/util/BinaryXmlSerializer.java``.

``read`` returns an ``xml.etree.ElementTree.Element`` so the same code reads
text and binary XML. Attribute values become text (``true``/``false``,
decimal numbers, hexadecimal for the hex types, base64 for base64 bytes).
"""

from __future__ import annotations

import base64
import struct
import xml.etree.ElementTree as ET

MAGIC = b"ABX\x00"

START_DOCUMENT, END_DOCUMENT, START_TAG, END_TAG, TEXT, CDSECT, ENTITY_REF = 0, 1, 2, 3, 4, 5, 6
IGNORABLE_WHITESPACE, PROCESSING_INSTRUCTION, COMMENT, DOCDECL, ATTRIBUTE = 7, 8, 9, 10, 15

TYPE_NULL = 1 << 4
TYPE_STRING = 2 << 4
TYPE_STRING_INTERNED = 3 << 4
TYPE_BYTES_HEX = 4 << 4
TYPE_BYTES_BASE64 = 5 << 4
TYPE_INT = 6 << 4
TYPE_INT_HEX = 7 << 4
TYPE_LONG = 8 << 4
TYPE_LONG_HEX = 9 << 4
TYPE_FLOAT = 10 << 4
TYPE_DOUBLE = 11 << 4
TYPE_BOOLEAN_TRUE = 12 << 4
TYPE_BOOLEAN_FALSE = 13 << 4


MAX_DEPTH = 256  # elements open at once; Android's own files nest a handful deep


class AbxError(ValueError):
    pass


def is_abx(data: bytes) -> bool:
    return data[:4] == MAGIC


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 4
        self.interned: list[str] = []

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise AbxError(f"binary XML ends early at byte {self.pos}")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def utf(self) -> str:
        return self.take(self.u16()).decode("utf-8", "replace")

    def interned_utf(self) -> str:
        index = self.u16()
        if index == 0xFFFF:
            text = self.utf()
            self.interned.append(text)
            return text
        if index >= len(self.interned):
            raise AbxError(f"binary XML refers to string {index}, which was never written")
        return self.interned[index]

    def value(self, kind: int) -> str | None:
        if kind == TYPE_NULL:
            return None
        if kind == TYPE_STRING:
            return self.utf()
        if kind == TYPE_STRING_INTERNED:
            return self.interned_utf()
        if kind in (TYPE_BYTES_HEX, TYPE_BYTES_BASE64):
            raw = self.take(self.u16())
            return raw.hex().upper() if kind == TYPE_BYTES_HEX else base64.b64encode(raw).decode("ascii")
        if kind == TYPE_INT:
            return str(struct.unpack(">i", self.take(4))[0])
        if kind == TYPE_INT_HEX:
            return format(struct.unpack(">I", self.take(4))[0], "x")
        if kind == TYPE_LONG:
            return str(struct.unpack(">q", self.take(8))[0])
        if kind == TYPE_LONG_HEX:
            return format(struct.unpack(">Q", self.take(8))[0], "x")
        if kind == TYPE_FLOAT:
            return repr(struct.unpack(">f", self.take(4))[0])
        if kind == TYPE_DOUBLE:
            return repr(struct.unpack(">d", self.take(8))[0])
        if kind == TYPE_BOOLEAN_TRUE:
            return "true"
        if kind == TYPE_BOOLEAN_FALSE:
            return "false"
        raise AbxError(f"unknown binary XML value type {kind >> 4} at byte {self.pos}")


def read(data: bytes) -> ET.Element:
    """The root element of a binary XML file. Raises AbxError for a damaged or unknown file."""
    if not is_abx(data):
        raise AbxError("not binary XML (no ABX header)")
    reader = _Reader(data)
    root: ET.Element | None = None
    stack: list[ET.Element] = []
    pieces: dict = {}  # (element, "text" or "tail") -> its pieces, joined once at the end
    while reader.pos < len(data):
        token = reader.take(1)[0]
        event, kind = token & 0x0F, token & 0xF0
        if event == START_DOCUMENT:
            continue
        if event == END_DOCUMENT:
            break
        if event == START_TAG:
            element = ET.Element(reader.interned_utf())
            if stack:
                stack[-1].append(element)
            elif root is None:
                root = element
            else:
                raise AbxError("binary XML has more than one root element")
            stack.append(element)
            if len(stack) > MAX_DEPTH:
                raise AbxError(f"binary XML nests elements more than {MAX_DEPTH} deep")
        elif event == END_TAG:
            name = reader.interned_utf()
            if not stack or stack[-1].tag != name:
                raise AbxError(f"binary XML closes {repr(name)}, which is not open")
            stack.pop()
        elif event == ATTRIBUTE:
            name = reader.interned_utf()
            value = reader.value(kind)
            if not stack:
                raise AbxError("binary XML has an attribute outside any element")
            stack[-1].set(name, "" if value is None else value)
        elif event in (TEXT, CDSECT, ENTITY_REF, IGNORABLE_WHITESPACE):
            text = reader.value(kind) or ""
            if stack and event != IGNORABLE_WHITESPACE:
                element = stack[-1]
                place = (element[-1], "tail") if len(element) else (element, "text")
                pieces.setdefault(place, []).append(text)
        elif event in (PROCESSING_INSTRUCTION, COMMENT, DOCDECL):
            reader.value(kind)
        else:
            raise AbxError(f"unknown binary XML event {event} at byte {reader.pos - 1}")
    if root is None:
        raise AbxError("binary XML holds no element")
    for (element, attribute), parts in pieces.items():
        setattr(element, attribute, "".join(parts))
    return root


def encode(root: ET.Element) -> bytes:
    """Binary XML for an element tree, as Android writes it (for synthetic test files).

    Attribute values are written as strings, except "true" and "false" (booleans)
    and whole numbers (int or long)."""
    out = bytearray(MAGIC)
    table: dict[str, int] = {}

    def utf(text: str) -> None:
        raw = text.encode("utf-8")
        out.extend(struct.pack(">H", len(raw)))
        out.extend(raw)

    def interned(text: str) -> None:
        if text in table:
            out.extend(struct.pack(">H", table[text]))
        else:
            table[text] = len(table)
            out.extend(struct.pack(">H", 0xFFFF))
            utf(text)

    def element(node: ET.Element) -> None:
        out.append(START_TAG | TYPE_STRING_INTERNED)
        interned(node.tag)
        for name, value in node.attrib.items():
            if value in ("true", "false"):
                out.append(ATTRIBUTE | (TYPE_BOOLEAN_TRUE if value == "true" else TYPE_BOOLEAN_FALSE))
                interned(name)
            elif value.lstrip("-").isdigit() and -(1 << 31) <= int(value) < (1 << 31):
                out.append(ATTRIBUTE | TYPE_INT)
                interned(name)
                out.extend(struct.pack(">i", int(value)))
            elif value.lstrip("-").isdigit() and -(1 << 63) <= int(value) < (1 << 63):
                out.append(ATTRIBUTE | TYPE_LONG)
                interned(name)
                out.extend(struct.pack(">q", int(value)))
            else:
                out.append(ATTRIBUTE | TYPE_STRING)
                interned(name)
                utf(value)
        if node.text:
            out.append(TEXT | TYPE_STRING)
            utf(node.text)
        for child in node:
            element(child)
            if child.tail:
                out.append(TEXT | TYPE_STRING)
                utf(child.tail)
        out.append(END_TAG | TYPE_STRING_INTERNED)
        interned(node.tag)

    out.append(START_DOCUMENT | TYPE_NULL)
    element(root)
    out.append(END_DOCUMENT | TYPE_NULL)
    return bytes(out)
