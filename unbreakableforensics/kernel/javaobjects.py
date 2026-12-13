"""Java objects in each app's memory: ART strings, clipboard records, notification records and keyboard copies.

The Android runtime (ART) keeps every Java object as a 4-byte class reference, a 4-byte monitor word and the
object's fields. References between objects are 32-bit virtual addresses in the process's own heap
(https://android.googlesource.com/platform/art/+/refs/heads/main/runtime/mirror/object.h). A
``java.lang.String`` then holds ``count_`` (the length shifted left by one, with the low bit 0 when the text is
stored compressed as one byte per character and 1 when it is UTF-16) and ``hash_code_`` (0 until Java's
``String.hashCode()`` has been computed), then the characters
(https://android.googlesource.com/platform/art/+/refs/heads/main/runtime/mirror/string.h). A stored hash that
equals the hash of the text is a 32-bit check that the bytes are a whole string, and a stored hash of 0 checks
nothing ("not computed").

Each process is read through its own page tables in virtual-address order (``appmem.iter_buffers``), so a
reference can be followed to the object it names. Four decoders run over those buffers, and the message decoders of ``appmessages`` run beside them:

- clipboard records: ``ClipData`` -> ``ClipDescription`` -> MIME list, and ``ClipData`` -> items -> ``Item``
  -> text and HTML text, followed by reference
  (https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/content/ClipData.java,
  .../ClipDescription.java). The time is ``ClipDescription.mTimeStamp``, which ClipboardService sets with
  ``System.currentTimeMillis()`` when the clip is set. The source package is given only when an object that
  holds the clip also holds a package-name string. Otherwise it is unknown.
- notification records as they travel between apps: a flattened ``Bundle`` (int length, ``BNDL``, entry
  count, then key, type tag and value as ``Parcel.writeValue`` writes them) holding ``android.title`` or
  ``android.text``, the Notification header before it (version 1, the allowlist binder, ``when`` and
  ``creationTime``), and the StatusBarNotification before that (package, op package, id, tag, uid, pid)
  (https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/os/Parcel.java,
  .../os/BaseBundle.java, .../app/Notification.java, .../service/notification/StatusBarNotification.java).
- keyboard copies: in a keyboard process, the text copies the keyboard keeps (NUL-terminated native copies
  and Java strings) are grouped where one is the start of another, one or two characters shorter. A group is
  a sequence of copies ordered by length. Length order is not the order of typing, and a shorter copy does not
  prove that a character was deleted: a cursor move or an autocorrection leaves the same bytes.
- target-field records: ``EditorInfo{...}`` text (package, inputType, hint, field name). The password flag is
  read from the inputType variation bits
  (https://developer.android.com/reference/android/text/InputType).

Pages that no process maps (freed memory) are read in physical order for clip and notification records. A
clip there is decoded inside its one page, with the page's virtual address inferred from the references in
it, so its confidence is lower. A page that a process read in address order is not read again this way.

What a record is not: it shows that bytes with that structure were in memory at capture time. It does not
show who copied, typed or read anything, or that a paste, a message or a login happened. Unknown values stay
unknown.
"""

from __future__ import annotations

import collections
import csv
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

PAGE = 4096
MIN_MS = 1420070400000          # 2015-01-01 UTC: the earliest millisecond time accepted in a record
MAX_MS = 2208988800000          # 2040-01-01 UTC
MAX_STRING = 1 << 20
CLASS_SPREAD = 0x10000000       # framework classes sit in the boot image, near java.lang.String's class
NEAR = 1 << 16                  # objects allocated together are looked for this close first
MIMES = ("text/plain", "text/html", "text/uri-list", "text/vnd.android.intent")
KINDS = ("clipboard", "notification", "typing-copy", "target-field")
LABELS = {"clipboard": "Clipboard records (ClipData, read by reference)",
          "notification": "Notification records (as sent between apps)",
          "typing-copy": "Keyboard text copies, grouped into sequences (length order, not typing order)",
          "target-field": "Target fields the keyboard was given (EditorInfo)"}
BINDER_TYPES = {0x73622A85, 0x73682A85, 0x77622A85, 0x77682A85}  # flat_binder_object types: binder, handle, weak
PACKAGE = re.compile(r"[a-z][a-z0-9_]*(\.[A-Za-z0-9_]+)+\Z")
_PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")
_NATIVE = re.compile(rb"[\x20-\x7e\n]{8,4000}\x00")
_U32 = struct.Struct("<I")
_I32 = struct.Struct("<i")
_U64 = struct.Struct("<Q")


def u32(data, offset: int):
    return _U32.unpack_from(data, offset)[0] if 0 <= offset <= len(data) - 4 else None


def i32(data, offset: int):
    return _I32.unpack_from(data, offset)[0] if 0 <= offset <= len(data) - 4 else None


def u64(data, offset: int):
    return _U64.unpack_from(data, offset)[0] if 0 <= offset <= len(data) - 8 else None


def utc(ms) -> str:
    if not ms:
        return ""
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def plausible_ms(value) -> bool:
    return value is not None and MIN_MS <= value <= MAX_MS


# --- ART strings ---------------------------------------------------------------------------------


def java_hash(text: str) -> int:
    """Java's ``String.hashCode()`` over UTF-16 code units, as an unsigned 32-bit value."""
    raw = text.encode("utf-16-le")
    value = 0
    for unit in struct.unpack(f"<{len(raw) // 2}H", raw):
        value = (31 * value + unit) & 0xFFFFFFFF
    return value


@dataclass
class JString:
    offset: int
    text: str
    compressed: bool
    stored_hash: int

    @property
    def size(self) -> int:
        return 16 + (len(self.text) if self.compressed else 2 * len(self.text))

    @property
    def hash_check(self) -> str:
        return "verified" if self.stored_hash else "not computed"

    @property
    def confidence(self) -> str:
        return "high" if self.stored_hash else "medium"


def read_string(data, offset: int, klass=None):
    """The ART string at ``offset``, or None. A stored hash that does not match the text refuses it."""
    if offset < 0 or offset + 16 > len(data):
        return None
    word, monitor, count, stored = struct.unpack_from("<IIII", data, offset)
    if (klass is not None and word != klass) or monitor:
        return None
    length, compressed = count >> 1, not count & 1
    if not 0 < length <= MAX_STRING:
        return None
    start = offset + 16
    raw = bytes(data[start:start + (length if compressed else 2 * length)])
    if len(raw) != (length if compressed else 2 * length):
        return None
    if compressed:
        if not raw.isascii() or b"\x00" in raw:  # ART compresses only characters 1 to 127
            return None
        text = raw.decode("ascii")
    else:
        try:
            text = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
        if "\x00" in text:
            return None
    if stored and stored != java_hash(text):
        return None
    return JString(offset, text, compressed, stored)


def string_votes(data, base: int = 0) -> collections.Counter:
    """Class words of compressed strings whose stored hash matches their text (each a 32-bit check)."""
    votes: collections.Counter = collections.Counter()
    for match in _PRINTABLE.finditer(data):
        start = match.start() + (-(base + match.start()) % 8)  # the text of a string starts 8-aligned
        if start < 16 or start >= match.end():
            continue
        count, stored = u32(data, start - 8), u32(data, start - 4)
        if count & 1 or not 4 <= count >> 1 <= match.end() - start or not stored or u32(data, start - 12):
            continue
        if stored == java_hash(bytes(data[start:start + (count >> 1)]).decode("ascii")):
            votes[u32(data, start - 16)] += 1
    return votes


def class_from_votes(votes: collections.Counter, least: int = 3):
    if not votes:
        return None
    word, count = votes.most_common(1)[0]
    return word if count >= least and count * 2 > sum(votes.values()) else None


def learn_string_class(data, base: int = 0):
    """java.lang.String's class word: the same in every app of one boot, because all are forked from zygote."""
    return class_from_votes(string_votes(data, base))


def iter_strings(data, klass: int, base: int = 0):
    """Every ART string in ``data`` with this class word, in address order."""
    needle = struct.pack("<II", klass, 0)
    position = data.find(needle)
    while position >= 0:
        if (base + position) % 8 == 0:
            found = read_string(data, position, klass)
            if found:
                yield found
        position = data.find(needle, position + 4)


# --- objects and references ------------------------------------------------------------------------


class View:
    """Bytes read in virtual-address order: ``base`` is the virtual address of ``data[0]``."""

    def __init__(self, data, base: int):
        self.data, self.base = data, base

    def at(self, va):
        offset = (va or 0) - self.base
        return offset if va and 0 <= offset < len(self.data) else None

    def refs_to(self, va: int, near=None):
        """Offsets of 4-aligned words equal to ``va``: within NEAR of ``near`` first, the whole buffer after."""
        if not 0 <= va <= 0xFFFFFFFF:  # ART's heap references are 32 bits, so nothing can point above 4 GiB
            return
        needle = _U32.pack(va)
        spans = [(0, len(self.data))]
        if near is not None:
            low, high = max(0, near - NEAR), min(len(self.data), near + NEAR)
            spans = [(low, high), (0, low), (high, len(self.data))]
        for low, high in spans:
            position = self.data.find(needle, low, high)
            while position >= 0:
                if (self.base + position) % 4 == 0:
                    yield position
                position = self.data.find(needle, position + 1, high)


def _is_class(word, klass: int) -> bool:
    return bool(word) and abs(word - klass) < CLASS_SPREAD


def _object(view: View, offset: int, klass: int) -> bool:
    """An object header: 8-aligned, a boot-image class word and an empty monitor."""
    return (offset >= 0 and (view.base + offset) % 8 == 0 and _is_class(u32(view.data, offset), klass)
            and u32(view.data, offset + 4) == 0)


def _header_before(view: View, position: int, klass: int, slots: int = 8):
    """The object whose reference fields include the word at ``position``."""
    for start in range(position - 8, position - 8 - 4 * slots, -4):
        if _object(view, start, klass):
            return start
    return None


def _list_elements(view: View, offset, klass: int, most: int = 64):
    """The element references of the java.util.ArrayList at ``offset`` (modCount +8, elementData +12, size +16)."""
    if offset is None or not _object(view, offset, klass):
        return None
    size, array = u32(view.data, offset + 16), view.at(u32(view.data, offset + 12))
    if not size or size > most or array is None or not _object(view, array, klass):
        return None
    length = u32(view.data, array + 8)
    if length is None or not size <= length <= 4096:
        return None
    return [u32(view.data, array + 12 + 4 * i) for i in range(size)]


@dataclass
class Clip:
    offset: int        # of the ClipDescription
    time_ms: int
    status: int | None
    mimes: list
    text: JString | None = None
    html: JString | None = None
    package: str = ""
    items: int = 0
    linked: bool = False  # ClipData -> items -> Item -> text resolved by reference
    clip_data: int | None = None

    @property
    def size(self) -> int:
        return 0x30


def _clip_items(view: View, clip_data: int, description_va: int, klass: int):
    """(item count, text, html) from the ClipData's item list."""
    for slot in range(clip_data + 8, clip_data + 8 + 4 * 6, 4):
        word = u32(view.data, slot)
        if not word or word == description_va:
            continue
        elements = _list_elements(view, view.at(word), klass)
        if not elements:
            continue
        item = view.at(elements[0])
        if item is None or not _object(view, item, klass):
            continue
        texts = []
        for field_slot in range(item + 8, item + 8 + 4 * 8, 4):
            target = view.at(u32(view.data, field_slot))
            found = read_string(view.data, target, klass) if target is not None else None
            if found:
                texts.append(found)
        if texts:
            # ART lays reference fields out in name order: mHtmlText comes before mText.
            html, text = (texts[0], texts[1]) if len(texts) > 1 else (None, texts[0])
            return len(elements), text, html
    return 0, None, None


def _source_package(view: View, clip_data: int, klass: int) -> str:
    """A package-name string held by an object that also holds the clip (ClipboardService's Clipboard)."""
    for position in view.refs_to(view.base + clip_data):
        owner = _header_before(view, position, klass, 12)
        if owner is None or owner == clip_data:
            continue
        for slot in range(owner + 8, owner + 8 + 4 * 12, 4):
            target = view.at(u32(view.data, slot))
            found = read_string(view.data, target, klass) if target is not None else None
            if found and PACKAGE.match(found.text):
                return found.text
    return ""


def find_clips(data, base: int, klass: int) -> list:
    """Clip records in ``data`` (virtual address ``base``), each reached by reference from a ClipData."""
    view = View(data, base)
    clips: dict = {}
    for mime in MIMES:
        needle = struct.pack("<III", klass, 0, len(mime) << 1)
        position = data.find(needle)
        while position >= 0:
            if (base + position) % 8 == 0 and bytes(data[position + 16:position + 16 + len(mime)]) == mime.encode():
                for clip in _clips_from_mime(view, position, klass):
                    clips.setdefault(clip.offset, clip)
            position = data.find(needle, position + 4)
    return [clips[key] for key in sorted(clips)]


def _clips_from_mime(view: View, mime: int, klass: int):
    for held in view.refs_to(view.base + mime, mime):
        array = next((held - 12 - 4 * i for i in range(16) if _object(view, held - 12 - 4 * i, klass)
                      and i < (u32(view.data, held - 4 - 4 * i) or 0) <= 4096), None)
        if array is None:
            continue
        for element in view.refs_to(view.base + array, array):
            mime_list = element - 12
            if _list_elements(view, mime_list, klass) is None:
                continue
            for position in view.refs_to(view.base + mime_list, mime_list):
                clip = _description(view, position, klass)
                if clip:
                    yield clip


def _description(view: View, position: int, klass: int):
    """The ClipDescription whose last reference field (mMimeTypes) is at ``position``, if a ClipData holds it."""
    time_at = position + 4 + (-(view.base + position + 4) % 8)
    time_ms = u64(view.data, time_at)
    if not plausible_ms(time_ms):
        return None
    for start in range(position - 8, position - 8 - 4 * 6, -4):
        if not _object(view, start, klass):
            continue
        holder = next((p - 8 - 4 * j for p in view.refs_to(view.base + start, start) for j in range(4)
                       if _object(view, p - 8 - 4 * j, klass)), None)
        if holder is None:
            continue
        mimes = []
        for word in _list_elements(view, view.at(u32(view.data, position)), klass) or []:
            target = view.at(word)
            found = read_string(view.data, target, klass) if target is not None else None
            if found:
                mimes.append(found.text)
        items, text, html = _clip_items(view, holder, view.base + start, klass)
        if text is not None and html is None and "text/html" in mimes and "text/plain" not in mimes:
            text, html = None, text  # the only string of an HTML-only clip is its mHtmlText
        return Clip(start, time_ms, u32(view.data, time_at + 8), mimes, text, html,
                    _source_package(view, holder, klass), items, text is not None or html is not None, holder)
    return None


def page_bases(page, klass: int, most: int = 3) -> list:
    """Likely virtual addresses of a heap page: the commonest page parts of the references in it."""
    votes: collections.Counter = collections.Counter()
    for (word,) in struct.iter_unpack("<I", bytes(page[:len(page) - len(page) % 4])):
        if word >= PAGE and word % 8 == 0 and not _is_class(word, klass):
            votes[word & ~(PAGE - 1)] += 1
    return [base for base, count in votes.most_common(most) if count >= 3]


def clips_in_page(page, klass: int):
    """(inferred base, clips) for one physical page that no process read, or (None, []) when none decode."""
    for base in page_bases(page, klass):
        clips = find_clips(page, base, klass)
        if clips:
            return base, clips
    return None, []


# --- notification Parcels ------------------------------------------------------------------------

FIXED = {1: 4, 5: 4, 6: 8, 7: 4, 8: 8, 9: 4, 20: 4, 26: 8, 27: 8, 29: 4}   # int, short, long, float, ...
LENGTH_PREFIXED = {2, 4, 11, 12, 16, 17, 21}  # map, parcelable, list, sparse array, arrays, serializable
ARRAYS = {13: 1, 18: 4, 19: 8, 23: 4, 28: 8, 30: 4, 31: 4, 32: 4}           # element size in the Parcel


def string16(data, offset: int):
    """(text or None, next offset, ok): int32 length in UTF-16 units, the units, a NUL unit, padding to 4."""
    length = i32(data, offset)
    if length == -1:
        return None, offset + 4, True
    if length is None or not 0 <= length <= MAX_STRING:
        return None, offset, False
    end = offset + 4 + 2 * length
    if end + 2 > len(data) or data[end:end + 2] != b"\x00\x00":
        return None, offset, False
    try:
        text = bytes(data[offset + 4:end]).decode("utf-16-le")
    except UnicodeDecodeError:
        return None, offset, False
    return text, offset + 4 + ((2 * length + 2 + 3) & ~3), True


def string8(data, offset: int):
    length = i32(data, offset)
    if length == -1:
        return None, offset + 4, True
    if length is None or not 0 <= length <= MAX_STRING:
        return None, offset, False
    end = offset + 4 + length
    if end + 1 > len(data) or data[end] != 0:
        return None, offset, False
    try:
        text = bytes(data[offset + 4:end]).decode("utf-8")
    except UnicodeDecodeError:
        return None, offset, False
    return text, offset + 4 + ((length + 1 + 3) & ~3), True


def _char_sequence(data, offset: int):
    """(text, next, ok, whole): TextUtils.writeToParcel, kind 1 plain or 0 with spans."""
    kind = i32(data, offset)
    if kind not in (0, 1):
        return None, offset, False, False
    text, after, ok = string8(data, offset + 4)
    if not ok:
        text, after, ok = string16(data, offset + 4)
    if not ok:
        return None, offset, False, False
    if kind == 1:
        return text, after, True, True
    if i32(data, after) == 0:  # no spans, then the end mark
        return text, after + 4, True, True
    return text, after, True, False  # span layouts are not decoded: the walk stops here


def _person_name(data, offset: int):
    """The name of an android.app.Person Parcelable: its class name, then writeCharSequence(mName) (Person.java)."""
    name, after, ok = string16(data, offset)
    if not ok or name != "android.app.Person":
        return None
    text, _after, ok, _whole = _char_sequence(data, after)
    return text if ok else None


def _value(data, offset: int, kind: int):
    """(value, next, whole) for one Parcel value of type ``kind``. Whole False stops the walk."""
    if kind == -1:
        return None, offset, True
    if kind == 0:
        text, after, ok = string16(data, offset)
        return text, after, ok
    if kind == 10:
        text, after, ok, whole = _char_sequence(data, offset)
        return text, after, ok and whole
    if kind in FIXED:
        if offset + FIXED[kind] > len(data):
            return None, offset, False
        value = u64(data, offset) if FIXED[kind] == 8 and kind == 6 else i32(data, offset)
        return value, offset + FIXED[kind], True
    if kind in LENGTH_PREFIXED:
        length = i32(data, offset)
        if length is None or not 0 <= length <= len(data):
            return None, offset, False
        value = _person_name(data, offset + 4) if kind == 4 else None
        return value, offset + 4 + length, offset + 4 + length <= len(data)
    if kind in (3, 25):  # Bundle, PersistableBundle: length, then magic and content
        length = i32(data, offset)
        if length == 0 or length == -1:
            return None, offset + 4, True
        if length is None or not 0 < length <= len(data):
            return None, offset, False
        return None, offset + 8 + length, offset + 8 + length <= len(data)
    if kind in ARRAYS:
        count = i32(data, offset)
        if count == -1:
            return None, offset + 4, True
        if count is None or not 0 <= count <= len(data):
            return None, offset, False
        size = (count * ARRAYS[kind] + 3) & ~3
        return None, offset + 4 + size, offset + 4 + size <= len(data)
    if kind == 14:
        count = i32(data, offset)
        if count is None or not -1 <= count <= 4096:
            return None, offset, False
        after = offset + 4
        for _ in range(max(count, 0)):
            _text, after, ok = string16(data, after)
            if not ok:
                return None, offset, False
        return None, after, True
    return None, offset, False


@dataclass
class Notice:
    offset: int           # of the Bundle's length field
    size: int
    title: str | None
    text: str | None
    keys: int
    complete: bool        # every entry walked, and the walk ended where the Bundle's length says
    package: str = ""
    package_basis: str = ""
    created_ms: int | None = None
    when_ms: int | None = None
    uid: int | None = None
    template: str = ""
    conversation: str = ""

    @property
    def confidence(self) -> str:
        return "high" if self.complete else "medium"


TEXT_KEYS = ("android.title", "android.text", "android.bigText", "android.subText", "android.template")


def _walk_bundle(data, magic: int):
    """(entries, complete, end) for the Bundle whose magic is at ``magic``."""
    length, count = i32(data, magic - 4), i32(data, magic + 4)
    if length is None or count is None or not 4 <= length <= 1 << 20 or not 1 <= count <= 1024:
        return None, False, 0
    end, position, entries = magic + 4 + length, magic + 8, {}
    for _ in range(count):
        key, after, ok = string16(data, position)
        kind = i32(data, after) if ok and key else None
        if kind is None:
            return entries, False, end
        value, position, whole = _value(data, after + 4, kind)
        entries[key] = value
        if not whole:
            return entries, False, end
    return entries, position == end, end


def _scan_keys(data, start: int, end: int, entries: dict) -> None:
    """After a walk stopped, find the text keys by their own String16 form and read the value after each."""
    for key in TEXT_KEYS:
        if key in entries:
            continue
        needle = struct.pack("<i", len(key)) + key.encode("utf-16-le") + b"\x00\x00"
        position = data.find(needle, start, min(end, len(data)))
        if position >= 0:
            after = position + 4 + ((2 * len(key) + 2 + 3) & ~3)
            kind = i32(data, after)
            if kind in (0, 10):
                value, _next, _whole = _value(data, after + 4, kind)
                if value is not None:
                    entries[key] = value


def _header(data, bundle: int):
    """(version offset, when, created) of the nearest Notification header before the Bundle."""
    for position in range(bundle - 4 - (bundle % 4), max(bundle - 4096, 4) - 1, -4):
        if u32(data, position) not in BINDER_TYPES or i32(data, position - 4) != 1:
            continue
        for gap in (28, 24):  # with and without the stability word after the flat binder object
            when, created = u64(data, position + gap), u64(data, position + gap + 8)
            if plausible_ms(created) and (when == 0 or plausible_ms(when)):
                return position - 4, when, created
    return None


def _status_bar(data, version: int):
    """(package, uid) of the StatusBarNotification that ends where the Notification starts."""
    for start in range(version - 4, max(version - 600, 0) - 1, -4):
        package, after, ok = string16(data, start)
        if not ok or not package or not PACKAGE.match(package):
            continue
        op_package, after, ok = string16(data, after)
        if not ok or (op_package and not PACKAGE.match(op_package)):
            continue
        tagged = i32(data, after + 4)
        after += 8
        if tagged not in (0, 1):
            continue
        if tagged:
            _tag, after, ok = string16(data, after)
            if not ok:
                continue
        uid = i32(data, after)
        if after + 8 == version and uid is not None and uid >= 0:
            return package, uid
    return "", None


def origin(data, magic: int):
    """(package, basis, uid, when, created) from the Notification header and StatusBarNotification before a Bundle."""
    header = _header(data, magic)
    if not header:
        return "", "", None, None, None
    version, when, created = header
    package, uid = _status_bar(data, version)
    if package:
        return package, "StatusBarNotification", uid, when, created
    # the small icon, when it is a resource: int 1, int type 2, then its package
    if i32(data, version + 4 + 24 + 4 + 16) == 1 and i32(data, version + 4 + 24 + 4 + 20) == 2:
        package, _after, ok = string16(data, version + 4 + 24 + 4 + 24)
        if ok and package and PACKAGE.match(package):
            return package, "notification icon", uid, when, created
    return "", "", uid, when, created


def decode_notification(data, magic: int):
    entries, complete, end = _walk_bundle(data, magic)
    if entries is None:
        return None
    if not complete:
        _scan_keys(data, magic + 8, end, entries)
    title, text = entries.get("android.title"), entries.get("android.text") or entries.get("android.bigText")
    if not isinstance(title, str) and not isinstance(text, str):
        return None
    if sum(1 for key in entries if key.startswith("android.")) < 2:
        return None
    note = Notice(magic - 4, min(end, len(data)) - (magic - 4), title if isinstance(title, str) else None,
                  text if isinstance(text, str) else None, len(entries), complete,
                  template=entries.get("android.template") if isinstance(entries.get("android.template"), str) else "")
    if isinstance(entries.get("android.conversationTitle"), str):
        note.conversation = entries["android.conversationTitle"]
    note.package, note.package_basis, note.uid, note.when_ms, note.created_ms = origin(data, magic)
    return note


def find_notifications(data) -> list:
    found = []
    position = data.find(b"BNDL")
    while position >= 0:
        if position % 4 == 0:
            note = decode_notification(data, position)
            if note:
                found.append(note)
        position = data.find(b"BNDL", position + 4)
    return found


# --- keyboard copies and target fields -----------------------------------------------------------


@dataclass
class Copy:
    offset: int
    text: str
    size: int


def keyboard_texts(data, base: int, klass) -> list:
    """Text copies in a keyboard process: NUL-terminated native copies (16-aligned) and Java strings."""
    copies = []
    for match in _NATIVE.finditer(data):
        if (base + match.start()) % 16:
            continue
        text = match.group()[:-1].decode("ascii").rstrip("\n")
        if len(text) >= 8:
            copies.append(Copy(match.start(), text, match.end() - match.start()))
    if klass is not None:
        for found in iter_strings(data, klass, base):
            text = found.text.rstrip("\n")
            if 8 <= len(text) <= 4000:
                copies.append(Copy(found.offset, text, found.size))
    return copies


@dataclass
class Sequence:
    copies: list          # one Copy per different text, shortest first
    branches: bool        # some copy is not the start of the longest one


def typing_sequences(copies, least: int = 3) -> list:
    """Copies grouped where one text is another plus one or two characters, in groups of ``least`` or more."""
    texts = {}
    for copy in copies:
        if any(ch.isalnum() for ch in copy.text):
            texts.setdefault(copy.text, copy)
    parent = {}
    for text in texts:
        for cut in (1, 2):
            if len(text) - cut >= 8 and text[:-cut] in texts:
                parent[text] = text[:-cut]
                break

    def root(text):
        while text in parent:
            text = parent[text]
        return text
    groups: dict = {}
    for text in texts:
        groups.setdefault(root(text), []).append(text)
    sequences = []
    for members in groups.values():
        if len(members) < least:
            continue
        members.sort(key=lambda t: (len(t), t))
        longest = members[-1]
        # shortcut: typed text has words, so single tokens (class names, drawn-out words in the keyboard's own
        # lists) are left out, so a single typed word is not grouped either. Revisit with a planted test.
        if " " not in longest.strip():
            continue
        sequences.append(Sequence([texts[t] for t in members], any(not longest.startswith(t) for t in members)))
    sequences.sort(key=lambda s: s.copies[0].offset)
    return sequences


_FIELD = re.compile(r"(\w+)=([^,{}\[\]]*)")


def password_field(input_type: str) -> str:
    """yes, no or unknown from an inputType written in hexadecimal (InputType class and variation bits)."""
    try:
        value = int(input_type, 16)
    except (TypeError, ValueError):
        return "unknown"
    if value == 0:
        return "unknown"  # TYPE_NULL: the field gave the keyboard no type
    klass, variation = value & 0xF, value & 0xFF0
    if klass == 1 and variation in (0x80, 0x90, 0xE0):
        return "yes"
    if klass == 2 and variation == 0x10:
        return "yes"
    return "no"


@dataclass
class EditorField:
    offset: int
    size: int
    package: str
    input_type: str
    password: str
    hint: str
    field_name: str
    label: str


def find_editor_fields(data) -> list:
    """``EditorInfo{...}`` text: the package, inputType (hexadecimal), hint and field name."""
    found, covered = [], -1
    position = data.find(b"EditorInfo{")
    while position >= 0:
        if position >= covered:
            end = data.find(b"\x00", position, position + 4000)
            raw = bytes(data[position:end if end >= 0 else position + 4000])
            text = raw.decode("ascii", "replace")
            values = {key: value.strip() for key, value in _FIELD.findall(text)}
            package = values.get("packageName", "")
            if PACKAGE.match(package):
                raw_type = values.get("inputType", "")
                raw_type = raw_type[2:] if raw_type.lower().startswith("0x") else raw_type
                typed = re.fullmatch(r"[0-9a-fA-F]{1,8}", raw_type or "")
                password = password_field(raw_type) if typed else "unknown"
                if password == "no" and "password" in values.get("inputTypeString", "").lower():
                    password = "yes"

                def known(key):
                    value = values.get(key, "")
                    return "" if value.lower() == "null" else value
                found.append(EditorField(position, len(raw), package, f"0x{int(raw_type, 16):x}" if typed else "",
                                         password, known("hintText"), known("fieldName"), known("label")))
                covered = position + len(raw)
        position = data.find(b"EditorInfo{", position + 1)
    return found


# --- findings, in one process or in physical order -----------------------------------------------


@dataclass
class Finding:
    kind: str
    value: str
    detail: str
    confidence: str
    basis: str
    time_utc: str
    pid: int | None
    process: str
    region: str
    va: int | None
    pa: int
    length: int
    extra: dict = field(default_factory=dict)
    sharing: str = ""


def _clip_finding(clip: Clip, basis: str, confidence: str, where: dict) -> Finding:
    shown = clip.text or clip.html
    text = shown.text if shown else ""
    detail = (f"set {utc(clip.time_ms)}, MIME {', '.join(clip.mimes) or 'not read'}, "
              f"source package {clip.package or 'unknown'}")
    if not shown:
        detail += ". Text not reached by reference"
    elif not clip.text:
        detail += ". HTML text only"
    return Finding("clipboard", text, detail, confidence, basis, utc(clip.time_ms), length=clip.size,
                   extra={"mime_types": "; ".join(clip.mimes), "html_text": clip.html.text if clip.html else "",
                          "source_package": clip.package, "hash_check": shown.hash_check if shown else "",
                          "status": "" if clip.status is None else clip.status}, **where)


def _notice_finding(note: Notice, basis: str, where: dict) -> Finding:
    value = f"title: {note.title if note.title is not None else 'not read'} | text: {note.text if note.text is not None else 'not read'}"
    package = f"{note.package} (from the {note.package_basis})" if note.package else "unknown"
    detail = f"package {package}, created {utc(note.created_ms) or 'not read'}, when {utc(note.when_ms) or 'not read'}"
    return Finding("notification", value, detail, note.confidence, basis, utc(note.created_ms), length=note.size,
                   extra={"package": note.package, "title": note.title or "", "text": note.text or "",
                          "created_utc": utc(note.created_ms), "when_utc": utc(note.when_ms)}, **where)


def decode_process(memory, process, mappings, klass, keyboard: bool = False, watch=None, seen=None) -> list:
    """Clip, notification and target-field records (and, in a keyboard process, typing copies) in one process.

    Pages in ``watch`` that are read here are added to ``seen``."""
    from . import appmem, appmessages

    name = process.argv0 or process.comm
    app = appmessages.app_for(name)
    finds, copies = [], []
    for region in process.regions:
        # binder buffers are mapped read-only into the receiving app, and hold the Parcels sent to it
        if not (appmem.readable_region(region) or "binder" in (region.name or "")):
            continue
        label = region.name or "[anon]"
        for buffer in appmem.iter_buffers(memory, mappings, region, label, []):
            if watch:
                seen.update(watch.intersection(buffer.frames[:buffer.own_end // PAGE]))

            def where(offset, length):
                return {"pid": process.pid, "process": name, "region": label, "va": buffer.va + offset,
                        "pa": buffer.physical(offset)}
            data = buffer.data
            if klass is not None:
                for clip in find_clips(data, buffer.va, klass):
                    if clip.offset < buffer.own_end:
                        finds.append(_clip_finding(clip, "process page tables, by reference",
                                                   "high" if clip.linked else "medium", where(clip.offset, clip.size)))
            for note in find_notifications(data):
                if note.offset < buffer.own_end:
                    finds.append(_notice_finding(note, "process page tables, Parcel structure",
                                                 where(note.offset, note.size)))
            for item in find_editor_fields(data):
                if item.offset < buffer.own_end:
                    finds.append(Finding("target-field", item.package,
                                         f"password field: {item.password}, inputType {item.input_type or 'not read'}, "
                                         f"hint {item.hint or 'none'}, field name {item.field_name or 'none'}",
                                         "high", "EditorInfo text in this process", "", length=item.size,
                                         extra={"package": item.package, "input_type": item.input_type,
                                                "password_field": item.password, "hint": item.hint,
                                                "field_name": item.field_name}, **where(item.offset, item.size)))
            finds += appmessages.decode_buffer(data, buffer.own_end, buffer.va, where, klass, app, label)
            if keyboard:
                for copy in keyboard_texts(data, buffer.va, klass):
                    if copy.offset < buffer.own_end:
                        copies.append((copy, where(copy.offset, copy.size)))
    if keyboard and copies:
        located = {}
        for copy, place in copies:
            located.setdefault(copy.text, []).append((copy, place))
        for number, sequence in enumerate(typing_sequences([c for c, _p in copies]), 1):
            total = len(sequence.copies)
            for index, member in enumerate(sequence.copies, 1):
                for copy, place in located[member.text]:
                    detail = (f"sequence {number}, copy {index} of {total} by length. Length order is not the "
                              "order of typing" + (". The copies branch, so at least one is not the start of the "
                                                   "longest (an edit, a cursor move or an autocorrection)"
                                                   if sequence.branches else ""))
                    finds.append(Finding("typing-copy", member.text, detail, "medium", "keyboard process memory",
                                         "", length=copy.size,
                                         extra={"sequence": number, "copy": f"{index} of {total}"}, **place))
    return finds


def physical_pass(image, klass, skip_pages=frozenset(), progress=None) -> list:
    """Clip and notification records in physical order. Each find has ``va`` None and no process yet."""
    finds = []
    for chunk in image.iter_chunks():
        data = chunk.data
        seen = set()
        if klass is not None:
            for mime in MIMES:
                needle = struct.pack("<III", klass, 0, len(mime) << 1)
                position = data.find(needle)
                while position >= 0:
                    address = chunk.address + position
                    page_start = position - address % PAGE
                    if (chunk.owns(position) and address % 8 == 0 and page_start >= 0
                            and address - address % PAGE not in skip_pages and page_start not in seen
                            and bytes(data[position + 16:position + 16 + len(mime)]) == mime.encode()):
                        seen.add(page_start)
                        _base, clips = clips_in_page(data[page_start:page_start + PAGE], klass)
                        for clip in clips:
                            finds.append(_clip_finding(
                                clip, "physical page, its virtual address inferred from the references in it",
                                "medium" if clip.linked else "low",
                                {"pid": None, "process": "", "region": "", "va": None,
                                 "pa": address - address % PAGE + clip.offset}))
                    position = data.find(needle, position + 4)
        position = data.find(b"BNDL")
        while position >= 0:
            address = chunk.address + position - 4
            if position % 4 == 0 and chunk.owns(position) and address - address % PAGE not in skip_pages:
                note = decode_notification(data, position)
                if note:
                    finds.append(_notice_finding(note, "physical order, Parcel structure",
                                                 {"pid": None, "process": "", "region": "", "va": None,
                                                  "pa": address}))
            position = data.find(b"BNDL", position + 4)
        if progress:
            progress(chunk)
    return finds


# --- rows -------------------------------------------------------------------------------------------

CSV_FIELDS = ["kind", "value", "detail", "confidence", "basis", "time_utc", "pid", "process", "region",
              "processes_mapping_page", "virtual_address", "address_hex", "file_offset", "range_index", "length",
              "mime_types", "html_text", "source_package", "package", "title", "text", "created_utc", "when_utc",
              "input_type", "password_field", "hint", "field_name", "sequence", "copy", "hash_check",
              "app", "source_kind", "sender", "recipient", "conversation", "direction", "read_state", "attachment",
              "row_type"]


def rows(finds, locate):
    """CSV rows. ``locate(pa)`` gives (file offset, range index) or (None, None)."""
    for find in finds:
        offset, index = locate(find.pa)
        row = {name: "" for name in CSV_FIELDS}
        row.update({"kind": find.kind, "value": find.value, "detail": find.detail, "confidence": find.confidence,
                    "basis": find.basis, "time_utc": find.time_utc, "pid": "" if find.pid is None else find.pid,
                    "process": find.process, "region": find.region, "processes_mapping_page": find.sharing,
                    "virtual_address": "" if find.va is None else f"{find.va:#x}",
                    "address_hex": f"0x{find.pa:016x}", "file_offset": "" if offset is None else offset,
                    "range_index": "" if index is None else index, "length": find.length})
        row.update({key: value for key, value in find.extra.items() if key in row})
        yield row


def write_csv(path, rows_) -> None:
    from ..report import csv_safe

    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for row in rows_:
            writer.writerow({k: csv_safe(v) if isinstance(v, str) else v for k, v in row.items()})


# --- the whole capture --------------------------------------------------------------------------


def learn_class_from_image(image, most_chunks: int = 8):
    """The String class word, voted from hash-verified strings in the first chunks of the image."""
    votes: collections.Counter = collections.Counter()
    for number, chunk in enumerate(image.iter_chunks()):
        votes += string_votes(chunk.data, chunk.address)
        if number + 1 >= most_chunks or (votes and votes.most_common(1)[0][1] >= 200):
            break
    return class_from_votes(votes)


def owners_of(mappings, pages: list, regions) -> list:
    """(physical page, region name) for each mapping of the given sorted physical pages."""
    import bisect

    found = []
    for va, pa, size in mappings:
        index = bisect.bisect_left(pages, pa)
        while index < len(pages) and pages[index] < pa + size:
            page_va = va + pages[index] - pa
            region = next((r.name or "[anon]" for r in regions if r.start <= page_va < r.end), "")
            found.append((pages[index], region))
            index += 1
    return found


def analyse(image, pids=(), names=(), progress=None, kallsyms_text=None, btf_data=None,
            strings_for=()) -> dict:
    """Every process read in address order, and the pages no process read in physical order."""
    from . import appmem, files, pages as pages_mod, tasks
    from . import profile as profile_mod
    from .memory import PhysicalMemory
    from .rammap import supported
    from ..apps import keyboard_names

    def step(message):
        if progress:
            progress(message)

    memory = PhysicalMemory(image)
    try:
        step("finding the kernel's types and symbols in the capture")
        profile = profile_mod.build(memory, kallsyms_text, btf_data)
        supported(profile)
        step("learning java.lang.String's class word from hash-verified strings")
        klass = learn_class_from_image(image)
        step("listing processes and their memory regions")
        pm, ctx = pages_mod.classify(profile)
        reader = tasks.TaskReader(ctx)
        reader.index_nodes(pm)
        reader.index_vmas(pm)
        processes = reader.processes()
        processes += reader.pid_table_processes(processes, profile)
        tasks.attribute(ctx, processes, pm, files.PathResolver(ctx), reader, with_files=False)
        with_memory = [p for p in processes if p.mm]
        keyboards = [n.lower() for n in keyboard_names()]
        step("searching every page in physical order for clip and notification records")
        loose = physical_pass(image, klass)
        wanted = sorted({find.pa - find.pa % PAGE for find in loose})
        watch, seen, owners = set(wanted), set(), {}
        seen_mm, finds, strings = set(), [], []
        for number, process in enumerate(with_memory, 1):
            if process.mm in seen_mm:
                continue  # threads that share one address space are read once
            seen_mm.add(process.mm)
            pgd = reader.pgd_pa(process)
            if pgd is None:
                continue
            mappings = sorted(ctx.arch.user_mappings(ctx.memory, pgd))
            for page, region in owners_of(mappings, wanted, process.regions):
                owners.setdefault(page, []).append((process.pid, process.argv0 or process.comm, region))
            if (pids or names) and not appmem.chosen(process, pids, names):
                continue
            name = (process.argv0 or process.comm).lower()
            step(f"reading process {number} of {len(with_memory)}: {process.pid} {process.argv0 or process.comm}")
            keyboard = any(k in name for k in keyboards)
            finds += decode_process(ctx.memory, process, mappings, klass, keyboard, watch, seen)
            if strings_for and klass is not None and appmem.chosen(process, (), strings_for):
                strings += list(process_strings(ctx.memory, process, mappings, klass))
        # a page some process read in address order is reported from there, with its references followed
        loose = [find for find in loose if find.pa - find.pa % PAGE not in seen]
        for find in loose:
            mapped = owners.get(find.pa - find.pa % PAGE, [])
            if mapped:
                find.pid, find.process, find.region = mapped[0]
                find.sharing = len(mapped)
                find.basis += ". Process from the page tables that map the page (read-only or not read in order)"
            else:
                find.basis += ". No process maps the page"
        finds += loose
        return {"kernel": profile.describe(), "string_class": klass, "finds": finds, "strings": strings,
                "processes_read": len(seen_mm),
                "selection": {"pids": list(pids), "names": list(names)}}
    finally:
        memory.close()


def process_strings(memory, process, mappings, klass):
    """(pid, process, region, va, pa, JString) for every ART string in one process, in address order."""
    from . import appmem

    for region in process.regions:
        if not appmem.readable_region(region):
            continue
        label = region.name or "[anon]"
        for buffer in appmem.iter_buffers(memory, mappings, region, label, []):
            for found in iter_strings(buffer.data, klass, buffer.va):
                if found.offset < buffer.own_end:
                    yield (process.pid, process.argv0 or process.comm, label, buffer.va + found.offset,
                           buffer.physical(found.offset), found)


def counts(finds) -> dict:
    by_kind = collections.Counter(find.kind for find in finds)
    by_confidence = collections.Counter(f"{find.kind}:{find.confidence}" for find in finds)
    return {"by_kind": dict(by_kind), "by_kind_and_confidence": dict(by_confidence)}


def markdown(result: dict, image_name: str, image_sha256: str, case: str = "") -> str:
    tally = counts(result["finds"])
    lines = [f"# Java objects in app memory{': ' + case if case else ''}", "",
             f"Image `{image_name}`, SHA-256 `{image_sha256}`.", "",
             "Each process was read through its own page tables in address order, and references between Java "
             "objects were followed. Pages that no process read were then searched in physical order for clip "
             "and notification records.", "",
             f"java.lang.String's class word: {('`%#x`' % result['string_class']) if result['string_class'] else 'not found, so no clip record could be read'}. "
             f"Processes read in address order: {result['processes_read']:,}.", "",
             "| Kind | Records |", "|---|---:|"]
    lines += [f"| {LABELS[kind]} | {tally['by_kind'].get(kind, 0):,} |" for kind in KINDS]
    from .appmessages import LABELS as MESSAGE_LABELS
    lines += [f"| Messages: {label} | {tally['by_kind'].get(kind, 0):,} |" for kind, label in MESSAGE_LABELS.items()
              if tally["by_kind"].get(kind)]
    lines += ["", "What a record is not: it shows that a Java object or Parcel with this structure was in memory at "
              "capture time. It does not show who copied, typed or read anything, or that a paste, a message or "
              "a login happened. Keyboard copies are ordered by length, which is not typing order, and a shorter "
              "copy is not proof of a deletion. Unknown values stay unknown.", "",
              "Not decoded: pages compressed in zram, Parcels that cross into a page that is not next in memory, "
              "span layouts in styled text, and EditorInfo records that travel only as Parcels.", ""]
    return "\n".join(lines)
