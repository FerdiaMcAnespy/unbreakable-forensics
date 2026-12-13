"""App database candidates in a memory image.

Android apps keep their messages and other records in SQLite databases.
While a database is in use its pages sit in RAM as plaintext, even when the
file on storage is encrypted (WhatsApp's message store, for example, encrypts
its file). This module reads those pages directly, as candidates only: a
decoded row does not prove a message was sent, received or read, or by whom,
or when.

Layouts looked for (binary pages, at any alignment):

- a SQLite database header page: the 16 bytes ``SQLite format 3`` followed by
  a valid page size, read and write versions and text encoding;
- a table b-tree leaf page: a page whose every cell parses as a row (a payload
  length, a rowid and a record of typed columns). Pages where any cell fails
  to parse are rejected whole, so random data is not reported.
- a row with the shape of Android's own SMS table (``sms`` in
  ``mmssms.db``, from 0.28.0): the 19 columns of a newly created table in
  AOSP's ``MmsSmsDatabaseHelper`` (android14-release), with a thread number,
  a date in milliseconds, a read flag of 0 or 1 and a ``type`` from 1 to 6.
  The ``type`` column is Android's own record of the direction: 1 received
  (inbox), 2 sent, 3 draft, 4 outbox, 5 failed and 6 queued. Such a row is
  reported as ``sms-row`` with the direction, the other party (``address``),
  the date and the thread, instead of as a plain ``table-row``. A database
  upgraded from an older Android has its columns in another order and is
  not recognised.
- rows with the shape of AOSP Messaging's ``bugle_db`` tables (from
  ``DatabaseHelper.java`` at commit de315b7): a ``conversations`` row (27
  columns, or 28 once ``IS_ENTERPRISE`` was added) whose ``show_draft`` is 1
  and whose ``draft_snippet_text`` holds text is reported as
  ``messages-draft-conversation``; a ``messages`` row (19 columns) whose
  ``message_status`` is 3 (``BUGLE_STATUS_OUTGOING_DRAFT``) is reported as
  ``messages-draft-message`` with its conversation and the time the draft was
  saved (its ``received_timestamp``). The draft's text is in a ``parts`` row,
  which is named only when a parts-shaped row with that message id is on the
  same page. Google Messages is closed source and its layout is not confirmed.

- rows with the shape of Chromium's History and Shortcuts tables (from
  6.1.0; ``url_database.cc``, ``visit_database.cc`` and
  ``shortcuts_database.cc`` on Chromium's main branch). A ``urls`` row (7
  columns: a URL, a title, visit and typed counts, a last-visit time in the
  WebKit window and a hidden flag of 0 or 1) is ``chrome-url-row``; a
  ``visits`` row (10 to 18 columns: a URL id, a visit time in the WebKit
  window and a valid page transition) is ``chrome-visit``, with the
  transition in words; a ``keyword_search_terms`` row (whose fourth column is
  the third in lower case with its spaces collapsed) is ``chrome-search-term``;
  an ``omni_box_shortcuts`` row (14 columns, a 36-character id, a URL and a
  last-access time) is ``omnibox-shortcut``, with the text typed in the
  address bar. WebKit times are microseconds since 1 January 1601 (UTC). After
  the whole image is read, each visit and search term is joined to the
  ``urls`` rows with its URL id: a visit gets the URL when every such row
  names the same URL, and a search term gets the URL and last-visit time of
  the rows whose decoded URL holds the term. A join is by id within one
  image, so two Chromium browsers or profiles can share an id; the term check
  limits that for searches. Any Chromium browser has the same tables; the
  browser is told only by the page owner.

Each row keeps its text columns (joined with `` | ``), its rowid and its
length. Rows with no text column are not reported. The database's file name
is not in the page: a row is linked to an app only through the page owner,
which the run report adds from the RAM map where one exists, and that
attribution has not been validated.
"""

from __future__ import annotations

import re
import struct
from dataclasses import asdict, dataclass
from typing import Iterator

from .lime import MemoryImage

FORMS = ("pages",)

KINDS = ("database-header", "table-row", "sms-row", "deleted-freeblock", "table-row-blob-text",
         "messages-draft-conversation", "messages-draft-message", "chrome-url-row", "chrome-visit",
         "chrome-search-term", "omnibox-shortcut")

LABEL_FOR_KIND = {
    "database-header": "SQLite database header page",
    "table-row": "decoded table row",
    "sms-row": "row of Android's SMS table (direction from its type column)",
    "deleted-freeblock": "leftover text in a SQLite freeblock (deleted or updated row space)",
    "table-row-blob-text": "text guessed from inside a BLOB column of a decoded table row",
    "messages-draft-conversation": "Draft (not sent) held on a Messages conversation row; layout from AOSP Messaging, "
                                   "not confirmed for Google Messages",
    "messages-draft-message": "Draft message row (status 3, not sent); its text is in a parts row; layout from AOSP "
                              "Messaging, not confirmed for Google Messages",
    "chrome-url-row": "Chromium History urls row (URL, title, counts, last visit time)",
    "chrome-visit": "Chromium History visits row (visit time, how the page was reached)",
    "chrome-search-term": "Chromium History search term, joined to its URL row for the time",
    "omnibox-shortcut": "Chromium address bar shortcut (text typed, URL chosen, last used)",
}

_FREEBLOCK_TEXT_RE = re.compile(rb"[\x20-\x7e]{4,}")

# Android's Telephony.TextBasedSmsColumns MESSAGE_TYPE_* values.
SMS_TYPES = {1: "received", 2: "sent", 3: "draft (not sent)", 4: "outbox (being sent)",
             5: "failed to send", 6: "queued to send"}
SMS_COLUMNS = 19
EARLIEST_MS, LATEST_MS = 946684800000, 4102444800000   # 2000 to 2100, UTC

MAGIC = b"SQLite format 3\x00"
ENCODING_NAMES = {1: "UTF-8", 2: "UTF-16LE", 3: "UTF-16BE"}
MAX_TEXT = 300
MAX_PAYLOAD = 65536
MAX_CELLS = 32764

CSV_FIELDS = ["address_hex", "file_offset", "range_index", "form", "kind", "rowid", "value", "length", "matched",
              "direction", "party", "date_utc", "date_sent_utc", "thread", "read", "body", "url"]

LIMITATIONS = [
    "A decoded row is a candidate. It does not prove a message was sent, received or read, or by whom, or when; rowids and timestamps in the row are not validated.",
    "Rows larger than a page, or with their payload spilled to overflow pages, are not read. A page where any cell fails to parse is rejected whole, so a partly overwritten page is missed.",
    "The database's file name is not in the page. A row is linked to an app only through the page owner from the RAM map, and that attribution has not been validated.",
    "Databases that encrypt their file on storage are decrypted by the app while in use; a page found here is a plaintext copy in memory, and nothing here proves which app or version wrote it.",
    "Text is decoded as UTF-8. A database that stores UTF-16 text will show wrong values.",
    "A page cache holds pages that can be stale or belong to a deleted database, and the same row usually appears many times. Counts are occurrences, not messages.",
    "Any app's databases are read the same way, so rows that are not messages (browser caches, settings, logs) are reported too.",
    "A table row (other than an SMS table row) is reported only when one of its text columns holds a character other than a control character, a space or the replacement character for bytes that are not UTF-8, so a real row whose text is empty or only those characters is missed.",
    "An SMS table row's direction is Android's own type column as it stood when the page was in memory. A later change (a draft sent, a failed message retried) may not be reflected, and a stale page can show an old state. Only the column order of a newly created Android 14 table is recognised.",
    "Text read from inside a BLOB is a guess at a Protocol Buffers string field (a short length-delimited field whose bytes are printable UTF-8), not a decoded message. It is reported as its own kind and may be a coincidence of bytes.",
    "A Messages draft is recognised only by the column order and types of AOSP Messaging's bugle_db tables (commit de315b7). Google Messages is closed source: its draft handling and column order are not confirmed by any source, so its drafts may be missed or read wrongly. A draft row shows only that a draft was held when the page was in memory, not that it was ever sent, and a message row's saved time is the draft's received_timestamp, not a time of receipt. A draft message row's text is in a parts row that the finder does not join (a table leaf page holds one table, so the two rows are never on one page).",
    "A Chromium row (urls, visits, search term, shortcut) is a record the browser kept, not proof of who typed or viewed it; times are the browser's own clock. Rows are matched by column count and value ranges from Chromium's main branch, so a much older or newer schema can be missed. Any Chromium browser (Chrome, Brave, Samsung Internet, Edge) has the same tables; the browser is told only by the page owner. Visits and search terms are joined to urls rows by id within one image, so two browsers or profiles can share an id; a search term is joined only to rows whose URL holds the term.",
    "A SQLite freeblock holds unallocated bytes left behind on a table leaf page after a row was deleted or updated (the first four bytes are overwritten by SQLite's freeblock header). Printable text found in a freeblock is a candidate fragment only: it does not prove when or why the row was deleted, or whether it belonged to a specific message.",
]


@dataclass
class AppDbCandidate:
    address: int
    file_offset: int
    range_index: int
    form: str
    kind: str
    rowid: str = ""
    value: str = ""
    length: int = 0
    matched: str = ""
    direction: str = ""
    party: str = ""
    date_utc: str = ""
    date_sent_utc: str = ""
    thread: str = ""
    read: str = ""
    body: str = ""
    url: str = ""

    def row(self) -> dict:
        row = asdict(self)
        return {"address_hex": f"{self.address:#x}", **{key: row[key] for key in CSV_FIELDS if key != "address_hex"}}


def escape(text: str) -> str:
    """Matched text as one printable line: control characters as \\xNN."""
    return "".join(ch if 0x20 <= ord(ch) < 0x7F or ord(ch) >= 0xA0 else f"\\x{ord(ch):02x}" for ch in text)


def _varint(data: bytes, pos: int) -> tuple[int, int] | None:
    """A SQLite varint: up to 9 big-endian bytes, the last using all 8 bits."""
    result = 0
    for i in range(9):
        if pos + i >= len(data):
            return None
        byte = data[pos + i]
        if i == 8:
            return (result << 8) | byte, pos + 9
        result = (result << 7) | (byte & 0x7F)
        if byte & 0x80 == 0:
            return result, pos + i + 1
    return None


def _serial_size(t: int) -> int | None:
    """The byte size of one serial type, or None for the reserved types."""
    if t in (0, 8, 9):
        return 0
    if 1 <= t <= 6:
        return (0, 1, 2, 3, 4, 6, 8)[t]
    if t == 7:
        return 8
    if t >= 12:
        return (t - 12) // 2 if t % 2 == 0 else (t - 13) // 2
    return None


def _decode_record(payload: bytes) -> list | None:
    """A SQLite record: a header of serial types, then the values. Strict."""
    got = _varint(payload, 0)
    if got is None:
        return None
    hlen, pos = got
    if hlen < 2 or hlen > len(payload):
        return None
    types: list[int] = []
    while pos < hlen:
        got = _varint(payload, pos)
        if got is None:
            return None
        t, pos = got
        if t < 0 or t in (10, 11):
            return None
        types.append(t)
    if pos != hlen:
        return None
    values: list = []
    body = hlen
    for t in types:
        size = _serial_size(t)
        if size is None or body + size > len(payload):
            return None
        raw = payload[body : body + size]
        if t == 0:
            values.append(None)
        elif 1 <= t <= 6:
            values.append(int.from_bytes(raw, "big", signed=True))
        elif t == 7:
            values.append(struct.unpack(">d", raw)[0])
        elif t == 8:
            values.append(0)
        elif t == 9:
            values.append(1)
        elif t % 2 == 0:
            values.append(raw)
        else:
            values.append(raw.decode("utf-8", errors="replace"))
        body += size
    if body != len(payload):
        return None
    return values


def _header_fields(data: bytes, start: int) -> dict | None:
    page = data[start : start + 100]
    if len(page) < 100 or page[:16] != MAGIC:
        return None
    size = int.from_bytes(page[16:18], "big")
    if size == 1:
        size = 65536
    if size < 512 or size > 65536 or size & (size - 1):
        return None
    if page[18] not in (1, 2) or page[19] not in (1, 2):
        return None
    encoding = int.from_bytes(page[56:60], "big")
    if encoding not in ENCODING_NAMES:
        return None
    return {"page_size": size, "encoding": encoding}


def _blob_texts(blob: bytes) -> list[str]:
    """Strings that look like short Protocol Buffers string fields inside a BLOB.

    A guess only: a tag byte for field 1 to 15 with wire type 2, a one-byte length of
    4 to 127, then that many bytes that are printable UTF-8. The message is not decoded.
    """
    found: list[str] = []
    pos = 0
    while pos + 2 <= len(blob):
        tag, size = blob[pos], blob[pos + 1]
        if tag & 7 == 2 and 1 <= tag >> 3 <= 15 and 4 <= size <= 127 and pos + 2 + size <= len(blob):
            try:
                text = blob[pos + 2 : pos + 2 + size].decode("utf-8")
            except UnicodeDecodeError:
                text = ""
            if text and text.isprintable():
                if text not in found:
                    found.append(text)
                pos += 2 + size
                continue
        pos += 1
    return found


def _decode_cell(data: bytes, start: int, ptr: int) -> dict | None:
    """One table b-tree leaf cell, fully present on the page (not spilled)."""
    got = _varint(data, start + ptr)
    if got is None:
        return None
    plen, pos = got          # pos is absolute in data
    if plen < 1 or plen > MAX_PAYLOAD or pos - start + plen > MAX_PAYLOAD:
        return None
    got = _varint(data, pos)
    if got is None:
        return None
    rowid, pos = got          # absolute in data
    if pos - start + plen > MAX_PAYLOAD or pos + plen > len(data):
        return None
    payload = data[pos : pos + plen]
    values = _decode_record(payload)
    if values is None:
        return None
    texts = [v for v in values if isinstance(v, str)]
    blob_texts: list[str] = []
    for v in values:
        if isinstance(v, bytes):
            blob_texts.extend(t for t in _blob_texts(v) if t not in blob_texts)
    return {"rowid": rowid, "payload": payload, "texts": texts, "values": values, "blob_texts": blob_texts}


def _utc_ms(value) -> str:
    import datetime as dt
    when = dt.datetime.fromtimestamp(value / 1000, tz=dt.timezone.utc)
    return when.strftime("%Y-%m-%d %H:%M:%S UTC")


def sms_fields(values: list) -> dict | None:
    """The fields of a row with the shape of Android's SMS table, or None."""
    if len(values) != SMS_COLUMNS:
        return None
    rid, thread, address, _person, date, date_sent, _protocol, read, _status, kind = values[:10]
    body = values[12]
    if rid is not None and not isinstance(rid, int):
        return None
    if not isinstance(thread, int) or thread < 0 or not isinstance(kind, int) or kind not in SMS_TYPES:
        return None
    if not isinstance(date, int) or not EARLIEST_MS <= date <= LATEST_MS:
        return None
    if read not in (0, 1) or not (address is None or isinstance(address, str)):
        return None
    if not (body is None or isinstance(body, str)) or not isinstance(date_sent, int):
        return None
    sent = _utc_ms(date_sent) if EARLIEST_MS <= date_sent <= LATEST_MS else ""
    return {"direction": SMS_TYPES[kind], "party": address or "", "date_utc": _utc_ms(date),
            "date_sent_utc": sent, "thread": str(thread), "read": "yes" if read else "no", "body": body or ""}


# AOSP Messaging (bugle_db) column positions, DatabaseHelper.java at commit de315b7.
CONVERSATION_COLUMNS = (27, 28)
CONV_TEXT = (2, 4, 5, 6, 7, 9, 10, 11, 12, 16, 18, 19, 23, 26)
CONV_FLAGS = (8, 22, 24, 25)
MESSAGE_COLUMNS = 19
MESSAGE_TEXT = (9, 12, 13, 14)
MESSAGE_INTS = (10, 11, 15, 16)
MESSAGE_TIMES = (3, 4, 18)
BUGLE_STATUS_OUTGOING_DRAFT = 3


def _plausible_ms(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and (value == 0 or EARLIEST_MS <= value <= LATEST_MS)


def _text_or_none(value) -> bool:
    return value is None or isinstance(value, str)


def conversation_draft(values: list, rowid: int) -> dict | None:
    """The draft on a row with the shape of AOSP Messaging's conversations table, or None."""
    if len(values) not in CONVERSATION_COLUMNS:
        return None
    if values[0] is not None and values[0] != rowid:
        return None
    if not isinstance(values[1], int) or not (values[3] is None or isinstance(values[3], int)):
        return None
    if not all(_text_or_none(values[i]) for i in CONV_TEXT):
        return None
    if not all(values[i] in (0, 1) for i in CONV_FLAGS) or (len(values) == 28 and values[27] not in (0, 1)):
        return None
    if not isinstance(values[13], int) or not _plausible_ms(values[14]) or not _plausible_ms(values[15]):
        return None
    if not isinstance(values[17], int) or not isinstance(values[21], int) or values[21] < 0:
        return None
    if not (values[20] is None or isinstance(values[20], (int, str))):
        return None
    draft = values[9]
    if values[8] != 1 or not isinstance(draft, str) or not _has_text(draft):
        return None
    return {"direction": "draft (not sent)", "thread": str(rowid), "body": draft}


def message_draft(values: list, rowid: int) -> dict | None:
    """The fields of a draft row with the shape of AOSP Messaging's messages table, or None."""
    if len(values) != MESSAGE_COLUMNS:
        return None
    if values[0] is not None and values[0] != rowid:
        return None
    if not isinstance(values[1], int) or values[1] < 0:
        return None
    if not all(v is None or isinstance(v, int) for v in (values[2], values[17])):
        return None
    if not all(_plausible_ms(values[i]) for i in MESSAGE_TIMES):
        return None
    if values[5] not in (0, 1, 2) or values[6] != BUGLE_STATUS_OUTGOING_DRAFT or values[7] not in (0, 1):
        return None
    if values[8] not in (0, 1) or not all(_text_or_none(values[i]) for i in MESSAGE_TEXT):
        return None
    if not all(isinstance(values[i], int) for i in MESSAGE_INTS):
        return None
    saved = values[4]
    return {"direction": "draft (not sent)", "thread": str(values[1]),
            "date_utc": _utc_ms(saved) if saved else ""}


def _drafts(chunk, start: int, rows: list[dict]) -> Iterator[AppDbCandidate]:
    for row in rows:
        values, rowid = row["values"], row["rowid"]
        conv = conversation_draft(values, rowid)
        if conv is not None:
            found = _candidate(chunk, start, "messages-draft-conversation", escape(conv["body"][:MAX_TEXT]),
                               len(row["payload"]), row["payload"], str(rowid))
            for key, item in conv.items():
                setattr(found, key, escape(item[:MAX_TEXT]))
            yield found
            continue
        msg = message_draft(values, rowid)
        if msg is None:
            continue
        saved = f"saved {msg['date_utc']}" if msg["date_utc"] else "saved time unknown"
        value = f"draft (not sent) in conversation {msg['thread']}, {saved}"
        found = _candidate(chunk, start, "messages-draft-message", escape(value[:MAX_TEXT]), len(row["payload"]),
                           row["payload"], str(rowid))
        for key, item in msg.items():
            setattr(found, key, item)
        yield found


# Chromium History and Shortcuts (Chromium main: components/history/core/browser/url_database.cc and
# visit_database.cc, components/omnibox/browser/shortcuts_database.cc, ui/base/page_transition_types.h).
_WEBKIT_UNIX = 11644473600 * 1_000_000          # microseconds from 1601-01-01 to 1970-01-01
WEBKIT_EARLIEST = _WEBKIT_UNIX + 1420070400 * 1_000_000   # 2015-01-01 UTC
WEBKIT_LATEST = _WEBKIT_UNIX + 2208988800 * 1_000_000     # 2040-01-01 UTC
URL_STARTS = ("http://", "https://", "chrome://", "chrome-native://", "file://", "content://", "about:")
CORE_TRANSITIONS = ("link", "typed", "auto bookmark", "auto subframe", "manual subframe", "generated",
                    "auto toplevel", "form submit", "reload", "keyword", "keyword generated")
TRANSITION_QUALIFIERS = ((0x00800000, "blocked"), (0x01000000, "forward or back"),
                         (0x02000000, "from the address bar"), (0x04000000, "home page"), (0x08000000, "from API"),
                         (0x10000000, "chain start"), (0x20000000, "chain end"), (0x40000000, "client redirect"),
                         (0x80000000, "server redirect"))


def _int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _webkit(value) -> bool:
    return _int(value) and WEBKIT_EARLIEST <= value <= WEBKIT_LATEST


def _webkit_text(value) -> str:
    from .interpret import webkit_utc
    return webkit_utc(value) or ""


def transition_words(value) -> str | None:
    """A Chromium page transition in words, or None when it is not a valid one."""
    if not _int(value):
        return None
    value &= 0xFFFFFFFF
    core, qualifiers = value & 0xFF, value & 0xFFFFFF00
    known = sum(bit for bit, _ in TRANSITION_QUALIFIERS)
    if core >= len(CORE_TRANSITIONS) or qualifiers & ~known:
        return None
    return "; ".join([CORE_TRANSITIONS[core]] + [word for bit, word in TRANSITION_QUALIFIERS if value & bit])


def chrome_url(values: list, rowid: int) -> dict | None:
    """A row with the shape of Chromium's History urls table, or None."""
    if len(values) != 7:
        return None
    rid, url, title, visits, typed, last, hidden = values
    if rid is not None and rid != rowid:
        return None
    if not isinstance(url, str) or not url.startswith(URL_STARTS) or not _text_or_none(title):
        return None
    if not (_int(visits) and 0 <= visits <= 1_000_000 and _int(typed) and 0 <= typed <= 1_000_000):
        return None
    if not _webkit(last) or hidden not in (0, 1):
        return None
    return {"url": url, "body": title or "", "date_utc": _webkit_text(last), "visits": visits, "typed": typed}


def chrome_visit(values: list, rowid: int) -> dict | None:
    """A row with the shape of Chromium's History visits table (10 to 18 columns), or None."""
    if not 10 <= len(values) <= 18:
        return None
    rid, url_id, when, from_visit, referrer, transition, segment, duration, typed_score, opener = values[:10]
    if rid is not None and rid != rowid:
        return None
    if not (_int(url_id) and url_id > 0 and _webkit(when)):
        return None
    if not all(v is None or (_int(v) and v >= 0) for v in (from_visit, segment, opener)):
        return None
    if not _text_or_none(referrer) or not (_int(duration) and duration >= 0) or typed_score not in (0, 1):
        return None
    words = transition_words(transition)
    if words is None:
        return None
    return {"url_id": url_id, "date_utc": _webkit_text(when), "direction": words}


def chrome_search_term(values: list) -> dict | None:
    """A row with the shape of Chromium's keyword_search_terms table, or None."""
    if len(values) != 4:
        return None
    keyword, url_id, term, normal = values
    if not (_int(keyword) and keyword > 0 and _int(url_id) and url_id > 0):
        return None
    if not isinstance(term, str) or not _has_text(term) or normal != " ".join(term.lower().split()):
        return None
    return {"url_id": url_id, "body": term}


def omnibox_shortcut(values: list) -> dict | None:
    """A row with the shape of Chromium's omni_box_shortcuts table, or None."""
    if len(values) != 14:
        return None
    sid, text, _fill, url, doc_type, *_middle, transition, kind, keyword, last, hits = values
    if not (isinstance(sid, str) and len(sid) == 36 and sid.count("-") == 4):
        return None
    if not isinstance(text, str) or not isinstance(url, str) or not url.startswith(URL_STARTS):
        return None
    if not all(_int(v) for v in (doc_type, transition, kind)) or not _text_or_none(keyword):
        return None
    if not _webkit(last) or not (_int(hits) and hits >= 0):
        return None
    return {"url": url, "body": text, "date_utc": _webkit_text(last), "hits": hits}


def _chrome(chunk, start: int, row: dict) -> AppDbCandidate | None:
    """A Chromium History or Shortcuts candidate for this row, or None."""
    values, rowid, payload = row["values"], row["rowid"], row["payload"]
    found = chrome_url(values, rowid)
    if found:
        value = (f"{found['url']} | {found['body']} | visits {found['visits']}, typed {found['typed']}, "
                 f"last visit {found['date_utc']}")
        kind = "chrome-url-row"
    elif (found := omnibox_shortcut(values)):
        value = f"typed \"{found['body']}\" and chose {found['url']}, last used {found['date_utc']}, {found['hits']} uses"
        kind = "omnibox-shortcut"
    elif (found := chrome_search_term(values)):
        value = f"search term \"{found['body']}\" (URL id {found['url_id']})"
        kind = "chrome-search-term"
    elif (found := chrome_visit(values, rowid)):
        value = f"visit at {found['date_utc']} to URL id {found['url_id']}, {found['direction']}"
        kind = "chrome-visit"
    else:
        return None
    candidate = _candidate(chunk, start, kind, escape(value[:MAX_TEXT]), len(payload), payload, str(rowid))
    for key in ("url", "body", "date_utc", "direction"):
        if key in found:
            setattr(candidate, key, escape(found[key][:MAX_TEXT]))
    candidate.url_id = found.get("url_id")
    candidate.full_url = found.get("url", "")
    return candidate


def join_chrome(held: list[AppDbCandidate], urls: dict[int, set]) -> Iterator[AppDbCandidate]:
    """Give each held visit its URL and each held search term its URL and time, from the urls rows by id."""
    from urllib.parse import unquote_plus
    for candidate in held:
        rows = urls.get(candidate.url_id, set())
        if candidate.kind == "chrome-visit":
            names = {url for url, _ in rows}
            if len(names) == 1:
                candidate.url = escape(next(iter(names))[:MAX_TEXT])
                candidate.value = escape(f"{candidate.value}: {candidate.url}"[:MAX_TEXT])
            elif names:
                candidate.value = f"{candidate.value} (URL id {candidate.url_id} names {len(names)} URLs; not joined)"
            yield candidate
            continue
        term = " ".join(candidate.body.lower().split())
        match = sorted((when, url) for url, when in rows if when and term in " ".join(unquote_plus(url).lower().split()))
        if match:
            candidate.url = escape(match[-1][1][:MAX_TEXT])
            candidate.date_utc = match[-1][0]
            times = sorted({when for when, _ in match})
            candidate.value = escape(f"{candidate.value}: {candidate.url}, last visit {'; '.join(times)}"[:MAX_TEXT])
        else:
            candidate.value = f"{candidate.value}; no URL row with id {candidate.url_id} holding the term was found"
        yield candidate


def _scan_leaf(data: bytes, start: int) -> list[dict] | None:
    """All rows of a table b-tree leaf page, or None if anything fails to parse."""
    if start + 8 > len(data) or data[start] != 0x0D:
        return None   # also a 0x0D byte too near the end of the data to hold a page header
    cell_count = int.from_bytes(data[start + 3 : start + 5], "big")
    if cell_count < 1 or cell_count > MAX_CELLS:
        return None
    content = int.from_bytes(data[start + 5 : start + 7], "big")
    if content and (content < 8 + 2 * cell_count or content > MAX_PAYLOAD):
        return None
    if data[start + 7] > 60:
        return None
    array_end = 8 + 2 * cell_count
    rows = []
    for i in range(cell_count):
        ptr = int.from_bytes(data[start + 8 + 2 * i : start + 10 + 2 * i], "big")
        if ptr < array_end or ptr >= MAX_PAYLOAD:
            return None
        if content and ptr < content:
            return None
        row = _decode_cell(data, start, ptr)
        if row is None:
            return None
        rows.append(row)
    return rows


def _has_text(value: str) -> bool:
    """True when a text column holds at least one character that is not a control character (C0, DEL or
    C1), a space or the replacement character for bytes that are not UTF-8. Every other character counts,
    so the result does not depend on the Unicode version of the Python that runs it."""
    for ch in value:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code < 0xA0 or ch == "\ufffd" or ch.isspace():
            continue
        return True
    return False


def _scan_freeblocks(data: bytes, start: int) -> list[dict]:
    """Walk a validated SQLite leaf page's freeblock list for leftover printable text."""
    fb = int.from_bytes(data[start + 1 : start + 3], "big")
    if fb == 0:
        return []
    found = []
    seen = set()
    prev = 0
    while fb > 0 and len(seen) < 1024:
        if fb in seen or fb <= prev or fb < 8 or fb >= MAX_PAYLOAD:
            break
        if start + fb + 4 > len(data):
            break
        seen.add(fb)
        prev = fb
        next_fb = int.from_bytes(data[start + fb : start + fb + 2], "big")
        size = int.from_bytes(data[start + fb + 2 : start + fb + 4], "big")
        if size < 4 or fb + size > MAX_PAYLOAD or start + fb + size > len(data):
            break
        body = data[start + fb + 4 : start + fb + size]
        runs = [m.group(0).decode("ascii") for m in _FREEBLOCK_TEXT_RE.finditer(body)]
        runs = [r.strip() for r in runs if len(r.strip()) >= 4]
        if runs:
            found.append({"offset": fb, "size": size, "body": body, "texts": runs})
        fb = next_fb
    return found


def _candidate(chunk, start: int, kind: str, value: str, length: int, matched: bytes,
               rowid: str = "") -> AppDbCandidate:
    address = chunk.address + start
    return AppDbCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "pages", kind,
                          rowid, value, length, escape(matched[:MAX_TEXT].decode("utf-8", errors="replace")))


def _scan_pages(chunk, data: bytes) -> Iterator[AppDbCandidate]:
    pos = 0
    while True:
        i = data.find(MAGIC, pos)
        if i < 0:
            break
        pos = i + 1
        if chunk.owns(i) is False:
            continue
        fields = _header_fields(data, i)
        if fields is None:
            continue
        value = f"page size {fields['page_size']}, {ENCODING_NAMES[fields['encoding']]} text"
        yield _candidate(chunk, i, "database-header", value, 100, data[i : i + 40])
    pos = 0
    while True:
        i = data.find(b"\x0d", pos)
        if i < 0:
            break
        pos = i + 1
        if chunk.owns(i) is False:
            continue
        rows = _scan_leaf(data, i)
        if rows is None:
            continue
        yield from _drafts(chunk, i, rows)
        for row in rows:
            chrome = _chrome(chunk, i, row)
            if chrome is not None:
                yield chrome
                continue
            if row["blob_texts"]:
                yield _candidate(chunk, i, "table-row-blob-text", " | ".join(row["blob_texts"]),
                                 len(row["payload"]), row["payload"], str(row["rowid"]))
            if not row["texts"]:
                continue
            value = " | ".join(row["texts"])
            sms = sms_fields(row["values"])
            if sms is None:
                # A plain row is reported only when a text column holds something readable. A page of
                # small byte values can parse as a leaf page whose "text" is control characters only.
                if not any(_has_text(text) for text in row["texts"]):
                    continue
                yield _candidate(chunk, i, "table-row", value, len(row["payload"]), row["payload"],
                                 str(row["rowid"]))
                continue
            word = "to" if sms["direction"] != "received" else "from"
            value = f"{sms['direction']} {word} {sms['party'] or '(no number)'}, {sms['date_utc']}: {sms['body']}"
            found = _candidate(chunk, i, "sms-row", value, len(row["payload"]), row["payload"], str(row["rowid"]))
            for key, item in sms.items():
                setattr(found, key, escape(item[:MAX_TEXT]))
            yield found
        for fb in _scan_freeblocks(data, i):
            value = " | ".join(fb["texts"])[:MAX_TEXT]
            yield _candidate(chunk, i + fb["offset"], "deleted-freeblock", value, fb["size"], fb["body"])


def find_appdb(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = 16 * 1024 * 1024,
    overlap: int = 64 * 1024,
    progress=None,
) -> Iterator[AppDbCandidate]:
    """Yield each app database candidate once, in image order per form within each chunk; Chromium visits and
    search terms come last, once they have been joined to the urls rows."""
    unknown = [f for f in forms if f not in FORMS]
    if unknown:
        raise ValueError(f"unknown form(s) {unknown}; choose from {FORMS}")
    total, done = image.total_bytes, 0
    urls: dict[int, set] = {}
    held: list[AppDbCandidate] = []   # visits and search terms, joined to the urls rows once all are read
    for chunk in image.iter_chunks(chunk_size, overlap):
        data = chunk.data
        if "pages" in forms:
            for candidate in _scan_pages(chunk, data):
                if candidate.kind in ("chrome-visit", "chrome-search-term"):
                    held.append(candidate)
                    continue
                if candidate.kind == "chrome-url-row":
                    urls.setdefault(int(candidate.rowid), set()).add((candidate.full_url, candidate.date_utc))
                yield candidate
        done += chunk.own_end - chunk.own_start
        if progress:
            progress(done, total)
    yield from join_chrome(held, urls)
