"""Messages by app: notification messages, SQLite rows in each app's own memory, and heap objects.

Three sources, each read from a process through its own page tables in address order (``javaobjects``):

- notification messages: the Bundles of ``Notification.MessagingStyle.Message`` (keys ``text``, ``time``,
  ``sender``, ``sender_person``, ``type``, ``uri``) inside a notification's ``android.messages`` array, with the
  notification's package and ``android.conversationTitle``
  (https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/app/Notification.java,
  https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/app/Person.java).
  The sender is the name the app put in the message. MessagingStyle leaves the sender out for the device
  user's own messages, so a whole Bundle with no sender is labelled that way, as the app's own statement.
- database rows: SQLite table leaf pages (https://www.sqlite.org/fileformat2.html) in a messaging app's own
  process. The page cache puts each page in a heap block, so a page is split over physical frames that are
  not next to each other. Read in the process's address order, the page is whole again. Named row types:
  Telegram ``messages_v2`` (https://github.com/DrKLO/Telegram/blob/master/TMessagesProj/src/main/java/org/telegram/messenger/MessagesStorage.java),
  AOSP Messaging ``parts`` and ``messages`` as in bugle_db
  (https://android.googlesource.com/platform/packages/apps/Messaging/+/de315b7/src/com/android/messaging/datamodel/DatabaseHelper.java,
  .../datamodel/data/MessageData.java), and Android's SMS table in the phone process (``appdb.sms_fields``).
  WhatsApp, Snapchat, Signal, Instagram, Messenger and Facebook publish no schema I can cite, so their rows are shown with their
  columns not named: a row is kept when it holds a text of two words or more and a millisecond time.
- heap objects: an object whose reference fields point to hash-checked Java strings and which holds a
  millisecond time, where one string has two words or more and at least two objects with the same class word have the time at the same offset.
  App classes are obfuscated, so the class is not named, and which string is the message body is not known.

A record shows that bytes with this structure were in memory at capture time. It does not show that a
message was sent, delivered or read. A sender or recipient is given only where the record names it, never
from what lies near it. Unknown values stay unknown.
"""

from __future__ import annotations

import collections
import re
import struct
from array import array
from dataclasses import dataclass

from .. import appdb
from . import javaobjects as jo

APPS = (("com.whatsapp.w4b", "WhatsApp Business", "whatsapp-business"),
        ("com.whatsapp", "WhatsApp", "whatsapp"),
        ("org.telegram.messenger", "Telegram", "telegram"),
        ("com.google.android.apps.messaging", "Google Messages", "google-messages"),
        ("com.snapchat.android", "Snapchat", "snapchat"),
        ("org.thoughtcrime.securesms", "Signal", "signal"),
        ("com.instagram.android", "Instagram", "instagram"),
        ("com.facebook.orca", "Messenger", "messenger"),
        ("com.facebook.katana", "Facebook", "facebook"),
        ("com.android.phone", "Android SMS store (telephony provider)", "sms-store"))
SLUGS = {name: slug for _package, name, slug in APPS}
OTHER, UNKNOWN = "message-other-app", "message-unknown-app"
LABELS = {f"message-{slug}": f"{name}" for _package, name, slug in APPS}
LABELS[OTHER] = "Other apps (notification messages)"
LABELS[UNKNOWN] = "App not known (notification messages with no package)"
MIN_S, MAX_S = jo.MIN_MS // 1000, jo.MAX_MS // 1000
# shortcut: a message must hold two words, so one-word messages are missed. Without it the rows and objects of
# WorkManager, SQL statements and enum names fill the table. Revisit with a planted messaging test.
WORDS = re.compile(r"[^\W\d_]{2,}[,.!?]?\s+\S*[^\W\d_]")  # privacy-check: allow
SQL = ("SELECT", "PRAGMA", "CREATE", "INSERT", "UPDATE", "DELETE", "WITH", "DROP", "ALTER", "BEGIN")
HEAP_WINDOW = 64           # bytes from an object's header to its time field
AOSP_STATUS = {**{n: "outgoing" for n in range(1, 10)}, 3: "draft (not sent)",
               **{n: "incoming" for n in range(100, 108)}}


def wordy(text: str) -> bool:
    """Text with two words that is not an SQL statement."""
    return bool(WORDS.search(text)) and not text.lstrip().upper().startswith(SQL)


def app_for(process_name: str) -> str:
    """The app a process belongs to, from its package name (``package`` or ``package:service``)."""
    package = (process_name or "").split(":")[0]
    return next((name for prefix, name, _slug in APPS if package == prefix), "")


def kind_for_app(app: str) -> str:
    return f"message-{SLUGS[app]}" if app in SLUGS else OTHER


# --- notification messages --------------------------------------------------------------------------


@dataclass
class NoteMessage:
    offset: int
    size: int
    text: str
    time_ms: int
    sender: str
    complete: bool
    package: str = ""
    conversation: str = ""
    attachment: str = ""

    @property
    def direction(self) -> str:
        if self.sender:
            return f"from {self.sender}, as the app labelled it"
        if self.complete:
            return "from the device user, as the app labelled it (MessagingStyle gives no sender)"
        return ""


def notification_messages(data) -> list:
    """MessagingStyle message Bundles, each with the package and conversation of the notification holding it.

    The holder is the Bundle whose own walk holds ``android.messages`` and whose stated length covers the
    message: the array is inside it, so this is containment, not nearness."""
    found, holders = [], []
    position = data.find(b"BNDL")
    while position >= 0:
        if position % 4 == 0:
            entries, complete, end = jo._walk_bundle(data, position)
            entries = entries or {}
            if "android.messages" in entries or "android.messages.historic" in entries:
                title = entries.get("android.conversationTitle") or entries.get("android.title")
                holders.append((position, end, title if isinstance(title, str) else ""))
            text, ms = entries.get("text"), entries.get("time")
            if isinstance(text, str) and text and jo.plausible_ms(ms):
                sender = entries.get("sender_person") or entries.get("sender")
                message = NoteMessage(position - 4, min(end, len(data)) - (position - 4), text, ms,
                                      sender if isinstance(sender, str) else "", complete)
                mime, uri = entries.get("type"), entries.get("uri")
                if isinstance(mime, str) and mime:
                    message.attachment = f"{mime} {uri}" if isinstance(uri, str) else mime
                found.append(message)
        position = data.find(b"BNDL", position + 4)
    for message in found:
        inside = [h for h in holders if h[0] < message.offset and message.offset + message.size <= h[1]]
        if inside:
            magic, _end, title = max(inside)
            message.conversation = title
            message.package = jo.origin(data, magic)[0]
    return found


# --- database rows -----------------------------------------------------------------------------------


def _ints(values, *indexes) -> bool:
    return all(isinstance(values[i], int) and not isinstance(values[i], bool) for i in indexes)


def _tl_strings(blob: bytes) -> list:
    """Printable TL strings in a serialised Telegram object: a length byte (or 254 and three bytes), padded to 4."""
    found, position = [], 0
    while position + 4 <= len(blob):
        length, start = blob[position], position + 1
        if length == 254:
            length, start = int.from_bytes(blob[position + 1:position + 4], "little"), position + 4
        raw = blob[start:start + length]
        if 2 <= length < 1 << 16 and len(raw) == length:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = ""
            if text and text.isprintable() and appdb._has_text(text):
                found.append(text)
                position = (start + length + 3) & ~3
                continue
        position += 4
    return found


def telegram_row(values: list):
    """messages_v2: mid, uid, read_state, send_state, date (seconds), data, out, ttl, ..."""
    if len(values) < 8 or not _ints(values, 0, 1, 2, 3, 4) or not isinstance(values[5], bytes):
        return None
    if values[6] not in (0, 1) or not MIN_S <= values[4] <= MAX_S:
        return None
    texts = _tl_strings(values[5])
    return {"row_type": "Telegram messages_v2", "text": " | ".join(texts), "time_ms": values[4] * 1000,
            "direction": f"{'outgoing' if values[6] else 'incoming'} (out column {values[6]})",
            "read_state": str(values[2]), "conversation": str(values[1]),
            "detail": f"Telegram messages_v2 row, message id {values[0]}, dialog {values[1]}, send_state "
                      f"{values[3]}. Text read from the TL strings in the data column"}


def bugle_part(values: list):
    """AOSP Messaging parts: _id, message_id, text, uri, content_type, width, height, timestamp, conversation_id."""
    if len(values) < 9 or not _ints(values, 1, 5, 6, 8) or not isinstance(values[4], str):
        return None
    if not all(v is None or isinstance(v, str) for v in values[2:4]) or "/" not in values[4]:
        return None
    if not (values[7] is None or appdb._plausible_ms(values[7])):
        return None
    text = values[2] or ""
    attachment = f"{values[4]} {values[3]}" if values[3] else ""
    if not appdb._has_text(text) and not attachment:
        return None
    return {"row_type": "bugle parts", "text": text, "time_ms": values[7] or None, "direction": "",
            "read_state": "", "conversation": str(values[8]), "attachment": attachment,
            "detail": f"AOSP Messaging parts row, message row {values[1]}, content type {values[4]}"}


def bugle_message(values: list):
    """AOSP Messaging messages (19 columns): the text is in parts, the direction is the status column."""
    if len(values) < 19 or not _ints(values, 1, 3, 4, 5, 6) or values[7] not in (0, 1) or values[8] not in (0, 1):
        return None
    if values[6] not in AOSP_STATUS or not (appdb._plausible_ms(values[3]) and appdb._plausible_ms(values[4])):
        return None
    if not (values[9] is None or isinstance(values[9], str)) or not (values[2] is None or isinstance(values[2], int)):
        return None
    sender = "not stated" if values[2] is None else f"participant row {values[2]}"
    return {"row_type": "bugle messages", "text": "", "time_ms": values[4] or values[3] or None,
            "direction": f"{AOSP_STATUS[values[6]]} (status {values[6]})",
            "read_state": f"read {values[8]}, seen {values[7]}", "conversation": str(values[1]),
            "detail": f"AOSP Messaging messages row, sender {sender} (a row number, not a name), sent "
                      f"{jo.utc(values[3]) or 'not set'}, received {jo.utc(values[4]) or 'not set'}. "
                      "The text is held in the parts table"}


def sms_row(values: list):
    fields = appdb.sms_fields(values)
    if fields is None:
        return None
    party = fields["party"]
    return {"row_type": "Android SMS table", "text": fields["body"], "time_ms": values[4],
            "direction": fields["direction"], "read_state": f"read {fields['read']}", "conversation": fields["thread"],
            "sender": party if fields["direction"] == "received" else "",
            "recipient": party if fields["direction"] != "received" else "",
            "detail": f"Android SMS table row, address {party or 'empty'} (the type column says "
                      f"{fields['direction']})"}


def unnamed_row(values: list):
    texts = [v for v in values if isinstance(v, str) and appdb._has_text(v)]
    if not any(wordy(t) for t in texts):
        return None
    times = [v for v in values if isinstance(v, int) and not isinstance(v, bool) and jo.plausible_ms(v)]
    if not texts or not times:
        return None
    return {"row_type": "columns not named", "text": " | ".join(texts), "time_ms": times[0], "direction": "",
            "read_state": "", "conversation": "",
            "detail": "row with its columns not named (no published schema). The time is the first column "
                      "that reads as a millisecond time"}


DECODERS = {"Telegram": (telegram_row,), "Google Messages": (bugle_part, bugle_message),
            "Android SMS store (telephony provider)": (sms_row,)}
NAMED_ONLY = {"Android SMS store (telephony provider)"}   # the phone process holds many other tables


def database_rows(data, app: str):
    """(page offset, row length, rowid, fields) for each message-shaped row on a leaf page in ``data``."""
    decoders = DECODERS.get(app, ())
    position = data.find(b"\x0d")
    while position >= 0:
        rows = appdb._scan_leaf(data, position)
        for row in rows or ():
            fields = next((f for f in (d(row["values"]) for d in decoders) if f), None)
            if fields is None and app not in NAMED_ONLY:
                fields = unnamed_row(row["values"])
            if fields:
                yield position, len(row["payload"]), row["rowid"], fields
        position = data.find(b"\x0d", position + 1)


# --- heap objects ------------------------------------------------------------------------------------


@dataclass
class HeapMessage:
    offset: int
    klass: int
    texts: list
    time_ms: int
    hashed: bool
    group: int = 0


def heap_messages(data, base: int, klass: int) -> list:
    """Objects of one class (two or more) holding string references and a millisecond time at one offset."""
    strings = {base + s.offset: s for s in jo.iter_strings(data, klass, base)}
    start = -base % 8
    words = array("Q")
    words.frombytes(bytes(data[start:start + (len(data) - start) // 8 * 8]))
    if struct.pack("=H", 1) != struct.pack("<H", 1):
        words.byteswap()
    candidates = []
    for index, value in enumerate(words):
        if not jo.MIN_MS <= value <= jo.MAX_MS:
            continue
        time_at = start + 8 * index
        for header in range(time_at - 8, max(time_at - HEAP_WINDOW, 0) - 1, -8):
            word = jo.u32(data, header)
            if not word or word % 8 or word == klass or jo.u32(data, header + 4) != 0:
                continue
            texts = []
            for slot in range(header + 8, time_at, 4):
                found = strings.get(jo.u32(data, slot))
                if found and found.offset != header:
                    texts.append(found)
            if texts and any(wordy(t.text) for t in texts):
                candidates.append((header, word, time_at - header, texts, value))
    groups = collections.Counter((word, gap) for _h, word, gap, _t, _v in candidates)
    best = {}
    for header, word, gap, texts, value in candidates:
        size = groups[(word, gap)]
        if size >= 2 and (header not in best or size > best[header].group):
            best[header] = HeapMessage(header, word, [t.text for t in texts], value,
                                       all(t.stored_hash for t in texts), size)
    return [best[key] for key in sorted(best)]


# --- findings ----------------------------------------------------------------------------------------


def _finding(app, source, text, detail, confidence, basis, time_ms, place, length, **extra):
    kind = kind_for_app(app) if app else UNKNOWN
    fields = {"app": app or "not known", "source_kind": source, "sender": "", "recipient": "", "conversation": "",
              "direction": "", "read_state": "", "attachment": "", "row_type": ""}
    fields.update({key: value for key, value in extra.items() if value is not None})
    return jo.Finding(kind, text, f"{source}: {detail}", confidence, basis, jo.utc(time_ms), length=length,
                      extra=fields, **place)


def decode_buffer(data, own_end: int, va: int, where, klass, app: str, region: str) -> list:
    """Message records in one buffer of one process. ``where(offset, length)`` gives the place fields."""
    finds = []
    for message in notification_messages(data):
        if message.offset >= own_end:
            continue
        owner = app_for(message.package) or message.package
        detail = (f"MessagingStyle message in a notification of {message.package or 'a package not read'}, "
                  f"sender {message.sender or 'not stated'}")
        finds.append(_finding(owner, "notification", message.text, detail, "high" if message.complete else "medium",
                              "process page tables, Parcel structure", message.time_ms,
                              where(message.offset, message.size), message.size, sender=message.sender,
                              conversation=message.conversation, direction=message.direction,
                              attachment=message.attachment))
    if not app:
        return finds
    for page, length, rowid, fields in database_rows(data, app):
        if page >= own_end:
            continue
        named = fields["row_type"] != "columns not named"
        finds.append(_finding(app, "database row", fields["text"] or (f"attachment: {fields['attachment']}"
                                                                      if fields.get("attachment") else ""),
                              f"{fields['detail']}, rowid {rowid}", "high" if named else "medium",
                              "SQLite leaf page read in the process's address order", fields["time_ms"],
                              where(page, length), length,
                              **{key: fields.get(key) for key in ("sender", "recipient", "conversation", "direction",
                                                                  "read_state", "attachment", "row_type")}))
    if klass is not None and "dalvik" in region and app not in NAMED_ONLY:
        for item in heap_messages(data, va, klass):
            if item.offset >= own_end:
                continue
            detail = (f"object of class word {item.klass:#x} ({item.group} objects of this class hold a time at "
                      f"the same offset) holding {len(item.texts)} string(s). The class is not named, so which "
                      "string is the message body, and who sent it, is not known")
            finds.append(_finding(app, "heap object", " | ".join(item.texts), detail,
                                  # low until a heap object is confirmed against an answer key (review)
                                  "low", "process page tables, by reference",
                                  item.time_ms, where(item.offset, HEAP_WINDOW), HEAP_WINDOW,
                                  row_type="heap object"))
    return finds
