"""Read the files collected from a phone's storage into records.

Every reader works on copies, never on the saved evidence files: a SQLite
database is copied with its ``-wal`` and ``-journal`` files into a temporary
folder before it is opened (SQLite applies a write-ahead log when it opens a
database, which would change the file). Each record keeps the file, the table
or XML element, the row and every column, and the values the profile marks
for matching with the RAM run.

The way XML elements become name and value pairs (the ``value`` attribute,
else ``num``, else the element's text) and the WebKit time conversion follow
Kai's reiko_acquisition (https://github.com/Kaito-Yuzus/reiko_acquisition,
``src/xml_parser.py`` and ``src/sqlite3_parser.py``). Binary XML, INI files,
the profile-driven columns, times and labels were added here.
"""

from __future__ import annotations

import datetime as _dt
import shutil
import sqlite3
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from . import abx
from .profile import Artefact, Table

MAX_ROWS = 200_000  # per table; more are counted but not read
SIDECARS = ("-wal", "-journal", "-shm")
EPOCH_1601 = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)
EPOCH_1970 = _dt.datetime(1970, 1, 1, tzinfo=_dt.timezone.utc)
PLAUSIBLE = (_dt.datetime(1995, 1, 1, tzinfo=_dt.timezone.utc), _dt.datetime(2100, 1, 1, tzinfo=_dt.timezone.utc))


@dataclass
class Record:
    artefact: str
    app: str
    category: str
    phone_path: str
    source: str  # the table, query name or XML element
    row: str
    fields: dict
    summary: str = ""
    time_utc: str = ""
    time_field: str = ""
    match: dict = field(default_factory=dict)  # kind -> list of values
    sensitive: list = field(default_factory=list)


@dataclass
class ReadResult:
    records: list[Record] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def convert_time(value, form: str) -> str:
    """ISO 8601 UTC text for a stored time, or "" when it is empty or outside 1995 to 2100."""
    try:
        number = int(float(value))
    except (TypeError, ValueError, OverflowError):  # OverflowError: infinity
        return ""
    if number <= 0:
        return ""
    try:
        if form == "webkit_us":  # microseconds since 1601 (Chrome, after reiko_acquisition's date_from_webkit)
            when = EPOCH_1601 + _dt.timedelta(microseconds=number)
        elif form == "unix_ms":
            when = EPOCH_1970 + _dt.timedelta(milliseconds=number)
        elif form == "unix_us":
            when = EPOCH_1970 + _dt.timedelta(microseconds=number)
        else:
            when = EPOCH_1970 + _dt.timedelta(seconds=number)
    except OverflowError:
        return ""
    if not PLAUSIBLE[0] <= when < PLAUSIBLE[1]:
        return ""
    return when.strftime("%Y-%m-%dT%H:%M:%S") + (f".{when.microsecond // 1000:03d}" if form != "unix_s" else "") + "Z"


def cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"[{len(bytes(value))} bytes of binary data]"
    return str(value)


def _finish(record: Record, times: dict, summary: list, match: dict, labels: dict, sensitive: list) -> Record:
    for column, meanings in labels.items():
        raw = record.fields.get(column)
        if raw is not None and str(raw) in meanings:
            record.fields[column + " (meaning)"] = meanings[str(raw)]
    for column, form in times.items():
        if column in record.fields:
            converted = convert_time(record.fields[column], form)
            if converted:
                record.fields[column + " (UTC)"] = converted
                if not record.time_utc:
                    record.time_utc, record.time_field = converted, column
    record.summary = " | ".join(str(record.fields[c]) for c in summary if str(record.fields.get(c, "")).strip())
    for column, kind in match.items():
        value = str(record.fields.get(column, "") or "").strip()
        if value and not (value.startswith("[") and value.endswith("bytes of binary data]")):
            record.match.setdefault(kind, []).append(value)
    record.sensitive = [c for c in sensitive if c in record.fields]
    return record


def _copy_database(path: Path, work: Path) -> Path:
    target = work / ("db-" + path.name.replace(" ", "_"))
    shutil.copyfile(path, target)
    for suffix in SIDECARS[:2]:  # the -shm index is rebuilt by SQLite and is not needed
        side = path.with_name(path.name + suffix)
        if side.is_file():
            shutil.copyfile(side, target.with_name(target.name + suffix))
    return target


def read_sqlite(path: Path, phone_path: str, artefact: Artefact, tables: list[Table]) -> ReadResult:
    result = ReadResult()
    if path.with_name(path.name + "-wal").is_file():
        result.notes.append(f"{phone_path}: read with its write-ahead log (-wal), as the app would see it")
    with tempfile.TemporaryDirectory(prefix="uf-phone-") as tmp:
        copy = _copy_database(path, Path(tmp))
        db = None
        try:
            db = sqlite3.connect(copy)
            db.execute("PRAGMA query_only = ON")
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except sqlite3.DatabaseError as error:
            if db is not None:
                db.close()  # on Windows an open connection stops the temporary folder being removed
            result.problems.append(f"{phone_path}: not a readable SQLite database ({error})")
            return result
        try:
            for table in tables:
                _read_table(db, table, phone_path, artefact, result)
        finally:
            db.close()
    return result


def _read_table(db, table: Table, phone_path: str, artefact: Artefact, result: ReadResult) -> None:
    where = f"{phone_path} {table.name}"
    try:
        if table.query:
            cursor = db.execute(table.query)
        else:
            present = [r[1] for r in db.execute(f'PRAGMA table_info("{table.table}")')]
            if not present:
                result.problems.append(f"{where}: no such table in this database")
                return
            wanted = table.columns or present
            missing = [c for c in wanted if c not in present]
            if missing:
                result.notes.append(f"{where}: columns not in this version of the table: {', '.join(missing)}")
            columns = [c for c in wanted if c in present]
            if not columns:
                result.problems.append(f"{where}: none of the listed columns is in the table")
                return
            select = ", ".join(f'"{c}"' for c in columns)
            cursor = db.execute(f'SELECT rowid AS "rowid ", {select} FROM "{table.table}"')
    except sqlite3.DatabaseError as error:
        result.problems.append(f"{where}: {error}")
        return
    names = [d[0] for d in cursor.description]
    count = 0
    for index, row in enumerate(cursor, 1):
        count += 1
        if count > MAX_ROWS:
            continue
        fields = {name: cell(value) for name, value in zip(names, row) if name != "rowid "}
        rowid = str(row[0]) if names[0] == "rowid " else str(index)
        record = Record(artefact.id, artefact.app, artefact.category, phone_path, table.name, rowid, fields)
        result.records.append(_finish(record, table.times, table.summary, table.match, table.labels, table.sensitive))
    if count > MAX_ROWS:
        result.problems.append(f"{where}: {count:,} rows; only the first {MAX_ROWS:,} were read")
    if table.note:
        result.notes.append(f"{where}: {table.note}")


def parse_xml(data: bytes) -> ET.Element:
    """Text or binary XML. Text with a DOCTYPE is refused (Android never writes one; it could hold entity tricks)."""
    if abx.is_abx(data):
        return abx.read(data)
    head = data[:4096].lower()
    if b"\0" in head:  # UTF-16 or UTF-32 text would hide a DOCTYPE from the check below; Android writes UTF-8
        raise ValueError("XML that is not UTF-8 is not read")
    if b"<\x21doctype" in head or b"<\x21entity" in data.lower():
        raise ValueError("XML with a DOCTYPE or ENTITY is not read")
    return ET.fromstring(data)


MAX_XML_DEPTH = 64  # nesting followed below a named element; deeper values read as empty
MAX_XML_ITEMS = 2_000_000  # elements visited for one file's records; nested record tags repeat their children


def _named_value(item: ET.Element, depth: int = 0) -> str:
    """reiko_acquisition's rule: the value attribute, else num, else the text, else empty."""
    for key in ("value", "num"):
        if item.get(key) is not None:
            return item.get(key)
    if len(item):
        if depth >= MAX_XML_DEPTH:
            return ""
        # each child is read once: reading it twice doubled the work at every level of nesting
        values = (_named_value(child, depth + 1) for child in item if child.get("name") is None)
        return " ".join(value for value in values if value)
    return (item.text or "").strip()


def read_xml(path: Path, phone_path: str, artefact: Artefact) -> ReadResult:
    result = ReadResult()
    settings = artefact.reader
    data = path.read_bytes()
    try:
        root = parse_xml(data)
    except (ValueError, ET.ParseError, abx.AbxError) as error:
        result.problems.append(f"{phone_path}: not readable as XML ({error})")
        return result
    if abx.is_abx(data):
        result.notes.append(f"{phone_path}: Android binary XML (ABX), decoded")
    tag = settings.get("record", "")
    rows: list[tuple[str, dict]] = []
    if tag:
        visited = 0
        for index, element in enumerate(root.iter(tag), 1):
            if visited > MAX_XML_ITEMS:
                result.problems.append(f"{phone_path}: more than {MAX_XML_ITEMS:,} elements inside its records; "
                                       f"only the first {index - 1:,} records were read")
                break
            fields = dict(element.attrib)
            for item in element.iter():
                visited += 1
                if item is not element and item.get("name") is not None:
                    fields.setdefault(item.get("name"), _named_value(item))
            rows.append((str(index), fields))
    else:
        index = 0
        for parent in root.iter():
            for item in parent:
                if item.get("name") is None:
                    continue
                index += 1
                rows.append((str(index), {"element": item.tag, "name": item.get("name"), "value": _named_value(item)}))
    for row, fields in rows:
        record = Record(artefact.id, artefact.app, artefact.category, phone_path, tag or root.tag, row, fields)
        result.records.append(_finish(record, settings.get("times", {}), settings.get("summary", []),
                                      settings.get("match", {}), {}, settings.get("sensitive", [])))
    return result


def read_ini(path: Path, phone_path: str, artefact: Artefact) -> ReadResult:
    """Bluetooth's bt_config.conf and similar: [section] then key = value lines."""
    result = ReadResult()
    settings = artefact.reader
    sections: list[dict] = []
    current: dict | None = None
    for line in path.read_bytes().decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = {"section": line[1:-1]}
            sections.append(current)
        elif "=" in line:
            key, _, value = line.partition("=")
            if current is None:
                current = {"section": ""}
                sections.append(current)
            current[key.strip()] = value.strip()
    for index, fields in enumerate(sections, 1):
        record = Record(artefact.id, artefact.app, artefact.category, phone_path, "section", str(index), fields)
        result.records.append(_finish(record, settings.get("times", {}), settings.get("summary", []),
                                      settings.get("match", {}), {}, settings.get("sensitive", [])))
    return result
