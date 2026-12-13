"""Collection profiles: JSON files that say what to collect from a phone and how to read it.

The default profile is ``unbreakableforensics/data/phone_profile.json``. A
profile lists artefacts; each has an ``id``, the ``app`` and ``category`` it
belongs to, a ``kind`` (``sqlite``, ``xml``, ``ini``, ``file`` or ``folder``)
and the absolute ``paths`` on the phone to collect. The last part of a path
may hold ``*`` wildcards. SQLite artefacts list ``tables`` to read; XML and INI
artefacts may say how to group values into records. Collecting more needs only
an edited copy of the JSON, passed with ``--profile``.

The idea of a single list of paths, files and storage names comes from Kai's
reiko_acquisition (https://github.com/Kaito-Yuzus/reiko_acquisition), whose
``kpi_evidence`` list in ``src/main.py`` is the source of most default entries.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from .. import jsonfile

PROFILE_FORMAT = "unbreakableforensics-phone-profile/1"
LINKS_FORMAT = "unbreakableforensics-links/1"
DATA = Path(__file__).resolve().parent.parent / "data"
DEFAULT_PROFILE = DATA / "phone_profile.json"
DEFAULT_LINKS = DATA / "phone_links.json"

KINDS = ("sqlite", "xml", "ini", "file", "folder")
TIME_FORMATS = ("unix_s", "unix_ms", "unix_us", "webkit_us")
MATCH_KINDS = ("text", "word", "phone", "url", "search", "wifi", "email")
NORMALISERS = ("text", "phone", "url", "ssid", "casefold", "exact")

# Absolute phone paths: printable characters only, no quotes, no parent references.
SAFE_PATH = re.compile(r"/[A-Za-z0-9 ._+,=\x40%~*/-]+")
SAFE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class ProfileError(ValueError):
    pass


@dataclass
class Table:
    name: str
    table: str = ""
    query: str = ""
    file: str = ""
    columns: list[str] = field(default_factory=list)
    times: dict[str, str] = field(default_factory=dict)
    summary: list[str] = field(default_factory=list)
    match: dict[str, str] = field(default_factory=dict)
    sensitive: list[str] = field(default_factory=list)
    labels: dict[str, dict[str, str]] = field(default_factory=dict)
    note: str = ""


@dataclass
class Artefact:
    id: str
    app: str
    category: str
    kind: str
    paths: list[str]
    tables: list[Table] = field(default_factory=list)
    reader: dict = field(default_factory=dict)  # the "xml" or "ini" settings
    sensitive: bool = False
    note: str = ""


@dataclass
class Profile:
    name: str
    description: str
    artefacts: list[Artefact]
    path: str
    sha256: str
    credit: str = ""

    def all_paths(self) -> list[str]:
        seen: list[str] = []
        for artefact in self.artefacts:
            for path in artefact.paths:
                if path not in seen:
                    seen.append(path)
        return seen


def _need(obj: dict, key: str, kind, where: str):
    if key not in obj:
        raise ProfileError(f"{where}: '{key}' is missing")
    value = obj[key]
    if not isinstance(value, kind):
        raise ProfileError(f"{where}: '{key}' should be {kind.__name__}")
    return value


def _strings(value, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ProfileError(f"{where}: should be a list of text values")
    return list(value)


def check_path(path: str, where: str) -> str:
    if not SAFE_PATH.fullmatch(path) or "/../" in path + "/" or "//" in path or path.endswith("/"):
        raise ProfileError(f"{where}: {repr(path)} is not an absolute phone path this tool accepts "
                           "(letters, digits, spaces and . _ + , = % ~ - * / only; no '..')")
    if "*" in path.rsplit("/", 1)[0]:
        raise ProfileError(f"{where}: {repr(path)} has a wildcard before the last part of the path")
    return path


def _table(obj: dict, where: str) -> Table:
    if not isinstance(obj, dict):
        raise ProfileError(f"{where}: should be an object")
    table = obj.get("table", "")
    query = obj.get("query", "")
    if not isinstance(table, str) or not isinstance(query, str):
        raise ProfileError(f"{where}: 'table' and 'query' should be text")
    if bool(table) == bool(query):
        raise ProfileError(f"{where}: give either 'table' or 'query'")
    if table and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table):
        raise ProfileError(f"{where}: table name {repr(table)} is not a plain SQLite name")
    if query and (not re.match(r"\s*SELECT\s", query, re.I) or ";" in query):
        raise ProfileError(f"{where}: a query must be a single SELECT")
    times = obj.get("times", {})
    if not isinstance(times, dict) or any(v not in TIME_FORMATS for v in times.values()):
        raise ProfileError(f"{where}: 'times' values must be one of {', '.join(TIME_FORMATS)}")
    match = obj.get("match", {})
    if not isinstance(match, dict) or any(v not in MATCH_KINDS for v in match.values()):
        raise ProfileError(f"{where}: 'match' values must be one of {', '.join(MATCH_KINDS)}")
    labels = obj.get("labels", {})
    if not isinstance(labels, dict) or not all(isinstance(v, dict) for v in labels.values()):
        raise ProfileError(f"{where}: 'labels' should map a column to {{value: label}}")
    return Table(
        name=str(obj.get("name") or table or "query"), table=table, query=query, file=str(obj.get("file", "")),
        columns=_strings(obj.get("columns", []), where + " columns"), times=dict(times),
        summary=_strings(obj.get("summary", []), where + " summary"), match=dict(match),
        sensitive=_strings(obj.get("sensitive", []), where + " sensitive"),
        labels={k: {str(a): str(b) for a, b in v.items()} for k, v in labels.items()}, note=str(obj.get("note", "")))


def _reader(obj, where: str) -> dict:
    if obj is None:
        return {}
    if not isinstance(obj, dict):
        raise ProfileError(f"{where}: should be an object")
    match = obj.get("match", {})
    if not isinstance(match, dict) or any(v not in MATCH_KINDS for v in match.values()):
        raise ProfileError(f"{where}: 'match' values must be one of {', '.join(MATCH_KINDS)}")
    times = obj.get("times", {})
    if not isinstance(times, dict) or any(v not in TIME_FORMATS for v in times.values()):
        raise ProfileError(f"{where}: 'times' values must be one of {', '.join(TIME_FORMATS)}")
    return {"record": str(obj.get("record", "")), "summary": _strings(obj.get("summary", []), where + " summary"),
            "match": dict(match), "times": dict(times), "sensitive": _strings(obj.get("sensitive", []), where + " sensitive")}


def parse_profile(data: dict, path: str = "", digest: str = "") -> Profile:
    if not isinstance(data, dict):
        raise ProfileError("a profile is a JSON object")
    if data.get("format") != PROFILE_FORMAT:
        raise ProfileError(f"'format' should be {repr(PROFILE_FORMAT)}")
    artefacts = []
    seen = set()
    for index, obj in enumerate(_need(data, "artefacts", list, "profile"), 1):
        where = f"artefact {index}"
        if not isinstance(obj, dict):
            raise ProfileError(f"{where}: should be an object")
        ident = _need(obj, "id", str, where)
        where = f"artefact {repr(ident)}"
        if not SAFE_ID.fullmatch(ident) or ident in seen:
            raise ProfileError(f"{where}: ids are lower-case letters, digits and '-', and each is used once")
        seen.add(ident)
        kind = _need(obj, "kind", str, where)
        if kind not in KINDS:
            raise ProfileError(f"{where}: kind must be one of {', '.join(KINDS)}")
        paths = [check_path(p, where) for p in _strings(_need(obj, "paths", list, where), where + " paths")]
        if not paths:
            raise ProfileError(f"{where}: give at least one path")
        if not isinstance(obj.get("tables", []), list):
            raise ProfileError(f"{where}: 'tables' should be a list")
        tables = [_table(t, f"{where} table {i}") for i, t in enumerate(obj.get("tables", []), 1)]
        if tables and kind != "sqlite":
            raise ProfileError(f"{where}: only sqlite artefacts have tables")
        artefacts.append(Artefact(
            id=ident, app=str(obj.get("app", ident)), category=str(obj.get("category", "Other")), kind=kind,
            paths=paths, tables=tables, reader=_reader(obj.get(kind) if kind in ("xml", "ini") else None, where),
            sensitive=bool(obj.get("sensitive", False)), note=str(obj.get("note", ""))))
    return Profile(name=str(data.get("name", "")), description=str(data.get("description", "")),
                   artefacts=artefacts, path=path, sha256=digest, credit=str(data.get("credit", "")))


def load_profile(path: str | Path | None = None) -> Profile:
    path = Path(path) if path else DEFAULT_PROFILE
    try:
        raw = path.read_bytes()
        data = jsonfile.loads(raw.decode("utf-8"))
    except OSError as error:
        raise ProfileError(f"cannot read {path}: {error.strerror or error}") from None
    except (ValueError, RecursionError) as error:
        raise ProfileError(f"{path} is not valid JSON: {error}") from None
    return parse_profile(data, str(path), hashlib.sha256(raw).hexdigest())


@dataclass
class LinkKind:
    name: str
    label: str
    normalise: str
    partial: bool
    ram: list[tuple[str, list[str]]]


@dataclass
class Links:
    kinds: dict[str, LinkKind]
    partial_min_length: int
    path: str
    sha256: str


def parse_links(data: dict, path: str = "", digest: str = "") -> Links:
    if not isinstance(data, dict) or data.get("format") != LINKS_FORMAT:
        raise ProfileError(f"a links file is a JSON object whose 'format' is {repr(LINKS_FORMAT)}")
    kinds = {}
    for name, obj in _need(data, "kinds", dict, "links").items():
        where = f"links kind {repr(name)}"
        if name not in MATCH_KINDS:
            raise ProfileError(f"{where}: not one of {', '.join(MATCH_KINDS)}")
        if not isinstance(obj, dict):
            raise ProfileError(f"{where}: should be an object")
        normalise = obj.get("normalise", "exact")
        if normalise not in NORMALISERS:
            raise ProfileError(f"{where}: 'normalise' must be one of {', '.join(NORMALISERS)}")
        ram = []
        for entry in _need(obj, "ram", list, where):
            if not isinstance(entry, dict) or not isinstance(entry.get("finder"), str):
                raise ProfileError(f"{where}: each 'ram' entry needs a 'finder'")
            ram.append((entry["finder"], _strings(entry.get("fields", []), where + " fields")))
        kinds[name] = LinkKind(name, str(obj.get("label", name)), normalise, bool(obj.get("partial", False)), ram)
    minimum = data.get("partial_min_length", 12)
    if not isinstance(minimum, int) or minimum < 4:
        raise ProfileError("links: 'partial_min_length' should be a whole number of at least 4")
    return Links(kinds, minimum, path, digest)


def load_links(path: str | Path | None = None) -> Links:
    path = Path(path) if path else DEFAULT_LINKS
    try:
        raw = path.read_bytes()
        data = jsonfile.loads(raw.decode("utf-8"))
    except OSError as error:
        raise ProfileError(f"cannot read {path}: {error.strerror or error}") from None
    except (ValueError, RecursionError) as error:
        raise ProfileError(f"{path} is not valid JSON: {error}") from None
    return parse_links(data, str(path), hashlib.sha256(raw).hexdigest())
