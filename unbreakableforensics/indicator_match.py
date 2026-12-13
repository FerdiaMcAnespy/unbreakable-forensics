"""Match indicators against the rows the tool reads for each process.

This module takes records (plain values, as the tool read them) and indicator
files already parsed by indicator_file.py, and returns hits. It never opens the
memory image, a capture or the network, as process_indicators.py does not.
It is used by indicator_outputs.py, report_indicators.py and phone/storage_indicators.py.

Rules. Every rule is equality
between strings after the steps written here and no others. No pattern or
expression is built from an indicator value.

Package name (app:id), strongest first:
  package folder in a path: the value equals the package part of a folder in one
    of these layouts: /data/data/PKG, /data/user/N/PKG, /data/user_de/N/PKG, and
    the code folder /data/app/PKG-SUFFIX or /data/app/~~RANDOM/PKG-SUFFIX.
    Checked against AOSP source on 2 December 2026 at tag android-14.0.0_r1
    (opened, with line numbers; URL prefix https://android.googlesource.com/platform/):
      frameworks/native/+/refs/tags/android-14.0.0_r1/cmds/installd/utils.cpp
        lines 120-125 (create_data_user_ce_package_path: CE path, "/", PKG),
        150-155 (the same for user_de), 157-166 (create_data_path: "/data" for
        internal storage), 180-193 (create_data_user_ce_path: "/data/data" when
        that is a directory and the user is 0, else "/data/user/N"), 196-199
        ("/data/user_de/N").
      frameworks/base/+/refs/tags/android-14.0.0_r1/services/core/java/com/android/server/pm/PackageManagerServiceUtils.java
        lines 1292-1320 (getNextCodePath: "~~" + random, then PKG, "-", random;
        tryParsePackageName cuts at the first "-"; the random text is URL-safe
        base64 and may hold "-", "_" and "=").
      frameworks/base/+/refs/tags/android-14.0.0_r1/services/core/java/com/android/server/pm/PackageManagerService.java
        lines 592-593 (RANDOM_DIR_PREFIX "~~", RANDOM_CODEPATH_PREFIX '-').
    Not verified: apps on an adopted volume (/mnt/expand/UUID/..., which
    create_data_path gives for a volume UUID) are not matched, and earlier
    releases (the flat /data/app/PKG-N folder) were not opened.
  process name: the value equals the text before ":" in the process name
    (apps.package_of).
  differs only in case: either of the above, equal only after lower-casing.
Process name (process:name):
  exact: the value equals comm, or the last part of the name, or the last part
    of exe_path. Case-sensitive.
  truncated: comm is exactly 15 bytes and equals the first 15 bytes of a longer
    value (the kernel cuts the name there; the rest is unknown).
File path (file:path): the value equals the whole path, or names a folder the
  path is inside (the path starts with the value and "/"). Never inside a
  component. Case-sensitive. File name (file:name): the value equals the last
  component.

A path the tool could not read is empty, or a sentence starting "unknown" or
"not read". It is never compared; the process is counted as unknown for the
path kinds instead. Each kind is in one of three states: checked, not checked
(with the reason) or, for one process, unknown (with the reason).

A hit is an indicator to investigate. It is never proof.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .apps import package_of

CHECKED = "checked"
NOT_CHECKED = "not checked"
UNKNOWN = "unknown"

HIT_NOTE = ("An indicator to investigate, not proof. This value from the indicator file equals a value the tool "
            "read from the RAM image. It does not show that the phone is compromised, that the app or process is "
            "malware, or that a connection was made.")
NAME_ONLY_NOTE = "by name only; a process chooses its own name"
TRUNCATED_NOTE = "truncated name: the rest is unknown"
CASE_NOTE = "equal only when upper and lower case are ignored; Android package names are case-sensitive"

# Kinds that are matched against the kernel's records, with the sentence for each.
CHECKED_KINDS = ("app:id", "process:name", "file:path", "file:name")

NOT_CHECKED_REASONS = {
    "domain-name:value": "text in memory is matched by a later step, not by the record matcher",
    "ipv4-addr:value": "text in memory is matched by a later step, not by the record matcher",
    "url:value": "text kinds beyond domains and addresses are not built",
    "email-addr:value": "text kinds beyond domains and addresses are not built",
    "android-property:name": "the property area is a read-only mapping the tool does not read",
    "configuration-profile:id": "an iOS record; not applicable to Android",
    "file:hashes.md5": "the tool computes no MD5 of files",
    "file:hashes.sha1": "the tool computes no SHA-1 of files",
    "file:hashes.sha256": "matched only against files pulled from phone storage; nothing is hashed from RAM",
    "app:cert.md5": "an app's signing certificate is not decoded from RAM",
    "app:cert.sha1": "an app's signing certificate is not decoded from RAM",
    "app:cert.sha256": "an app's signing certificate is not decoded from RAM",
}
NOT_CHECKED_DEFAULT = "this kind is not matched"

NO_HIT_TEMPLATE = ("No indicator from this file matched what the tool could read. That is not a clean result: "
                   "{n} kinds were not checked, zram is not decompressed, and a list only knows what its "
                   "authors published.")

TRUNCATE_AT = 15


@dataclass
class ProcessRecord:
    """What the tool read for one process. Empty text means unknown."""
    pid: int
    name: str = ""
    comm: str = ""
    exe_path: str = ""
    mapped_files: tuple = ()
    open_files: tuple = ()


@dataclass(frozen=True)
class Hit:
    pid: int
    process_name: str
    kind: str
    value: str
    basis: str
    subject: str
    matched_text: str
    strength: str
    note: str
    indicator_file: str
    indicator_file_sha256: str
    collections: tuple
    listed: str
    wording: str = HIT_NOTE


@dataclass(frozen=True)
class KindState:
    kind: str
    state: str
    reason: str
    indicators: int


@dataclass(frozen=True)
class UnknownItem:
    pid: int
    kind: str
    reason: str


@dataclass
class MatchResult:
    hits: list = field(default_factory=list)
    kind_states: list = field(default_factory=list)
    unknown: list = field(default_factory=list)
    processes: int = 0

    def not_checked_kinds(self) -> int:
        return sum(1 for s in self.kind_states if s.state == NOT_CHECKED)

    def summary(self) -> str:
        """The sentence for the whole run: the hit count, or the no-hit wording."""
        if self.hits:
            return ("%d hit(s). %s" % (len(self.hits), HIT_NOTE))
        return NO_HIT_TEMPLATE.format(n=self.not_checked_kinds())


def path_unknown(text) -> bool:
    """True when a path cell is empty or one of the tool's sentences saying it could not read the path."""
    value = (text or "").strip()
    return (not value) or value.lower().startswith(("unknown", "not read"))


def _last_part(text: str) -> str:
    return (text or "").rstrip("/").rsplit("/", 1)[-1]


def _components(path: str) -> list:
    return [p for p in path.split("/") if p]


def _code_folder_package(component: str) -> str:
    """The package part of a code folder name PKG-SUFFIX: the text before the first "-".

    A package name never holds "-", while the random suffix is URL-safe base64 and may (AOSP
    PackageManagerServiceUtils.tryParsePackageName cuts at the first "-")."""
    head, sep, tail = component.partition("-")
    return head if (sep and head and tail and not head.startswith("~~")) else ""


def package_folders(path: str) -> list:
    """Package names a path's app folder layout names, from the layouts in the module text."""
    parts = _components(path)
    names = []
    if len(parts) >= 3 and parts[0] == "data":
        if parts[1] == "data":
            names.append(parts[2])
        elif parts[1] in ("user", "user_de") and parts[2].isascii() and parts[2].isdigit() and len(parts) >= 4:
            names.append(parts[3])
        elif parts[1] == "app":
            # /data/app/PKG-SUFFIX, or /data/app/~~RANDOM/PKG-SUFFIX. Only the folder in that place
            # is a code folder; a file below it (split_config-en.apk) is not.
            if parts[2].startswith("~~"):
                code = _code_folder_package(parts[3]) if len(parts) >= 4 else ""
            else:
                code = _code_folder_package(parts[2])
            if code:
                names.append(code)
    return names


def _index(indicators, kind: str) -> dict:
    table = {}
    for item in indicators:
        if item[0].kind == kind:
            table.setdefault(item[0].value, []).append(item)
    return table


def _lower_index(table: dict) -> dict:
    out = {}
    for value, items in table.items():
        out.setdefault(value.lower(), []).extend(items)
    return out


def _paths(record: ProcessRecord):
    """Known (subject, path) pairs for a record."""
    pairs = []
    if not path_unknown(record.exe_path):
        pairs.append(("exe_path", record.exe_path.strip()))
    for text in record.mapped_files or ():
        if not path_unknown(text):
            pairs.append(("mapped file", text.strip()))
    for text in record.open_files or ():
        if not path_unknown(text):
            pairs.append(("open file", text.strip()))
    return pairs


def match_records(records, indicator_files) -> MatchResult:
    """Match the records against the parsed indicator files. Returns hits, kind states and unknowns."""
    records = list(records)
    flat = []   # (Indicator, file)
    for ifile in indicator_files:
        for ind in ifile.indicators:
            flat.append((ind, ifile))
    result = MatchResult(processes=len(records))

    counts = {}
    for ind, _ in flat:
        counts[ind.kind] = counts.get(ind.kind, 0) + 1
    for kind in sorted(counts):
        if kind in CHECKED_KINDS:
            result.kind_states.append(KindState(kind, CHECKED, "", counts[kind]))
        else:
            result.kind_states.append(KindState(kind, NOT_CHECKED,
                                                NOT_CHECKED_REASONS.get(kind, NOT_CHECKED_DEFAULT), counts[kind]))

    packages = _index(flat, "app:id")
    packages_lower = _lower_index(packages)
    process_names = _index(flat, "process:name")
    truncated = {}
    for value, items in process_names.items():
        raw = value.encode("utf-8", "replace")
        if len(raw) > TRUNCATE_AT:
            truncated.setdefault(raw[:TRUNCATE_AT], []).extend(items)
    file_paths = _index(flat, "file:path")
    file_paths_folder = {}
    for value, items in file_paths.items():
        stripped = value.rstrip("/")
        if stripped:
            file_paths_folder.setdefault(stripped, []).extend(items)
    file_names = _index(flat, "file:name")

    seen = set()

    def add(record, item, basis, subject, matched, strength, note):
        ind, ifile = item
        key = (record.pid, ifile.sha256, ifile.file_name, ind.kind, ind.value, basis, subject, matched)
        if key in seen:
            return
        seen.add(key)
        cols = ind.collections
        if cols:
            listed = "listed in %s under %s" % (ifile.file_name, "; ".join(cols))
        else:
            listed = "listed in %s (no collection named)" % ifile.file_name
        result.hits.append(Hit(
            pid=record.pid, process_name=record.name or record.comm, kind=ind.kind, value=ind.value,
            basis=basis, subject=subject, matched_text=matched, strength=strength, note=note,
            indicator_file=ifile.file_name, indicator_file_sha256=ifile.sha256,
            collections=cols, listed=listed))

    for record in records:
        known_paths = _paths(record)
        name = (record.name or "").strip()
        comm = (record.comm or "").strip()

        # app:id
        if packages:
            candidates = []     # (subject, package text, basis)
            for subject, path in known_paths:
                for pkg in package_folders(path):
                    candidates.append((subject, pkg, "package folder in a path", path))
            if name:
                candidates.append(("process name", package_of(name), "process name", name))
            elif not known_paths:
                result.unknown.append(UnknownItem(record.pid, "app:id", "no process name and no path was read"))
            for subject, pkg, basis, shown in candidates:
                note = NAME_ONLY_NOTE if basis == "process name" else ""
                for item in packages.get(pkg, ()):
                    add(record, item, basis, subject, shown, "stronger" if basis != "process name" else "weaker",
                        note)
                for item in packages_lower.get(pkg.lower(), ()):
                    if item[0].value != pkg:
                        add(record, item, "differs only in case", subject, shown, "weaker",
                            CASE_NOTE + ("; " + NAME_ONLY_NOTE if basis == "process name" else ""))

        # process:name
        if process_names:
            if not name and not comm:
                result.unknown.append(UnknownItem(record.pid, "process:name", "no process name was read"))
            exact = []
            if comm:
                exact.append(("comm", comm))
            if name:
                exact.append(("name", _last_part(name)))
            if not path_unknown(record.exe_path):
                exact.append(("exe_path", _last_part(record.exe_path.strip())))
            for subject, text in exact:
                for item in process_names.get(text, ()):
                    add(record, item, "exact", subject, text, "weaker", NAME_ONLY_NOTE)
            if truncated and comm and len(comm.encode("utf-8", "replace")) == TRUNCATE_AT:
                for item in truncated.get(comm.encode("utf-8", "replace"), ()):
                    add(record, item, "truncated", "comm", comm, "weaker", TRUNCATED_NOTE)

        # file:path and file:name
        for kind, table in (("file:path", file_paths_folder), ("file:name", file_names)):
            if not table:
                continue
            if path_unknown(record.exe_path):
                result.unknown.append(UnknownItem(record.pid, kind, "exe_path was not read"))
            for subject, path in known_paths:
                if kind == "file:name":
                    last = _last_part(path)
                    for item in table.get(last, ()):
                        add(record, item, "file name", subject, path, "stronger", "")
                    continue
                parts = _components(path)
                for count in range(1, len(parts) + 1):
                    prefix = "/" + "/".join(parts[:count])
                    for item in table.get(prefix, ()):
                        basis = "whole path" if count == len(parts) else "folder the path is inside"
                        add(record, item, basis, subject, path, "stronger", "")
    return result
