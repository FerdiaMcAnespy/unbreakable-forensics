"""Process indicators from the rows of processes.csv.

This module reads rows that csv.DictReader gives (a list of dicts of strings)
and never the memory image. Every rule produces an indicator to look into, not
proof of compromise. A rooted test phone is expected to trigger some of them.

Zygote. The processes the rules excuse are recognised from the kernel's own
records, not by name, because a name is chosen by the process (and on one
physical-device image the parent of the apps was not named zygote). A zygote
has uid 0, parent PID 1 (init) and was started from app_process. It excuses a
child only if the child still runs that same file, as a fork without exec does.
An app zygote also needs its name (nothing else read here tells it apart from
any other child of zygote): a name ending _zygote, forked by a zygote, and it
excuses only children with isolated uids. Names alone still add indicators (see
is_app) but never remove one.

This can still be imitated. A process that already has root can start
app_process itself, be re-parented to init, and fork children under other uids;
it can mount another file over the app_process path, which is compared as text;
or it can run code inside the real zygote, which changes none of these records.
An ordinary app forked by zygote can take a name ending _zygote, which excuses
only its same-file children with isolated uids. If that app holds exactly 0x1c0
capabilities (CAP_SETGID, CAP_SETUID and CAP_SETPCAP), app_caps excuses it, as
it does an app zygote. A root daemon under init whose exe_path cannot be read, and which
forks children under app uids, is counted as unchecked for uid_tree and is not
flagged, because the rule cannot tell whether it is a zygote. The SELinux context
and the file's contents are not checked.

An empty cell means the value is unknown. A rule whose input is empty is
counted under "unchecked" and neither passes nor fails.

App zygote capabilities. AOSP's CalculateCapabilities gives every child zygote
(an app zygote or the WebView zygote) CAP_SETUID, CAP_SETGID and CAP_SETPCAP
(lines 2247 to 2256 on the main branch, 2257 to 2266 on android16-release):
https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/jni/com_android_internal_os_Zygote.cpp
CAP_SETPCAP is needed for PR_CAPBSET_DROP, which the zygote uses to drop the
bounding set (DropCapabilitiesBoundingSet, lines 663 to 666 of the same file;
cap_prctl_drop, lines 1242 to 1247 of
https://raw.githubusercontent.com/torvalds/linux/v6.1/security/commoncap.c).
The bits are 6, 7 and 8 (lines 152, 157 and 174 of
https://raw.githubusercontent.com/torvalds/linux/v6.1/include/uapi/linux/capability.h),
so the set is 0x1c0.

Sources for the uid ranges (see app_range):
https://android.googlesource.com/platform/system/core/+/refs/heads/main/libcutils/include/private/android_filesystem_config.h
https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/os/UserHandle.java
"""

from __future__ import annotations

ROOT_TOOL_LABEL = "root tool (by name only; not verified)"
NOTE = ("This is an indicator to look into, not proof of compromise. "
        "A rooted test phone is expected to trigger some of these rules.")

NEW_COLUMNS = ["euid", "real_cred_differs", "real_cred_uid", "cap_effective", "cap_permitted"]
CHECKED_COLUMNS = ["uid"] + NEW_COLUMNS

FULL_CAPS = 0x1ffffffffff
USER_RANGE = 100000

ROOT_TOOLS = frozenset(["magiskd", "magisk", "magisk32", "magisk64", "ksud", "apd", "su"])
ZYGOTES = frozenset(["zygote", "zygote64"])
ZYGOTE_FILES = frozenset("/system/bin/app_process" + bits for bits in ("", "32", "64"))
ISOLATED_RANGES = frozenset(["isolated", "app-zygote isolated"])
SHELLS = frozenset(["sh", "toybox", "toolbox", "busybox"])
ADBD_OK_CHILDREN = frozenset(["sh", "abb"])

RULES = [
    {"key": "root_app", "strength": "high",
     "wording": "An app process runs with root credentials or full capabilities.",
     "baseline": ("usap32 and usap64 run as root under zygote; their names have no dot, so they are not apps. An app that a root manager "
                  "such as Magisk has granted root can legitimately show this on a rooted test phone.")},
    {"key": "app_caps", "strength": "medium",
     "wording": "A process with an app uid holds a non-zero effective capability set.",
     "baseline": ("Ordinary apps normally hold an empty effective capability set. An app zygote (a name ending "
                  "_zygote) legitimately holds exactly 0x1c0, CAP_SETGID, CAP_SETUID and CAP_SETPCAP, which "
                  "Android's zygote gives every child zygote "
                  "(https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/jni/"
                  "com_android_internal_os_Zygote.cpp), and is not reported when it runs the same app_process "
                  "file as the recognised zygote that is its parent.")},
    {"key": "cred_split", "strength": "medium",
     "wording": "The task's credentials differ from its objective credentials (real_cred).",
     "baseline": ("A kernel that overrides credentials with override_creds can show this normally and "
                  "briefly, so a single snapshot may catch an ordinary short operation.")},
    {"key": "euid_differs", "strength": "medium",
     "wording": "The effective uid differs from the uid.",
     "baseline": ("Android has had no set-user-ID programs since 4.3 "
                  "(https://source.android.com/docs/security/enhancements/enhancements43), "
                  "so a difference is unusual.")},
    {"key": "uid_tree", "strength": "medium",
     "wording": "The uid does not fit the process tree.",
     "baseline": ("run-as started under adbd gives a shell-started process an app uid, "
                  "which is an expected exception. A zygote is recognised by uid 0, parent PID 1 and app_process, "
                  "not by name, and excuses only children running that same file. A process that already has "
                  "root can imitate this. An app helper started by a double fork (for example a Crashpad crash "
                  "handler) is re-parented to init when the middle process exits and keeps the app uid "
                  "(https://chromium.googlesource.com/crashpad/crashpad/+/refs/heads/main/util/posix/"
                  "spawn_subprocess.cc), so it shows here; it stays an indicator.")},
    {"key": "shell_under_app", "strength": "low",
     "wording": "A shell or toolbox program runs under an app process.",
     "baseline": ("Apps that run commands and terminal apps start shells under themselves "
                  "as a normal part of their work.")},
    {"key": "adbd_child", "strength": "low",
     "wording": "A direct child of adbd is something other than sh or abb.",
     "baseline": ("Tools on the examiner's PC that use adb can start other programs under adbd, "
                  "so this may come from the acquisition itself.")},
]

RULE_KEYS = [r["key"] for r in RULES]
_RULE = {r["key"]: r for r in RULES}

HIT_FIELDS = ["pid", "ppid", "name", "parent_name", "uid", "euid", "real_uid", "real_cred_differs",
              "cap_effective", "rule", "kind", "strength", "what", "baseline", "known_tool"]


def app_range(uid: int):
    """Name the app-related uid range that a uid falls in, or None.

    Within each Android user (uid % 100000): 10000-19999 "app", 20000-29999
    "SDK sandbox", 90000-98999 "app-zygote isolated", 99000-99999 "isolated".
    Sources:
    https://android.googlesource.com/platform/system/core/+/refs/heads/main/libcutils/include/private/android_filesystem_config.h
    https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/os/UserHandle.java
    """
    if uid < 0:
        return None
    app_id = uid % USER_RANGE
    if 10000 <= app_id <= 19999:
        return "app"
    if 20000 <= app_id <= 29999:
        return "SDK sandbox"
    if 90000 <= app_id <= 98999:
        return "app-zygote isolated"
    if 99000 <= app_id <= 99999:
        return "isolated"
    return None


# ---- reading cells ----

def _int(value):
    text = (value or "").strip()
    if not text:
        return None
    try:
        return int(text, 0) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def _flag(value):
    number = _int(value)
    return None if number is None else bool(number)


def _base(text):
    first = (text or "").strip().split(" ")[0]
    return first.rsplit("/", 1)[-1]


def _names(row):
    return {n for n in (_base(row.get("name")), _base(row.get("comm"))) if n}


def _is_kernel_thread(row):
    if _int(row.get("kernel_thread")):
        return True
    return (row.get("name") or "").startswith("[")


APP_ZYGOTE_CAPS = 0x1C0  # CAP_SETGID (bit 6), CAP_SETUID (bit 7) and CAP_SETPCAP (bit 8)


def _is_app_zygote(row):
    return any(n.endswith("_zygote") for n in _names(row))


def _all(*values):
    """And over True, False and None (unknown): one False decides, else one None leaves it unknown."""
    if False in values:
        return False
    return None if None in values else True


def _file(row):
    """The path the process was started from, or None when it is not known (a reason or an empty cell)."""
    text = (row.get("exe_path") or "").strip()
    return text if text.startswith("/") else None


def _same_file(row, other):
    first, second = _file(row), _file(other)
    return None if first is None or second is None else first == second


def _is_zygote(row):
    """True, False or None (unknown) from uid, parent PID and started-from file. The name is not used."""
    uid, ppid, path = _int(row.get("uid")), _int(row.get("ppid")), _file(row)
    return _all(None if uid is None else uid == 0,
                None if ppid is None else ppid == 1,
                None if path is None else path in ZYGOTE_FILES)


def _looks_like_package(row):
    text = (row.get("name") or row.get("comm") or "").strip()
    return "." in text and "/" not in text


class _Table:
    def __init__(self, rows):
        self.by_pid = {}
        for row in rows:
            pid = _int(row.get("pid"))
            if pid is not None and pid not in self.by_pid:
                self.by_pid[pid] = row

    def parent(self, row):
        ppid = _int(row.get("ppid"))
        if ppid is None or ppid == 0:
            return None
        return self.by_pid.get(ppid)

    def ancestors(self, row):
        seen = {_int(row.get("pid"))}
        found = []
        current = self.parent(row)
        while current is not None:
            pid = _int(current.get("pid"))
            if pid in seen:
                break
            seen.add(pid)
            found.append(current)
            current = self.parent(current)
        return found

    def is_app_zygote(self, row):
        """True, False or None: named like an app zygote and forked, without exec, by a zygote."""
        if not _is_app_zygote(row):
            return False
        parent = self.parent(row)
        if parent is None:
            return False if _int(row.get("ppid")) == 0 else None
        return _all(_is_zygote(parent), _same_file(row, parent))

    def zygote_fork(self, row, parent):
        """True, False or None: whether a different uid under this parent is a zygote's normal work."""
        from_zygote = _all(_is_zygote(parent), _same_file(row, parent))
        isolated = app_range(_int(row.get("uid"))) in ISOLATED_RANGES
        from_app_zygote = _all(isolated, self.is_app_zygote(parent), _same_file(row, parent))
        if True in (from_zygote, from_app_zygote):
            return True
        return None if None in (from_zygote, from_app_zygote) else False

    def known_tool(self, row):
        if _names(row) & ROOT_TOOLS:
            return True
        return any(_names(a) & ROOT_TOOLS for a in self.ancestors(row))

    def is_app(self, row):
        """Whether a row is an app process.

        An app process has a uid in an app range, or is a direct child of a
        recognised zygote or of a process named zygote, zygote64 or like an app
        zygote (a name is enough here because it only adds indicators), has a
        package-like name (a dot and no slash) and runs as uid 0 (the root_app case). Nothing is inherited
        from ancestors, so system_server and other system-uid processes, and
        their children, are never apps.
        """
        uid = _int(row.get("uid"))
        if uid is None:
            return False
        if app_range(uid) is not None:
            return True
        if uid != 0 or not _looks_like_package(row):
            return False
        parent = self.parent(row)
        if parent is None:
            return False
        return bool(_names(parent) & ZYGOTES) or _is_app_zygote(parent) or _is_zygote(parent) is True


def check(rows):
    """Run every rule over the rows. Returns {"rows", "unchecked", "columns_missing"}."""
    rows = list(rows)
    seen = set()
    for row in rows:
        seen.update(row.keys())
    missing = [c for c in CHECKED_COLUMNS if c not in seen] if rows else []
    table = _Table(rows)
    unchecked = {key: 0 for key in RULE_KEYS}
    hits = []
    for row in rows:
        if _is_kernel_thread(row):
            continue
        parent = table.parent(row)
        ppid = _int(row.get("ppid"))
        parent_missing = parent is None and ppid not in (None, 0)
        known = table.known_tool(row)
        for key, found in _evaluate(row, parent, parent_missing, table, unchecked):
            hits.append(_hit(row, parent, key, found, known))
    return {"rows": hits, "unchecked": unchecked, "columns_missing": missing}


def _evaluate(row, parent, parent_missing, table, unchecked):
    """Yield (rule key, (wording detail, strength override)) for each rule that fires."""
    uid = _int(row.get("uid"))
    euid = _int(row.get("euid"))
    caps = _int(row.get("cap_effective"))
    names = _names(row)
    app_uid = uid is not None and app_range(uid) is not None

    # root_app
    if uid is None and euid is None and caps is None:
        unchecked["root_app"] += 1
    elif table.is_app(row):
        reasons = []
        if uid == 0:
            reasons.append("uid 0")
        if euid == 0:
            reasons.append("euid 0")
        if caps is not None and caps & FULL_CAPS == FULL_CAPS:
            reasons.append(f"full effective capabilities ({caps:#x})")
        if reasons:
            strength = "high" if (uid == 0 or euid == 0) else "medium"
            yield "root_app", ("an app process has " + " and ".join(reasons), strength)

    # app_caps
    if app_uid:
        if caps is None:
            unchecked["app_caps"] += 1
        elif caps != 0:
            excused = table.is_app_zygote(row) if caps == APP_ZYGOTE_CAPS else False
            if excused is None:
                unchecked["app_caps"] += 1
            elif not excused:
                yield "app_caps", (f"app uid {uid} holds effective capabilities {caps:#x}", None)

    # cred_split
    differs = _flag(row.get("real_cred_differs"))
    if differs is None:
        unchecked["cred_split"] += 1
    elif differs:
        acting = euid if euid is not None else uid
        real = _int(row.get("real_cred_uid"))  # stays None (unknown) when the cell is empty
        strong = acting == 0 and real is not None and real != 0
        yield "cred_split", (f"the task credentials differ from real_cred; acting uid {_show(acting)}, "
                             f"real uid {_show(real)}", "medium" if strong else "low")

    # euid_differs
    if uid is None or euid is None:
        unchecked["euid_differs"] += 1
    elif uid != euid:
        yield "euid_differs", (f"uid {uid} but euid {euid}", "medium" if euid == 0 else "low")

    # uid_tree
    if parent_missing or uid is None or (parent is not None and _int(parent.get("uid")) is None):
        unchecked["uid_tree"] += 1
    elif parent is not None:
        puid = _int(parent.get("uid"))
        under_app = table.is_app(parent)
        if uid != puid and (under_app or app_uid):
            excused = table.zygote_fork(row, parent)
            if excused is None:
                unchecked["uid_tree"] += 1
            elif excused:
                pass
            elif under_app:
                strength = "medium" if uid == 0 else "low"
                yield "uid_tree", (f"uid {uid} under an app process with uid {puid}", strength)
            else:
                yield "uid_tree", (f"app uid {uid} whose parent {_show_name(parent)} has uid {puid} "
                                   "and was not shown to be the zygote that forked it", "low")

    # shell_under_app
    if names & SHELLS:
        if parent_missing:
            unchecked["shell_under_app"] += 1
        elif parent is not None and table.is_app(parent):
            yield "shell_under_app", (f"{_show_name(row)} runs under the app process {_show_name(parent)}", None)

    # adbd_child
    if parent_missing:
        unchecked["adbd_child"] += 1
    elif parent is not None and "adbd" in _names(parent) and not (names & ADBD_OK_CHILDREN):
        yield "adbd_child", (f"{_show_name(row)} is a direct child of adbd", None)


def _show(value):
    return "unknown" if value is None else str(value)


def _show_name(row):
    return (row.get("name") or row.get("comm") or "unnamed").strip() or "unnamed"


def _hit(row, parent, key, found, known):
    detail, strength = found
    rule = _RULE[key]
    wording = f"{detail[0].upper()}{detail[1:]}. {rule['wording']} {NOTE}"
    if known:
        # Any app can choose these names, so the downgrade to a label rests on the name alone.
        wording = f"Labelled as a {ROOT_TOOL_LABEL}: the process or an ancestor is named like a root tool. {wording}"
    return {
        "pid": row.get("pid", ""), "ppid": row.get("ppid", ""), "name": row.get("name", ""),
        "parent_name": (parent.get("name", "") if parent is not None else ""),
        "uid": row.get("uid", ""), "euid": row.get("euid", ""),
        "real_uid": row.get("real_cred_uid", ""),
        "real_cred_differs": row.get("real_cred_differs", ""),
        "cap_effective": row.get("cap_effective", ""),
        "rule": key,
        "kind": "label" if known else "indicator",
        "strength": "info" if known else (strength or rule["strength"]),
        "what": wording, "baseline": rule["baseline"],
        "known_tool": "1" if known else "0",
    }


JSON_FORMAT = "unbreakableforensics-process-indicators/1"


def from_table(rows):
    """Turn the rows that rammap.process_rows yields (header first) into dicts of strings."""
    rows = list(rows)
    if not rows:
        return []
    header = [str(h) for h in rows[0]]
    return [{h: ("" if v is None else str(v)) for h, v in zip(header, row)} for row in rows[1:]]


def document(result):
    """The result as the JSON document written beside processes.csv."""
    by_rule = {key: 0 for key in RULE_KEYS}
    by_kind = {"indicator": 0, "label": 0}
    for hit in result["rows"]:
        by_rule[hit["rule"]] += 1
        by_kind[hit["kind"]] += 1
    return {"format": JSON_FORMAT, "rules": RULES, "counts_by_rule": by_rule, "counts_by_kind": by_kind,
            "unchecked": result["unchecked"], "columns_missing": result["columns_missing"],
            "rows": result["rows"]}


def csv_rows(result):
    """Yield a header and then one list per hit, ready for csv.writer."""
    yield list(HIT_FIELDS)
    for hit in result["rows"]:
        yield [hit[f] for f in HIT_FIELDS]


# ---- unusual process trees ----

# Shells and other interpreters, in one place. A name is chosen by the process, so a match rests on the name alone.
INTERPRETERS = SHELLS | frozenset(["su", "bash", "mksh", "dash", "ash", "zsh", "python", "python3", "perl", "lua",
                                   "node",
                                   # Java code started by an app itself; zygote-forked apps carry their package name
                                   "app_process", "app_process32", "app_process64",
                                   "dalvikvm", "dalvikvm32", "dalvikvm64"])
INIT_PARENT_NOTE = ("Its parent is init: a crash handler started by a double fork is re-parented to init in the "
                    "same way, so check which app started it.")

TREE_WHAT = ("Unusual process trees: a shell or other interpreter whose parent is an app process, and an app-uid "
             "process whose parent is neither zygote or zygote64 nor a process of the same app.")
TREE_WHY = ("Apps are forked by zygote and seldom start shells, so malware that runs commands, or that starts a "
            "helper outside the normal app start, can show here. Terminal apps, apps that run commands and crash "
            "handlers started by a double fork (re-parented to init) do so normally.")
TREE_HOW = ("On a clean phone of the same build, run the same app and compare ps -A -o PID,PPID,UID,NAME; check "
            "what the app is meant to do, and look at the process's open files and regions in open-files.csv and "
            "regions.csv.")
TREE_LINE = f"{TREE_WHAT} {TREE_WHY} To check by hand: {TREE_HOW}"
TREE_RULES = {
    "interpreter_under_app": "A shell or other interpreter runs with an app process as its parent.",
    "app_unusual_parent": "An app-uid process has a parent that is neither zygote nor a process of the same app.",
}
TREE_FIELDS = ["pid", "name", "uid", "parent_pid", "parent_name", "parent_uid", "rule", "what", "chain"]


def _tree_rows(rows):
    """The rows with ppid taken from the parent chain (the parent's thread group, as /proc shows) when there is one."""
    from . import process_view

    out = []
    for row in rows:
        chain = process_view.chain_pids(row.get("parent_chain") or "")
        out.append({**row, "ppid": str(chain[0])} if chain else dict(row))
    return out


def _chain(table, row):
    """Names and PIDs from the process up to the first task, for example 9001 sh > 4397 com.x > 500 zygote64."""
    parts = [f"{row.get('pid', '')} {_show_name(row)}"]
    last = row
    for ancestor in table.ancestors(row):
        parts.append(f"{ancestor.get('pid', '')} {_show_name(ancestor)}")
        last = ancestor
    ppid = _int(last.get("ppid"))
    if ppid not in (None, 0) and ppid not in table.by_pid:
        parts.append(f"{ppid} (not in the process list)")
    return " > ".join(parts)


def tree_check(rows):
    """Both unusual-tree rules over processes.csv rows. Returns {"rows", "unchecked"}."""
    rows = _tree_rows(rows)
    table = _Table(rows)
    unchecked = {key: 0 for key in TREE_RULES}
    hits = []
    for row in rows:
        if _is_kernel_thread(row):
            continue
        parent = table.parent(row)
        ppid = _int(row.get("ppid"))
        parent_missing = parent is None and ppid not in (None, 0)
        uid = _int(row.get("uid"))
        app = uid is not None and app_range(uid) is not None
        if _names(row) & INTERPRETERS:
            if parent_missing:
                unchecked["interpreter_under_app"] += 1
            elif parent is not None and table.is_app(parent):
                hits.append(_tree_hit(table, row, parent, "interpreter_under_app"))
        if uid is None or (app and parent_missing):
            unchecked["app_unusual_parent"] += 1
        elif app and parent is not None and not _usual_app_parent(row, parent, uid):
            if _int(parent.get("uid")) is None:
                unchecked["app_unusual_parent"] += 1
            else:
                hits.append(_tree_hit(table, row, parent, "app_unusual_parent"))
    return {"rows": hits, "unchecked": unchecked}


def _usual_app_parent(row, parent, uid):
    """zygote or zygote64 (by name or as the kernel records a zygote), the same app (same uid), or an app zygote
    for an isolated process."""
    if _names(parent) & ZYGOTES or _is_zygote(parent) is True or _int(parent.get("uid")) == uid:
        return True
    return app_range(uid) in ISOLATED_RANGES and _is_app_zygote(parent)


def _tree_hit(table, row, parent, rule):
    return {"pid": row.get("pid", ""), "name": _show_name(row), "uid": row.get("uid", ""),
            "parent_pid": parent.get("pid", ""), "parent_name": _show_name(parent),
            "parent_uid": parent.get("uid", ""), "rule": rule,
            "what": f"{TREE_RULES[rule]} {NOTE}" + (f" {INIT_PARENT_NOTE}" if parent.get("pid") == "1" else ""),
            "chain": _chain(table, row)}


def tree_section(result):
    """The process_trees section of kernel-checks.json."""
    counts = {key: 0 for key in TREE_RULES}
    for hit in result["rows"]:
        counts[hit["rule"]] += 1
    text = (f"{len(result['rows'])} unusual process trees: {counts['interpreter_under_app']} interpreters under an "
            f"app, {counts['app_unusual_parent']} app processes with an unusual parent")
    return {"status": "found an indicator" if result["rows"] else "none found in what was read", "result": text,
            "summary": text, "reason": "", "line": TREE_LINE, "what": TREE_WHAT, "why": TREE_WHY,
            "how_to_check": TREE_HOW, "interpreters": sorted(INTERPRETERS), "rules": TREE_RULES,
            "counts_by_rule": counts, "unchecked": result["unchecked"], "notes": [NOTE],
            "indicators": [{key: hit[key] for key in ("pid", "name", "rule", "chain")} for hit in result["rows"]]}


def tree_csv_rows(result):
    yield list(TREE_FIELDS)
    for hit in result["rows"]:
        yield [hit[field] for field in TREE_FIELDS]
