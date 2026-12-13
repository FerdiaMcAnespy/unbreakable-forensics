"""channels: who holds a channel to whom.

Three kinds of edge, each from a kernel record that names both ends, each with the record's address:

- the same object open in two processes: two descriptors, in two processes, whose ``struct file`` points to the
  same ``struct inode`` (a file, a pipe, a socket or a shared-memory object such as a memfd, ashmem or DMA-BUF;
  ``descriptors.category`` names it). A pipe's two ends share one inode, so a pipe held by two processes is found
  here. An object held by more than ``MAX_PAIR_HOLDERS`` processes (a font file every app opens) is listed once as
  widely held, without its pairs;
- a UNIX socket pair: ``file->private_data`` is the ``struct socket``, ``socket->sk`` its ``struct sock``, and
  ``unix_sock.peer`` the socket at the other end (``net/unix/af_unix.c``). An edge is written when the two ends are
  held by two processes;
- Binder: ``file->private_data`` of a Binder descriptor is the process's ``struct binder_proc``; its
  ``refs_by_desc`` tree holds one ``struct binder_ref`` per Binder node it refers to, and ``binder_ref.node->proc``
  is the ``binder_proc`` that owns the node (``drivers/android/binder_internal.h``). Binder's structures differ
  between kernel lines, so every field is read by name from the BTF; a missing field stops this part only, and the
  output names the field.

Wording (checked by the tests): an edge says that a process "holds a reference to" an object or "has the same
object open as" another process. It never says that the two processes talked: the records show that a channel
exists, not that anything passed through it. Unknown owners stay unknown.

What a reader must know first travels with the edges: the label of a kernel read as
experimental, and the capture trust mark when the task list and the PID table, which every edge is built on,
disagree, are warnings in ``channels.json`` and warning rows in ``channels.csv``. Unless the capture is a phone, a
process or object name that looks like PC data (hostguard.py) is replaced by ``WITHHELD`` and counted.
Standard library only.
"""

from __future__ import annotations

import csv
import hashlib
import itertools
import json
import struct
from pathlib import Path

from . import descriptors

FORMAT = "unbreakableforensics-channels/1"
SHARED_CATEGORIES = ("file", "pipe", "socket", "shared memory")
MAX_PAIR_HOLDERS = 16
MAX_REFS = 200_000  # Binder references read over all processes; the walk stops there and says so
AF_UNIX = 1
WORDING = ("An edge says that a process holds a reference to an object, or has the same object open as another "
           "process, with the address of the kernel record that shows it. The records show that a channel exists, "
           "not that anything passed through it or when. An owner the records do not name is unknown.")
SOCKET_FIELDS = (("file", "private_data"), ("socket", "sk"), ("sock", "__sk_common.skc_family"),
                 ("unix_sock", "peer"))
BINDER_FIELDS = (("file", "private_data"), ("binder_proc", "refs_by_desc"), ("binder_proc", "pid"),
                 ("binder_ref", "rb_node_desc"), ("binder_ref", "node"), ("binder_ref", "data.desc"),
                 ("binder_node", "proc"), ("binder_node", "debug_id"), ("rb_root", "rb_node"),
                 ("rb_node", "rb_left"), ("rb_node", "rb_right"))
WITHHELD = "withheld: looks like PC data"
TRUST_UNASSESSED = ("Capture trust was not assessed for this output; the RAM map of the same image has it "
                    "(capture-trust.json).")
CSV_FIELDS = ["kind", "category", "holder_pid", "holder_process", "holder_fd", "other_pid", "other_process",
              "other_fd", "object", "record", "record_address", "other_record", "other_record_address", "detail",
              "statement"]


def _pointer(ctx, va):
    from .pages import read_pointer

    return read_pointer(ctx, va) if va else None


def _number(ctx, va, fmt):
    data = ctx.read_kva(va, struct.calcsize(fmt)) if va else None
    return None if data is None else struct.unpack(fmt, data)[0]


def _who(process) -> str:
    pid = "unknown" if process.pid is None else process.pid
    return f"process {process.comm or '?'} (PID {pid})"


def _missing(p, fields) -> list[str]:
    return [f"{name}.{field}" for name, field in fields if not p.has_field(name, field)]


def _edge(kind, category, holder, holder_fd, other, other_fd, obj, record, address, other_record="",
          other_address=None, detail="", statement="") -> dict:
    return {"kind": kind, "category": category,
            "holder_pid": None if holder is None else holder.pid,
            "holder_process": "" if holder is None else holder.comm,
            "holder_fd": holder_fd, "other_pid": None if other is None else other.pid,
            "other_process": "unknown" if other is None else other.comm, "other_fd": other_fd,
            "object": obj, "record": record, "record_address": f"{address:#x}",
            "other_record": other_record, "other_record_address": "" if other_address is None else f"{other_address:#x}",
            "detail": detail, "statement": statement}


def shared_objects(processes, disclose) -> tuple[list[dict], list[dict]]:
    """Edges between processes whose descriptors point to the same inode, and the objects held too widely to pair."""
    held: dict[int, dict] = {}
    for process in processes:
        for item in process.open_files:
            category = descriptors.category(item.kind, item.name)
            if category not in SHARED_CATEGORIES or not item.inode:
                continue
            holders = held.setdefault(item.inode, {"category": category, "name": item.name, "holders": {}})
            holders["holders"].setdefault(process.task, (process, item))
    edges, wide = [], []
    for inode, found in sorted(held.items()):
        holders = sorted(found["holders"].values(), key=lambda pair: (pair[0].pid is None, pair[0].pid or 0))
        if len(holders) < 2:
            continue
        obj = disclose(found["name"])
        if len(holders) > MAX_PAIR_HOLDERS:
            wide.append({"category": found["category"], "object": obj, "record": "struct inode",
                         "record_address": f"{inode:#x}", "processes": len(holders),
                         "pids": [process.pid for process, _ in holders],
                         "statement": f"{len(holders)} processes have the same object open ({found['category']} "
                                      f"{obj}, struct inode at {inode:#x}); their pairs are not listed"})
            continue
        for (a, fa), (b, fb) in itertools.combinations(holders, 2):
            same_file = fa.file and fa.file == fb.file
            detail = f"the same struct file at {fa.file:#x}" if same_file else "two struct file records, one inode"
            edges.append(_edge(
                "same object", found["category"], a, fa.fd, b, fb.fd, obj, "struct inode", inode,
                "struct file" if same_file else "", fa.file if same_file else None, detail,
                f"{_who(a)}, fd {fa.fd}, has the same object open as {_who(b)}, fd {fb.fd}: "
                f"{found['category']} {obj}, struct inode at {inode:#x}"))
    return edges, wide


def socket_pairs(ctx, processes) -> tuple[list[dict], dict]:
    """Edges between the two ends of a UNIX socket pair held by two processes."""
    p = ctx.p
    missing = _missing(p, SOCKET_FIELDS)
    if missing:
        return [], {"state": f"not read: socket field {missing[0]} missing", "missing": missing}
    o = {"private": p.offset("file", "private_data"), "sk": p.offset("socket", "sk"),
         "family": p.offset("sock", "__sk_common.skc_family"), "peer": p.offset("unix_sock", "peer")}
    ends: dict[int, list] = {}
    unreadable = 0
    for process in processes:
        for item in process.open_files:
            if item.kind != "socket" or not item.file:
                continue
            socket = _pointer(ctx, item.file + o["private"])
            sk = _pointer(ctx, socket + o["sk"]) if socket else None
            family = _number(ctx, sk + o["family"], "<H") if sk else None
            if family is None:
                unreadable += 1
            elif family == AF_UNIX:
                ends.setdefault(sk, []).append((process, item))
    edges, done = [], set()
    for sk, holders in sorted(ends.items()):
        peer = _pointer(ctx, sk + o["peer"])
        for (a, fa), (b, fb) in itertools.product(holders, ends.get(peer, [])):
            key = frozenset(((sk, a.task), (peer, b.task)))
            if a.task == b.task or key in done:
                continue
            done.add(key)
            edges.append(_edge(
                "socket pair", "socket", a, fa.fd, b, fb.fd, "UNIX socket", "unix_sock", sk, "unix_sock (peer)", peer,
                "unix_sock.peer of the first names the second",
                f"{_who(a)}, fd {fa.fd}, holds a reference to UNIX socket {sk:#x} whose recorded peer, UNIX socket "
                f"{peer:#x}, is held open by {_who(b)}, fd {fb.fd}"))
    return edges, {"state": "read", "unix_sockets": len(ends), "unreadable_sockets": unreadable}


def _tree(ctx, root, left, right, limit):
    """The nodes of a red-black tree, at most ``limit``; the second value is True when the walk was cut short."""
    found, seen, stack = [], set(), [root] if root else []
    while stack:
        node = stack.pop()
        if node in seen:
            continue
        if len(found) >= limit:
            return found, True
        seen.add(node)
        found.append(node)
        for child in (_pointer(ctx, node + right), _pointer(ctx, node + left)):
            if child:
                stack.append(child)
    return found, False


def binder_refs(ctx, processes) -> tuple[list[dict], dict]:
    """Edges from each process's Binder references to nodes another process owns."""
    p = ctx.p
    missing = _missing(p, BINDER_FIELDS)
    if missing:
        return [], {"state": f"not read: binder field {missing[0]} missing", "missing": missing}
    o = {name: p.offset(s, f) for name, (s, f) in zip(
        ("private", "refs", "pid", "rb_desc", "node", "desc", "owner", "debug_id", "rb_root", "left", "right"),
        BINDER_FIELDS)}
    procs: dict[int, tuple] = {}
    for process in processes:
        for item in process.open_files:
            if descriptors.category(item.kind, item.name) != "Binder" or not item.file:
                continue
            proc = _pointer(ctx, item.file + o["private"])
            if proc and proc not in procs:
                procs[proc] = (process, item)
    by_pid = {process.pid: process for process in processes if process.pid is not None}
    edges, read, own, cut = [], 0, 0, False
    for proc, (holder, item) in sorted(procs.items()):
        root = _pointer(ctx, proc + o["refs"] + o["rb_root"])
        nodes, stopped = _tree(ctx, root, o["left"], o["right"], MAX_REFS - read)
        cut = cut or stopped
        read += len(nodes)
        for rb in nodes:
            ref = rb - o["rb_desc"]
            node = _pointer(ctx, ref + o["node"])
            owner = _pointer(ctx, node + o["owner"]) if node else None
            if owner == proc:
                own += 1
                continue
            desc = _number(ctx, ref + o["desc"], "<I")
            debug_id = _number(ctx, node + o["debug_id"], "<i") if node else None
            owner_pid = _number(ctx, owner + o["pid"], "<i") if owner else None
            other = procs[owner][0] if owner in procs else by_pid.get(owner_pid)
            if not owner:
                whom = "an owner the node does not record (unknown)"
            elif other is None:
                whom = f"the binder_proc at {owner:#x} (PID {'unknown' if owner_pid is None else owner_pid}; " \
                       "process not in the list read)"
            else:
                whom = _who(other)
            edge = _edge(
                "binder reference", "Binder", holder, "", other, "", item.name, "binder_ref", ref, "binder_node",
                node, f"descriptor {'unknown' if desc is None else desc}, node debug id "
                f"{'unknown' if debug_id is None else debug_id}",
                f"{_who(holder)} holds a reference to Binder node "
                f"{'(unreadable)' if node is None else f'{node:#x}'} owned by {whom}; binder_ref at {ref:#x}")
            if other is None and owner_pid is not None:
                edge["other_pid"] = owner_pid
            edges.append(edge)
    state = {"state": "read", "binder_procs": len(procs), "references_read": read, "own_nodes": own}
    if cut:
        state["state"] = f"read in part: the walk stopped at its limit of {MAX_REFS:,} references"
    return edges, state


def _guard(rows: list[dict], words) -> int:
    """The PC-data guard: each process or object name that looks like PC data is replaced by WITHHELD in its own
    column and wherever the row's sentences repeat it. Returns how many names were withheld."""
    from .. import hostguard

    count = 0
    for row in rows:
        for key in ("holder_process", "other_process", "object"):
            value = row.get(key)
            if isinstance(value, str) and hostguard.matches(value, words):
                for sentence in ("statement", "detail"):
                    if isinstance(row.get(sentence), str):
                        row[sentence] = row[sentence].replace(value, WITHHELD)
                row[key] = WITHHELD
                count += 1
        if hostguard.matches(row.get("statement"), words):  # two names that only match once joined
            row["statement"] = WITHHELD
            count += 1
    return count


def trust_lines(table: dict | None) -> tuple[str, str]:
    """(warning, note) for a capture trust table (kernel/trust.py): the warning is the mark, when a check on the
    records the edges are built on disagreed; the note says which checks were read here and how each came out."""
    from . import trust

    if not table:
        return "", TRUST_UNASSESSED
    hit = (table.get("marks") or {}).get("channels") or []
    warning = ""
    if hit:
        warning = (f"Capture trust: every edge here is {trust.MARK}. These checks disagreed: "
                   f"{', '.join(name.replace('_', ' ') for name in hit)}. Meaning: {trust.MEANING}.")
    states = "; ".join(f"{row['check'].replace('_', ' ')}: {row['state']}" for row in table.get("checks") or [])
    return warning, ("Capture trust, from the records this command reads (the checks on the page records need "
                     f"ram-map's page walk and are not read here): {states}.")


def build(ctx, processes, info: dict, show_paths: bool = False, walk=None, capture_trust: dict | None = None) -> dict:
    """The channels document from processes whose open files were read with their record addresses.

    ``info`` may hold ``capture_kind`` (the command's ``{"kind", "basis"}``); without it the kind is unknown, and
    only a phone's names are left unguarded. ``capture_trust`` is the table of kernel/trust.py, or None."""
    from .. import hostguard
    from .rammap import disclose_path
    from .tasks import walk_sentence

    edges, wide = shared_objects(processes, lambda name: disclose_path(name, show_paths))
    socket_edges, socket_state = socket_pairs(ctx, processes)
    binder_edges, binder_state = binder_refs(ctx, processes)
    all_edges = edges + socket_edges + binder_edges
    kind = info.get("capture_kind") if isinstance(info.get("capture_kind"), dict) else {}
    kind = {"kind": kind.get("kind") or hostguard.UNKNOWN, "basis": kind.get("basis") or "not recorded"}
    guarded = kind["kind"] != hostguard.PHONE
    withheld = _guard(all_edges + wide, hostguard.extra_words()) if guarded else 0
    label = (info.get("kernel") or {}).get("experimental") if isinstance(info.get("kernel"), dict) else None
    trust_warning, trust_note = trust_lines(capture_trust)
    warnings = ([f"This kernel's results are {label}."] if label else []) + ([trust_warning] if trust_warning else [])
    notes = [trust_note]
    if withheld:
        notes.append(f"{withheld:,} name{'' if withheld == 1 else 's'} withheld: "
                     f"{'it looks' if withheld == 1 else 'they look'} like PC data, and this capture is not known "
                     "to be a phone's.")
    linked = {edge[key] for edge in all_edges for key in ("holder_pid", "other_pid")}
    linked |= {pid for item in wide for pid in item["pids"]}
    with_files = [process for process in processes if process.open_files]
    return dict(info, format=FORMAT, wording=WORDING, show_paths=show_paths, process_list=walk or {},
                process_list_warning=walk_sentence(walk), warnings=warnings, notes=notes,
                capture_kind=kind, capture_trust=capture_trust, capture_trust_note=trust_note,
                pc_data_guard={"applied": guarded, "withheld": withheld},
                parts={"shared_objects": {"state": "read", "edges": len(edges), "widely_held": len(wide)},
                       "socket_pairs": dict(socket_state, edges=len(socket_edges)),
                       "binder": dict(binder_state, edges=len(binder_edges))},
                processes_with_open_files=len(with_files),
                processes_without_edges=sum(1 for process in with_files if process.pid not in linked),
                edges=all_edges, widely_held=wide)


def csv_rows(document: dict) -> list[dict]:
    rows = list(document["edges"])
    for item in document["widely_held"]:
        rows.append({"kind": "widely held", "category": item["category"], "object": item["object"],
                     "record": item["record"], "record_address": item["record_address"],
                     "detail": f"{item['processes']} processes", "statement": item["statement"]})
    for name, part in document["parts"].items():
        if part["state"] != "read":
            rows.append({"kind": "not read", "category": name, "statement": part["state"]})
    if document.get("process_list_warning"):
        rows.append({"kind": "warning", "statement": document["process_list_warning"]})
    rows += [{"kind": "warning", "statement": warning} for warning in document.get("warnings") or []]
    rows += [{"kind": "note", "statement": note} for note in document.get("notes") or []]
    rows.append({"kind": "note", "statement": WORDING})
    return rows


def write(document: dict, out) -> list[str]:
    """Write channels.csv, channels.json and SHA256SUMS into ``out``; return the names written."""
    from ..report import csv_safe

    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "channels.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, restval="")
        writer.writeheader()
        for row in csv_rows(document):
            writer.writerow({k: csv_safe(v) if isinstance(v, str) else v for k, v in row.items()})
    (out / "channels.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    names = ["channels.csv", "channels.json"]
    sums = "".join(f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n" for name in names)
    (out / "SHA256SUMS").write_text(sums, encoding="ascii")
    return names + ["SHA256SUMS"]


def _capture_trust(ctx, profile, kind) -> dict | None:
    """The capture trust table as ram-map builds it, from the records this command reads: the task list against
    the PID table and the lists walked both ways. The page-record checks come out as "not read". A check that
    stops on an error is "not read" too, and a table that cannot be built is None ("not assessed"): never fatal."""
    from . import pidtable, trust
    from .rammap import _list_links

    try:
        hidden = pidtable.check_hidden_processes(profile, ctx, None)
    except Exception:  # noqa: BLE001 - capture trust says "not read" for this check
        hidden = {}
    kind = kind if isinstance(kind, dict) else {}
    try:
        return trust.build({"kernel": profile.describe(), "kernel_checks": {"hidden_processes": hidden},
                            "list_links": _list_links(ctx, profile)}, kind.get("kind") or "unknown",
                           kind.get("basis") or "")
    except Exception:  # noqa: BLE001 - the edges are still written, with "not assessed"
        return None


def from_image(image, info: dict, show_paths: bool = False, progress=None, kallsyms_text=None,
               btf_data=None) -> dict:
    """Read the process list and open files as ram-map does (without the page walk) and build the document."""
    from . import files, pages, tasks
    from . import profile as profile_mod
    from .memory import PhysicalMemory
    from .rammap import supported

    def step(message):
        if progress:
            progress(message)

    memory = PhysicalMemory(image)
    try:
        step("finding the kernel's types and symbols in the capture")
        profile = profile_mod.build(memory, kallsyms_text, btf_data)
        supported(profile)
        ctx = pages.PageContext(profile)
        step("listing processes and their open files")
        reader = tasks.TaskReader(ctx)
        processes = reader.processes()
        processes += reader.pid_table_processes(processes, profile)
        paths, done = files.PathResolver(ctx), set()
        for process in processes:
            if process.files_struct and process.files_struct not in done:
                done.add(process.files_struct)
                process.open_files = reader.open_files(process.files_struct, paths)
        step("reading shared objects, socket pairs and Binder references")
        return build(ctx, processes, dict(info, kernel=profile.describe()), show_paths, reader.walk,
                     _capture_trust(ctx, profile, info.get("capture_kind")))
    finally:
        memory.close()
