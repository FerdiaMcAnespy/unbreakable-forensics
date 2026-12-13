"""ram-map --indicators: load indicator files, match the kernel's records, build the output files.

The records are built from the values ram-map read, before any path is withheld for privacy
(kernel/rammap.py, disclose_path). Withholding is applied afterwards, to the text shown in the
output rows only, so a withheld name still matches and is still shown withheld. Nothing here opens
the memory image, a capture or the network.

A refused indicator file stops nothing: it is recorded by name with its reason, and the other
files of the run are written as without the option.
Design: .
"""

from __future__ import annotations

from pathlib import Path

from . import build_commit, indicator_file, indicator_match, tool_id
from .integrity import hash_file
from .kernel import rammap

FORMAT = "unbreakableforensics-indicator-matches/1"

LIMITS = (
    "zram is not decompressed: a page swapped to zram is a gap for this check.",
    "A page that is not present, or that the image does not hold, is a gap.",
    "Kernel threads have no memory of their own and are not searched.",
    "Only the kernel's per-process records were matched: package, process name, file path and file name. "
    "Text in memory is not searched by this command.",
    "An app on an adopted storage volume (/mnt/expand/...) is not matched by its package folder.",
    "A path the tool could not read is unknown and is never compared.",
)

CSV_FIELDS = ("pid", "process", "kind", "value", "basis", "where_found", "matched_text", "strength", "note",
              "collections", "listed", "indicator_file", "indicator_file_sha256", "image_sha256", "wording")


def load(paths):
    """Load every indicator file. Returns (loaded files, refusals); a refusal never raises."""
    loaded, refused = [], []
    for path in paths:
        name = Path(str(path)).name
        try:
            loaded.append(indicator_file.load_indicator_file(str(path)))
        except indicator_file.IndicatorFileError as error:
            sha = ""
            try:
                sha = hash_file(str(path), ("sha256",))["sha256"]
            except (OSError, ValueError):
                pass
            refused.append({"file_name": name, "code": error.code,
                            "reason": indicator_file.REFUSALS.get(error.code, error.code),
                            "detail": error.detail, "sha256": sha})
        except OSError as error:
            refused.append({"file_name": name, "code": "unreadable",
                            "reason": indicator_file.REFUSALS["unreadable"], "detail": error.__class__.__name__,
                            "sha256": ""})
    return loaded, refused


def records(result: dict) -> list:
    """One ProcessRecord per process, from the values as read (nothing withheld)."""
    mapped, opened = {}, {}
    for process, region in result.get("_regions") or ():
        if region.source != "freed object" and region.name.startswith("/"):
            mapped.setdefault(process.pid, []).append(region.name)
    for process, item in result.get("_files") or ():
        if item.name.startswith("/"):
            opened.setdefault(process.pid, []).append(item.name)
    out = []
    for row in result.get("processes") or ():
        pid = row["pid"]
        out.append(indicator_match.ProcessRecord(
            pid=pid, name=row.get("name") or "", comm=row.get("comm") or "", exe_path=row.get("exe_path") or "",
            mapped_files=tuple(dict.fromkeys(mapped.get(pid, ()))),
            open_files=tuple(dict.fromkeys(opened.get(pid, ())))))
    return out


def match(result: dict, loaded: list, refused: list, show_paths: bool) -> dict:
    """The match as a dict of rows and the header, not yet holding the image hashes."""
    matched = indicator_match.match_records(records(result), loaded) if loaded else indicator_match.MatchResult()
    rows = []
    for hit in matched.hits:
        text = hit.matched_text
        if text.startswith("/"):
            text = rammap.disclose_path(text, show_paths)
        rows.append({
            "pid": hit.pid, "process": hit.process_name, "kind": hit.kind, "value": hit.value, "basis": hit.basis,
            "where_found": hit.subject, "matched_text": text, "strength": hit.strength, "note": hit.note,
            "collections": "; ".join(hit.collections), "listed": hit.listed,
            "indicator_file": hit.indicator_file, "indicator_file_sha256": hit.indicator_file_sha256,
            "wording": hit.wording})
    rows.sort(key=lambda r: (r["pid"] if isinstance(r["pid"], int) else -1, r["kind"], r["value"],
                             r["where_found"], r["matched_text"], r["basis"], r["indicator_file"]))
    unknown = {}
    for item in matched.unknown:
        unknown.setdefault((item.kind, item.reason), []).append(item.pid)
    if loaded:
        summary = matched.summary()
    else:
        summary = ("No indicator file could be read, so nothing was matched. This is not a clean result and "
                   "not a no-hit result.")
    return {"rows": rows, "matched": matched, "summary": summary,
            "unknown": [{"kind": k, "reason": r, "processes": len(set(pids))}
                        for (k, r), pids in sorted(unknown.items())]}


def _header(loaded: list, refused: list, image_name: str, image_sha256: str, sha_after: str, unchanged: bool,
            options: dict) -> dict:
    """The reproducibility header of design section 5.3, common to every indicator output."""
    return {
        "tool": tool_id(),
        "commit": build_commit() or "unknown",
        "image_name": image_name,
        "image_sha256": image_sha256,
        "image_sha256_after": sha_after,
        "image_unchanged": unchanged,
        "options": {**options, "indicator_files": [f.file_name for f in loaded] + [r["file_name"] for r in refused]},
        "indicator_files": [{"file_name": f.file_name, "size": f.size, "sha256": f.sha256, "objects": f.objects,
                             "indicators_loaded": len(f.indicators), "counts_by_kind": dict(f.counts_by_kind),
                             "skipped": dict(f.skipped), "duplicates": f.duplicates,
                             "ignored_objects": f.ignored_objects} for f in loaded],
        "refused_files": refused,
    }


def document(outcome: dict, loaded: list, refused: list, image_name: str, image_sha256: str, sha_after: str,
             unchanged: bool, show_paths: bool, show_values: bool) -> dict:
    """The JSON document, with the reproducibility header of design section 5.3."""
    matched = outcome["matched"]
    header = _header(loaded, refused, image_name, image_sha256, sha_after, unchanged,
                     {"show_paths": bool(show_paths), "show_values": bool(show_values)})
    header["paths_note"] = ("Matching used each path as the kernel recorded it. A path shown in matched_text "
                            "follows the same withholding as the other ram-map files unless --show-paths was "
                            "given.")
    return {
        "format": FORMAT, "header": header, "summary": outcome["summary"],
        "hit_wording": indicator_match.HIT_NOTE,
        "processes_checked": matched.processes,
        "kinds": [{"kind": s.kind, "state": s.state, "reason": s.reason, "indicators": s.indicators}
                  for s in matched.kind_states],
        "not_checked_kinds": matched.not_checked_kinds(),
        "unknown": outcome["unknown"],
        "limits": list(LIMITS),
        "hits": len(outcome["rows"]),
        "rows": outcome["rows"],
    }


def csv_rows(outcome: dict, image_sha256: str):
    """A header row and one row per hit, ready for csv.writer."""
    yield list(CSV_FIELDS)
    for row in outcome["rows"]:
        yield [image_sha256 if f == "image_sha256" else row[f] for f in CSV_FIELDS]


TEXT_FORMAT = "unbreakableforensics-indicator-matches/1"
TEXT_CSV_FIELDS = ("pid", "process", "kind", "value", "basis", "where_found", "encoding", "matched_text", "region",
                   "region_start", "region_end", "virtual_address", "physical_first", "physical_last",
                   "crosses_pages", "physical_pages", "processes_mapping_page", "collections", "listed",
                   "indicator_file", "indicator_file_sha256", "image_sha256", "wording")


def text_match(result: dict, loaded: list, index) -> dict:
    """The rows, gap counts and summary of the text pass in an app-memory result (indicator_text key)."""
    from . import indicator_text

    processes = result.get("indicator_text") or []
    rows = []
    for item in processes:
        for find in item.finds:
            hit = find.hit
            shown = hit.token if (hit.basis != indicator_text.BASIS_SUBDOMAIN or item.keep_values) else ""
            rows.append({
                "pid": item.pid, "process": item.name, "kind": hit.kind, "value": hit.value, "basis": hit.basis,
                "where_found": "memory (%s text)" % hit.encoding, "encoding": hit.encoding, "matched_text": shown,
                "region": find.region, "region_start": f"{find.region_start:#x}",
                "region_end": f"{find.region_end:#x}", "virtual_address": f"{find.va:#x}",
                "physical_first": f"{find.pa_first:#x}", "physical_last": f"{find.pa_last:#x}",
                "crosses_pages": "yes" if len(find.pages) > 1 else "no",
                "physical_pages": ";".join(f"{pa:#x}" for pa in find.pages),
                "processes_mapping_page": "" if find.sharing is None else find.sharing,
                "collections": "; ".join(hit.collections), "listed": hit.listed,
                "indicator_file": hit.indicator_file, "indicator_file_sha256": hit.indicator_file_sha256,
                "wording": indicator_match.HIT_NOTE + " " + indicator_text.HIT_TEXT_NOTE,
                "_va": find.va})
    rows.sort(key=lambda r: (r["pid"], r["kind"], r["value"], r["_va"], r["encoding"], r["basis"],
                             r["indicator_file"]))
    for row in rows:
        del row["_va"]
    states = indicator_text.kind_states(index) if index is not None else []
    not_checked = sum(1 for state in states if state["state"] == "not checked")
    gap_ranges = sum(len(item.gaps) for item in processes)
    gap_pages = sum(item.gap_pages() for item in processes)
    gaps = {"processes": len(processes), "regions_read": sum(i.regions_read for i in processes),
            "regions_not_read_not_writable": sum(i.regions_not_read for i in processes),
            "pages_read": sum(i.pages_read for i in processes), "gap_ranges": gap_ranges, "gap_pages": gap_pages,
            "by_process": [{"pid": i.pid, "process": i.name, "pages_read": i.pages_read,
                            "gap_ranges": len(i.gaps), "gap_pages": i.gap_pages(),
                            "gap_reasons": _count_reasons(i.gaps)} for i in processes]}
    searched = bool(index)
    if not loaded:
        summary = ("No indicator file could be read, so nothing was searched. This is not a clean result and "
                   "not a no-hit result.")
    elif not searched:
        summary = ("The indicator files hold no domain or IPv4 indicator, so no text in memory was searched. "
                   "This is not a clean result and not a no-hit result.")
    elif rows:
        summary = "%d hit(s). %s %s" % (len(rows), indicator_match.HIT_NOTE, indicator_text.HIT_TEXT_NOTE)
    else:
        summary = indicator_text.NO_HIT_TEMPLATE.format(gaps=gap_pages, n=not_checked)
    if searched and gap_pages and rows:
        summary += " %d page(s) were gaps, so this is not a complete search." % gap_pages
    return {"rows": rows, "summary": summary, "kinds": states, "gaps": gaps, "searched": searched}


def _count_reasons(gaps: list) -> dict:
    out = {}
    for gap in gaps:
        out[gap.reason] = out.get(gap.reason, 0) + (gap.end - gap.start) // 4096
    return dict(sorted(out.items()))


def text_document(outcome: dict, loaded: list, refused: list, image_name: str, image_sha256: str, sha_after: str,
                  unchanged: bool, show_values: bool, pids: list, names: list) -> dict:
    """The JSON document of app-memory --indicators, with the reproducibility header of design section 5.3."""
    from . import indicator_text

    header = _header(loaded, refused, image_name, image_sha256, sha_after, unchanged,
                     {"show_values": bool(show_values), "pids": list(pids), "names": list(names),
                      "memory_read": "writable regions only", "encodings": list(indicator_text.ENCODINGS)})
    return {"format": TEXT_FORMAT, "source": "app-memory", "header": header, "summary": outcome["summary"],
            "hit_wording": indicator_match.HIT_NOTE + " " + indicator_text.HIT_TEXT_NOTE,
            "text_kinds_searched": list(indicator_text.TEXT_KINDS) if outcome["searched"] else [],
            "kinds": outcome["kinds"], "not_checked_kinds": sum(1 for k in outcome["kinds"]
                                                                if k["state"] == "not checked"),
            "gaps": outcome["gaps"], "limits": list(indicator_text.LIMITS),
            "hits": len(outcome["rows"]), "rows": outcome["rows"]}


def text_csv_rows(outcome: dict, image_sha256: str):
    """A header row and one row per hit, ready for csv.writer."""
    yield list(TEXT_CSV_FIELDS)
    for row in outcome["rows"]:
        yield [image_sha256 if f == "image_sha256" else row[f] for f in TEXT_CSV_FIELDS]
