"""Commands that read the kernel's records: survey, profile, RAM map, clean kernel, fingerprints, readiness, process export, allocation, channels and app memory."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from .. import cli as _cli  # _open and hash_file are looked up here so tests can patch them
from .. import build_commit, tool_id
from ..caselog import CaseLog, utc_now
from ..lime import FORMATS
from ..scanner import Progress, printable
from .common import (
    EXIT_CHANGED, EXIT_FAIL, EXIT_OK, EXIT_USAGE, OVERWRITE_HELP, _check_out, _image_args, _kernel_error,
    _symbol_file_input, parse_int,
)
from .. import jsonfile


def cmd_survey(args) -> int:
    import csv as _csv
    import time as _time

    from .. import survey as sv

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)
    started = _time.monotonic()
    before = _cli.hash_file(image.path, ("sha256",))
    log = CaseLog(out)
    log.append("survey-start", image=image.path, sha256=before["sha256"], show_values=args.show_values, patterns=not args.no_patterns, sms=not args.no_sms)
    pages = sv.survey_pages(image, progress=None if args.quiet else Progress("describing pages", sys.stderr))
    if not args.quiet and not (args.no_patterns and args.no_sms):
        print("pages described; now the pattern and SMS searches", file=sys.stderr)
    patterns = None if args.no_patterns else sv.survey_patterns(
        image, show_values=args.show_values, progress=None if args.quiet else Progress("pattern search", sys.stderr))
    sms = None if args.no_sms else sv.survey_sms(
        image, show_values=args.show_values, progress=None if args.quiet else Progress("SMS search", sys.stderr))
    after = _cli.hash_file(image.path, ("sha256",))
    unchanged = before == after
    result = {
        "tool": tool_id(),
        "commit": build_commit(),
        "created_utc": utc_now(),
        "case": args.case,
        "image_name": Path(image.path).name,
        "image_size": image.file_size,
        "image_sha256": before["sha256"],
        "integrity": {"before": before, "after": after, "unchanged": unchanged},
        "show_values": args.show_values,
        "seconds": _time.monotonic() - started,
        "pages": pages,
        "patterns": patterns,
        "sms": sms,
    }
    (out / "survey.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out / "survey.md").write_text(sv.survey_markdown(result), encoding="utf-8")
    (out / "report.html").write_text(sv.survey_html(result), encoding="utf-8")
    with open(out / "blocks.csv", "w", newline="", encoding="utf-8") as handle:
        _csv.writer(handle).writerows(sv.blocks_csv_rows(result))
    log.append("survey-finish", sha256_after=after["sha256"], unchanged=unchanged, pages=pages["pages"])
    total = pages["pages"] or 1
    mix = ", ".join(f"{c} {100 * pages['classes'].get(c, 0) / total:.1f}%" for c in sv.CLASSES)
    print(f"{pages['pages']:,} pages in {result['seconds']:.1f} s: {mix}")
    print(f"wrote {out / 'report.html'}")
    if not unchanged:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_java_objects(args) -> int:
    """Clip, notification, keyboard-copy and target-field records from the Java objects in each process."""
    import csv as _csv

    from ..kernel import javaobjects
    from ..kernel.memory import PhysicalMemory
    from ..kernel.profile import ProfileError
    from ..report import csv_safe

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)
    before = _cli.hash_file(image.path, ("sha256",))
    log = CaseLog(out)
    log.append("java-objects-start", image=image.path, sha256=before["sha256"], pids=args.pid or [],
               names=args.name or [], strings_for=args.strings_for or [], case=args.case)
    progress = None if args.quiet else (lambda message: print(message, file=sys.stderr))
    try:
        kallsyms_text, btf_data = _profile_inputs(args, log)
        result = javaobjects.analyse(image, pids=tuple(args.pid or ()), names=tuple(args.name or ()),
                                     progress=progress, kallsyms_text=kallsyms_text, btf_data=btf_data,
                                     strings_for=tuple(args.strings_for or ()))
    except ProfileError as error:
        log.append("java-objects-failed", reason=str(error))
        return _kernel_error(error)
    with PhysicalMemory(image) as memory:
        rows = list(javaobjects.rows(result["finds"], memory.locate))
    javaobjects.write_csv(out / "java_candidates.csv", rows)
    written = {"java_candidates.csv": _cli.hash_file(out / "java_candidates.csv", ("sha256",))["sha256"]}
    if args.strings_for:
        with open(out / "java-strings.csv", "w", newline="", encoding="utf-8") as handle:
            writer = _csv.writer(handle)
            writer.writerow(["pid", "process", "region", "virtual_address", "physical_address", "characters",
                             "compressed", "hash_check", "text"])
            for pid, name, region, va, pa, found in result["strings"]:
                writer.writerow([pid, csv_safe(name), csv_safe(region), f"{va:#x}", f"{pa:#x}", len(found.text),
                                 "yes" if found.compressed else "no", found.hash_check, csv_safe(found.text[:4000])])
        written["java-strings.csv"] = _cli.hash_file(out / "java-strings.csv", ("sha256",))["sha256"]
    after = _cli.hash_file(image.path, ("sha256",))
    unchanged = before == after
    document = {"tool": tool_id(), "commit": build_commit(), "created_utc": utc_now(), "case": args.case,
                "image_name": Path(image.path).name, "image_sha256": before["sha256"],
                "integrity": {"before": before, "after": after, "unchanged": unchanged},
                "kernel_checks": result["kernel"]["checks"], "selection": result["selection"],
                "string_class": f"{result['string_class']:#x}" if result["string_class"] else None,
                "processes_read": result["processes_read"],
                "candidates": len(rows), **javaobjects.counts(result["finds"])}
    (out / "java_candidates.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    (out / "java-objects.md").write_text(javaobjects.markdown(result, Path(image.path).name, before["sha256"],
                                                              args.case), encoding="utf-8")
    for name in ("java_candidates.json", "java-objects.md"):
        written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
    log.append("java-objects-finish", sha256_after=after["sha256"], unchanged=unchanged, outputs=written,
               candidates=len(rows))
    tally = document["by_kind"]
    messages = sum(count for kind, count in tally.items() if kind.startswith("message-"))
    print(f"{len(rows):,} records: " + ", ".join(f"{kind} {tally.get(kind, 0):,}" for kind in javaobjects.KINDS)
          + f", messages {messages:,}")
    if not unchanged:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_app_memory(args) -> int:
    import csv as _csv

    from ..kernel import appmem
    from ..kernel.profile import ProfileError
    from ..report import csv_safe

    if args.keyboards:
        from ..apps import keyboard_names

        args.name = list(args.name or []) + keyboard_names()
    if args.show_values and not (args.pid or args.name):
        print("error: --show-values needs --pid, --name or --keyboards, so values are written only for the processes you choose",
              file=sys.stderr)
        return EXIT_USAGE
    if args.min_length < 4:
        print("error: --min-length must be at least 4", file=sys.stderr)
        return EXIT_USAGE
    finders = tuple(f.strip() for f in (args.finders or "").split(",") if f.strip())
    unknown = [f for f in finders if f not in appmem.FINDERS]
    if unknown:
        print(f"error: unknown finder(s) {', '.join(unknown)}; choose from {', '.join(appmem.FINDERS)}", file=sys.stderr)
        return EXIT_USAGE
    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)
    before = _cli.hash_file(image.path, ("sha256",))
    log = CaseLog(out)
    extra = {"finders": list(finders)} if finders else {}
    log.append("app-memory-start", image=image.path, sha256=before["sha256"], pids=args.pid or [],
               names=args.name or [], show_values=args.show_values, min_length=args.min_length, case=args.case, **extra)
    indicator_files, indicator_refusals, text_index = [], [], None
    if args.indicators:
        from .. import indicator_outputs, indicator_text

        indicator_files, indicator_refusals = indicator_outputs.load(args.indicators)
        text_index = indicator_text.build_index(indicator_files)
        log.append("app-memory-indicators", loaded=[f.file_name for f in indicator_files],
                   sha256=[f.sha256 for f in indicator_files],
                   refused=[{"file_name": r["file_name"], "code": r["code"]} for r in indicator_refusals])
        for refusal in indicator_refusals:
            print(f"indicator file {refusal['file_name']} was refused: {refusal['reason']}; the other outputs "
                  "are written as usual", file=sys.stderr)
    progress = None if args.quiet else (lambda message: print(message, file=sys.stderr))
    try:
        kallsyms_text, btf_data = _profile_inputs(args, log)
        extra_kwargs = {"finders": finders} if finders else {}
        if text_index:
            extra_kwargs["indicators"] = text_index
        result = appmem.analyse(image, pids=tuple(args.pid or ()), names=tuple(args.name or ()),
                                show_values=args.show_values, min_length=args.min_length, progress=progress,
                                kallsyms_text=kallsyms_text, btf_data=btf_data, **extra_kwargs)
    except ProfileError as error:
        log.append("app-memory-failed", reason=str(error))
        return _kernel_error(error)
    after = _cli.hash_file(image.path, ("sha256",))
    unchanged = before == after
    written = {}
    rows = appmem.summary_rows(result)
    with open(out / "app-memory.csv", "w", newline="", encoding="utf-8") as handle:
        writer = _csv.DictWriter(handle, fieldnames=list(rows[0]) if rows else ["pid"])
        writer.writeheader()
        for row in rows:
            writer.writerow({k: csv_safe(v) if isinstance(v, str) else v for k, v in row.items()})
    written["app-memory.csv"] = _cli.hash_file(out / "app-memory.csv", ("sha256",))["sha256"]
    if result["show_values"]:
        with open(out / "values.csv", "w", newline="", encoding="utf-8") as handle:
            writer = _csv.writer(handle)
            for row in appmem.value_rows(result):
                writer.writerow([csv_safe(v) if isinstance(v, str) else v for v in row])
        written["values.csv"] = _cli.hash_file(out / "values.csv", ("sha256",))["sha256"]
    finder_counts = {}
    if finders:
        from .. import search, sms_pdu

        usual = {"sms": [k for k in sms_pdu.CSV_FIELDS if k not in ("address_hex", "address", "file_offset", "range_index")],
                 "search": [k for k in search.CSV_FIELDS if k not in ("address_hex", "file_offset", "range_index")]}
        for finder in finders:
            name = f"app-memory-{finder}.csv"
            finder_rows = list(appmem.find_rows(result, finder))
            with open(out / name, "w", newline="", encoding="utf-8") as handle:
                writer = _csv.DictWriter(handle, fieldnames=appmem.FIND_FIELDS + usual[finder])
                writer.writeheader()
                for row in finder_rows:
                    writer.writerow({k: csv_safe(v) if isinstance(v, str) else v for k, v in row.items()})
            written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
            finder_counts[finder] = {"candidates": len(finder_rows),
                                     "crossing_pages": sum(1 for row in finder_rows if row["crosses_pages"] == "yes")}
        with open(out / "app-memory-gaps.csv", "w", newline="", encoding="utf-8") as handle:
            writer = _csv.writer(handle)
            for row in appmem.gap_rows(result):
                writer.writerow([csv_safe(v) if isinstance(v, str) else v for v in row])
        written["app-memory-gaps.csv"] = _cli.hash_file(out / "app-memory-gaps.csv", ("sha256",))["sha256"]
    document = {"tool": tool_id(), "created_utc": utc_now(), "case": args.case, "image_name": Path(image.path).name,
                "image_sha256": before["sha256"], "integrity": {"before": before, "after": after, "unchanged": unchanged},
                "kernel_checks": result["kernel"]["checks"], "min_length": result["min_length"],
                "selection": result["selection"], "show_values": result["show_values"], "processes": rows,
                "process_list": result.get("process_list", {})}
    if finders:
        document["finders"] = finder_counts
    (out / "app-memory.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    (out / "app-memory.md").write_text(appmem.markdown(result, Path(image.path).name, before["sha256"], args.case),
                                       encoding="utf-8")
    for name in ("app-memory.json", "app-memory.md"):
        written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
    text_outcome = None
    if args.indicators:
        text_outcome = indicator_outputs.text_match(result, indicator_files, text_index)
        text_doc = indicator_outputs.text_document(
            text_outcome, indicator_files, indicator_refusals, Path(image.path).name, before["sha256"],
            after["sha256"], unchanged, result["show_values"], args.pid or [], args.name or [])
        with open(out / "indicator-matches.csv", "w", newline="", encoding="utf-8") as handle:
            writer = _csv.writer(handle)
            for row in indicator_outputs.text_csv_rows(text_outcome, before["sha256"]):
                writer.writerow([csv_safe(v) if isinstance(v, str) else v for v in row])
        (out / "indicator-matches.json").write_text(json.dumps(text_doc, indent=2), encoding="utf-8")
        for name in ("indicator-matches.csv", "indicator-matches.json"):
            written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
    log.append("app-memory-finish", sha256_after=after["sha256"], unchanged=unchanged, outputs=written,
               processes=len(rows))
    pages_read = sum(row["pages_read"] for row in rows)
    print(f"{len(rows)} processes, {pages_read:,} pages read in address order: "
          f"{sum(row['utf8'] for row in rows):,} UTF-8, {sum(row['utf16le'] for row in rows):,} UTF-16 and "
          f"{sum(row['json'] for row in rows):,} JSON values{'' if result['show_values'] else ' (values withheld)'}")
    for finder, counts in finder_counts.items():
        print(f"{finder}: {counts['candidates']:,} candidates in address order, "
              f"{counts['crossing_pages']:,} crossing a page boundary; "
              f"{'values written for the chosen processes' if result['show_values'] else 'values withheld'}; wrote {out / f'app-memory-{finder}.csv'}")
    print(f"wrote {out / 'app-memory.md'}")
    if text_outcome is not None:
        print(f"indicators: {text_outcome['summary']}")
        print(f"wrote {out / 'indicator-matches.csv'} and {out / 'indicator-matches.json'}")
    if not unchanged:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_process_export(args) -> int:
    from .. import build_commit
    from ..kernel import procexport
    from ..kernel.profile import ProfileError

    out = Path(args.out)
    if out.exists() or out.is_symlink():
        raise procexport.ExportRefused(
            f"the output folder {out} already exists; choose a new folder (there is no --overwrite)")
    max_bytes = procexport.DEFAULT_MAX_BYTES if args.max_bytes is None else args.max_bytes
    image = _cli._open(args)
    before = _cli.hash_file(image.path, ("sha256",))
    progress = None if args.quiet else (lambda message: print(message, file=sys.stderr))
    paths = (args.kallsyms, args.btf)
    try:
        symbol_file = _symbol_file_input(args)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    if any(paths) and not all(paths) and symbol_file is None:
        print("error: give both --kallsyms and --btf, or neither", file=sys.stderr)
        return EXIT_USAGE
    kallsyms_text = btf_data = None
    inputs = {}
    if symbol_file is not None:
        btf_data = symbol_file
        inputs = {"symbol_file_sha256": symbol_file.sha256}
        if args.kallsyms:
            raw_symbols = Path(args.kallsyms).read_bytes()
            kallsyms_text = raw_symbols.decode("ascii", "replace")
            inputs["kallsyms_sha256"] = hashlib_sha256(raw_symbols)
    elif all(paths):
        try:
            raw_symbols = Path(args.kallsyms).read_bytes()
            btf_data = Path(args.btf).read_bytes()
        except OSError as error:
            print(f"error: cannot read a profile input file: {error}", file=sys.stderr)
            return EXIT_USAGE
        kallsyms_text = raw_symbols.decode("ascii", "replace")
        inputs = {"kallsyms_sha256": hashlib_sha256(raw_symbols), "btf_sha256": hashlib_sha256(btf_data)}
    after = {}

    def image_after() -> dict:
        after.update(_cli.hash_file(image.path, ("sha256",)))
        return {"sha256": after["sha256"], "unchanged": after == before}

    info = {"image_name": Path(image.path).name, "image_sha256": before["sha256"], "image_after": image_after,
            "tool": tool_id(), "commit": build_commit(), "capture_kind": _capture_kind(image, before["sha256"]),
            "options": {"pid": args.pid, "max_bytes": max_bytes, "profile_files_given": bool(inputs), **inputs}}
    try:
        document = procexport.export_from_image(image, args.pid, out, info, max_bytes, progress=progress,
                                                kallsyms_text=kallsyms_text, btf_data=btf_data)
    except ProfileError as error:
        return _kernel_error(error)
    unchanged = after == before
    log = CaseLog(out)
    log.append("process-export", image=image.path, sha256=before["sha256"], sha256_after=after["sha256"],
               unchanged=unchanged, pid=args.pid, max_bytes=max_bytes,
               process_json_sha256=_cli.hash_file(out / "process.json", ("sha256",))["sha256"],
               sha256sums_sha256=_cli.hash_file(out / "SHA256SUMS", ("sha256",))["sha256"],
               run_files=document["totals"]["run_files"], pages_written=document["totals"]["pages_written"])
    totals = document["totals"]
    print(f"process {args.pid}: {totals['run_files']} run files, {totals['pages_written']:,} pages "
          f"({totals['bytes_written']:,} bytes) written; {totals['pages_not_written']:,} pages not written "
          f"(listed in pages.csv, never filled in)")
    from ..kernel.tasks import walk_sentence

    if walk_sentence(document.get("process_list")):
        print(walk_sentence(document["process_list"]))
    print(f"wrote {out}")
    print("this is a process's memory in full: keep it on this PC and do not share it")
    if not unchanged:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_allocation(args) -> int:
    from .. import build_commit
    from ..kernel import allocation
    from ..kernel.profile import ProfileError

    out = Path(args.out)
    if out.exists() or out.is_symlink():
        raise allocation.AllocationRefused(f"the output folder {out} already exists; choose a new folder")
    if args.draws < 2:
        raise allocation.AllocationRefused("--draws must be at least 2, so that percentiles can be given")
    image = _cli._open(args)
    before = _cli.hash_file(image.path, ("sha256",))
    log = CaseLog(out)
    log.append("allocation-start", image=image.path, sha256=before["sha256"], pid=args.pid, name=args.name,
               seed=args.seed, draws=args.draws)
    after = {}

    def image_after() -> dict:
        after.update(_cli.hash_file(image.path, ("sha256",)))
        return {"sha256": after["sha256"], "unchanged": after == before}

    info = {"image_name": Path(image.path).name, "image_sha256": before["sha256"], "image_after": image_after,
            "tool": tool_id(), "commit": build_commit(), "options": {"pid": args.pid, "name": args.name, "seed": args.seed, "draws": args.draws}}
    progress = None if args.quiet else (lambda message: print(message, file=sys.stderr))
    try:
        text, data = _profile_inputs(args, log)
        document = allocation.from_image(image, info, args.pid, args.name, args.seed, progress, text, data, args.draws)
    except ProfileError as error:
        log.append("allocation-failed", reason=str(error))
        return _kernel_error(error)
    except allocation.AllocationRefused as error:
        log.append("allocation-refused", reason=str(error))
        raise
    allocation.write(document, out)
    unchanged = after == before
    log.append("allocation-finish", sha256_after=after["sha256"], unchanged=unchanged, pid=document["process"]["pid"],
               outputs={name: _cli.hash_file(out / name, ("sha256",))["sha256"] for name in ("allocation.csv", "allocation.json")})
    for group, found in document["groups"].items():
        app, base = found["app"], found["random_baseline"]
        line = f"process {document['process']['pid']}, {group.replace('_', ' ')}: {app['pages']:,} frames"
        if base:
            spread = base["statistics"]["share_beside_own"]
            line += (f" in {app['runs']:,} runs; {app['share_beside_own']:.1%} beside another of its own frames, random "
                     f"spread ({base['draws']} draws, seed {base['seed']}) mean {spread['mean']:.1%}, 5th to 95th "
                     f"percentile {spread['p5']:.1%} to {spread['p95']:.1%}")
        print(line)
    if document["process_list_warning"]:
        print(document["process_list_warning"])
    print("neighbouring frames are a measurement, not an association; the random range is a measurement, "
          "not a significance test")
    print(f"wrote {out / 'allocation.csv'} and {out / 'allocation.json'}")
    if not unchanged:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_channels(args) -> int:
    from .. import build_commit
    from ..kernel import ipc
    from ..kernel.profile import ProfileError

    out = _check_out(args.out, image=getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)
    before = _cli.hash_file(image.path, ("sha256",))
    log = CaseLog(out)
    log.append("channels-start", image=image.path, sha256=before["sha256"], show_paths=args.show_paths)
    info = {"tool": tool_id(), "commit": build_commit(), "created_utc": utc_now(),
            "image": {"name": Path(image.path).name, "sha256": before["sha256"]},
            "capture_kind": _capture_kind(image, before["sha256"])}  # for the PC-data guard and capture trust
    progress = None if args.quiet else (lambda message: print(message, file=sys.stderr))
    try:
        text, data = _profile_inputs(args, log)
        document = ipc.from_image(image, info, args.show_paths, progress, text, data)
    except ProfileError as error:
        log.append("channels-failed", reason=str(error))
        return _kernel_error(error)
    after = _cli.hash_file(image.path, ("sha256",))
    unchanged = before == after
    document["image"].update(sha256_after=after["sha256"], unchanged=unchanged)
    names = ipc.write(document, out)
    log.append("channels-finish", sha256_after=after["sha256"], unchanged=unchanged, edges=len(document["edges"]),
               outputs={name: _cli.hash_file(out / name, ("sha256",))["sha256"] for name in names})
    for name, part in document["parts"].items():
        print(f"{name.replace('_', ' ')}: {part['state']}, {part['edges']:,} edges")
    if document["process_list_warning"]:
        print(document["process_list_warning"])
    for line in document["warnings"] + document["notes"]:
        print(line)
    print(ipc.WORDING)
    print(f"wrote {out / 'channels.csv'} and {out / 'channels.json'}")
    if not unchanged:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def _acquisition_record(image_path, image_sha256: str) -> dict | None:
    """The acquisition.json beside the image, only when it records this image's SHA-256; None otherwise."""
    try:
        record = jsonfile.loads((Path(image_path).parent / "acquisition.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    image = record.get("image") if isinstance(record, dict) else None
    return record if isinstance(image, dict) and image.get("sha256") == image_sha256 else None


def _acquisition_record_differs(image_path, image_sha256: str) -> str | None:
    """What a readable acquisition.json beside the image records in place of this image's SHA-256, when it is not
    this image's: its own SHA-256, or the words "no image SHA-256". None when there is no readable record or it
    matches. A record of another file is never used, so this is its own state, not "no record"."""
    try:
        record = jsonfile.loads((Path(image_path).parent / "acquisition.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict):
        return None
    image = record.get("image") if isinstance(record.get("image"), dict) else {}
    recorded = image.get("sha256")
    if recorded == image_sha256:
        return None
    return str(recorded)[:64] if recorded else "no image SHA-256"


def _capture_kind(image, image_sha256: str) -> dict:
    """The capture's kind ("emulator", "phone" or "unknown") and why: from the device identity in the
    acquisition.json beside the image (the PC-data guard's rule). An ELF core file counts as an emulator only when
    it holds QEMU's own "QEMU" note, unless the record says phone: a kdump of a real device is an ELF core too, so
    an ELF core alone leaves the kind unknown."""
    from .. import hostguard
    from ..lime import elf_note_names

    acquisition = _acquisition_record(image.path, image_sha256)
    kind, basis = hostguard.identity_kind((acquisition or {}).get("identity"))
    if kind == hostguard.UNKNOWN and getattr(image, "format", "") == "emusnap":
        kind, basis = hostguard.EMULATOR, "the image is an Android Emulator snapshot, which only the emulator writes"
    if kind == hostguard.UNKNOWN and getattr(image, "format", "") == "elf":
        if "QEMU" in elf_note_names(image.path):
            release = _plain_linux_release(image)
            if release:  # QEMU also runs plain Linux machines, which hold no PC data from Android tools
                basis += (f"; QEMU Linux machine: the image is a QEMU core file, but its kernel banner ({release}) "
                          "names no Android build, so it is not taken as an Android emulator")
            else:
                kind, basis = hostguard.EMULATOR, "the image is a QEMU core file: an ELF core holding QEMU's own note"
        else:
            basis += ("; the image is an ELF core file with no QEMU note, which an emulator or a device's kdump can "
                      "give, so its kind is not proven")
    return {"kind": kind, "basis": basis}


ANDROID_SIGNS = ("android", "goldfish", "ranchu", "cuttlefish")


def _plain_linux_release(image) -> str | None:
    """The kernel release of the first "Linux version" banner in the image when it names no Android build (none of
    ANDROID_SIGNS: Android's common kernels carry "-android" in their release, the emulator's older ones goldfish
    or ranchu); None when no banner is found or it names one, so that an unread banner keeps the emulator reading."""
    import re

    from ..kernel.memory import PhysicalMemory

    try:
        with PhysicalMemory(image) as memory:
            found = memory.find_all(b"Linux version ", limit=1)
            text = memory.read(found[0], 256) if found else b""
    except (OSError, ValueError):
        return None
    match = re.match(rb"Linux version (\S+)", text)
    if not match:
        return None
    banner = text.split(b"\0", 1)[0].split(b"\n", 1)[0].decode("ascii", "replace").lower()
    if any(sign in banner for sign in ANDROID_SIGNS):
        return None
    return match.group(1).decode("ascii", "replace")


def _capture_seconds(image_path, image_sha256: str) -> float | None:
    """The capture's length in seconds, from started_utc to finished_utc of the acquisition.json beside the
    image, only when it records this image's SHA-256; None otherwise."""
    from datetime import datetime

    path = Path(image_path).parent / "acquisition.json"
    try:
        record = jsonfile.loads(path.read_text(encoding="utf-8"))
        if record["image"]["sha256"] != image_sha256:
            return None
        seconds = (datetime.fromisoformat(record["finished_utc"].replace("Z", "+00:00"))
                   - datetime.fromisoformat(record["started_utc"].replace("Z", "+00:00"))).total_seconds()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return seconds if seconds > 0 else None


def _capture_started(image_path, image_sha256: str) -> float | None:
    """The phone's time since boot in seconds just before the capture, from the clock record of this image's
    acquisition.json; None when it is missing or not a positive number."""
    value = (_capture_clock(image_path, image_sha256) or {}).get("uptime_seconds")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
        return None
    return float(value)


def _capture_clock(image_path, image_sha256: str) -> dict | None:
    """The clock record of the acquisition.json beside the image, only when it records this image's SHA-256.

    It holds the phone's time since boot, read just before the capture, for the processes' ages. An
    acquisition.json for another image, or one that cannot be read, is not used."""
    path = Path(image_path).parent / "acquisition.json"
    try:
        record = jsonfile.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict) or not isinstance(record.get("image"), dict):
        return None
    if record["image"].get("sha256") != image_sha256 or not isinstance(record.get("clock"), dict):
        return None
    return record["clock"]


def _profile_inputs(args, log):
    """Read ``--kallsyms`` and ``--btf`` if given, logging each file's SHA-256. Both or neither."""
    from ..kernel.profile import ProfileError

    paths = (getattr(args, "kallsyms", None), getattr(args, "btf", None))
    if getattr(args, "symbol_file", None):
        # types from a symbol file for a kernel without BTF; kallsyms from the file or the image.
        from ..kernel import isfread

        if paths[1]:
            raise ProfileError("give --symbol-file or --btf, not both", "symbol_file_with_btf")
        try:
            symbol_file = isfread.load(Path(args.symbol_file))
            text = Path(paths[0]).read_bytes() if paths[0] else None
        except (OSError, isfread.IsfError) as error:
            raise ProfileError(f"--symbol-file: {error}", "symbol_file_unusable") from None
        log.append("profile-inputs", symbol_file=str(args.symbol_file), symbol_file_sha256=symbol_file.sha256,
                   kallsyms=str(paths[0]) if paths[0] else None,
                   kallsyms_sha256=hashlib_sha256(text) if text is not None else None)
        return (text.decode("ascii", "replace") if text is not None else None), symbol_file
    if not any(paths):
        return None, None
    if not all(paths):
        raise ProfileError("give both --kallsyms and --btf, or neither")
    try:
        text = Path(paths[0]).read_bytes()
        data = Path(paths[1]).read_bytes()
    except OSError as error:
        raise ProfileError(f"cannot read a profile input file: {error}") from None
    log.append("profile-inputs", kallsyms=str(paths[0]), kallsyms_sha256=hashlib_sha256(text),
               btf=str(paths[1]), btf_sha256=hashlib_sha256(data))
    return text.decode("ascii", "replace"), data


def hashlib_sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def cmd_profile(args) -> int:
    import hashlib
    import lzma

    from ..kernel import isf as isf_mod
    from ..kernel.memory import PhysicalMemory
    from ..kernel.profile import ProfileError, build

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    if args.clean_system_map and not args.clean_kernel:
        print("error: --clean-system-map belongs to --clean-kernel; give both, or neither", file=sys.stderr)
        return EXIT_USAGE
    if args.test_clean_fallback and not args.clean_kernel:
        print("error: --test-clean-fallback needs --clean-kernel (it validates the fallback, which uses the clean "
              "kernel)", file=sys.stderr)
        return EXIT_USAGE
    clean = None
    if args.clean_kernel:
        from ..kernel import cleanref

        try:
            clean = cleanref.load(args.clean_kernel, system_map=args.clean_system_map)
        except (cleanref.CleanKernelError, OSError) as error:
            print(f"error: --clean-kernel: {error}", file=sys.stderr)
            return EXIT_USAGE
    out.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    before = _cli.hash_file(image.path, ("sha256",))
    log = CaseLog(out)
    log.append("profile-start", image=image.path, sha256=before["sha256"])
    if clean is not None:
        log.append("clean-kernel-inputs", files=list(clean.files), use="fallback for the profile only")
    with PhysicalMemory(image) as memory:
        try:
            if args.test_clean_fallback:
                log.append("profile-forced-fallback", use="validation only: the image's own tables and any "
                           "--kallsyms and --btf files were not used")
                profile = build(memory, clean=clean, force_fallback=True)
            else:
                inputs = _profile_inputs(args, log)
                profile = build(memory, *inputs, clean=clean)
        except ProfileError as error:
            log.append("profile-failed", reason=str(error), code=error.code)
            return _kernel_error(error)
        finally:
            if clean is not None:
                clean.close()
        description = profile.describe()
        system_map = profile.kallsyms.system_map()
        isf, notes = isf_mod.build_isf(profile.btf, profile.kallsyms.symbols, profile.banner,
                                       f"recovered from {Path(image.path).name}",
                                       va_bits=description["va_bits"] if profile.arch.name == "arm64" else None)
    release = description["banner"].split(" ")[2] if description["banner"].count(" ") >= 2 else "unknown"
    isf_name = f"unbreakableforensics-{hashlib.sha256(profile.banner).hexdigest()[:16]}.json.xz"
    (out / "System.map.recovered").write_text(system_map, encoding="ascii")
    with lzma.open(out / isf_name, "wt", encoding="utf-8") as handle:
        json.dump(isf, handle)
    after = _cli.hash_file(image.path, ("sha256",))
    unchanged = before == after
    record = {
        "tool": tool_id(),
        "created_utc": utc_now(),
        "image_name": Path(image.path).name,
        "image_sha256": before["sha256"],
        "integrity": {"before": before, "after": after, "unchanged": unchanged},
        "seconds": round(time.monotonic() - started, 1),
        "kernel_release": release,
        "kernel": description,
        "volatility_symbol_file": isf_name,
        "isf_notes": notes,
        "outputs": {name: _cli.hash_file(out / name, ("sha256",))["sha256"] for name in ("System.map.recovered", isf_name)},
    }
    (out / "profile.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    lines = [f"# Kernel profile recovered from {Path(image.path).name}", "",
             f"Produced by {tool_id()} in {record['seconds']} s. Image SHA-256 `{before['sha256']}`.", "",
             f"Kernel: `{printable(description['banner'], limit=400)}`", "", "| Check | Result | Detail |", "|---|---|---|"]
    lines += [f"| {c['name']} | {'passed' if c['passed'] else 'FAILED'} | {printable(c['detail']).replace('|', chr(92) + '|')} |"
              for c in description["checks"]]
    if profile.fallback is not None:
        refused = ("were not used (forced for validation)" if profile.fallback.get("forced_for_validation")
                   else f"were refused ({profile.fallback['image_tables_refused']['code']})")
        lines += ["", f"Source: {description['source']}. The image's own tables {refused}; the symbols and BTF are the clean "
                  f"kernel's, placed with the slide {profile.fallback['slide']:#x} found in the image."]
    types_from = (f"{description['types_source']}, sha256 {description['symbol_file']['sha256']}"
                  if description.get("types_source") else f"BTF, {description['btf']['size']:,} bytes")
    lines += ["", f"- {description['btf']['types']:,} types ({types_from}) and "
              f"{description['kallsyms']['num_syms']:,} symbols (kallsyms).",
              f"- Volatility 3 symbol file: `{isf_name}`. Copy it into a `symbols/linux` folder and pass that "
              "folder's parent with `-s`.",
              "- `System.map.recovered` lists every recovered symbol with its address.", ""]
    (out / "profile.md").write_text("\n".join(lines), encoding="utf-8")
    log.append("profile-finish", sha256_after=after["sha256"], unchanged=unchanged, outputs=record["outputs"],
               profile_json_sha256=_cli.hash_file(out / "profile.json", ("sha256",))["sha256"])
    print(f"kernel {release}: {description['btf']['types']:,} types, {description['kallsyms']['num_syms']:,} symbols, "
          f"all checks {'passed' if all(c['passed'] for c in description['checks']) else 'NOT passed'}")
    print(f"wrote {out / 'profile.md'} and {out / isf_name}")
    if not unchanged:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def thread_csv_rows(result):
    from ..kernel import threads

    return threads.csv_rows(result.get("_thread_rows") or [])


def procenv_rows(kind, result):
    from ..kernel import procenv

    if kind == "wx":
        return procenv.wx_csv_rows(result.get("_wx_rows") or [])
    return procenv.env_csv_rows(result.get("_env_rows") or [])


def filecompare_rows(result, show_paths):
    from ..kernel import filecompare

    return filecompare.csv_rows(result.get("_file_rows") or [], show_paths)


def cmd_ram_map(args) -> int:
    import csv as _csv

    from ..kernel import rammap
    from ..kernel.profile import ProfileError
    from ..report import csv_safe

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    baseline_out = Path(args.write_module_baseline) if args.write_module_baseline else None
    if baseline_out is not None and baseline_out.exists():
        print(f"error: {baseline_out} already exists; --write-module-baseline never overwrites a file",
              file=sys.stderr)
        return EXIT_USAGE
    baseline = None
    if args.module_baseline:
        from ..kernel import modcheck

        try:
            baseline = modcheck.read_baseline(args.module_baseline)
        except ValueError as error:
            print(f"error: {error}", file=sys.stderr)
            return EXIT_USAGE
    hits = None
    if args.hits:
        try:
            hits = rammap.read_hits(args.hits)
        except (OSError, UnicodeDecodeError) as error:
            print(f"error: cannot read the hits file: {error}", file=sys.stderr)
            return EXIT_USAGE
    clean = _clean_reference(args)
    if isinstance(clean, int):
        return clean
    reference, clean_refusal, clean_inputs = clean
    out.mkdir(parents=True, exist_ok=True)
    before = _cli.hash_file(image.path, ("sha256",))
    log = CaseLog(out)
    log.append("ram-map-start", image=image.path, sha256=before["sha256"], show_paths=args.show_paths,
               show_values=args.show_values, case=args.case)
    indicator_files, indicator_refusals = [], []
    if args.indicators:
        from .. import indicator_outputs

        indicator_files, indicator_refusals = indicator_outputs.load(args.indicators)
        log.append("ram-map-indicators", loaded=[f.file_name for f in indicator_files],
                   sha256=[f.sha256 for f in indicator_files],
                   refused=[{"file_name": r["file_name"], "code": r["code"]} for r in indicator_refusals])
        for refusal in indicator_refusals:
            print(f"indicator file {refusal['file_name']} was refused: {refusal['reason']}; the other outputs "
                  "are written as usual", file=sys.stderr)
    progress = None if args.quiet else (lambda message: print(message, file=sys.stderr))
    if hits is not None:
        log.append("ram-map-hits", hits_file=str(args.hits), hits_sha256=_cli.hash_file(args.hits, ("sha256",))["sha256"],
                   hits=len(hits))
    extra = {}
    if reference is not None:
        from ..kernel import textcmp

        log.append("clean-kernel-inputs", files=clean_inputs, refused=clean_refusal)

        def kernel_text(profile, reader, module_list, areas):
            return textcmp.run(reference, profile, reader, modules=module_list, areas=areas, refusal=clean_refusal,
                               progress=progress)

        extra["kernel_text"] = kernel_text
        extra["clean_reference"] = reference
    try:
        kallsyms_text, btf_data = _profile_inputs(args, log)
        if getattr(args, "pulled", None):
            from ..kernel import filecompare

            extra["pulled"], pulled_notes = filecompare.pulled_files(Path(args.pulled))
            log.append("ram-map-pulled-files", folder=Path(args.pulled).name, files=len(extra["pulled"]),
                       notes=pulled_notes)
        result = rammap.analyse(image, show_paths=args.show_paths, show_values=args.show_values, progress=progress,
                                hits=hits, kallsyms_text=kallsyms_text, btf_data=btf_data,
                                module_baseline=baseline,
                                capture_seconds=_capture_seconds(image.path, before["sha256"]),
                                capture_started=_capture_started(image.path, before["sha256"]), **extra)
    except ProfileError as error:
        log.append("ram-map-failed", reason=str(error))
        return _kernel_error(error)
    finally:
        if reference is not None:
            reference.close()
    after = _cli.hash_file(image.path, ("sha256",))
    unchanged = before == after
    rammap.add_process_view(result, _capture_clock(image.path, before["sha256"]))
    from .. import run_status
    from ..kernel import trust

    kind = _capture_kind(image, before["sha256"])
    result["capture_trust"] = trust.build(result, kind["kind"], kind["basis"])
    if isinstance(result.get("kernel_checks"), dict):
        trust.mark(result["kernel_checks"], result["capture_trust"])
    from .. import hostguard
    from ..kernel import codepages as code_guard

    # the code view's byte windows pass the PC-data guard unless the capture is a phone (as the triage does)
    withheld = code_guard.guard_windows(result.get("_code_rows") or [], kind["kind"],
                                        hostguard.extra_words() if kind["kind"] != hostguard.PHONE else ())
    if withheld and isinstance(result.get("kernel_checks"), dict):
        result["kernel_checks"].setdefault("code_changes", {}).setdefault("notes", []).append(
            f"{withheld:,} code view windows {code_guard.WITHHELD} (code-pages.csv: before_source)")

    result["run_status"] = run_status.build(_acquisition_record(image.path, before["sha256"]), result,
                                            image.warnings,
                                            _acquisition_record_differs(image.path, before["sha256"]))
    written = {}
    if baseline_out is not None:
        try:
            with open(baseline_out, "x", encoding="utf-8") as handle:
                json.dump(result.get("_module_baseline") or {}, handle, indent=2)
        except OSError as error:
            print(f"error: cannot write the module baseline: {error}", file=sys.stderr)
            return EXIT_USAGE
        written[baseline_out.name] = _cli.hash_file(baseline_out, ("sha256",))["sha256"]
    tables = [("page-runs.csv", rammap.run_rows(result)), ("processes.csv", rammap.process_rows(result)),
              ("regions.csv", rammap.region_rows(result)), ("open-files.csv", rammap.open_file_rows(result))]
    if hits is not None:
        tables.append(("hits-located.csv", rammap.hit_rows(result)))
    for name, rows in tables:
        with open(out / name, "w", newline="", encoding="utf-8") as handle:
            writer = _csv.writer(handle)
            for row in rows:
                writer.writerow([csv_safe(v) if isinstance(v, str) else v for v in row])
        written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
    from .. import process_indicators

    indicators = process_indicators.check(process_indicators.from_table(rammap.process_rows(result)))
    with open(out / "process-indicators.csv", "w", newline="", encoding="utf-8") as handle:
        writer = _csv.writer(handle)
        for row in process_indicators.csv_rows(indicators):
            writer.writerow([csv_safe(v) if isinstance(v, str) else v for v in row])
    (out / "process-indicators.json").write_text(json.dumps(process_indicators.document(indicators), indent=2),
                                                 encoding="utf-8")
    for name in ("process-indicators.csv", "process-indicators.json"):
        written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
    indicator_outcome = None
    if args.indicators:
        indicator_outcome = indicator_outputs.match(result, indicator_files, indicator_refusals, args.show_paths)
        matches_doc = indicator_outputs.document(
            indicator_outcome, indicator_files, indicator_refusals, Path(image.path).name, before["sha256"],
            after["sha256"], unchanged, args.show_paths, args.show_values)
        with open(out / "indicator-matches.csv", "w", newline="", encoding="utf-8") as handle:
            writer = _csv.writer(handle)
            for row in indicator_outputs.csv_rows(indicator_outcome, before["sha256"]):
                writer.writerow([csv_safe(v) if isinstance(v, str) else v for v in row])
        (out / "indicator-matches.json").write_text(json.dumps(matches_doc, indent=2), encoding="utf-8")
        for name in ("indicator-matches.csv", "indicator-matches.json"):
            written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
    checks = result.get("kernel_checks") or rammap.kernel_checks_missing()
    from ..kernel import unbacked

    trees = process_indicators.tree_check(process_indicators.from_table(rammap.process_rows(result)))
    checks["process_trees"] = process_indicators.tree_section(trees)
    from ..kernel import codepages, pageperms

    for name, rows in (("unbacked-exec.csv", unbacked.csv_rows(result.get("_unbacked_rows") or [])),
                       (pageperms.FILE, pageperms.csv_rows(result.get("_pageperm_rows") or [])),
                       ("code-pages.csv", codepages.csv_rows(result.get("_code_rows") or [], args.show_paths)),
                       ("threads.csv", thread_csv_rows(result)),
                       ("writable-executable.csv", procenv_rows("wx", result)),
                       ("linker-environment.csv", procenv_rows("env", result)),
                       *([("code-against-files.csv", filecompare_rows(result, args.show_paths))]
                         if result.get("_file_rows") is not None else []),
                       ("process-trees.csv", process_indicators.tree_csv_rows(trees))):
        with open(out / name, "w", newline="", encoding="utf-8") as handle:
            writer = _csv.writer(handle)
            for row in rows:
                writer.writerow([csv_safe(v) if isinstance(v, str) else v for v in row])
        written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
    syscall_rows = result.get("_syscall_rows") or []
    with open(out / "syscall-table.csv", "w", newline="", encoding="utf-8") as handle:
        writer = _csv.writer(handle)
        columns = ["table", "index", "target", "classification", "symbol", "flag", "copies_differ", "detail"]
        writer.writerow(columns)
        for row in syscall_rows:
            writer.writerow([csv_safe(row.get(c, "")) if isinstance(row.get(c, ""), str) else row.get(c, "")
                             for c in columns])
    (out / "kernel-checks.json").write_text(json.dumps(checks, indent=2), encoding="utf-8")
    (out / "capture-trust.json").write_text(json.dumps(result["capture_trust"], indent=2), encoding="utf-8")
    for name in ("syscall-table.csv", "kernel-checks.json", "capture-trust.json"):
        written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
    clean_block = None
    if reference is not None:
        from ..kernel import textcmp

        text_result = result.get("_kernel_text")
        if text_result is not None:
            for name, path in textcmp.write_outputs(text_result, out).items():
                written[name] = _cli.hash_file(path, ("sha256",))["sha256"]
            verification = text_result["document"].get("verification") or {}
            clean_block = {"result": verification.get("result", "not made"), "reason": verification.get("reason", ""),
                           "reference_level": text_result["document"].get("reference_level"),
                           "reference_level_text": text_result["document"].get("reference_level_text"),
                           "checks": verification.get("checks", []), "slide": verification.get("slide"),
                           "files": clean_inputs, "kernel_text": text_result["section"]["summary"]}
        else:
            section = checks.get("kernel_text") or {}
            clean_block = {"result": "not made", "reason": section.get("reason", "the comparison did not run"),
                           "reference_level": None, "reference_level_text": "no reference level ran",
                           "checks": [], "slide": None, "files": clean_inputs, "kernel_text": section.get("summary")}
    document = rammap.json_ready(result)
    if clean_block is not None:
        document["clean_kernel"] = clean_block
    from .. import build_commit

    document.update(commit=build_commit() or "", created_utc=utc_now(), case=args.case,
                    image_name=Path(image.path).name,
                    image_sha256=before["sha256"], integrity={"before": before, "after": after, "unchanged": unchanged})
    (out / "ram-map.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    (out / "ram-map.md").write_text(rammap.markdown(result, Path(image.path).name, before["sha256"], args.case),
                                    encoding="utf-8")
    for name in ("ram-map.json", "ram-map.md"):
        written[name] = _cli.hash_file(out / name, ("sha256",))["sha256"]
    log.append("ram-map-finish", sha256_after=after["sha256"], unchanged=unchanged, outputs=written,
               frames=result["pages"]["frames"], explained=result["pages"]["explained_frames"],
               processes=len(result["processes"]))
    page = result["pages"]
    print(f"{page['frames']:,} pages in {result['seconds']} s: {page['explained_frames']:,} explained, "
          f"{page['partly_explained_frames']:,} partly, {page['not_explained_frames']:,} not yet; "
          f"{len(result['processes'])} processes")
    if clean_block is not None:
        print(f"kernel text: {clean_block['kernel_text']}")
    print(f"wrote {out / 'ram-map.md'}")
    if indicator_outcome is not None:
        print(f"indicators: {indicator_outcome['summary']}")
        print(f"wrote {out / 'indicator-matches.csv'} and {out / 'indicator-matches.json'}")
    if not unchanged:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def _clean_reference(args):
    """For ram-map: (reference or None, refusal reason, input rows), or an exit code after a usage error.

    With --clean-image the Image must equal the vmlinux byte for byte; if not, the reference is kept only to say
    why the comparison was refused."""
    if (args.clean_system_map or args.clean_image) and not args.clean_kernel:
        print("error: --clean-system-map and --clean-image need --clean-kernel", file=sys.stderr)
        return EXIT_USAGE
    if not args.clean_kernel:
        return None, "", []
    from ..kernel import cleanref

    try:
        reference = cleanref.load(args.clean_kernel, system_map=args.clean_system_map)
    except (cleanref.CleanKernelError, OSError) as error:
        print(f"error: --clean-kernel: {error}", file=sys.stderr)
        return EXIT_USAGE
    inputs = list(reference.files)
    refusal = ""
    if args.clean_image:
        if reference.kind != "vmlinux":
            reference.close()
            print("error: --clean-image is checked against a vmlinux; give the vmlinux as --clean-kernel",
                  file=sys.stderr)
            return EXIT_USAGE
        try:
            second = cleanref.load(args.clean_image)
        except (cleanref.CleanKernelError, OSError) as error:
            reference.close()
            print(f"error: --clean-image: {error}", file=sys.stderr)
            return EXIT_USAGE
        if second.kind == "vmlinux":
            second.close()
            reference.close()
            print("error: --clean-image is a vmlinux; give the Image, Image.lz4, Image.gz or boot.img built "
                  "with the vmlinux given as --clean-kernel", file=sys.stderr)
            return EXIT_USAGE
        try:
            inputs += [dict(f, role="clean image " + f["role"]) for f in second.files]
            same, detail = cleanref.compare_image(reference, second._image)
        finally:
            second.close()
        if not same:
            refusal = f"the Image given with --clean-image is not the vmlinux's Image: {detail}"
    return reference, refusal, inputs


def cmd_clean_kernel(args) -> int:
    """Read the examiner's clean kernel files, check them against each other and, given a capture, its build."""
    from ..kernel import cleanref

    out = _check_out(args.out)
    try:
        reference = cleanref.load(args.clean_kernel, system_map=args.clean_system_map)
    except (cleanref.CleanKernelError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    second = None
    try:
        if args.clean_image:
            if reference.kind != "vmlinux":
                print("error: --clean-image is checked against a vmlinux; give the vmlinux as --clean-kernel",
                      file=sys.stderr)
                return EXIT_USAGE
            try:
                second = cleanref.load(args.clean_image)
            except (cleanref.CleanKernelError, OSError) as error:
                print(f"error: --clean-image: {error}", file=sys.stderr)
                return EXIT_USAGE
            if second.kind == "vmlinux":
                print("error: --clean-image is a vmlinux; give the Image, Image.lz4, Image.gz or boot.img built "
                      "with the vmlinux given as --clean-kernel", file=sys.stderr)
                return EXIT_USAGE
        image = _cli._open(args) if args.image else None
        out.mkdir(parents=True, exist_ok=True)
        log = CaseLog(out)
        try:
            outcome = _clean_kernel_run(args, cleanref, reference, second, image, out, log)
        except cleanref.CleanKernelError as error:
            log.append("clean-kernel-failed", reason=str(error))
            print(f"error: {error}", file=sys.stderr)
            return EXIT_USAGE
        except Exception as error:
            log.append("clean-kernel-failed", reason=f"{type(error).__name__}: {error}")
            raise
        if isinstance(outcome, int):
            return outcome
        document, code = outcome
    finally:
        reference.close()
        if second is not None:
            second.close()
    result = document["verification"]
    described = document["reference"]
    print(f"clean kernel: {described['kind']}, {described['symbols_unique']:,} unique symbols "
          f"({described['symbol_source']}), build ID {described['build_id'] or 'not found'}")
    if result["result"] != "accepted":
        print(f"reference level: none ran ({described['level_text']})")
    if result["result"] == "refused":
        print(f"refused: {result['reason']}", file=sys.stderr)
    elif result["result"] == "accepted":
        print(f"same build: yes, slide {result['slide']}; {described['level_text']}")
    else:
        print("not verified: no capture was given")
    print(f"wrote {out / 'clean-kernel.json'}")
    if code == EXIT_CHANGED:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
    return code


def _clean_kernel_run(args, cleanref, reference, second, image, out, log):
    """The clean-kernel steps after --out is made. Returns (document, exit code), or an exit code on a stop."""
    from ..kernel import profile as profile_mod
    from ..kernel.memory import PhysicalMemory

    inputs = list(reference.files) + ([dict(f, role="clean image " + f["role"]) for f in second.files]
                                      if second is not None else [])
    log.append("clean-kernel-inputs", files=inputs)
    document = {"format": cleanref.FORMAT, "tool": tool_id(), "created_utc": utc_now(),
                "reference": reference.describe(), "image_matches_vmlinux": None, "capture": None,
                "verification": {"result": "not made", "reason": "", "checks": [], "slide": None,
                                 "reference_level": None}}
    refused = ""
    if second is not None:
        same, detail = cleanref.compare_image(reference, second._image)
        document["image_matches_vmlinux"] = {"same": same, "detail": detail, "image": second.describe()}
        if not same:
            refused = f"the Image given with --clean-image is not the vmlinux's Image: {detail}"
    code = EXIT_OK
    if image is None:
        document["verification"]["reason"] = (refused or "no capture was given, so the reference is not "
                                              "verified against any kernel and must not be used for a comparison")
    elif refused:
        document["verification"]["reason"] = refused
    else:
        before = _cli.hash_file(image.path, ("sha256",))
        log.append("clean-kernel-capture", image=image.path, sha256=before["sha256"])
        with PhysicalMemory(image) as memory:
            try:
                kallsyms_text, btf_data = _profile_inputs(args, log)
                profile = profile_mod.build(memory, kallsyms_text, btf_data)
                from ..kernel.rammap import refuse_32_bit

                refuse_32_bit(profile)
            except profile_mod.ProfileError as error:
                log.append("clean-kernel-failed", reason=str(error))
                return _kernel_error(error)
            checks, slide = cleanref.verify_build(reference, profile, cleanref.capture_reader(profile))
        after = _cli.hash_file(image.path, ("sha256",))
        document["capture"] = {"image_name": Path(image.path).name, "image_sha256": before["sha256"],
                               "integrity": {"before": before, "after": after, "unchanged": before == after}}
        verification = document["verification"]
        verification["checks"] = [dict({"name": c.name, "result": c.result, "detail": c.detail},
                                       **({"figures": c.figures} if c.figures else {})) for c in checks]
        verification["slide"] = None if slide is None else hex(slide)
        verification["reference_level"] = reference.level if slide is not None else None
        document["reference"] = reference.describe()   # again: an Image's symbols may have come from the capture
        if slide is None:
            refused = cleanref.refusal_reason(checks)
            verification["reason"] = refused
        else:
            verification["result"] = "accepted"
            verification["reason"] = ("same build: every check passed or could not be made, and the build ID or "
                                      "the symbol floor confirmed it; "
                                      + "; ".join(f"{c.name}: {c.result}" for c in checks))
        if before != after:
            code = EXIT_CHANGED
    if refused:
        document["verification"]["result"] = "refused"
        code = EXIT_FAIL
    path = out / "clean-kernel.json"
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
    log.append("clean-kernel-finish", result=document["verification"]["result"],
               outputs={path.name: _cli.hash_file(path, ("sha256",))["sha256"]})
    return document, code


def _new_out(folder: str | Path) -> Path:
    """Refuse an --out that exists in any form: kernel-fingerprint writes only into a folder it makes itself."""
    folder = Path(folder)
    if folder.exists():
        raise ValueError(f"--out {folder} already exists; kernel-fingerprint writes only into a new folder, so "
                         "choose a name that does not exist yet")
    return folder


def _write_new_json(path: Path, document: dict) -> None:
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)


def cmd_kernel_fingerprint_make(args) -> int:
    """Make a per-build fingerprint file from a clean kernel (no capture is read)."""
    from ..kernel import cleanref, fingerprint

    out = _new_out(args.out)
    try:
        reference = cleanref.load(args.clean_kernel, system_map=args.clean_system_map)
    except (cleanref.CleanKernelError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    try:
        document = fingerprint.make(reference)
    except (fingerprint.FingerprintError, cleanref.CleanKernelError) as error:
        print(f"error: no fingerprint made: {error}", file=sys.stderr)
        return EXIT_USAGE
    finally:
        reference.close()
    out.mkdir(parents=True, exist_ok=False)
    log = CaseLog(out)
    log.append("kernel-fingerprint-make-inputs", files=document["reference"]["files"])
    path = out / fingerprint.FILE_NAME
    _write_new_json(path, document)
    log.append("kernel-fingerprint-make-finish", outputs={path.name: _cli.hash_file(path, ("sha256",))["sha256"]})
    counts = document["counts"]
    print(f"fingerprint: {counts['functions']:,} functions, {counts['masked_words']:,} masked words; "
          f"{document['reference']['level_text']}")
    for name, row in document["mechanisms"].items():
        if row["state"] == fingerprint.NOT_MASKED:
            print(f"not masked: {name}: {row['detail']}")
    print(f"wrote {path}")
    return EXIT_OK


def cmd_kernel_fingerprint_check(args) -> int:
    """Check a capture's kernel text against a fingerprint file; the build must match or nothing is compared."""
    from ..kernel import cleanref, fingerprint
    from ..kernel import profile as profile_mod
    from ..kernel.memory import PhysicalMemory

    out = _new_out(args.out)
    try:
        document = fingerprint.load(args.fingerprint)
    except (fingerprint.FingerprintError, OSError) as error:
        print(f"error: --fingerprint: {error}", file=sys.stderr)
        return EXIT_USAGE
    image = _cli._open(args)
    fingerprint_sha = _cli.hash_file(args.fingerprint, ("sha256",))["sha256"]
    before = _cli.hash_file(image.path, ("sha256",))
    out.mkdir(parents=True, exist_ok=False)
    log = CaseLog(out)
    log.append("kernel-fingerprint-check-start", image=image.path, sha256=before["sha256"],
               fingerprint={"name": Path(args.fingerprint).name, "sha256": fingerprint_sha})
    with PhysicalMemory(image) as memory:
        try:
            kallsyms_text, btf_data = _profile_inputs(args, log)
            profile = profile_mod.build(memory, kallsyms_text, btf_data)
            from ..kernel.rammap import refuse_32_bit

            refuse_32_bit(profile)
        except profile_mod.ProfileError as error:
            log.append("kernel-fingerprint-check-failed", reason=str(error))
            return _kernel_error(error)
        result = fingerprint.check(document, profile, cleanref.capture_reader(profile))
    after = _cli.hash_file(image.path, ("sha256",))
    result["fingerprint"]["file"] = {"name": Path(args.fingerprint).name, "sha256": fingerprint_sha}
    result["capture"] = {"image_name": Path(image.path).name, "image_sha256": before["sha256"],
                         "integrity": {"before": before, "after": after, "unchanged": before == after}}
    result["created_utc"] = utc_now()
    path = out / fingerprint.CHECK_NAME
    _write_new_json(path, result)
    log.append("kernel-fingerprint-check-finish", result=result["result"],
               outputs={path.name: _cli.hash_file(path, ("sha256",))["sha256"]})
    code = EXIT_OK
    if result["result"] == "refused":
        print(f"refused: {result['reason']}", file=sys.stderr)
        code = EXIT_FAIL
    else:
        counts = result["counts"]
        print(f"kernel text against the fingerprint ({result['reference_level_text']}): "
              f"{counts[fingerprint.MATCH]:,} match, {counts[fingerprint.MATCH_MASKED]:,} match with masked "
              f"positions not compared, {counts[fingerprint.DIFFERS]:,} differ, {counts[fingerprint.NOT_COMPARED]:,} "
              f"not compared, of {counts['total']:,} functions")
        if result["unmasked_mechanisms"]:
            print("not masked in this fingerprint: " + ", ".join(result["unmasked_mechanisms"]))
    print(f"wrote {path}")
    if before != after:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return code


def cmd_kernel_readiness(args) -> int:
    """List what the version 2 kernel checks need and whether the saved kallsyms, BTF and clean reference give it."""
    from ..kernel import cleanref, readiness

    if args.clean_system_map and not args.clean_kernel:
        print("error: --clean-system-map belongs to --clean-kernel; give both, or neither", file=sys.stderr)
        return EXIT_USAGE
    out = _check_out(args.out)
    try:
        raw = {"kallsyms": Path(args.kallsyms).read_bytes(), "btf": Path(args.btf).read_bytes()}
    except OSError as error:
        print(f"error: cannot read an input file: {error}", file=sys.stderr)
        return EXIT_USAGE
    names = {"kallsyms": Path(args.kallsyms).name, "btf": Path(args.btf).name}
    inputs = [{"role": role, "name": names[role], "size": len(data), "sha256": hashlib_sha256(data)}
              for role, data in raw.items()]
    reference = None
    try:
        if args.clean_kernel:
            try:
                reference = cleanref.load(args.clean_kernel, system_map=args.clean_system_map)
            except (cleanref.CleanKernelError, OSError) as error:
                print(f"error: {error}", file=sys.stderr)
                return EXIT_USAGE
            inputs += list(reference.files)
        try:
            document = readiness.assess(raw["kallsyms"].decode("ascii", "replace"), raw["btf"], clean=reference)
        except readiness.ReadinessError as error:
            print(f"error: {error}", file=sys.stderr)
            return EXIT_USAGE
    finally:
        if reference is not None:
            reference.close()
    out.mkdir(parents=True, exist_ok=True)
    log = CaseLog(out)
    log.append("kernel-readiness-inputs", files=inputs)
    document = {"tool": tool_id(), "created_utc": utc_now(), "inputs": inputs, **document}
    path = out / "kernel-readiness.json"
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
    text_path = out / "readiness.txt"
    with open(text_path, "x", encoding="ascii", newline="\n") as handle:
        handle.write(readiness.render_text(document))
    log.append("kernel-readiness-finish", outputs={p.name: _cli.hash_file(p, ("sha256",))["sha256"]
                                                    for p in (path, text_path)})
    required = sum(len(s["missing_required"]) for s in document["checks"].values())
    print(f"kernel readiness: {required} required item(s) missing from the capture's kallsyms and BTF")
    if document["clean_reference"]["given"]:
        needed = sum(len(s["missing_required"]) for s in document["clean_reference"]["checks"].values())
        print(f"clean reference: {needed} required linker symbol(s) missing")
    print(f"wrote {path} and {text_path}")
    return EXIT_OK


def add_process_export(sub) -> None:
    p = sub.add_parser("process-export", help="write one process's present pages as plain files for Ghidra or IDA")
    _image_args(p)
    p.add_argument("--pid", type=int, required=True, help="the process ID to export")
    p.add_argument("--out", required=True, help="a new folder; an existing one is refused (there is no --overwrite)")
    p.add_argument("--max-bytes", type=int, default=None,
                   help="refuse above this many bytes of present pages (default 4294967296, 4 GiB)")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture; give with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture; must be found byte for byte in the image")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file (.json or .json.xz) made for this exact kernel, for a kernel built without BTF; checked against the capture (not with --btf)")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_process_export)


def add_channels(sub) -> None:
    p = sub.add_parser("channels", help="list who holds a channel to whom: the same file, pipe, socket pair or "
                       "shared-memory object open in two processes, and Binder references (records, not use)")
    _image_args(p)
    p.add_argument("--out", required=True, help="new, empty output folder")
    p.add_argument("--show-paths", action="store_true", help="show file names that are withheld by default (as ram-map)")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture; give with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture; must be found byte for byte in the image")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file (.json or .json.xz) made for this exact kernel, for a kernel built without BTF; checked against the capture (not with --btf)")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_channels)


def add_allocation(sub) -> None:
    p = sub.add_parser("allocation", help="measure how the kernel gave physical RAM to one app (a measurement, not an association)")
    _image_args(p)
    who = p.add_mutually_exclusive_group(required=True)
    who.add_argument("--pid", type=int, help="the process ID")
    who.add_argument("--name", help="part of the process name; refused if it matches more than one process")
    p.add_argument("--out", required=True, help="a new folder; an existing one is refused")
    p.add_argument("--seed", type=int, default=2026, help="seed of the random baseline (default 2026, recorded)")
    p.add_argument("--draws", type=int, default=100,
                   help="number of seeded random draws in the baseline (default 100, at least 2, recorded)")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture; give with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture; must be found byte for byte in the image")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file (.json or .json.xz) made for this exact kernel, for a kernel built without BTF; checked against the capture (not with --btf)")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_allocation)


def add_survey(sub) -> None:
    p = sub.add_parser("survey", help="describe every page, find known structures, count artefacts; write report.html")
    _image_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--case", default="", help="case name for the report title")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--show-values", action="store_true", help="include example values from the image (off by default: counts and addresses only)")
    p.add_argument("--no-patterns", action="store_true", help="skip the built-in pattern search")
    p.add_argument("--no-sms", action="store_true", help="skip the SMS search")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_survey)


def add_profile(sub) -> None:
    p = sub.add_parser("profile", help="recover the kernel's types and symbols from the image; write a Volatility 3 symbol file")
    _image_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture (acquire lemon --profile-inputs); "
                   "checked against the image, needed for arm64 phone kernels; give with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture; must be found byte for byte in the image")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file (.json or .json.xz) made for this exact kernel, for a kernel built without BTF; checked against the capture's banner and kallsyms (not with --btf)")
    p.add_argument("--clean-kernel", metavar="PATH",
                   help="the same build's clean vmlinux (or Image with --clean-system-map): used only when the "
                   "image's own tables and the saved files are absent or refused; its symbols and BTF are placed "
                   "by a slide found in the image, and its build ID must match the image's")
    p.add_argument("--clean-system-map", metavar="PATH", help="System.map of the same build (needed with an Image)")
    p.add_argument("--test-clean-fallback", action="store_true",
                   help="validation only, not for casework: skip the image's own tables and any --kallsyms and "
                   "--btf files and go straight to the clean-kernel fallback, to compare it with a normal "
                   "profile; needs --clean-kernel; profile.json records forced_for_validation")
    p.set_defaults(func=cmd_profile)


def add_ram_map(sub) -> None:
    p = sub.add_parser("ram-map", help="explain every page from kernel records; list processes, regions and open files")
    _image_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--case", default="", help="case name for the report title")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--show-paths", action="store_true", help="show file names that are withheld by default (shared storage, names with @ or long digit runs)")
    p.add_argument("--show-values", action="store_true", help="show full command lines (by default only the program name)")
    p.add_argument("--hits", help="hits.csv from 'scan' (or any CSV with an address column): say which page, process and file holds each hit")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture (acquire lemon --profile-inputs); "
                   "checked against the image, needed for arm64 phone kernels; give with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture; must be found byte for byte in the image")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file (.json or .json.xz) made for this exact kernel, for a kernel built without BTF; checked against the capture's banner and kallsyms (not with --btf)")
    p.add_argument("--module-baseline", metavar="FILE", help="module baseline JSON made on the same build "
                   "(--write-module-baseline); modules it does not list, or whose size differs, are indicators")
    p.add_argument("--write-module-baseline", metavar="FILE", help="write the loaded module list as a baseline; "
                   "refuses to overwrite an existing file")
    p.add_argument("--clean-kernel", metavar="PATH",
                   help="the same build's clean kernel (vmlinux, Image, Image.lz4, Image.gz or boot.img): verified "
                   "against the capture, then kernel text is compared with it (kernel-text.json)")
    p.add_argument("--pulled", metavar="PULL_FOLDER", help="a pull folder (pull.csv and files/) from the same phone: "
                   "cached code pages are compared with the pulled files (code-against-files.csv)")
    p.add_argument("--clean-system-map", metavar="PATH", help="System.map of the same build (optional with an Image: "
                   "without it the Image's own kallsyms tables, else the capture's symbols, are used, and the "
                   "output names the reference level, 1 or 2)")
    p.add_argument("--clean-image", metavar="PATH",
                   help="an Image or boot.img that must equal the vmlinux given as --clean-kernel byte for byte")
    p.add_argument("--indicators", metavar="FILE", action="append", help="STIX 2.1 indicator file (repeatable): "
                   "match its package, process name, file path and file name values against the kernel's "
                   "per-process records; writes indicator-matches.csv and .json. A refused file is recorded and "
                   "stops nothing else")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_ram_map)


def add_clean_kernel(sub) -> None:
    p = sub.add_parser("clean-kernel", help="read a clean kernel given by the examiner (vmlinux, Image or boot.img; "
                       "System.map optional) and check it is the capture's build; nothing is downloaded or compared yet")
    p.add_argument("image", nargs="?", help="memory image to verify the reference against (optional)")
    p.add_argument("--format", choices=FORMATS, default="auto", help="image layout (default: detect LiME)")
    p.add_argument("--base", type=parse_int, default=0, help="address of the first byte of a raw image")
    p.add_argument("--lenient", action="store_true", help="read a truncated or damaged LiME image as far as possible")
    p.add_argument("--clean-kernel", required=True, metavar="PATH",
                   help="vmlinux, Image, Image.lz4, Image.gz or boot.img (header v3 or v4); type found from its bytes")
    p.add_argument("--clean-system-map", metavar="PATH", help="System.map of the same build (optional with an Image: "
                   "without it the Image's own kallsyms tables, else the capture's symbols, are used)")
    p.add_argument("--clean-image", metavar="PATH",
                   help="an Image or boot.img to check byte for byte against the vmlinux given as --clean-kernel")
    p.add_argument("--out", required=True, help="new, empty output folder")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture; give with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture; must be found byte for byte in the image")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file (.json or .json.xz) made for this exact kernel, for a kernel built without BTF; checked against the capture (not with --btf)")
    p.set_defaults(func=cmd_clean_kernel)


def add_kernel_fingerprint(sub) -> None:
    fingerprint_cmd = sub.add_parser(
        "kernel-fingerprint", help="make a per-build fingerprint of a clean kernel (per-function hashes), or check a "
        "capture's kernel text against one without the full clean kernel")
    fingerprint_sub = fingerprint_cmd.add_subparsers(dest="fingerprint_command", required=True)
    p = fingerprint_sub.add_parser("make", help="make kernel-fingerprint.json from a clean kernel (vmlinux, or an "
                                   "Image or boot.img with its System.map or own kallsyms); no capture is read")
    p.add_argument("--clean-kernel", required=True, metavar="PATH",
                   help="vmlinux, Image, Image.lz4, Image.gz or boot.img (header v3 or v4); type found from its bytes")
    p.add_argument("--clean-system-map", metavar="PATH", help="System.map of the same build (optional with an Image)")
    p.add_argument("--out", required=True, help="new output folder; refused if it exists, even empty")
    p.set_defaults(func=cmd_kernel_fingerprint_make)
    p = fingerprint_sub.add_parser("check", help="check each function of the capture's kernel text against a "
                                   "fingerprint: matches, differs or not compared; masked words are not compared, "
                                   "and a fingerprint of another build is refused")
    _image_args(p)
    p.add_argument("--fingerprint", required=True, metavar="FILE", help="kernel-fingerprint.json made by "
                   "'kernel-fingerprint make'")
    p.add_argument("--out", required=True, help="new output folder; refused if it exists, even empty")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture; give with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture; must be found byte for byte in the image")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file (.json or .json.xz) made for this exact kernel, for a kernel built without BTF; checked against the capture (not with --btf)")
    p.set_defaults(func=cmd_kernel_fingerprint_check)


def add_kernel_readiness(sub) -> None:
    p = sub.add_parser("kernel-readiness", help="list the kernel symbols and BTF types and fields the version 2 checks "
                       "need, and whether the saved kallsyms, BTF and a clean kernel provide each (reads files only)")
    p.add_argument("--kallsyms", required=True, help="kallsyms file saved with the capture")
    p.add_argument("--btf", required=True, help="btf_symb file saved with the capture")
    p.add_argument("--clean-kernel", metavar="PATH", help="the same build's clean kernel (vmlinux, Image, Image.lz4, "
                   "Image.gz or boot.img): its linker symbols are checked against what the comparison needs")
    p.add_argument("--clean-system-map", metavar="PATH", help="System.map of the same build (needed with an Image)")
    p.add_argument("--out", required=True, help="new, empty output folder")
    p.set_defaults(func=cmd_kernel_readiness)


def add_java_objects(sub) -> None:
    p = sub.add_parser("java-objects", help="read the Java objects in each process in its own address order: clipboard "
                       "records, notification records, the keyboard's text copies, target fields, and messages by "
                       "app from notifications, database rows and heap objects (records, not proof)")
    _image_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--case", default="", help="case name for the report title")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--pid", type=int, action="append", help="only decode this process ID (repeat for more). "
                   "Pages no process read are still searched")
    p.add_argument("--name", action="append", help="only decode processes whose name contains this text (repeat)")
    p.add_argument("--strings-for", metavar="NAME", action="append",
                   help="also list every Java string of processes whose name contains this text in java-strings.csv")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture, given with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture, which must be found byte for byte in the image")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file made for this exact kernel")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_java_objects)


def add_app_memory(sub) -> None:
    p = sub.add_parser("app-memory", help="read each process's writable memory in its own address order; count text, UTF-16 text and JSON")
    _image_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--case", default="", help="case name for the report title")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--pid", type=int, action="append", help="only this process ID (repeat for more)")
    p.add_argument("--name", action="append", help="only processes whose name contains this text (repeat for more)")
    p.add_argument("--keyboards", action="store_true",
                   help="also choose every keyboard app (Gboard, Samsung Keyboard, SwiftKey and any process named inputmethod or keyboard)")
    p.add_argument("--show-values", action="store_true", help="write the values found in values.csv (needs --pid, --name or --keyboards)")
    p.add_argument("--min-length", type=int, default=8, help="shortest value in characters (default 8)")
    p.add_argument("--finders", default="",
                   help="also run these finders over each process's memory in address order: sms, search, or sms,search")
    p.add_argument("--indicators", metavar="FILE", action="append", help="STIX 2.1 indicator file (repeatable): "
                   "find its domain and IPv4 values as whole tokens in each process's writable memory, in "
                   "single-byte and UTF-16LE text; writes indicator-matches.csv and .json. A refused file is "
                   "recorded and stops nothing else")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture; give with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture; must be found byte for byte in the image")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file (.json or .json.xz) made for this exact kernel, for a kernel built without BTF; checked against the capture (not with --btf)")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_app_memory)
