"""The reverse-engineering commands: process dumps, indicator matching over a dump, the process and hook triage and the handover to Ghidra or JADX."""

from __future__ import annotations

import csv
import json
import shlex
import sys
from pathlib import Path

from .. import cli as _cli  # _open and hash_file are looked up here so tests can patch them
from .. import tool_id
from ..caselog import CaseLog, utc_now
from .common import EXIT_OK, EXIT_USAGE, _image_args, _kernel_error, _symbol_file_input


def cmd_import_process_dump(args) -> int:
    """A fridump or memfetch folder as a process export."""
    from .. import build_commit
    from ..importers import procdump

    out = Path(args.out)
    try:
        document = procdump.import_dump(args.dump, out, tool_id(), build_commit())
    except procdump.ImportRefused as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    log = CaseLog(out)
    log.append("import-process-dump", dumper=document["source"]["dumper"], folder=document["source"]["folder"],
               inputs=document["source"]["inputs"],
               sha256sums=_cli.hash_file(out / "SHA256SUMS", ("sha256",))["sha256"])
    totals = document["totals"]
    print(f"{totals['run_files']:,} memory ranges ({totals['bytes_written']:,} bytes) from {document['source']['dumper']} "
          f"written as a process export in {out}; no kernel in this dump, so the kernel checks are not analysed")
    return EXIT_OK


def cmd_match_dump_indicators(args) -> int:
    """Indicator matching over a process export or a strings-only dump."""
    from .. import build_commit, indicator_file
    from ..importers import dumptext
    from ..report import csv_safe

    out = Path(args.out)
    if out.exists():
        print(f"error: the output folder {out} already exists; choose a new folder", file=sys.stderr)
        return EXIT_USAGE
    try:
        files = [indicator_file.load_indicator_file(name) for name in args.indicators]
        document = dumptext.match(args.source, files)
    except (ValueError, OSError, indicator_file.IndicatorFileError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    out.mkdir(parents=True)
    log = CaseLog(out)
    document.update(tool=tool_id(), commit=build_commit(), created_utc=utc_now(),
                    indicator_files=[{"file": f.file_name, "sha256": f.sha256} for f in files])
    (out / "dump-indicators.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
    with open(out / "dump-indicators.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        for row in dumptext.csv_rows(document):
            writer.writerow([csv_safe(v) if isinstance(v, str) else v for v in row])
    log.append("match-dump-indicators", source=document["source"], hits=len(document["hits"]),
               outputs={name: _cli.hash_file(out / name, ("sha256",))["sha256"]
                        for name in ("dump-indicators.json", "dump-indicators.csv")})
    print(f"{len(document['hits']):,} hits in {document['source']['kind']} {document['source']['name']}; "
          f"wrote {out / 'dump-indicators.csv'}")
    return EXIT_OK


# a field this tool writes into process.json, triage.json or job.json is missing or of the wrong type
RECORD_DAMAGED = "record_field_missing: a field this tool writes is missing or of the wrong type"


def cmd_reverse_process(args) -> int:
    """The process triage over a process export."""
    from .. import build_commit, indicator_file
    from ..reverse import triage

    out = Path(args.out)
    try:
        files = [indicator_file.load_indicator_file(name) for name in args.indicators or []]
        document = triage.triage(args.export, files)
        document.update(tool=tool_id(), commit=build_commit(), created_utc=utc_now(),
                        indicator_files=[{"file": f.file_name, "sha256": f.sha256} for f in files])
        names = triage.write(document, out)
    except triage.TriageRefused as refused:
        print(f"error: {refused}", file=sys.stderr)
        return EXIT_USAGE
    except (OSError, indicator_file.IndicatorFileError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    except (KeyError, TypeError, AttributeError) as error:
        print(f"error: {RECORD_DAMAGED}: {error!r}", file=sys.stderr)
        return EXIT_USAGE
    CaseLog(out).append("reverse-process", export=Path(args.export).name,
                        sha256sums=_cli.hash_file(out / "SHA256SUMS", ("sha256",))["sha256"], files=names)
    print(f"{len(document['objects']):,} code objects, {len(document['sensitive_apis']):,} sensitive API rows, "
          f"{len(document['not_analysed']):,} not analysed; wrote {out / 'triage.html'}")
    return EXIT_OK


def cmd_reverse_hook(args) -> int:
    """The hook triage: each possible inline hook's function and the chain from its target."""
    from .. import build_commit
    from ..kernel import modules as modules_mod
    from ..kernel import pages, vmalloc
    from ..kernel import profile as profile_mod
    from ..kernel.memory import PhysicalMemory
    from ..kernel.profile import ProfileError
    from ..kernel.rammap import supported
    from ..reverse import hooktriage

    out = Path(args.out)
    if out.exists():
        print(f"error: the output folder {out} already exists; choose a new folder", file=sys.stderr)
        return EXIT_USAGE
    try:
        rows = hooktriage.hook_rows(Path(args.ram_map))
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    paths = (args.kallsyms, args.btf)
    try:
        symbol_file = _symbol_file_input(args)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    if any(paths) and not all(paths) and symbol_file is None:
        print("error: give both --kallsyms and --btf, or neither", file=sys.stderr)
        return EXIT_USAGE
    if args.clean_system_map and not args.clean_kernel:
        print("error: --clean-system-map needs --clean-kernel", file=sys.stderr)
        return EXIT_USAGE
    reference = None
    if args.clean_kernel:
        from ..kernel import cleanref

        try:
            reference = cleanref.load(args.clean_kernel, system_map=args.clean_system_map)
        except (cleanref.CleanKernelError, OSError) as error:
            print(f"error: --clean-kernel: {error}", file=sys.stderr)
            return EXIT_USAGE
    image = _cli._open(args)
    before = _cli.hash_file(image.path, ("sha256",))
    kallsyms_text = Path(args.kallsyms).read_text(encoding="ascii", errors="replace") if args.kallsyms else None
    btf_data = symbol_file if symbol_file is not None else Path(args.btf).read_bytes() if args.btf else None
    try:
        memory = PhysicalMemory(image)
        profile = profile_mod.build(memory, kallsyms_text, btf_data)
        supported(profile)
        ctx = pages.PageContext(profile)
        module_list = modules_mod.list_modules(ctx)
        areas, _notes = vmalloc.list_areas(ctx, modules_mod.SymbolLookup(profile.symbols, module_list))
        text = None
        if reference is not None:
            from ..kernel import textcmp
            from ..kernel.kread import KernelReader

            text = textcmp.run(reference, profile, KernelReader(profile, ctx), modules=module_list, areas=areas)
        records = hooktriage.triage(ctx, profile, module_list, areas, rows, text)
    except ProfileError as error:
        return _kernel_error(error)
    finally:
        if reference is not None:
            reference.close()
    after = _cli.hash_file(image.path, ("sha256",))
    info = {"format": "unbreakableforensics-reverse-hook/1", "tool": tool_id(), "commit": build_commit(),
            "created_utc": utc_now(), "image": {"name": Path(image.path).name, "sha256": before["sha256"],
                                                "unchanged": after == before},
            "ram_map": Path(args.ram_map).name,
            "clean_kernel": None if reference is None else {
                "files": list(reference.files), "verification": text["document"]["verification"]["result"],
                "reason": text["document"]["verification"]["reason"], "slide": text["document"]["slide"]},
            "wording": "a possible inline hook is a shape of bytes the clean kernel does not explain; this does not "
                       "decide that a hook exists or name who placed it"}
    try:
        names = hooktriage.write(records, out, info)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    CaseLog(out).append("reverse-hook", image=image.path, sha256=before["sha256"], unchanged=after == before,
                        hooks=len(records), sha256sums=_cli.hash_file(out / "SHA256SUMS", ("sha256",))["sha256"])
    print(f"{len(records):,} possible inline hooks triaged; wrote {out / 'hook.json'}")
    return EXIT_OK


def cmd_reverse_tools(args) -> int:
    """The external tools' paths: set one, or check each. Starts nothing."""
    from ..reverse import handover

    if args.set:
        name, path = args.set
        already = name in handover.load_settings()
        try:
            where = handover.save_setting(name, path, keep_set=args.keep_set)
        except (ValueError, OSError) as error:
            print(f"error: {error}", file=sys.stderr)
            return EXIT_USAGE
        print(f"{name} already set in {where}; kept" if args.keep_set and already else f"{name} set in {where}")
    if args.check or not args.set:
        print(f"settings: {handover.settings_path()}")
        for row in handover.check():
            detail = (f"{row['file']}, version {row['version'] or 'unknown'}, SHA-256 {row['sha256']}"
                      if row["sha256"] else row["file"])
            print(f"{row['tool']}: {row['state']}" + (f" ({detail})" if detail else ""))
    return EXIT_OK


def cmd_reverse_handover(args) -> int:
    """The handover of one code object to Ghidra or JADX: prepared and printed with --dry-run,
    otherwise prepared, started and recorded."""
    import subprocess

    from ..reverse import handover

    out = Path(args.out)
    timeout = args.timeout or handover.JOB_TIMEOUT_SECONDS
    try:
        job = handover.prepare(args.triage, args.export, args.object, args.tool, out, dry_run=args.dry_run)
    except handover.HandoverRefused as refused:
        print(f"error: {refused}", file=sys.stderr)
        return EXIT_USAGE
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    except (KeyError, TypeError, AttributeError) as error:
        print(f"error: {RECORD_DAMAGED}: {error!r}", file=sys.stderr)
        return EXIT_USAGE
    log = CaseLog(out)
    log.append("reverse-handover", tool=args.tool, dry_run=args.dry_run, object=job["input"]["object"],
               input_sha256=job["input"]["sha256"], job_sha256=_cli.hash_file(out / "job.json", ("sha256",))["sha256"])
    printed = subprocess.list2cmdline(job["argv"]) if sys.platform.startswith("win") else shlex.join(job["argv"])
    if args.dry_run:
        print(f"prepared {out}; {handover.NOT_STARTED}:")
        print(printed)
        return EXIT_OK
    print(f"starting {args.tool} on {job['input']['file']}, time limit {timeout:,} seconds:")
    print(printed)
    try:
        job = handover.run(out, timeout=timeout)
    except handover.HandoverRefused as refused:
        print(f"error: {refused}", file=sys.stderr)
        return EXIT_USAGE
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    except (KeyError, TypeError, AttributeError) as error:
        print(f"error: {RECORD_DAMAGED}: {error!r}", file=sys.stderr)
        return EXIT_USAGE
    log.append("reverse-handover-run", tool=args.tool, state=job["state"], exit_code=job["exit_code"],
               input_unchanged=job["input"]["unchanged"], outputs=len(job["outputs"]),
               job_sha256=_cli.hash_file(out / "job.json", ("sha256",))["sha256"])
    print(f"{job['state']}; input unchanged: {job['input']['unchanged']}; {len(job['outputs']):,} files written; "
          f"record in {out / 'job.json'}")
    print(handover.STAYS_ON_PC)
    return EXIT_OK if job["state"].startswith("finished") and job["input"]["unchanged"] else EXIT_USAGE


def add_match_dump_indicators(sub) -> None:
    p = sub.add_parser("match-dump-indicators", help="indicator matching (domains, IPv4 addresses) over a process "
                       "export or a strings-only dump")
    p.add_argument("source", help="a process export folder (runs/*.bin) or a strings file")
    p.add_argument("--indicators", metavar="FILE", action="append", required=True, help="STIX 2.1 indicator file "
                   "(repeatable)")
    p.add_argument("--out", required=True, help="new folder for the results (refused if it exists)")
    p.set_defaults(func=cmd_match_dump_indicators)


def add_reverse_hook(sub) -> None:
    p = sub.add_parser("reverse-hook", help="each possible inline hook of a RAM map: the function's bytes from the "
                       "capture and the chain from its target, up to 4 hops")
    _image_args(p)
    p.add_argument("--ram-map", required=True, help="the RAM map folder whose kernel-text-differences.csv lists the "
                   "possible inline hooks")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture; give with --btf")
    p.add_argument("--btf", help="btf_symb file saved with the capture")
    p.add_argument("--symbol-file", metavar="PATH", help="a Volatility 3 symbol file (.json or .json.xz) made for this exact kernel, for a kernel built without BTF; checked against the capture (not with --btf)")
    p.add_argument("--clean-kernel", metavar="PATH", help="the same build's clean vmlinux (or Image with "
                   "--clean-system-map): each function is also written as the clean kernel has it and as predicted")
    p.add_argument("--clean-system-map", metavar="PATH", help="System.map of the same build (needed with an Image)")
    p.add_argument("--out", required=True, help="new folder for the hook triage (refused if it exists)")
    p.set_defaults(func=cmd_reverse_hook)


def add_reverse_tools(sub) -> None:
    p = sub.add_parser("reverse-tools", help="the paths of Ghidra, JADX and Java for the handover: set one, or "
                       "check each (path, SHA-256, version); starts nothing")
    p.add_argument("--set", nargs=2, metavar=("TOOL", "PATH"), help="set a tool's path (ghidra: analyzeHeadless; "
                   "jadx: the jadx program; java: the java program)")
    p.add_argument("--keep-set", action="store_true", help="with --set: leave a tool that already has a path as "
                   "it is (used by the setup wizard for the bundled programs)")
    p.add_argument("--check", action="store_true", help="check every configured tool (the default)")
    p.set_defaults(func=cmd_reverse_tools)


def add_reverse_handover(sub) -> None:
    p = sub.add_parser("reverse-handover", help="hand one code object of a reverse-process folder to Ghidra or "
                       "JADX: a job folder with the input copied and hashed, then the program started under a time "
                       "limit and every file it wrote hashed; with --dry-run the command is printed, not started")
    p.add_argument("triage", help="a reverse-process output folder")
    p.add_argument("--export", required=True, help="the process export the triage was made from")
    p.add_argument("--object", required=True, help="the code object's address, as objects.csv lists it")
    p.add_argument("--tool", required=True, choices=("ghidra", "jadx"))
    p.add_argument("--out", required=True, help="new job folder (refused if it exists)")
    p.add_argument("--dry-run", action="store_true", help="prepare and print the command only; start nothing")
    p.add_argument("--timeout", type=int, default=None, metavar="SECONDS",
                   help="stop the program and its children after this many seconds (default 2,400)")
    p.set_defaults(func=cmd_reverse_handover)


def add_reverse_process(sub) -> None:
    p = sub.add_parser("reverse-process", help="the process triage over a process export: code objects, sensitive "
                       "API references, strings, indicator matches and what was not analysed")
    p.add_argument("export", help="a process export folder (process-export or import-process-dump)")
    p.add_argument("--indicators", metavar="FILE", action="append", help="STIX 2.1 indicator file (repeatable)")
    p.add_argument("--out", required=True, help="new folder for the triage (refused if it exists)")
    p.set_defaults(func=cmd_reverse_process)


def add_import_process_dump(sub) -> None:
    p = sub.add_parser("import-process-dump", help="a single-app memory dump (fridump or memfetch folder) as a process "
                       "export; no kernel checks, since such a dump has no kernel")
    p.add_argument("dump", help="the dumper's output folder")
    p.add_argument("--out", required=True, help="new folder for the process export (refused if it exists)")
    p.set_defaults(func=cmd_import_process_dump)
