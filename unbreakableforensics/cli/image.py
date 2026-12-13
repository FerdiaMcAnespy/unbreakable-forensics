"""Commands that read a memory image directly: ranges, search, hex dump, triage, carving, export and the pattern files."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

from .. import cli as _cli  # _open and hash_file are looked up here so tests can patch them
from .. import build_commit, tool_id
from ..caselog import CaseLog, utc_now
from ..integrity import check_sidecars, save_sidecars
from ..lime import DEFAULT_CHUNK, DEFAULT_OVERLAP
from ..patterns import (
    PatternError, builtin_patterns, check_examples, keyword_patterns, load_patterns, read_keyword_file, select,
)
from ..scanner import ENCODINGS, HitSummary, PACKED_ENCODINGS, Progress, packed_search_skipped, scan
from .common import (
    EXIT_CHANGED, EXIT_FAIL, EXIT_OK, EXIT_USAGE, OVERWRITE_HELP, _check_out, _command_line, _encodings, _image_args, _kernel_error,
    parse_int,
)


def cmd_info(args) -> int:
    image = _cli._open(args)
    print(f"Image:   {image.path}")
    print(f"Size:    {image.file_size:,} bytes")
    print(f"Format:  {image.format} (addresses are {image.address_kind})")
    print(f"Ranges:  {len(image.ranges)}, {image.total_bytes:,} bytes of memory")
    for item in image.ranges:
        print(f"  [{item.index:3}] {item.start:#014x} - {item.end:#014x}  {item.size:>14,}  file offset {item.data_offset:#x}")
    for warning in image.warnings:
        print(f"warning: {warning}")
    if args.hash:
        hashes = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", sys.stderr))
        print(f"SHA-256: {hashes['sha256']}")
        print(f"MD5:     {hashes['md5']}")
        for sidecar in check_sidecars(image.path, hashes):
            print(f"Sidecar {sidecar['sidecar']}: {'matches' if sidecar['match'] else 'DOES NOT MATCH'}")
        if args.save_hash:
            for sidecar in save_sidecars(image.path, hashes):
                print(f"Sidecar {sidecar['sidecar']}: {sidecar['action']}")
    return EXIT_OK


def _patterns_for(args) -> list:
    patterns = [] if args.no_builtin else builtin_patterns(include_optional=args.all_patterns)
    for path in args.patterns or []:
        patterns += load_patterns(path)
    if args.only:
        patterns = select(patterns, args.only)
    words = list(args.keyword or [])
    for path in args.keywords_file or []:
        words += read_keyword_file(path)
    patterns += keyword_patterns(words, ignore_case=args.ignore_case)
    if not patterns:
        raise PatternError("nothing to search for: add patterns or keywords, or drop --no-builtin")
    return patterns


def cmd_scan(args) -> int:
    from ..carve import carve
    from ..context import packed_preview, preview
    from ..quality import assess
    from ..report import LIMITATIONS, HitCsvWriter, write_reports

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    patterns = _patterns_for(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the inputs have been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("scan-start", image=image.path, file_size=image.file_size, sha256=before["sha256"], md5=before["md5"], case=args.case, examiner=args.examiner)
    sidecars = check_sidecars(image.path, before)
    quality = None if args.no_quality else assess(image, samples=args.quality_samples, seed=1)

    chunk = max(1, args.chunk_mib) * 1024 * 1024
    summary = HitSummary()
    clock = time.monotonic()
    hits_csv = out / "hits.csv"
    with HitCsvWriter(hits_csv) as writer:
        for hit in scan(image, patterns, args.encodings, chunk, DEFAULT_OVERLAP, Progress("scanning", stream) if stream else None):
            writer.write(hit)
            summary.add(hit)
    seconds = time.monotonic() - clock

    contexts: dict[str, dict[str, str]] = {}
    for name in summary.patterns:
        for value in summary.top(name, args.top):
            if value["first_encoding"] in PACKED_ENCODINGS:
                shown = packed_preview(
                    image, value["first_address"], value["first_length"], value["first_encoding"], value["first_bit_offset"], value["value"]
                )
            else:
                shown = preview(image, value["first_address"], value["first_length"])
            contexts.setdefault(name, {})[f"{value['first_address']:#x}"] = shown
    carving = carve(image, out / "carved") if args.carve else None
    after = _cli.hash_file(image.path, ("sha256", "md5"))
    unchanged = before == after
    analysis = {
        "tool": tool_id(),
        "commit": build_commit(),
        "generated_utc": utc_now(),
        "case": args.case,
        "examiner": args.examiner,
        "command": _command_line(),
        "image": image.describe(),
        "integrity": {"before": before, "after": after, "unchanged": unchanged, "sidecars": sidecars},
        "quality": quality,
        "parameters": {
            "patterns": [p.as_dict() for p in patterns],
            "encodings": list(args.encodings),
            "packed_search_skipped": packed_search_skipped(patterns) if set(args.encodings) & set(PACKED_ENCODINGS) else {},
            "chunk_size": chunk,
            "overlap": DEFAULT_OVERLAP,
        },
        "summary": summary.as_dict(top_limit=args.top),
        "contexts": contexts,
        "carving": carving,
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"hits_csv": str(hits_csv)},
        "limitations": LIMITATIONS,
    }
    written = write_reports(analysis, out, top=args.top)
    log.append(
        "scan-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        hits=summary.total,
        report_md_sha256=_cli.hash_file(written["markdown"], ("sha256",))["sha256"],
        report_json_sha256=_cli.hash_file(written["json"], ("sha256",))["sha256"],
        hits_csv_sha256=_cli.hash_file(hits_csv, ("sha256",))["sha256"],
    )
    print(f"{summary.total:,} hits from {len(patterns)} patterns in {seconds:.1f} s")
    for name, entry in summary.as_dict(top_limit=0)["patterns"].items():
        print(f"  {name:<28} {entry['hits']:>10,} hits  {entry['unique_values']:>8,} unique")
    if quality:
        print(f"Quality: {quality['verdict']}")
    print(f"Wrote {written['markdown']}, {written['json']} and {hits_csv}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_page(args) -> int:
    from ..context import PAGE_SIZE, hexdump, page_start

    image = _cli._open(args)
    address = args.address
    if args.offset:
        mapped = image.address_of_offset(address)
        if mapped is None:
            print(f"file offset {address:#x} is inside a LiME header, not memory", file=sys.stderr)
            return EXIT_FAIL
        address = mapped
    if args.whole_page:
        start, length = page_start(address), PAGE_SIZE
    else:
        start, length = max(0, address - args.before), args.before + args.length
    found = image.find_range(address)
    if found is None:
        print(f"address {address:#x} is not in the image", file=sys.stderr)
        return EXIT_FAIL
    start = max(start, found.start)
    before = _cli.hash_file(image.path, ("sha256",))["sha256"]
    data = image.read(start, length)
    print(f"range {found.index}, address {start:#x}, file offset {found.to_offset(start):#x}, {len(data)} bytes")
    for line in hexdump(data, start, mark=(address, 1)):
        print(line)
    after = _cli.hash_file(image.path, ("sha256",))["sha256"]
    if before != after:
        print(f"image SHA-256 before {before}, after {after}")
        print("ERROR: the image hash changed while the page was read", file=sys.stderr)
        return EXIT_CHANGED
    print(f"image SHA-256 before and after: {before} (unchanged)")
    return EXIT_OK


def cmd_quality(args) -> int:
    from ..quality import assess

    if args.json and Path(args.json).exists():
        print(f"error: {args.json} already exists; quality --json never overwrites a file", file=sys.stderr)
        return EXIT_USAGE
    image = _cli._open(args)
    before = _cli.hash_file(image.path, ("sha256",))
    result = assess(image, samples=args.samples, seed=args.seed, full=args.full)
    after = _cli.hash_file(image.path, ("sha256",))
    unchanged = before == after
    result["integrity"] = {"before": before, "after": after, "unchanged": unchanged}
    print(result["verdict"])
    print(f"pages examined: {result['pages_examined']}, flags: {json.dumps(result['flag_counts'])}")
    for row in result["per_range"]:
        print(f"  range {row['index']}: {row['pages_examined']} pages, {row['bitrot_pages']} bit-rot flagged, {row['zero_pages']} all-zero")
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"wrote {args.json}")
    if not unchanged:
        print("ERROR: the image hash changed during the quality check", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_carve(args) -> int:
    from ..carve import CARVE_SIGNATURES, carve

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    kinds = tuple(args.types.split(","))
    for kind in kinds:
        if kind not in CARVE_SIGNATURES:
            raise ValueError(f"cannot carve {kind!r}; choose from {', '.join(CARVE_SIGNATURES)}")
    log = CaseLog(out)
    before = _cli.hash_file(image.path, ("sha256",))["sha256"]
    log.append("carve-start", image=image.path, sha256=before)
    result = carve(image, out / "carved", kinds=kinds, max_size=args.max_mib * 1048576, max_files=args.max_files, keep_partial=not args.no_partial)
    if args.kallsyms or args.btf:
        code = _page_cache_pictures(args, image, out, log, result)
        if code is not None:
            return code
    (out / "carve.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    after = _cli.hash_file(image.path, ("sha256",))["sha256"]
    log.append("carve-finish", image=image.path, sha256_after=after, unchanged=before == after, counts=result["counts"])
    print(json.dumps(result["counts"], indent=2))
    print(f"wrote {out / 'carve.json'} and files under {out / 'carved'}")
    return EXIT_OK if before == after else EXIT_CHANGED


def cmd_zram(args) -> int:
    from .. import zram
    from ..kernel.profile import ProfileError
    from .kernel_cmds import _profile_inputs

    if args.workers < 1:
        raise ValueError("--workers must be at least 1")
    if args.page_runs and (args.kallsyms or args.btf):
        raise ValueError("give --page-runs, or --kallsyms and --btf, not both")
    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    searching = args.builtin or args.keyword or args.keywords_file or args.patterns
    args.no_builtin, args.all_patterns, args.only = not args.builtin, False, None
    patterns = _patterns_for(args) if searching else []
    out.mkdir(parents=True, exist_ok=True)  # only once the inputs have been accepted
    log = CaseLog(out)
    stream = None if args.quiet else sys.stderr
    progress = None if args.quiet else (lambda message: print(message, file=sys.stderr))
    before = _cli.hash_file(image.path, ("sha256",), Progress("hashing", stream) if stream else None)["sha256"]
    log.append("zram-start", image=image.path, sha256=before, workers=args.workers, case=args.case)
    text_index, indicator_names = None, []
    if args.indicators:
        from .. import indicator_outputs, indicator_text

        loaded, refused = indicator_outputs.load(args.indicators)
        text_index = indicator_text.build_index(loaded)
        indicator_names = [f.file_name for f in loaded]
        log.append("zram-indicators", loaded=indicator_names, sha256=[f.sha256 for f in loaded],
                   refused=[{"file_name": r["file_name"], "code": r["code"]} for r in refused])
        for refusal in refused:
            print(f"indicator file {refusal['file_name']} was refused: {refusal['reason']}", file=sys.stderr)
    pages, linear, owners, kernel, mode = None, None, None, None, zram.MODE_WHOLE
    if args.kallsyms or args.btf:
        try:
            kallsyms_text, btf_data = _profile_inputs(args, log)
            view = zram.kernel_view(image, kallsyms_text, btf_data, progress)
        except ProfileError as error:
            log.append("zram-failed", reason=str(error))
            return _kernel_error(error)
        pages, linear, owners, kernel, mode = view["pages"], view["linear"], view["owners"], view["kernel"], \
            zram.MODE_KERNEL
    elif args.page_runs:
        pages, mode = zram.pages_from_runs(args.page_runs), zram.MODE_RUNS
    summary = zram.run(image.path, out, fmt=args.format, base=args.base, strict=not args.lenient, pages=pages,
                       workers=args.workers, patterns=patterns, encodings=args.encodings, text_index=text_index,
                       carve=args.carve, linear=linear, owners=owners, mode=mode, progress=progress)
    after = _cli.hash_file(image.path, ("sha256",))["sha256"]
    doc = {
        "tool": tool_id(),
        "commit": build_commit(),
        "generated_utc": utc_now(),
        "case": args.case,
        "command": _command_line(),
        "image": image.describe(),
        "integrity": {"before": before, "after": after, "unchanged": before == after},
        "kernel": kernel,
        "parameters": {"patterns": [p.as_dict() for p in patterns], "encodings": list(args.encodings),
                       "indicator_files": indicator_names, "carve": args.carve,
                       "page_runs": args.page_runs, "workers": args.workers},
        "summary": summary,
        "notes": zram.NOTES,
    }
    zram.write_outputs(out, doc)
    log.append("zram-finish", sha256_after=after, unchanged=before == after, pages_decoded=summary["pages_decoded"],
               side_file_sha256=summary["side_file_sha256"],
               zram_json_sha256=_cli.hash_file(out / "zram.json", ("sha256",))["sha256"])
    print(f"{summary['pages_decoded']:,} LZ4 pages decoded from {summary['heads']:,} object heads "
          f"({summary['pool_pages_without_head']:,} pool pages without a head copied) in {summary['seconds']} s")
    for name, count in sorted(summary["hits"].items()):
        print(f"  {name:<28} {count:>10,} hits in compressed memory")
    print(f"wrote {out / 'zram.md'}, {out / 'zram.json'}, zram-pages.bin and zram-pages.csv")
    if before != after:
        print("ERROR: the image hash changed during the run", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def _page_cache_pictures(args, image, out, log, result) -> int | None:
    """Rebuild picture files from their file-cache pages in the kernel's page order; adds "page_cache" to result."""
    import csv

    from ..carve import rebuild_pictures
    from ..kernel import filepictures
    from ..kernel.profile import ProfileError
    from ..kernel.rammap import disclose_path
    from .kernel_cmds import _profile_inputs

    try:
        kallsyms_text, btf_data = _profile_inputs(args, log)
        files, page_size = filepictures.picture_files(image, kallsyms_text, btf_data)
    except ProfileError as error:
        log.append("carve-page-cache-failed", reason=str(error))
        return _kernel_error(error)
    rows = rebuild_pictures(image, files, out / "page-cache", page_size, show_names=args.show_paths)
    for row in rows:
        row["path"] = disclose_path(row["path"], args.show_paths)
    fields = ["path", "inode", "size", "status", "pages_present", "missing_pages", "page_map", "first_page",
              "structure", "sha256", "pages_not_this_file", "file", "note"]
    with open(out / "page-cache-pictures.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    result["page_cache"] = {"files": len(rows), "whole": sum(r["status"] == "whole" for r in rows),
                            "partial": sum(r["status"] == "partial" for r in rows), "page_size": page_size,
                            "note": "pages put in the order the kernel recorded (page->index); a missing page is "
                                    "zeros in the copy and what it held is unknown",
                            "items": rows}
    log.append("carve-page-cache", files=len(rows), whole=result["page_cache"]["whole"])
    return None


def cmd_export(args) -> int:
    from ..caselog import utc_now as now
    from ..export import export

    out = _check_out(args.out, False)
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("export-start", image=image.path, sha256=before["sha256"], md5=before["md5"], layout=args.layout, case=args.case, examiner=args.examiner)
    clock = time.monotonic()
    done = export(image, out, args.layout, Progress("export", stream) if stream else None)
    seconds = time.monotonic() - clock
    after = _cli.hash_file(image.path, ("sha256", "md5"))
    unchanged = before == after
    result = {
        "tool": tool_id(),
        "commit": build_commit(),
        "generated_utc": now(),
        "case": args.case,
        "examiner": args.examiner,
        "command": _command_line(),
        "image": image.describe(),
        "integrity": {"before": before, "after": after, "unchanged": unchanged},
        "output": done,
        "timing": {"seconds": round(seconds, 3)},
        "note": "Every byte of the copy is range data from the image or a zero filling a gap. LiME headers are not copied; ranges.csv lists each range with its LiME header and data offsets and its offset in the copy.",
    }
    (out / "export.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    log.append("export-finish", image=image.path, sha256_after=after["sha256"], unchanged=unchanged, output=done["file"], output_sha256=done["sha256"], bytes=done["bytes"])
    print(f"Wrote {done['file']} ({done['bytes']:,} bytes, {done['ranges']} range(s), {args.layout}) in {seconds:.1f} s")
    print(f"SHA-256 of the copy: {done['sha256']}")
    print(f"Wrote {done['ranges_csv']} and {out / 'export.json'}")
    if not unchanged:
        print("ERROR: the image hash changed during export", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_patterns(args) -> int:
    patterns = builtin_patterns(include_optional=True)
    for path in args.file or []:
        patterns += load_patterns(path)
    failures = check_examples(patterns)
    for pattern in patterns:
        default = "" if pattern.default else " (optional)"
        print(f"{pattern.name:<28} {pattern.category:<12}{default}")
        if args.verbose:
            print(f"    {pattern.text}")
            print(f"    {pattern.description}")
    for failure in failures:
        print(f"FAIL {failure}")
    print(f"{len(patterns)} patterns, {len(failures)} example failures")
    return EXIT_OK if not failures else EXIT_FAIL


def cmd_mobsf(args) -> int:
    from ..importers.mobsf import import_report

    result = import_report(args.report, args.out, max_items=args.max)
    print(f"wrote {result['out']}: {result['patterns']} literal patterns for {result['package'] or 'unknown package'}")
    print(f"use it with: unbreakableforensics scan IMAGE --out DIR --patterns {result['out']}")
    return EXIT_OK


def add_info(sub) -> None:
    p = sub.add_parser("info", help="list memory ranges (and hashes)")
    _image_args(p)
    p.add_argument("--hash", action="store_true", help="also compute SHA-256/MD5 and check sidecars")
    p.add_argument("--save-hash", action="store_true",
                   help="with --hash: write the hashes to <image>.sha256 and <image>.md5 beside the image, "
                        "if they are not already there (an existing sidecar is never overwritten)")
    p.set_defaults(func=cmd_info)


def add_scan(sub) -> None:
    p = sub.add_parser("scan", help="search an image and write report.md, report.json and hits.csv")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--patterns", action="append", help="extra pattern file (JSON); repeatable")
    p.add_argument("--no-builtin", action="store_true", help="do not use the built-in patterns")
    p.add_argument("--all-patterns", action="store_true", help="include optional built-in patterns")
    p.add_argument("--only", nargs="+", metavar="NAME", help="only these pattern names")
    p.add_argument("--keyword", action="append", help="literal keyword; repeatable")
    p.add_argument("--keywords-file", action="append", help="file with one keyword per line")
    p.add_argument("--ignore-case", action="store_true", help="keywords ignore ASCII case")
    p.add_argument(
        "--encodings",
        type=_encodings,
        default=ENCODINGS,
        help="comma list of ascii, utf-16le (the default pair), gsm7, gsm7-hex, gsm7-hex-utf16le (keywords only)",
    )
    p.add_argument("--carve", action="store_true", help="also carve JPEG/PNG into OUT/carved")
    p.add_argument("--no-quality", action="store_true", help="skip the bit-rot triage")
    p.add_argument("--quality-samples", type=int, default=64)
    p.add_argument("--top", type=int, default=15, help="values per pattern shown in the report")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_scan)


def add_zram(sub) -> None:
    p = sub.add_parser("zram", help="decode compressed memory (zram, LZ4 in zsmalloc) into a read-only side file and "
                                    "search it; findings say 'found in compressed memory' with both offsets")
    _image_args(p)
    p.add_argument("--out", required=True, help="new output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--page-runs", metavar="CSV", help="ram-map page-runs.csv: read only its zsmalloc pages")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture; with --btf, the pool pages and the "
                                      "owners come from the kernel's records")
    p.add_argument("--btf", help="btf_symb file saved with the capture")
    p.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) // 2),
                   help="worker processes (default: half the processors)")
    p.add_argument("--keyword", action="append", help="literal keyword to find in decoded pages; repeatable")
    p.add_argument("--keywords-file", action="append", help="file with one keyword per line")
    p.add_argument("--patterns", action="append", help="extra pattern file (JSON); repeatable")
    p.add_argument("--builtin", action="store_true", help="also search with the built-in patterns")
    p.add_argument("--ignore-case", action="store_true", help="keywords ignore ASCII case")
    p.add_argument("--encodings", type=_encodings, default=ENCODINGS, help="as for scan")
    p.add_argument("--indicators", metavar="FILE", action="append",
                   help="STIX 2.1 indicator file (repeatable): find its domain and IPv4 values in decoded pages")
    p.add_argument("--carve", action="store_true", help="also carve JPEG/PNG and list file headers, page by page")
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_zram)


def add_page(sub) -> None:
    p = sub.add_parser("page", help="hex dump around an address")
    _image_args(p)
    p.add_argument("address", type=parse_int)
    p.add_argument("--offset", action="store_true", help="ADDRESS is a file offset")
    p.add_argument("--length", type=int, default=256)
    p.add_argument("--before", type=int, default=64)
    p.add_argument("--whole-page", action="store_true", help="dump the whole 4 KiB page")
    p.set_defaults(func=cmd_page)


def add_quality(sub) -> None:
    p = sub.add_parser("quality", help="bit-rot and empty-capture triage")
    _image_args(p)
    p.add_argument("--samples", type=int, default=64)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--full", action="store_true", help="examine every page (slow on large images)")
    p.add_argument("--json", help="write the full result to this new file; an existing file is refused")
    p.set_defaults(func=cmd_quality)


def add_carve(sub) -> None:
    p = sub.add_parser("carve", help="carve JPEG/PNG with structure checks")
    _image_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--types", default="jpeg,png")
    p.add_argument("--max-mib", type=int, default=20)
    p.add_argument("--max-files", type=int, default=1000, help="files saved per kind (default 1000)")
    p.add_argument("--no-partial", action="store_true", help="do not save truncated or partial files")
    p.add_argument("--kallsyms", help="kallsyms file saved with the capture; with --btf, also rebuild picture files "
                                      "from their file-cache pages in the kernel's page order")
    p.add_argument("--btf", help="btf_symb file saved with the capture; give with --kallsyms")
    p.add_argument("--show-paths", action="store_true",
                   help="name the rebuilt picture files by their path on the phone (withheld by default)")
    p.set_defaults(func=cmd_carve)


def add_export(sub) -> None:
    p = sub.add_parser("export", help="write the image as a raw or padded copy for other readers, with ranges.csv")
    _image_args(p)
    p.add_argument("--out", required=True, help="new, empty output folder")
    p.add_argument("--layout", choices=("raw", "padded"), default="raw", help="raw: ranges back to back; padded: file offset equals physical address (can be much larger)")
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_export)


def add_patterns(sub) -> None:
    p = sub.add_parser("patterns", help="list patterns and check their examples")
    p.add_argument("--file", action="append", help="also check this pattern file")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_patterns)


def add_mobsf_import(sub) -> None:
    p = sub.add_parser("mobsf-import", help="turn a MobSF JSON report into app-indicator patterns")
    p.add_argument("report")
    p.add_argument("--out", required=True)
    p.add_argument("--max", type=int, default=200)
    p.set_defaults(func=cmd_mobsf)
