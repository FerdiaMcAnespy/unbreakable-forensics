"""Commands that read a run folder's saved outputs (report, explain, bundle, compare-runs) and the case log."""

from __future__ import annotations

import sys

from ..caselog import CaseLog, head, verify
from .common import EXIT_FAIL, EXIT_OK, EXIT_USAGE


def cmd_report(args) -> int:
    from .. import runreport

    return runreport.main_args(args)


def cmd_explain(args) -> int:
    from .. import runreport

    return runreport.explain_args(args)


def cmd_bundle(args) -> int:
    from .. import bundle

    return bundle.main_args(args)


def cmd_compare_runs(args) -> int:
    from pathlib import Path

    from .. import compare
    from ..integrity import hash_file
    from .common import _check_out

    out = _check_out(args.out)
    try:
        document = compare.compare(args.first, args.second, allow_different=args.allow_different,
                                   first_channels=args.first_channels, second_channels=args.second_channels)
    except (compare.CompareRefused, OSError, UnicodeDecodeError, ValueError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return EXIT_USAGE
    compare.write(document, out)
    CaseLog(out).append("compare-runs", first=str(Path(args.first)), second=str(Path(args.second)),
                        first_channels=args.first_channels and str(Path(args.first_channels)),
                        second_channels=args.second_channels and str(Path(args.second_channels)),
                        allowed_different=document["allowed_different"], counts=document["counts"],
                        sha256sums=hash_file(out / "SHA256SUMS", ("sha256",))["sha256"])
    print(f"{len(document['differences']):,} differences between the two readings: "
          + ", ".join(f"{n:,} {kind}" for kind, n in document["counts"].items()))
    for note in document["notes"]:
        print(note)
    for name in ("first", "second"):
        for line in compare.side_lines(name, document[name]):
            print(line)
    print(f"wrote {out / 'differences.csv'} and {out / 'compare.json'}")
    return EXIT_OK


def cmd_log(args) -> int:
    if args.log_command == "verify":
        ok, problems, count = verify(args.folder)
        for problem in problems:
            print(problem)
        print(f"{count} entries, chain {'intact' if ok else 'BROKEN'}")
        last = head(args.folder)
        print(f"last entry SHA-256: {last or 'none (no readable last entry)'}")
        expected = (getattr(args, "expect", None) or "").strip().lower()
        if expected and expected != last:
            print(f"DOES NOT MATCH the expected last entry SHA-256 {expected}: entries were added, removed or "
                  "rewritten since that hash was noted")
            return EXIT_FAIL
        if expected:
            print("the last entry matches the expected SHA-256")
        return EXIT_OK if ok else EXIT_FAIL
    if args.log_command == "share":
        from ..caselog import shareable_copy

        try:
            count = shareable_copy(args.folder, args.out)
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            return EXIT_USAGE
        print(f"wrote {count} entries to {args.out}, with the user name withheld and home folders as %USERPROFILE%")
        return EXIT_OK
    entry = CaseLog(args.folder).append("note", text=args.text)
    print(f"logged note {entry['seq']} ({entry['entry_sha256'][:16]}...)")
    return EXIT_OK


def add_report(sub) -> None:
    p = sub.add_parser("report", help="build the run report (HTML) from a run folder's saved outputs, without reading the image")
    p.add_argument("run_folder", help="a processing-<date>-<time> folder, or a case folder with gui-run.json")
    p.add_argument("--out", default="", help="new folder for the report (default: report-<date>-<time> inside the run folder)")
    p.add_argument("--known-message", default="", help="examiner's known test message, compared exactly, partly and normalised")
    p.add_argument("--known-value", action="append", default=[],
                   help="a value planted on the phone (repeat, or separate with ;); the report says found or not found")
    p.add_argument("--confirm", default="", help="examiner annotation text, stored in annotations.json for this report only")
    p.add_argument("--examiner", default="", help="examiner identifier for --confirm")
    p.add_argument("--emulator", action="store_true",
                   help="mark the capture as an emulator's: results that look like data from the PC are hidden")
    p.set_defaults(func=cmd_report)


def add_explain(sub) -> None:
    p = sub.add_parser("explain", help="print what a run folder's outputs show, in plain words, without reading the image or writing files")
    p.add_argument("run_folder", help="a processing-<date>-<time> folder, or a case folder with gui-run.json")
    p.add_argument("--emulator", action="store_true",
                   help="mark the capture as an emulator's: results that look like data from the PC are hidden")
    p.set_defaults(func=cmd_explain)


def add_bundle(sub) -> None:
    p = sub.add_parser("bundle", help="join a run folder's outputs into viewer.sqlite for the viewer, without reading the image")
    p.add_argument("run_folder", help="a processing-<date>-<time> folder, or any folder of step outputs")
    p.add_argument("--out", help="a new folder for the bundle (default: viewer-<date>-<time> inside the run folder)")
    p.add_argument("--emulator", action="store_true",
                   help="mark the capture as an emulator's: results that look like data from the PC are hidden")
    p.set_defaults(func=cmd_bundle)


def add_compare_runs(sub) -> None:
    p = sub.add_parser("compare-runs", help="list the differences between the saved outputs of two runs of the same "
                                            "phone, without reading either image")
    p.add_argument("first", help="the first run folder (a ram-map output folder, or a run folder holding one)")
    p.add_argument("second", help="the second run folder")
    p.add_argument("--out", required=True, help="a new folder for differences.csv, compare.json and SHA256SUMS")
    p.add_argument("--first-channels", metavar="DIR",
                   help="the first run's channels folder (written by the channels command), to compare the channels; "
                        "checked against its own SHA256SUMS; give with --second-channels")
    p.add_argument("--second-channels", metavar="DIR", help="the second run's channels folder")
    p.add_argument("--allow-different", action="store_true",
                   help="compare two runs whose phone identity or kernel build differ (refused without this)")
    p.set_defaults(func=cmd_compare_runs)


def add_log(sub) -> None:
    log = sub.add_parser("log", help="verify the case log or add a note")
    log_sub = log.add_subparsers(dest="log_command", required=True)
    p = log_sub.add_parser("verify", help="check every entry hash and link, and print the last entry's SHA-256")
    p.add_argument("folder")
    p.add_argument("expect", nargs="?", metavar="EXPECTED_SHA256",
                   help="the last entry's SHA-256 as noted earlier (for example in your case notes); the "
                        "command fails when the log's last entry differs, which a wholly rewritten chain would")
    p.set_defaults(func=cmd_log)
    p = log_sub.add_parser("note")
    p.add_argument("folder")
    p.add_argument("text")
    p.set_defaults(func=cmd_log)
    p = log_sub.add_parser("share", help="write a copy of the case log made to be shown: the user name withheld "
                                         "and home folders as %%USERPROFILE%%; the full log is unchanged")
    p.add_argument("folder")
    p.add_argument("--out", required=True, help="a new file for the copy")
    p.set_defaults(func=cmd_log)
