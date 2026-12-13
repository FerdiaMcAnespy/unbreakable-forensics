"""Phone storage commands: the profile, the capture over adb, reading an archive, combining with a RAM run and the emulator rebuild."""

from __future__ import annotations

from .common import EXIT_OK, EXIT_USAGE, _adb, _device_args


def cmd_phone_profile(args) -> int:
    from ..phone.profile import load_links, load_profile

    profile = load_profile(args.profile)
    links = load_links(args.links)
    print(f"{profile.name}: {len(profile.artefacts)} artefacts, {len(profile.all_paths())} paths "
          f"(sha256 {profile.sha256[:16]}...)")
    for artefact in profile.artefacts:
        print(f"  {artefact.id:<20} {artefact.kind:<7} {artefact.app}: {len(artefact.paths)} path(s)")
    print(f"links: {len(links.kinds)} kinds ({', '.join(links.kinds)}), partial text from {links.partial_min_length} characters")
    if profile.credit:
        print(profile.credit)
    return EXIT_OK


def cmd_phone_capture(args) -> int:
    from ..phone import capture
    from ..phone.profile import load_profile

    profile = load_profile(args.profile)
    if args.dry_run:
        print("[dry run] as root: " + capture.resolve_command(profile.all_paths()))
        print("[dry run] as root, streamed with adb exec-out to 01-capture/phone.tar: "
              + capture.tar_command(["<each path found>"]))
        return EXIT_OK
    record = capture.capture(_adb(args), args.out, profile, process_after=not args.capture_only)
    print(f"phone.tar: {record['archive_bytes']:,} bytes, {record['archive_members']:,} entries, "
          f"{len(record['paths_found'])} of {record['paths_asked']} profile paths found")
    print(f"sha256 {record['archive_sha256']}")
    for warning in record.get("warnings") or []:
        print(f"warning: {warning}")
    if "processing" in record:
        done = record["processing"]
        print(f"{done['files_taken']:,} files taken, {done['records']:,} records read: {done['out']}")
    print(record["out"])
    return EXIT_OK


def cmd_phone_process(args) -> int:
    from ..phone import process
    from ..phone.profile import load_profile

    summary = process.process(args.source, args.out, load_profile(args.profile), strip=args.strip or "")
    print(f"{summary['files_in_capture']:,} files in the capture, {summary['files_taken']:,} taken, "
          f"{summary['records']:,} records read, {len(summary['problems'])} problems")
    for name, state in summary["artefacts"].items():
        if state.get("files"):
            print(f"  {name:<20} {state['files']:>5} files {state['records']:>7} records")
    print(summary["out"])
    return EXIT_OK


def cmd_combine(args) -> int:
    from ..bundle import BundleError
    from ..phone import combined_report

    try:
        summary = combined_report.build(args.ram_run, args.phone_run, args.out, args.links, args.indicators)
    except BundleError as error:
        print(f"error: {error}")
        return EXIT_USAGE
    links = summary["phone"]["links"]
    print(f"{summary['findings']:,} RAM findings, {summary['phone']['records']:,} phone records")
    for status, count in links.items():
        print(f"  {count:>7,}  {status}")
    print(f"bundle sha256 {summary['sha256']}")
    if "indicators" in summary:
        for refusal in summary["indicators"]["refused_files"]:
            print(f"indicator file {refusal['file_name']} was refused: {refusal['reason']}")
        print(f"indicators: {summary['indicators']['summary']}")
    print(summary["out"])
    return EXIT_OK


def cmd_rebuild(args) -> int:
    from .. import rebuild

    try:
        record = rebuild.rebuild(args.source, args.phone, args.out, args.sdk, args.api, args.ram_mb,
                                 args.install_image, args.dry_run)
    except rebuild.RebuildError as error:
        print(f"error: {error}")
        return EXIT_USAGE
    emulator = record["emulator"]
    print(rebuild.LABEL)
    print(f"emulator {emulator['avd']}: {emulator['system_image']}, {emulator['ram_mb']} MiB RAM, {emulator['serial']}")
    verb = "would be copied" if record["dry_run"] else "copied"
    print(f"{len(record['copied'])} files {verb}, {len(record['not_copied'])} not copied, "
          f"{record['running_at_capture']} processes listed from the RAM map")
    print(record["out"])
    return EXIT_OK


def add_phone_profile(sub) -> None:
    p = sub.add_parser("phone-profile", help="check the phone profile and links files and list what phone-capture collects")
    p.add_argument("--profile", help="a phone profile JSON file (default: the one installed with the tool)")
    p.add_argument("--links", help="a phone links JSON file (default: the one installed with the tool)")
    p.set_defaults(func=cmd_phone_profile)


def add_phone_capture(sub) -> None:
    p = sub.add_parser("phone-capture", help="copy app databases and settings files from a rooted phone over adb (nothing is written on the phone), then read them")
    _device_args(p)
    p.add_argument("--out", help="a new folder (default: phone-capture-<date>-<time> in the current folder)")
    p.add_argument("--profile", help="a phone profile JSON file (default: the one installed with the tool)")
    p.add_argument("--capture-only", action="store_true", help="save the archive but do not read it yet")
    p.set_defaults(func=cmd_phone_capture)


def add_phone_process(sub) -> None:
    p = sub.add_parser("phone-process", help="read a phone storage archive (phone.tar, a reiko_acquisition extraction.tar.gz or a folder holding data/) into records and a report")
    p.add_argument("source", help="a .tar, .tar.gz or .tgz of the phone's /data, or a folder holding a copy of it")
    p.add_argument("--out", help="a new folder (default: phone-processing-<date>-<time> beside the source)")
    p.add_argument("--profile", help="a phone profile JSON file (default: the one installed with the tool)")
    p.add_argument("--strip", help="a leading folder to remove from archive names (one folder above data/ is removed anyway)")
    p.set_defaults(func=cmd_phone_process)


def add_combine(sub) -> None:
    p = sub.add_parser("combine", help="link a RAM run with a phone storage run: one viewer bundle, links.csv and a combined report (in RAM and on storage, in RAM only, on storage only)")
    p.add_argument("ram_run", help="a RAM processing-<date>-<time> folder")
    p.add_argument("phone_run", help="a phone-processing (or phone-capture's 02-processing) folder")
    p.add_argument("--out", help="a new folder (default: combined-<date>-<time> inside the RAM run folder)")
    p.add_argument("--links", help="a phone links JSON file (default: the one installed with the tool)")
    p.add_argument("--indicators", metavar="FILE", action="append", help="STIX 2.1 indicator file (repeatable): "
                   "match it over the storage copy and the RAM run's ram-map tables and link the hits both ways")
    p.set_defaults(func=cmd_combine)


def add_rebuild(sub) -> None:
    p = sub.add_parser("rebuild", help="set up an Android Studio emulator with the phone's Android version and RAM size and load copies of its app files (a reconstruction for viewing, not the phone)")
    p.add_argument("source", help="a combined-<date>-<time> folder (or its viewer.sqlite), or a RAM run with --phone")
    p.add_argument("--phone", help="the phone run folder, if the source does not say where it is")
    p.add_argument("--out", help="a new folder (default: rebuild-<date>-<time> inside the RAM run folder)")
    p.add_argument("--sdk", help="the Android SDK folder (default: ANDROID_SDK_ROOT, ANDROID_HOME, then Android Studio's usual place)")
    p.add_argument("--api", type=int, help="Android API level, if the phone capture does not record it (36 is Android 16)")
    p.add_argument("--ram-mb", type=int, help="emulator RAM in MiB (default: the phone's, at most 8192)")
    p.add_argument("--install-image", action="store_true", help="install the Google APIs system image with sdkmanager if it is missing")
    p.add_argument("--dry-run", action="store_true", help="print the commands without creating or starting anything")
    p.set_defaults(func=cmd_rebuild)
