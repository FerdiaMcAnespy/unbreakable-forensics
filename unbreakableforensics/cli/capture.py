"""Commands that act on a test device or its files: LEMON, acquisition, device context, seeding, the collect list, the pull and the native library check."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

from .. import cli as _cli  # _open and hash_file are looked up here so tests can patch them
from .. import tool_id
from ..caselog import CaseLog, utc_now
from ..seed import ACTIONS as SEED_ACTIONS
from .common import (
    EXIT_CHANGED, EXIT_FAIL, EXIT_OK, EXIT_PARTIAL, EXIT_USAGE, OVERWRITE_HELP, _adb, _check_out, _device_args,
)
from .. import jsonfile


def cmd_seed_plan(args) -> int:
    from ..seed import plan_trial, save_manifest

    if Path(args.out).exists():
        raise ValueError(f"{args.out} already exists; a manifest is the ground truth for a trial, so it is never replaced: choose a new file name")
    conditions = dict(item.split("=", 1) for item in args.condition or [])
    manifest = plan_trial(args.trial, tuple(args.categories.split(",")), args.per_category, args.decoys, conditions, kind=args.kind)
    save_manifest(manifest, args.out)
    print(f"wrote {args.out}: {len(manifest['artefacts'])} artefacts to plant, {len(manifest['decoys'])} decoys (keep this file off the device)")
    return EXIT_OK


def cmd_seed_run(args) -> int:
    from ..score import load_manifest
    from ..seed import run_seeding, save_manifest

    manifest = load_manifest(args.manifest)
    adb = _adb(args)
    if args.dry_run:
        run_seeding(adb, manifest, pause=0, after=args.after, interactive=False)
        print("dry run: the commands above were not sent, and the manifest was not changed")
        return EXIT_OK
    run_seeding(adb, manifest, pause=args.pause, after=args.after, interactive=not args.non_interactive)
    save_manifest(manifest, args.manifest)
    planted = sum(1 for a in manifest["artefacts"] if a.get("planted"))
    CaseLog(args.log_dir or Path(args.manifest).parent).append(
        "seed-run", manifest=str(args.manifest), manifest_sha256=_cli.hash_file(args.manifest, ("sha256",))["sha256"], planted=planted, adb=adb.history
    )
    print(f"{planted}/{len(manifest['artefacts'])} planted; times and commands saved in {args.manifest}")
    return EXIT_OK


def cmd_lemon_files(args) -> int:
    from .. import lemon_bundle
    print(f"LEMON files in {lemon_bundle.folder()} (release {lemon_bundle.RELEASE}):")
    rows = lemon_bundle.status()
    for name, state in rows:
        print(f"  {name}: {state}")
    return EXIT_OK if not any("DIFFERS" in state for _n, state in rows) else EXIT_CHANGED


def cmd_device_context(args) -> int:
    from ..collect.device_context import collect_context

    if args.answer_key and not args.root:
        print("error: --answer-key needs --root", file=sys.stderr)
        return EXIT_USAGE
    _check_out(args.out, args.overwrite)
    adb = _adb(args)
    if args.dry_run:
        import tempfile

        with tempfile.TemporaryDirectory() as scratch:
            collect_context(adb, scratch, full=args.full, root=args.root, answer_key=args.answer_key)
        print("dry run: the commands above were not sent and nothing was written")
        return EXIT_OK
    summary = collect_context(adb, args.out, full=args.full, root=args.root, answer_key=args.answer_key)
    CaseLog(args.out).append(
        "device-context",
        device=summary["device"],
        commands=len(summary["commands"]),
        clock_offset=summary["device_clock_offset_seconds"],
        context_sha256=_cli.hash_file(Path(args.out) / "context.json", ("sha256",))["sha256"],
    )
    print(f"model {summary['device'].get('ro.product.model')}, build {summary['device'].get('ro.build.fingerprint')}")
    print(f"kernel {summary['kernel']}")
    print(f"device clock offset {summary['device_clock_offset_seconds']} s, {summary['process_count']} processes")
    print(f"wrote {Path(args.out) / 'context.json'}")
    return EXIT_OK


def cmd_acquire(args) -> int:
    import errno

    from ..collect.acquire import DISK_FULL, acquire_lemon, device_changes, partial_reasons_of

    adb = _adb(args)
    print("On the device, this capture:")
    for change in device_changes(args.mode, args.profile_inputs, args.measure or args.second_pass, args.second_pass):
        print(f"  - {change}")
    try:
        record = acquire_lemon(
            adb,
            args.binary,
            args.out,
            mode=args.mode,
            port=args.port,
            device_dir=args.device_dir,
            profile_inputs=args.profile_inputs,
            keep_on_device=args.keep_on_device,
            set_kptr_restrict=not args.leave_kptr_restrict,
            measure=args.measure,
            second_pass=args.second_pass,
            log_key=args.log_key,
            sign_key=args.sign_key,
            temporary_boot=args.temporary_boot,
            case=args.case,
            examiner=args.examiner,
            exhibit=args.exhibit,
        )
    except OSError as error:
        # Any other failure is raised as before; acquire_lemon has already left its record and case-log entry.
        if error.errno != errno.ENOSPC:
            raise
        print(f"error: {DISK_FULL}; the capture did not finish. What arrived is kept in {args.out} with its "
              "record (acquisition.json) and case log; free some space and capture again into a new folder",
              file=sys.stderr)
        return EXIT_FAIL
    if record.get("dry_run"):
        print("dry run finished; nothing was sent to a device")
        return EXIT_OK
    print(f"image {record['image']['path']}: {record['image']['bytes']:,} bytes, SHA-256 {record['image']['sha256']}")
    if record.get("coverage"):
        cov = record["coverage"]
        print(f"System RAM coverage {cov['covered_bytes']:,}/{cov['expected_bytes']:,} bytes ({cov['coverage']})")
    for warning in record["warnings"]:
        print(f"warning: {warning}")
    reasons = partial_reasons_of(record)
    for reason in reasons:
        print(f"partial: {reason}")
    return EXIT_PARTIAL if reasons else EXIT_OK


def cmd_acquire_verify(args) -> int:
    """Check an image against its acquisition log, and count what the measuring layer can count."""
    from ..collect import acqlog, smear
    from ..kernel import footprint
    from ..lime import MemoryImage

    image_path = Path(args.image)
    log_path = Path(args.log) if args.log else image_path.parent / acqlog.LOG_NAME
    if args.paused_before and not args.paused:
        print("error: --paused-before needs --paused, the paused copy taken after the capture", file=sys.stderr)
        return EXIT_USAGE
    for path in (image_path, log_path, *(Path(p) for p in (args.paused, args.paused_before, *(args.control or []))
                                         if p)):
        if not path.is_file():
            print(f"error: {path} is not a file", file=sys.stderr)
            return EXIT_USAGE
    if args.out and Path(args.out).exists():
        print(f"error: {args.out} already exists; outputs are never replaced, choose a new file", file=sys.stderr)
        return EXIT_USAGE
    try:
        key = acqlog.load_key(args.log_key) if args.log_key else None
    except acqlog.AcquisitionLogError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    result = acqlog.verify(image_path, log_path, key)
    result["public_key_signature"] = acqlog.ssh_verify(log_path, args.allowed_signers, args.signer)
    if result["public_key_signature"].startswith("FAILED"):
        result["problems"].append("the public-key signature does not verify")
        result["ok"] = False
    elif args.signer and result["public_key_signature"].startswith("not present"):
        result["problems"].append("a signer was given but there is no signature file beside the log")
        result["ok"] = False
    entries, _problems = acqlog.read_entries(log_path)
    second = next((e for e in entries if e.get("kind") == "second-pass"), None)
    if second is not None and not (type(second.get("changed")) is int and type(second.get("sampled_in_both")) is int):
        result["problems"].append("the log's second-pass entry does not hold its two counts (changed and "
                                  "sampled_in_both, as whole numbers), so the second pass is not reported")
        result["ok"] = False
        second = None
    print(f"acquisition log {log_path.name}: {result['entries']:,} entries, {result['chunks_checked']:,} of "
          f"{result['chunks_logged']:,} chunks match the image")
    print(f"keyed hash: {result['keyed_hash']}")
    print(f"public-key signature: {result['public_key_signature']}")
    for problem in result["problems"]:
        print(f"problem: {problem}")
    kinds = None
    if args.ram_map:
        ram_dir = Path(args.ram_map)
        if not (ram_dir / "ram-map.json").is_file() or not (ram_dir / "page-runs.csv").is_file():
            print(f"error: {ram_dir} is not a RAM map folder (no ram-map.json or page-runs.csv)", file=sys.stderr)
            return EXIT_USAGE
        try:
            kinds = smear.PageKinds(ram_dir)
            result["footprint_from_image"] = footprint.from_ram_map(
                jsonfile.loads((ram_dir / "ram-map.json").read_text(encoding="utf-8")))
        except (ValueError, RecursionError) as error:  # ValueError covers bad JSON and undecodable bytes
            print(f"error: the RAM map folder {ram_dir.name} cannot be read: {str(error)[:300]}", file=sys.stderr)
            return EXIT_USAGE
        print(f"footprint from the image ({footprint.AT_LEAST}):")
        for name in ("acquirer_process", "adbd_process", "acquirer_file_cache_pages", "rows_not_read"):
            print(f"  {name}: {result['footprint_from_image'][name]}")
        result["second_pass_by_kind"] = smear.second_pass_by_kind(entries, MemoryImage(image_path, strict=False), kinds)
    else:
        result["footprint_from_image"] = "not measured: no RAM map was given"
        result["second_pass_by_kind"] = smear.NO_RAM_MAP
    if second is None:
        print("second pass: not measured: the log holds no second pass with its counts")
    else:
        print(f"second pass: {second['changed']:,} of {second['sampled_in_both']:,} sampled pages changed between the "
              f"two reads; {smear.UPPER_BOUND}")
        if isinstance(result["second_pass_by_kind"], list):
            for row in result["second_pass_by_kind"]:
                print(f"  {row['kind']}: {row['changed']:,} of {row['sampled']:,} sampled pages changed")
    if args.paused:
        compared = smear.compare_images(MemoryImage(image_path, strict=False),
                                        MemoryImage(args.paused, strict=False), kinds)
        result["paused_copy"] = {"sha256": _cli.hash_file(args.paused, ("sha256",))["sha256"], **compared}
        print(f"paused copy (emulator only): {compared['pages_differing']:,} of {compared['pages_compared']:,} pages "
              f"differ; {compared['meaning']}")
        if isinstance(compared["differing_by_kind"], list):
            for row in compared["differing_by_kind"]:
                print(f"  {row['kind']}: {row['differing']:,} pages differ")
    else:
        result["paused_copy"] = "not measured: no paused copy was given (one exists only for an emulator)"
    # Two paused copies: across the capture, and the control pair, side by side.
    pairs = (("paused_before_and_after", "paused copies before and after the capture", smear.ACROSS_CAPTURE,
              (args.paused_before, args.paused) if args.paused_before else None),
             ("control_pair", "control, two paused copies with no capture between them", smear.CONTROL,
              args.control))
    for name, label, meaning, pair in pairs:
        if not pair:
            result[name] = "not measured: the two paused copies were not given (they exist only for an emulator)"
            continue
        compared = smear.compare_paused(MemoryImage(pair[0], strict=False), MemoryImage(pair[1], strict=False),
                                        meaning, kinds)
        result[name] = {"first_sha256": _cli.hash_file(pair[0], ("sha256",))["sha256"],
                        "second_sha256": _cli.hash_file(pair[1], ("sha256",))["sha256"], **compared}
        print(f"{label} (emulator only): {compared['pages_differing']:,} of {compared['pages_compared']:,} pages "
              f"differ; {meaning}")
        if isinstance(compared["differing_by_kind"], list):
            for row in compared["differing_by_kind"]:
                print(f"  {row['kind']}: {row['differing']:,} pages differ")
    if args.paused_before and args.control:
        print("the count across the capture and the control count are reported side by side and never subtracted "
              "into one figure")
    if args.out:
        with open(args.out, "x", encoding="utf-8") as handle:
            json.dump({"tool": tool_id(), "created_utc": utc_now(), "image": image_path.name, **result}, handle, indent=2)
        print(f"wrote {args.out}")
    paused = result["paused_copy"]
    CaseLog(image_path.parent).append(
        "acquire-verify", image=image_path.name, ok=result["ok"], chunks_checked=result["chunks_checked"],
        first_bad_chunk=result["first_bad_chunk"], keyed_hash=result["keyed_hash"],
        public_key_signature=result["public_key_signature"], problems=result["problems"],
        paused_copy=({"pages_compared": paused["pages_compared"], "pages_differing": paused["pages_differing"]}
                     if isinstance(paused, dict) else paused),
        **{name: ({"pages_compared": result[name]["pages_compared"],
                   "pages_differing": result[name]["pages_differing"]}
                  if isinstance(result[name], dict) else result[name])
           for name in ("paused_before_and_after", "control_pair")})
    return EXIT_OK if result["ok"] else EXIT_CHANGED


def cmd_collect_list(args) -> int:
    """Files to collect from the phone for the processes a RAM map flagged (milestone 2.1)."""
    from .. import collect_list

    ram_dir, out = Path(args.ram_map), Path(args.out)
    if not (ram_dir / "ram-map.json").is_file():
        print(f"error: {ram_dir} is not a RAM map folder (no ram-map.json)", file=sys.stderr)
        return EXIT_USAGE
    if out.exists():
        print(f"error: the output folder {out} already exists; choose a new folder", file=sys.stderr)
        return EXIT_USAGE
    storage = Path(args.storage_files) if args.storage_files else None
    if storage is not None and not storage.is_file():
        print(f"error: --storage-files {storage} is not a file", file=sys.stderr)
        return EXIT_USAGE
    from .. import build_commit

    out.mkdir(parents=True)
    log = CaseLog(out)
    inputs = {"ram_map_json_sha256": _cli.hash_file(ram_dir / "ram-map.json", ("sha256",))["sha256"],
              "storage_files": storage.name if storage else None,
              "storage_files_sha256": _cli.hash_file(storage, ("sha256",))["sha256"] if storage else None}
    log.append("collect-list-start", ram_map=str(ram_dir), **inputs)
    rows, notes = collect_list.build(ram_dir, storage)
    record = {"tool": tool_id(), "commit": build_commit(), "created_utc": utc_now(), "ram_map": ram_dir.name, **inputs}
    counts = collect_list.write(rows, notes, out, record)
    log.append("collect-list-written", **counts, outputs={name: _cli.hash_file(out / name, ("sha256",))["sha256"]
                                                         for name in ("collect-list.csv", "collect-list.md",
                                                                      "collect-list.json")})
    print(f"{counts['rows']:,} files listed for {counts['processes']:,} flagged processes; wrote "
          f"{out / 'collect-list.csv'} and {out / 'collect-list.md'}")
    return EXIT_OK


def cmd_pull(args) -> int:
    """Pull the files of a collect list from a rooted phone, read-only, each hashed on the phone and the PC (2.8)."""
    from ..collect import adb as adb_mod
    from ..collect import pull as pull_mod

    source, out = Path(args.collect_list), Path(args.out)
    list_csv = source / "collect-list.csv" if source.is_dir() else source
    if not list_csv.is_file():
        print(f"error: {list_csv} is not a collect-list.csv", file=sys.stderr)
        return EXIT_USAGE
    if out.exists():
        print(f"error: the output folder {out} already exists; choose a new folder", file=sys.stderr)
        return EXIT_USAGE
    from .. import build_commit
    from ..phone.capture import scrub

    with open(list_csv, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    missing = {"kind", "path"} - set(rows[0].keys() if rows else {"kind", "path"})
    if missing:
        print(f"error: {list_csv} has no column {', '.join(sorted(missing))}", file=sys.stderr)
        return EXIT_USAGE
    out.mkdir(parents=True)
    log = CaseLog(out)
    list_sha = _cli.hash_file(list_csv, ("sha256",))["sha256"]
    log.append("pull-start", collect_list=list_csv.name, collect_list_sha256=list_sha, serial="not recorded")
    adb = adb_mod.Adb(serial=args.serial, adb_path=args.adb)
    record = {"tool": tool_id(), "commit": build_commit(), "created_utc": utc_now(), "collect_list": list_csv.name,
              "collect_list_sha256": list_sha, "serial": "not recorded"}
    summary = None
    try:
        summary = pull_mod.pull(adb, rows, out, direct=args.direct)
    finally:
        # Written even if the pull stops on an error: the commands sent (serial removed) and what was done.
        record["commands"] = [scrub(step, args.serial) for step in adb.history]
        record.update(summary or {"counts": None, "notes": ["the pull stopped on an error before it finished"]})
        (out / "pull.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
        log.append("pull-finished", counts=record.get("counts"),
                   outputs={name: _cli.hash_file(out / name, ("sha256",))["sha256"]
                            for name in ("pull.csv", "pull.json") if (out / name).is_file()})
    counts = summary["counts"]
    print(f"{counts['files']:,} files pulled: {counts['match']:,} match the phone's hash, {counts['differs']:,} differ, "
          f"{counts['not_read']:,} could not be read, {counts['not_pullable']:,} not pullable; wrote {out / 'pull.csv'}")
    return EXIT_OK if not counts["differs"] else EXIT_FAIL


def cmd_native_libs(args) -> int:
    """Extracted native libraries against their APK entries. Reads the pull's files only."""
    from .. import build_commit
    from ..collect import nativelibs

    out = Path(args.out)
    try:
        document = nativelibs.compare(Path(args.pull))
        document.update(tool=tool_id(), commit=build_commit(), created_utc=utc_now())
        nativelibs.write(document, out)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    CaseLog(out).append("native-libs", pull=Path(args.pull).name, counts=document["counts"],
                        sha256sums=_cli.hash_file(out / "SHA256SUMS", ("sha256",))["sha256"])
    c = document["counts"]
    print(f"{c['libraries']:,} extracted libraries: {c['match']:,} match their APK entry, {c['differs']:,} differ, "
          f"{c['not_compared']:,} not compared; wrote {out / 'native-libs.csv'}")
    return EXIT_FAIL if c["differs"] else EXIT_OK


def add_lemon_files(sub) -> None:
    p = sub.add_parser("lemon-files", help="list the LEMON collectors installed with the setup wizard and check their hashes")
    p.set_defaults(func=cmd_lemon_files)


def add_collect_list(sub) -> None:
    p = sub.add_parser("collect-list", help="list the files to pull from the phone for every process a RAM map "
                       "flagged, and the boot partitions after a kernel-level finding (reads the RAM map only)")
    p.add_argument("ram_map", help="a RAM map output folder")
    p.add_argument("--out", required=True, help="new output folder")
    p.add_argument("--storage-files", help="a storage copy's files.csv, to mark each path present or not")
    p.set_defaults(func=cmd_collect_list)


def add_pull(sub) -> None:
    p = sub.add_parser("pull", help="pull the files of a collect list from a rooted phone over adb, read-only, each "
                       "hashed on the phone and on the PC (nothing is written on the phone)")
    p.add_argument("collect_list", help="a collect-list folder or its collect-list.csv")
    p.add_argument("--out", required=True, help="new output folder")
    p.add_argument("--serial", help="device serial (see 'adb devices')")
    p.add_argument("--adb", help="path to adb if it is not on PATH")
    p.add_argument("--direct", action="store_true", help="read each file past the page cache first (dd iflag=direct, "
                   "with the root tool's BusyBox) where the phone allows it; pull.csv records which read each got")
    p.set_defaults(func=cmd_pull)


def add_native_libs(sub) -> None:
    p = sub.add_parser("native-libs", help="each extracted native library in a pull against its entry in the app's "
                       "pulled APK (a storage check; reads files only)")
    p.add_argument("pull", help="a pull output folder (with pull.csv)")
    p.add_argument("--out", required=True, help="new output folder (refused if it exists)")
    p.set_defaults(func=cmd_native_libs)


def add_seed(sub) -> None:
    seed = sub.add_parser("seed", help="plan or plant seeded artefacts on a test device")
    seed_sub = seed.add_subparsers(dest="seed_command", required=True)
    p = seed_sub.add_parser("plan", help="write a trial manifest")
    p.add_argument("--trial", required=True, help="trial ID, e.g. EMU-01")
    p.add_argument("--out", required=True)
    p.add_argument(
        "--categories",
        default="google_search,url,sms_draft,adb_text",
        help=f"comma list from: {', '.join(SEED_ACTIONS)} (sms_received uses the emulator console and needs --kind emulator)",
    )
    p.add_argument("--per-category", type=int, default=1)
    p.add_argument("--decoys", type=int, default=1, help="decoys per category")
    p.add_argument("--kind", default="device", choices=("device", "emulator"))
    p.add_argument("--condition", action="append", metavar="KEY=VALUE", help="experimental condition; repeatable")
    p.set_defaults(func=cmd_seed_plan)
    p = seed_sub.add_parser("run", help="plant a manifest's artefacts over ADB")
    p.add_argument("manifest")
    _device_args(p)
    p.add_argument("--pause", type=float, default=4.0, help="seconds between actions")
    p.add_argument("--after", choices=("home", "none"), default="home")
    p.add_argument("--non-interactive", action="store_true", help="skip manual typing steps")
    p.add_argument("--log-dir")
    p.set_defaults(func=cmd_seed_run)


def add_device(sub) -> None:
    device = sub.add_parser("device", help="device-side collection")
    device_sub = device.add_subparsers(dest="device_command", required=True)
    p = device_sub.add_parser("context", help="collect shell-level volatile context")
    _device_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--full", action="store_true", help="also dumpsys activity, packages, logcat tail")
    p.add_argument("--root", action="store_true", help="also /proc/iomem and kptr_restrict (needs root)")
    p.add_argument("--answer-key", action="store_true",
                   help="with --root, after a capture: also save processes, threads, region counts, network "
                        "connections, buddyinfo, vmstat, slabinfo, vmallocinfo and modules to check a ram-map against")
    p.set_defaults(func=cmd_device_context)


def add_acquire(sub) -> None:
    acquire = sub.add_parser("acquire", help="acquire RAM from a rooted test device")
    acquire_sub = acquire.add_subparsers(dest="acquire_command", required=True)
    p = acquire_sub.add_parser("lemon", help="run LEMON (eBPF) and receive the image")
    _device_args(p)
    p.add_argument("--binary", required=True, help="LEMON static binary for the device architecture")
    p.add_argument("--out", required=True)
    p.add_argument("--mode", choices=("network", "disk"), default="network")
    p.add_argument("--port", type=int, default=0, help="0 picks a free port")
    p.add_argument("--device-dir", default="/data/local/tmp")
    p.add_argument("--profile-inputs", action="store_true", help="also save kallsyms and BTF for btf2json")
    p.add_argument("--keep-on-device", action="store_true")
    p.add_argument("--leave-kptr-restrict", action="store_true", help="do not change kptr_restrict")
    p.add_argument("--measure", action="store_true",
                   help="also write acquisition_log.jsonl: a SHA-256 per 16 MiB chunk as the image arrives, and the "
                        "phone's memory counters before and after")
    p.add_argument("--second-pass", action="store_true",
                   help="with --measure: run LEMON a second time and hash a fixed sample of pages from its stream "
                        "(no second image is stored); an upper bound on smear, and about twice the capture time")
    p.add_argument("--log-key", help="key file for the log's HMAC-SHA256, kept outside the case folder; made if "
                                     "it is not there")
    p.add_argument("--sign-key", help="OpenSSH private key for a detached ssh-keygen -Y sign signature of the log")
    p.add_argument("--temporary-boot", action="store_true",
                   help="record in acquisition.json and the case log that root came from a patched boot image "
                        "started with fastboot boot (nothing written to the phone); the examiner's declaration, "
                        "not checked on the phone")
    p.add_argument("--case", default="", help="case reference, written into acquisition.json and the case log")
    p.add_argument("--examiner", default="",
                   help="examiner identifier of your choosing (initials or a number), written into "
                        "acquisition.json and the case log; 'log share' withholds it")
    p.add_argument("--exhibit", default="", help="exhibit reference of the phone, written the same way")
    p.set_defaults(func=cmd_acquire)
    v = acquire_sub.add_parser("verify", help="check an image against its acquisition log (no device is used)")
    v.add_argument("image")
    v.add_argument("--log", help="the acquisition log (default: acquisition_log.jsonl beside the image)")
    v.add_argument("--log-key", help="key file, to check the log's HMAC-SHA256")
    v.add_argument("--allowed-signers", help="OpenSSH allowed signers file, to check the detached signature")
    v.add_argument("--signer", help="the identity to look for in the allowed signers file")
    v.add_argument("--ram-map", help="a RAM map folder of this image: the footprint and counts per kind of page")
    v.add_argument("--paused", help="a paused copy of the same emulator taken straight after the capture, compared "
                                    "page by page with the image (emulator only)")
    v.add_argument("--paused-before", help="with --paused: a paused copy taken before the capture; the two paused "
                                           "copies are compared page by page (emulator only)")
    v.add_argument("--control", nargs=2, metavar="PAUSED",
                   help="the control pair: two paused copies the same time apart with no capture between them, "
                        "compared page by page and reported beside the other counts, never subtracted "
                        "(emulator only)")
    v.add_argument("--out", help="write the result as JSON to this new file")
    v.set_defaults(func=cmd_acquire_verify)
