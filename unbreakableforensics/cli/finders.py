"""The artefact finders: SMS, Bluetooth, cell, Wi-Fi, keyboard, location, search, camera, app database, messaging and email."""

from __future__ import annotations

import argparse
import json
import sys
import time

from .. import cli as _cli  # _open and hash_file are looked up here so tests can patch them
from .. import build_commit, tool_id
from ..caselog import CaseLog
from ..lime import DEFAULT_CHUNK, DEFAULT_OVERLAP
from ..scanner import Progress
from .common import EXIT_CHANGED, EXIT_OK, OVERWRITE_HELP, _check_out, _command_line, _image_args


def _forms(text: str) -> tuple[str, ...]:
    from ..sms_pdu import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _keyboard_forms(text: str) -> tuple[str, ...]:
    from ..keyboard import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _location_forms(text: str) -> tuple[str, ...]:
    from ..location import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _search_forms(text: str) -> tuple[str, ...]:
    from ..search import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _camera_forms(text: str) -> tuple[str, ...]:
    from ..camera import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _appdb_forms(text: str) -> tuple[str, ...]:
    from ..appdb import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _messaging_forms(text: str) -> tuple[str, ...]:
    from ..messaging import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _email_forms(text: str) -> tuple[str, ...]:
    from ..mail import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _wifi_forms(text: str) -> tuple[str, ...]:
    from ..wifi import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _bluetooth_forms(text: str) -> tuple[str, ...]:
    from ..bluetooth import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def _cell_forms(text: str) -> tuple[str, ...]:
    from ..cell import FORMS

    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    if not chosen or any(c not in FORMS for c in chosen):
        raise argparse.ArgumentTypeError(f"forms must be a comma list of {', '.join(FORMS)}")
    return chosen


def cmd_sms(args) -> int:
    import csv
    from collections import Counter

    from ..caselog import utc_now as now
    from ..report import csv_safe
    from ..sms_pdu import CSV_FIELDS, LIMITATIONS, find_deliver

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("sms-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / "sms_candidates.csv"
    by_form: Counter = Counter()
    shown: list[dict] = []
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in find_deliver(image, args.forms, chunk, DEFAULT_OVERLAP, Progress("sms", stream) if stream else None):
            row = candidate.row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_form[candidate.form] += 1
            if len(shown) < args.top:
                shown.append(row)
    seconds = time.monotonic() - clock
    after = _cli.hash_file(image.path, ("sha256", "md5"))
    unchanged = before == after
    total = sum(by_form.values())
    result = {
        "tool": tool_id(),
        "commit": build_commit(),
        "generated_utc": now(),
        "case": args.case,
        "examiner": args.examiner,
        "command": _command_line(),
        "image": image.describe(),
        "integrity": {"before": before, "after": after, "unchanged": unchanged},
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": total,
        "by_form": dict(by_form),
        "first_candidates": shown,
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path)},
        "limitations": LIMITATIONS,
    }
    json_path = out / "sms_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        "sms-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=total,
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{total:,} SMS-DELIVER candidates in {seconds:.1f} s " + json.dumps(dict(by_form)))
    for row in shown:
        print(f"  {row['address_hex']:>14} {row['form']:<16} {row['timestamp']}  {row['sender']:<16} {row['text'][:60]!r}")
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_bluetooth(args) -> int:
    import csv
    from collections import Counter

    from ..caselog import utc_now as now
    from ..report import csv_safe
    from ..bluetooth import CSV_FIELDS, KINDS, LIMITATIONS, devices, find_bluetooth

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("bluetooth-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / "bluetooth_candidates.csv"
    by_kind: Counter = Counter()
    by_form: Counter = Counter()
    rows: list[dict] = []
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in find_bluetooth(image, args.forms, chunk, DEFAULT_OVERLAP, Progress("bluetooth", stream) if stream else None):
            row = candidate.row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_kind[candidate.kind] += 1
            by_form[candidate.form] += 1
            rows.append(row)
    seconds = time.monotonic() - clock
    after = _cli.hash_file(image.path, ("sha256", "md5"))
    unchanged = before == after
    groups = devices(rows)
    summary = [
        {
            "device_address": g["device_address"],
            "adapter_address": g["adapter_address"],
            "names": g["names"],
            "occurrences": len(g["rows"]),
            "kinds": g["kinds"],
            "indicators": g["indicators"],
        }
        for g in groups
    ]
    result = {
        "tool": tool_id(),
        "commit": build_commit(),
        "generated_utc": now(),
        "case": args.case,
        "examiner": args.examiner,
        "command": _command_line(),
        "image": image.describe(),
        "integrity": {"before": before, "after": after, "unchanged": unchanged},
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": len(rows),
        "by_kind": {kind: by_kind[kind] for kind in KINDS if by_kind[kind]},
        "by_form": dict(by_form),
        "devices": summary,
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path)},
        "limitations": LIMITATIONS,
    }
    json_path = out / "bluetooth_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        "bluetooth-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=len(rows),
        devices=len(groups),
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{len(rows):,} Bluetooth candidates for {len(groups):,} device(s) in {seconds:.1f} s " + json.dumps(result["by_kind"]))
    for group in summary[: args.top]:
        who = group["device_address"] or group["adapter_address"] or "(no address)"
        name = ", ".join(group["names"]) if group["names"] else "(no name)"
        print(f"  {who:<22} {group['occurrences']:>6} occurrence(s)  " + "; ".join(group["indicators"]) + f"  name: {name}")
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_cell(args) -> int:
    import csv
    from collections import Counter

    from ..caselog import utc_now as now
    from ..cell import CSV_FIELDS, FAILED_FIELDS, KINDS, LIMITATIONS, find_cells, towers
    from ..report import csv_safe

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("cell-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / "cell_candidates.csv"
    by_kind: Counter = Counter()
    by_form: Counter = Counter()
    candidates = []
    failed: list = []  # looked like a cell record but failed a check: never among the cell identities
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in find_cells(image, forms=args.forms, chunk_size=chunk, overlap=DEFAULT_OVERLAP, progress=Progress("cell", stream) if stream else None, failed=failed):
            row = candidate.to_row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_kind[candidate.kind] += 1
            by_form[candidate.form] += 1
            candidates.append(candidate)
    seconds = time.monotonic() - clock
    failed_path = out / "cell_failed_checks.csv"
    with open(failed_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FAILED_FIELDS)
        writer.writeheader()
        for row in failed:
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
    after = _cli.hash_file(image.path, ("sha256", "md5"))
    unchanged = before == after
    groups = towers(candidates)
    result = {
        "tool": tool_id(),
        "commit": build_commit(),
        "generated_utc": now(),
        "case": args.case,
        "examiner": args.examiner,
        "command": _command_line(),
        "image": image.describe(),
        "integrity": {"before": before, "after": after, "unchanged": unchanged},
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": len(candidates),
        "by_kind": {kind: by_kind[kind] for kind in KINDS if by_kind[kind]},
        "by_form": dict(by_form),
        "towers": groups,
        "failed_checks": failed,
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path), "failed_checks_csv": str(failed_path)},
        "limitations": LIMITATIONS,
    }
    json_path = out / "cell_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        "cell-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=len(candidates),
        towers=len(groups),
        failed_checks=len(failed),
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        failed_checks_csv_sha256=_cli.hash_file(failed_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{len(candidates):,} cell-tower candidates for {len(groups):,} cell(s) in {seconds:.1f} s " + json.dumps(result["by_kind"]))
    for group in groups[: args.top]:
        label = f"{group['radio']} MCC={group['mcc'] or '?'} MNC={group['mnc'] or '?'} ID={group['cell_id'] or '?'}"
        print(f"  {label:<36} {group['count']:>6} occurrence(s)  {group['operator'] or '(no operator)'}")
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_wifi(args) -> int:
    import csv
    from collections import Counter

    from ..caselog import utc_now as now
    from ..report import csv_safe
    from ..wifi import CSV_FIELDS, KINDS, LIMITATIONS, find_wifi, networks

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("wifi-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / "wifi_candidates.csv"
    by_kind: Counter = Counter()
    by_form: Counter = Counter()
    rows: list[dict] = []
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in find_wifi(image, args.forms, chunk, DEFAULT_OVERLAP, Progress("wifi", stream) if stream else None):
            row = candidate.row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_kind[candidate.kind] += 1
            by_form[candidate.form] += 1
            rows.append(row)
    seconds = time.monotonic() - clock
    after = _cli.hash_file(image.path, ("sha256", "md5"))
    unchanged = before == after
    groups = networks(rows)
    summary = [
        {
            "ssid": g["ssid"],
            "occurrences": len(g["rows"]),
            "bssids": g["bssids"],
            "kinds": g["kinds"],
            "states": g["states"],
            "ever_connected": g["ever_connected"],
            "indicators": g["indicators"],
        }
        for g in groups
    ]
    result = {
        "tool": tool_id(),
        "commit": build_commit(),
        "generated_utc": now(),
        "case": args.case,
        "examiner": args.examiner,
        "command": _command_line(),
        "image": image.describe(),
        "integrity": {"before": before, "after": after, "unchanged": unchanged},
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": len(rows),
        "by_kind": {kind: by_kind[kind] for kind in KINDS if by_kind[kind]},
        "by_form": dict(by_form),
        "networks": summary,
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path)},
        "limitations": LIMITATIONS,
    }
    json_path = out / "wifi_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        "wifi-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=len(rows),
        networks=len(groups),
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{len(rows):,} Wi-Fi candidates for {len(groups):,} network name(s) in {seconds:.1f} s " + json.dumps(result["by_kind"]))
    for group in summary[: args.top]:
        name = group["ssid"] or "(no name, access point " + ", ".join(group["bssids"]) + ")"
        print(f"  {repr(name):<34} {group['occurrences']:>6} occurrence(s)  " + "; ".join(group["indicators"]))
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_keyboard(args) -> int:
    import csv
    from collections import Counter

    from ..caselog import utc_now as now
    from ..keyboard import CSV_FIELDS, KINDS, LIMITATIONS, find_keyboard
    from ..report import csv_safe

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("keyboard-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / "keyboard_candidates.csv"
    by_kind: Counter = Counter()
    by_form: Counter = Counter()
    rows: list[dict] = []
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in find_keyboard(image, args.forms, chunk, DEFAULT_OVERLAP, Progress("keyboard", stream) if stream else None):
            row = candidate.row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_kind[candidate.kind] += 1
            by_form[candidate.form] += 1
            rows.append(row)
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
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": len(rows),
        "by_kind": {kind: by_kind[kind] for kind in KINDS if by_kind[kind]},
        "by_form": dict(by_form),
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path)},
        "limitations": LIMITATIONS,
    }
    json_path = out / "keyboard_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        "keyboard-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=len(rows),
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{len(rows):,} keyboard and login candidates in {seconds:.1f} s " + json.dumps(result["by_kind"]))
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_location(args) -> int:
    import csv
    from collections import Counter

    from ..caselog import utc_now as now
    from ..location import CSV_FIELDS, KINDS, LIMITATIONS, find_location
    from ..report import csv_safe

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("location-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / "location_candidates.csv"
    by_kind: Counter = Counter()
    by_form: Counter = Counter()
    rows: list[dict] = []
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in find_location(image, args.forms, chunk, DEFAULT_OVERLAP, Progress("location", stream) if stream else None):
            row = candidate.row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_kind[candidate.kind] += 1
            by_form[candidate.form] += 1
            rows.append(row)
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
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": len(rows),
        "by_kind": {kind: by_kind[kind] for kind in KINDS if by_kind[kind]},
        "by_form": dict(by_form),
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path)},
        "limitations": LIMITATIONS,
    }
    json_path = out / "location_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        "location-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=len(rows),
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{len(rows):,} location candidates in {seconds:.1f} s " + json.dumps(result["by_kind"]))
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_search(args) -> int:
    import csv
    from collections import Counter

    from ..caselog import utc_now as now
    from ..report import csv_safe
    from ..search import CSV_FIELDS, KINDS, LIMITATIONS, find_search

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("search-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / "search_candidates.csv"
    by_kind: Counter = Counter()
    by_form: Counter = Counter()
    rows: list[dict] = []
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in find_search(image, args.forms, chunk, DEFAULT_OVERLAP, Progress("search", stream) if stream else None):
            row = candidate.row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_kind[candidate.kind] += 1
            by_form[candidate.form] += 1
            rows.append(row)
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
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": len(rows),
        "by_kind": {kind: by_kind[kind] for kind in KINDS if by_kind[kind]},
        "by_form": dict(by_form),
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path)},
        "limitations": LIMITATIONS,
    }
    json_path = out / "search_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        "search-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=len(rows),
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{len(rows):,} search candidates in {seconds:.1f} s " + json.dumps(result["by_kind"]))
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_camera(args) -> int:
    import csv
    from collections import Counter

    from ..camera import CSV_FIELDS, KINDS, LIMITATIONS, find_camera
    from ..caselog import utc_now as now
    from ..report import csv_safe

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("camera-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / "camera_candidates.csv"
    by_kind: Counter = Counter()
    by_form: Counter = Counter()
    rows: list[dict] = []
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in find_camera(image, args.forms, chunk, DEFAULT_OVERLAP, Progress("camera", stream) if stream else None):
            row = candidate.row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_kind[candidate.kind] += 1
            by_form[candidate.form] += 1
            rows.append(row)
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
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": len(rows),
        "by_kind": {kind: by_kind[kind] for kind in KINDS if by_kind[kind]},
        "by_form": dict(by_form),
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path)},
        "limitations": LIMITATIONS,
    }
    json_path = out / "camera_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        "camera-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=len(rows),
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{len(rows):,} camera candidates in {seconds:.1f} s " + json.dumps(result["by_kind"]))
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_appdb(args) -> int:
    import csv
    from collections import Counter

    from ..appdb import CSV_FIELDS, KINDS, LIMITATIONS, find_appdb
    from ..caselog import utc_now as now
    from ..report import csv_safe

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append("appdb-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / "appdb_candidates.csv"
    by_kind: Counter = Counter()
    by_form: Counter = Counter()
    rows: list[dict] = []
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in find_appdb(image, args.forms, chunk, DEFAULT_OVERLAP, Progress("appdb", stream) if stream else None):
            row = candidate.row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_kind[candidate.kind] += 1
            by_form[candidate.form] += 1
            rows.append(row)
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
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": len(rows),
        "by_kind": {kind: by_kind[kind] for kind in KINDS if by_kind[kind]},
        "by_form": dict(by_form),
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path)},
        "limitations": LIMITATIONS,
    }
    json_path = out / "appdb_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        "appdb-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=len(rows),
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{len(rows):,} appdb candidates in {seconds:.1f} s " + json.dumps(result["by_kind"]))
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def _run_text_finder(args, stem: str, label: str, finder, csv_fields, kinds, limitations) -> int:
    """Shared body of the messaging and email commands: one CSV and one JSON summary."""
    import csv
    from collections import Counter

    from ..caselog import utc_now as now
    from ..report import csv_safe

    out = _check_out(args.out, args.overwrite, getattr(args, "image", None))
    image = _cli._open(args)
    out.mkdir(parents=True, exist_ok=True)  # only once the image has been accepted
    log = CaseLog(out)
    stream = sys.stderr if not args.quiet else None
    before = _cli.hash_file(image.path, ("sha256", "md5"), Progress("hashing", stream) if stream else None)
    log.append(f"{stem}-start", image=image.path, sha256=before["sha256"], md5=before["md5"], forms=list(args.forms), case=args.case, examiner=args.examiner)
    chunk = max(1, args.chunk_mib) * 1024 * 1024
    csv_path = out / f"{stem}_candidates.csv"
    by_kind: Counter = Counter()
    by_form: Counter = Counter()
    rows: list[dict] = []
    clock = time.monotonic()
    with open(csv_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=csv_fields)
        writer.writeheader()
        for candidate in finder(image, args.forms, chunk, DEFAULT_OVERLAP, Progress(stem, stream) if stream else None):
            row = candidate.row()
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})
            by_kind[candidate.kind] += 1
            by_form[candidate.form] += 1
            rows.append(row)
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
        "parameters": {"forms": list(args.forms), "chunk_size": chunk, "overlap": DEFAULT_OVERLAP},
        "candidates": len(rows),
        "by_kind": {kind: by_kind[kind] for kind in kinds if by_kind[kind]},
        "by_form": dict(by_form),
        "timing": {"seconds": round(seconds, 3), "mib_per_second": round(image.total_bytes / max(seconds, 1e-6) / 1048576, 2)},
        "outputs": {"csv": str(csv_path)},
        "limitations": limitations,
    }
    json_path = out / f"{stem}_candidates.json"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    log.append(
        f"{stem}-finish",
        image=image.path,
        sha256_after=after["sha256"],
        unchanged=unchanged,
        candidates=len(rows),
        csv_sha256=_cli.hash_file(csv_path, ("sha256",))["sha256"],
        json_sha256=_cli.hash_file(json_path, ("sha256",))["sha256"],
    )
    print(f"{len(rows):,} {label} candidates in {seconds:.1f} s " + json.dumps(result["by_kind"]))
    print(f"Wrote {csv_path} and {json_path}")
    if not unchanged:
        print("ERROR: the image hash changed during analysis", file=sys.stderr)
        return EXIT_CHANGED
    return EXIT_OK


def cmd_messaging(args) -> int:
    from ..messaging import CSV_FIELDS, KINDS, LIMITATIONS, find_messaging

    return _run_text_finder(args, "messaging", "messaging", find_messaging, CSV_FIELDS, KINDS, LIMITATIONS)


def cmd_email(args) -> int:
    from ..mail import CSV_FIELDS, KINDS, LIMITATIONS, find_mail

    return _run_text_finder(args, "email", "email", find_mail, CSV_FIELDS, KINDS, LIMITATIONS)


def add_sms(sub) -> None:
    p = sub.add_parser("sms", help="find structurally valid SMS-DELIVER PDUs (binary and hexadecimal text)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_forms, default=("binary", "hex-text", "hex-text-utf16le"), help="comma list of binary, hex-text, hex-text-utf16le")
    p.add_argument("--top", type=int, default=20, help="candidates printed and kept in the JSON summary")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_sms)


def add_bluetooth(sub) -> None:
    p = sub.add_parser("bluetooth", help="find Bluetooth device addresses and names (candidates, not proof of pairing)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_bluetooth_forms, default=("text", "text-utf16le"), help="comma list of text, text-utf16le")
    p.add_argument("--top", type=int, default=20, help="devices printed")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_bluetooth)


def add_cell(sub) -> None:
    p = sub.add_parser("cell", help="find cell-tower identity records (candidates, not proof of time or point location)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_cell_forms, default=("text", "text-utf16le"), help="comma list of text, text-utf16le")
    p.add_argument("--top", type=int, default=20, help="cells printed")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_cell)


def add_wifi(sub) -> None:
    p = sub.add_parser("wifi", help="find Wi-Fi network names and access-point addresses (candidates, not proof of connection)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_wifi_forms, default=("text", "text-utf16le", "binary"), help="comma list of text, text-utf16le, binary")
    p.add_argument("--top", type=int, default=20, help="networks printed")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_wifi)


def add_keyboard(sub) -> None:
    p = sub.add_parser("keyboard", help="find keyboard and login candidates (typed words, suggestions, clipboard, learned words, key presses, password and PIN fields; candidates, not proof)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_keyboard_forms, default=("text", "text-utf16le"), help="comma list of text, text-utf16le")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_keyboard)


def add_location(sub) -> None:
    p = sub.add_parser("location", help="find position candidates (NMEA GPS fixes, Android Location records, labelled and JSON latitude and longitude pairs; candidates, not proof of a place or time)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_location_forms, default=("text", "text-utf16le", "binary"), help="comma list of text, text-utf16le, binary")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_location)


def add_search(sub) -> None:
    p = sub.add_parser("search", help="find search candidates (Google and YouTube searches and video addresses, labelled query fields; candidates, not proof of who searched or when)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_search_forms, default=("text", "text-utf16le"), help="comma list of text, text-utf16le")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_search)


def add_camera(sub) -> None:
    p = sub.add_parser("camera", help="find camera and image candidates (camera file paths, other image paths with date-like names, EXIF dates; candidates, not proof a photo was taken)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_camera_forms, default=("text", "text-utf16le"), help="comma list of text, text-utf16le")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_camera)


def add_appdb(sub) -> None:
    p = sub.add_parser("appdb", help="find app database candidates (SQLite database header pages and decoded table rows, for any app including messaging apps; candidates, not proof of a message)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_appdb_forms, default=("pages",), help="comma list of pages")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_appdb)


def add_messaging(sub) -> None:
    p = sub.add_parser("messaging", help="find messaging app markers (WhatsApp, WeChat, Facebook Messenger, Telegram and Snapchat addresses, identifiers, file names and package names; candidates, not proof of a message)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_messaging_forms, default=("text", "text-utf16le"), help="comma list of text, text-utf16le")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_messaging)


def add_email(sub) -> None:
    p = sub.add_parser("email", help="find email candidates (addresses, header lines and email app package names; candidates, not proof an email was sent or read)")
    _image_args(p)
    p.add_argument("--out", required=True, help="case output folder")
    p.add_argument("--overwrite", action="store_true", help=OVERWRITE_HELP)
    p.add_argument("--case", default="", help="case or trial reference")
    p.add_argument("--examiner", default="", help="examiner name")
    p.add_argument("--forms", type=_email_forms, default=("text", "text-utf16le"), help="comma list of text, text-utf16le")
    p.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK // 1048576)
    p.add_argument("--quiet", action="store_true", help="no progress output")
    p.set_defaults(func=cmd_email)
