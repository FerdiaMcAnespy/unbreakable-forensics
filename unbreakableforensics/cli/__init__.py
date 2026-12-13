"""Command-line interface: ``unbreakableforensics <command> ...`` or ``python -m unbreakableforensics``.

The commands live in modules of this package, one per command group; COMMANDS below is the command
table, in the order the help lists them. Every name the single cli.py module had is still importable
from here, for the tests and the other modules."""

from __future__ import annotations

# The names cli.py imported, kept here so that cli.<name> still works (tests patch cli.hash_file).
import argparse
import csv
import json
import shlex
import sys
import time
from pathlib import Path

from .. import tool_id, version_line
from ..caselog import CaseLog, utc_now, verify
from ..integrity import check_sidecars, hash_file, save_sidecars
from ..lime import DEFAULT_CHUNK, DEFAULT_OVERLAP, FORMATS, LimeFormatError, MemoryImage
from ..patterns import PatternError, builtin_patterns, check_examples, keyword_patterns, load_patterns, read_keyword_file, select
from ..scanner import AVAILABLE_ENCODINGS, ENCODINGS, PACKED_ENCODINGS, HitSummary, Progress, packed_search_skipped, printable, scan
from ..seed import ACTIONS as SEED_ACTIONS

from .common import (
    EXIT_CHANGED, EXIT_FAIL, EXIT_OK, EXIT_PARTIAL, EXIT_USAGE, OVERWRITE_HELP, OVERWRITE_REFUSED, _adb,
    _check_out, _command_line, _device_args, _encodings, _image_args, _kernel_error, _open, _symbol_file_input,
    parse_int,
)
from .image import (
    _patterns_for, cmd_carve, cmd_export, cmd_zram, cmd_info, cmd_mobsf, cmd_page, cmd_patterns, cmd_quality, cmd_scan,
)
from .finders import (
    _appdb_forms, _bluetooth_forms, _camera_forms, _cell_forms, _email_forms, _forms, _keyboard_forms,
    _location_forms, _messaging_forms, _run_text_finder, _search_forms, _wifi_forms, cmd_appdb, cmd_bluetooth,
    cmd_camera, cmd_cell, cmd_email, cmd_keyboard, cmd_location, cmd_messaging, cmd_search, cmd_sms, cmd_wifi,
)
from .report import cmd_bundle, cmd_explain, cmd_log, cmd_report
from .phone import cmd_combine, cmd_phone_capture, cmd_phone_process, cmd_phone_profile, cmd_rebuild
from .kernel_cmds import (
    _acquisition_record, _capture_clock, _capture_kind, _capture_seconds, _clean_kernel_run, _clean_reference,
    _new_out, _profile_inputs, _write_new_json, cmd_allocation, cmd_app_memory, cmd_java_objects, cmd_clean_kernel,
    cmd_kernel_fingerprint_check, cmd_kernel_fingerprint_make, cmd_kernel_readiness, cmd_process_export,
    cmd_profile, cmd_ram_map, cmd_survey, filecompare_rows, hashlib_sha256, procenv_rows, thread_csv_rows,
)
from .online import cmd_fetch_reference
from .reverse import (
    RECORD_DAMAGED, cmd_import_process_dump, cmd_match_dump_indicators, cmd_reverse_handover, cmd_reverse_hook,
    cmd_reverse_process, cmd_reverse_tools,
)
from .capture import (
    cmd_acquire, cmd_collect_list, cmd_device_context, cmd_lemon_files, cmd_native_libs, cmd_pull, cmd_seed_plan,
    cmd_seed_run,
)
from .validate import cmd_accuracy, cmd_rules, cmd_score, cmd_synth, cmd_validate
from . import image, finders, report, phone, kernel_cmds, online, reverse, capture, validate, menu


# The command table: each entry adds one command's parser; the help lists them in this order.
COMMANDS = (
    capture.add_lemon_files,
    image.add_info,
    image.add_scan,
    image.add_page,
    image.add_quality,
    image.add_carve,
    image.add_zram,
    finders.add_sms,
    finders.add_bluetooth,
    finders.add_cell,
    finders.add_wifi,
    image.add_export,
    finders.add_keyboard,
    finders.add_location,
    finders.add_search,
    finders.add_camera,
    finders.add_appdb,
    finders.add_messaging,
    finders.add_email,
    report.add_report,
    report.add_explain,
    report.add_bundle,
    report.add_compare_runs,
    phone.add_phone_profile,
    phone.add_phone_capture,
    phone.add_phone_process,
    phone.add_combine,
    phone.add_rebuild,
    kernel_cmds.add_process_export,
    kernel_cmds.add_allocation,
    kernel_cmds.add_channels,
    validate.add_synth,
    validate.add_validate,
    validate.add_accuracy,
    validate.add_score,
    kernel_cmds.add_survey,
    kernel_cmds.add_profile,
    kernel_cmds.add_ram_map,
    kernel_cmds.add_clean_kernel,
    kernel_cmds.add_kernel_fingerprint,
    online.add_fetch_reference,
    capture.add_collect_list,
    reverse.add_match_dump_indicators,
    reverse.add_reverse_hook,
    reverse.add_reverse_tools,
    reverse.add_reverse_handover,
    reverse.add_reverse_process,
    reverse.add_import_process_dump,
    capture.add_pull,
    capture.add_native_libs,
    kernel_cmds.add_kernel_readiness,
    kernel_cmds.add_app_memory,
    kernel_cmds.add_java_objects,
    validate.add_rules,
    image.add_patterns,
    capture.add_seed,
    capture.add_device,
    capture.add_acquire,
    image.add_mobsf_import,
    report.add_log,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="unbreakableforensics", description="Unbreakable Forensics: parse Android RAM images (LiME format) and write forensic reports.")
    parser.add_argument("--version", action="version", version=version_line())
    parser.add_argument("--no-banner", action="store_true",
                        help="with no command in a terminal, show the menu without the banner")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    for add in COMMANDS:
        add(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    from ..collect.adb import AdbError

    for stream in (sys.stdout, sys.stderr):
        # Values recovered from memory can hold any character; on a Windows pipe or
        # redirected file (often cp1252) print an escape instead of crashing.
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    words = sys.argv[1:] if argv is None else list(argv)
    if words in ([], ["--no-banner"]) and menu.interactive():
        return menu.run_menu(show_banner=not words)
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (LimeFormatError, PatternError, AdbError, FileNotFoundError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
