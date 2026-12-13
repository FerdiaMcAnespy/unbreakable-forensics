"""Shared helpers of the command line: exit codes, argument types, image opening, output folders and capture records."""

from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path

from ..lime import FORMATS, MemoryImage
from ..scanner import AVAILABLE_ENCODINGS


EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_CHANGED = 0, 1, 2, 3


EXIT_PARTIAL = 4  # acquire: the image was saved, but the capture is partial


def parse_int(text: str) -> int:
    """Accept decimal or 0x-prefixed hexadecimal."""
    try:
        return int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r} (use decimal or 0x...)") from None


def _encodings(text: str) -> tuple[str, ...]:
    chosen = tuple(part.strip().lower() for part in text.split(",") if part.strip())
    bad = [c for c in chosen if c not in AVAILABLE_ENCODINGS]
    if bad or not chosen:
        raise argparse.ArgumentTypeError(f"encodings must be a comma list of {', '.join(AVAILABLE_ENCODINGS)}")
    return chosen


def _image_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("image", help="memory image (LiME by default)")
    parser.add_argument("--format", choices=FORMATS, default="auto", help="image layout (default: detect LiME)")
    parser.add_argument("--base", type=parse_int, default=0, help="address of the first byte of a raw image")
    parser.add_argument("--lenient", action="store_true", help="read a truncated or damaged LiME image as far as possible")


def _open(args) -> MemoryImage:
    return MemoryImage(args.image, fmt=args.format, base=args.base, strict=not args.lenient)


def _check_out(folder: str | Path, overwrite: bool = False, image: str | Path | None = None) -> Path:
    """Refuse an --out folder that already holds files, and refuse --overwrite itself (finding 18).

    Outputs with the same names would be replaced while the case log went on
    appending, so the folder would no longer match one run. Nothing is created
    here: each command makes the folder only once its inputs have been accepted.

    The disk that will hold the folder must also have room for a stated estimate of the outputs (space.py):
    64 MiB, plus a tenth of ``image`` when the command reads one. Free space that cannot be read is not a refusal.
    """
    from .. import space

    folder = Path(folder)
    if folder.exists() and not folder.is_dir():
        raise ValueError(f"--out {folder} is a file, not a folder")
    if overwrite:
        raise ValueError(OVERWRITE_REFUSED)
    if folder.is_dir() and any(folder.iterdir()):
        raise ValueError(f"--out folder {folder} already holds files; outputs are never overwritten, so choose a "
                         "new folder")
    try:
        image_bytes = Path(image).stat().st_size if image else 0
    except OSError:
        image_bytes = 0  # a missing image is refused by the command itself, with its own message
    problem = space.free_space_problem(folder, space.analysis_space_needed(image_bytes), space.ANALYSIS_ESTIMATE)
    if problem:
        raise ValueError(f"--out: {problem}")
    return folder


def _command_line() -> str:
    return "unbreakableforensics " + " ".join(shlex.quote(arg) for arg in sys.argv[1:])


def _adb(args):
    from ..collect.adb import Adb

    return Adb(serial=args.serial, adb_path=args.adb, dry_run=args.dry_run, echo=print)


def _kernel_error(error) -> int:
    print(f"error: {error}", file=sys.stderr)
    if getattr(error, "code", ""):
        print(f"refusal: {error.code}", file=sys.stderr)
    from ..kernel import releases

    print(releases.refusal_line(), file=sys.stderr)
    print("for an arm64 phone kernel, give the kallsyms and btf_symb files saved with the capture "
          "(--kallsyms and --btf)", file=sys.stderr)
    return EXIT_FAIL


def _symbol_file_input(args):
    """``--symbol-file`` as an ``isfread.SymbolFile``, or None; not together with ``--btf``.
    Raises ValueError with the reason."""
    path = getattr(args, "symbol_file", None)
    if not path:
        return None
    if getattr(args, "btf", None):
        raise ValueError("give --symbol-file or --btf, not both")
    from ..kernel import isfread

    try:
        return isfread.load(Path(path))
    except (OSError, isfread.IsfError) as error:
        raise ValueError(f"--symbol-file: {error}") from None


OVERWRITE_HELP = (
    "refused: outputs are never overwritten; write to a new folder (kept only so that an older command line "
    "gets this answer)"
)


OVERWRITE_REFUSED = "--overwrite is refused: outputs are never overwritten; write to a new folder"


def _device_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--serial", help="device serial (see 'adb devices')")
    parser.add_argument("--adb", help="path to adb if it is not on PATH")
    parser.add_argument("--dry-run", action="store_true", help="print adb commands without running them")
