"""The one online command, fetch-reference. Its fetch code is imported only inside the command, so no analysis command loads it."""

from __future__ import annotations

import sys
from pathlib import Path

from .common import EXIT_FAIL, EXIT_OK, EXIT_USAGE


def cmd_fetch_reference(args) -> int:
    """Download one Google GKI build's clean kernel files. The only command that uses the network."""
    from .. import fetchref

    try:
        document = fetchref.fetch(args.build, args.out, dry_run=args.dry_run, target=args.target)
    except fetchref.NoOfficialSource as error:
        print(f"{error}", file=sys.stderr)
        return EXIT_FAIL
    except fetchref.FetchError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_USAGE
    print(f"identifier sent: {document['identifier_sent']}")
    for row in document["files"]:
        detail = f"{row['size']:,} bytes, sha256 {row['sha256']}" if row["state"] == "complete" else row.get(
            "reason", row["state"])
        print(f"{row['name']}: {row['state']}: {detail} ({row['source_url']})")
    if document.get("dry_run"):
        print("dry run: no request was made")
        return EXIT_OK
    print(f"wrote {Path(args.out) / fetchref.INDEX_NAME}")
    return EXIT_OK if document["complete"] else EXIT_FAIL


def add_fetch_reference(sub) -> None:
    p = sub.add_parser("fetch-reference", help="ONLINE PC ONLY, apart from the analysis: download one Google GKI "
                       "build's vmlinux and System.map from ci.android.com into a new folder and write an index; "
                       "sends only the public build number; a vendor build is refused with no request")
    p.add_argument("--build", required=True, metavar="ID", help="a Google build number (digits), or a kernel release "
                   "or banner holding '-ab<number>'; no build id means no official source")
    p.add_argument("--out", required=True, help="new cache folder; refused if it exists, even empty")
    p.add_argument("--target", default="kernel_aarch64", choices=("kernel_aarch64", "kernel_x86_64",
                   "kernel_virt_x86_64"), help="the build target: kernel_aarch64 for phones (default); "
                   "kernel_x86_64 or kernel_virt_x86_64 for x86_64 emulator kernels")
    p.add_argument("--dry-run", action="store_true", help="print the addresses and make no request")
    p.set_defaults(func=cmd_fetch_reference)
