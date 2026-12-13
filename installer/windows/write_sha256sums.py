"""Write dist/SHA256SUMS for the setup wizard, so the window's updater can check the download.

Standard library only. Run by the build workflows with the CI environment's Python, so no
PowerShell script is needed (the self-hosted runner's PowerShell refuses step scripts).
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path


# The other release files, from 6.1: the light setup, the viewer ZIP and the two source archives.
OTHER_FILES = ("UnbreakableForensics-Light-Setup-*.exe", "UnbreakableForensics-Viewer-*.zip",
               "lemon-v2.0-source.zip", "OpenJDK*-sources_*.tar.gz")


class HashError(Exception):
    pass


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_sums(dist: Path) -> Path:
    """Hash the one UnbreakableForensics-Setup-*.exe in dist, and any other release file, into dist/SHA256SUMS."""
    found = sorted(Path(dist).glob("UnbreakableForensics-Setup-*.exe"))
    if len(found) != 1:
        raise HashError(f"expected exactly one setup wizard in {dist}, found {len(found)}")
    setup = found[0]
    files = [setup] + sorted(path for pattern in OTHER_FILES for path in Path(dist).glob(pattern))
    out = Path(dist) / "SHA256SUMS"
    out.write_text("".join(f"{sha256_of(path)}  {path.name}\n" for path in files), encoding="ascii", newline="\n")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dist", nargs="?", default="dist")
    args = parser.parse_args(argv)
    try:
        out = write_sums(Path(args.dist))
    except HashError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(out.read_text(encoding="ascii"), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
