"""Build the Windows setup wizard on this PC, the way installer.yml does.

Run from the repository root with the Python that has the tool installed:

    python installer\\windows\\build_local.py --viewer viewer\\target\\release\\ufviewer.exe

It builds the wheel, fetches the LEMON v2.0 release files and checks their
SHA-256 against the values in unbreakableforensics/lemon_bundle.py, then runs
Inno Setup.

The all-in-one package of 6.0.0 adds four programs, each given as
a local file already downloaded: --python, --java, --ghidra and --jadx. Each
file's name and SHA-256 must be one of the pinned lines in
docs/packaging/bundled-programs.md; the build stops if one differs or if only
some of the four are given. Nothing is downloaded for them.

With --light (from 6.1) it builds the light setup instead, named
UnbreakableForensics-Light-Setup-<version>-<commit>.exe, which needs Python 3.10
or later already on the PC, and puts two more release files in dist:
UnbreakableForensics-Viewer-<version>.zip (ufviewer.exe, LICENSE and CREDITS.md)
and LEMON's source, lemon-v2.0-source.zip.

With --build-viewer it first builds ufviewer.exe itself (cargo build --release
--locked in viewer) with the build PC's folders remapped, so that neither the
source folder nor cargo's home is written into the program, and uses that.

It only builds the wizard: it does not install or uninstall
anything, so a copy already installed on this PC is left alone. Standard
library only.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from unbreakableforensics import __version__, lemon_bundle  # noqa: E402

DOWNLOAD = "https://github.com/eurecom-s3/lemon/releases/download/v2.0/"
EXTRA = {"LEMON-LICENSE.txt": "https://raw.githubusercontent.com/eurecom-s3/lemon/v2.0/LICENSE",
         "lemon-v2.0-source.zip": "https://github.com/eurecom-s3/lemon/archive/refs/tags/v2.0.zip"}
ASSETS = ("unbreakableforensics/gui/assets/run-a-64.png", "unbreakableforensics/gui/assets/guardian-64.png")
PINNED_DOC = ROOT / "docs" / "packaging" / "bundled-programs.md"
# command-line option: the Inno Setup define its unpacked folder is passed as
BUNDLED = {"python": "PythonDir", "java": "JavaDir", "ghidra": "GhidraDir", "jadx": "JadxDir"}
# The light setup's name must not match the updater's UnbreakableForensics-Setup-*.exe, so updates stay on the full setup.
LIGHT_NAME = "UnbreakableForensics-Light-Setup"


def iscc_places() -> tuple:
    """Where Inno Setup 6 puts ISCC.exe: the per-user install (winget without an administrator
    window), then the two all-users places."""
    local = os.environ.get("LOCALAPPDATA")
    programs = Path(local) if local else Path.home() / "AppData" / "Local"
    return (programs / "Programs" / "Inno Setup 6" / "ISCC.exe",
            Path(r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"),
            Path(r"C:\Program Files\Inno Setup 6\ISCC.exe"))


class BuildError(Exception):
    pass


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as reply:
        return reply.read()


def fetch_lemon(folder: Path, fetch=download) -> Path:
    """Put the LEMON release files in folder; refuse any whose SHA-256 is not the recorded one."""
    folder.mkdir(parents=True, exist_ok=True)
    lines = []
    for name in sorted(lemon_bundle.FILES):
        want = lemon_bundle.FILES[name][1]
        path = folder / name
        if not (path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == want):
            data = fetch(DOWNLOAD + name)
            got = hashlib.sha256(data).hexdigest()
            if got != want:
                raise BuildError(f"{name} has SHA-256 {got}, not {want}")
            path.write_bytes(data)
        lines.append(f"{want}  {name}")
    for name, url in EXTRA.items():
        if not (folder / name).is_file():
            (folder / name).write_bytes(fetch(url))
    readme = ["LEMON v2.0 by EURECOM S3 (https://github.com/eurecom-s3/lemon), a separate program.",
              "It is licensed under the GNU General Public License version 2 (LEMON-LICENSE.txt).",
              "Its source code for this release is in lemon-v2.0-source.zip, also at",
              lemon_bundle.RELEASE,
              "The files here are unchanged release files. SHA-256:"] + lines
    (folder / "README.txt").write_text("\n".join(readme) + "\n", encoding="ascii")
    return folder


def pinned_hashes(text: str) -> dict:
    """The pinned lines of bundled-programs.md: '<64 hex>  <file name>', as in SHA256SUMS, with an
    optional privacy-check marker after it (a four-part version number reads as an IP address to that check)."""
    found = re.findall(r"^([0-9a-f]{64})  (\S+)(?: <!-- privacy-check: allow -->)?\r?$", text, re.M)
    return {name: digest for digest, name in found}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_bundled(path: Path, pins: dict) -> str:
    """Refuse a bundled program's file unless its name is pinned and its SHA-256 is the pinned one."""
    if not path.is_file():
        raise BuildError(f"no file at {path}")
    want = pins.get(path.name)
    if want is None:
        raise BuildError(f"{path.name} is not pinned in {PINNED_DOC.name}")
    got = sha256_file(path)
    if got != want:
        raise BuildError(f"{path.name} has SHA-256 {got}, not {want}")
    return got


def unpack(archive: Path, folder: Path) -> Path:
    """Unpack a checked ZIP or .tar.gz into a new folder; return its one top folder, or the folder.
    A tar member that is a link, rooted or climbs out with '..' is refused before anything is written."""
    if folder.exists():
        raise BuildError(f"{folder} already exists; give a new --work folder")
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zipped:
            zipped.extractall(folder)  # zipfile itself drops rooted parts and '..'
    elif archive.name.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as tarred:
            for member in tarred.getmembers():
                name = member.name.replace("\\", "/")
                if member.issym() or member.islnk() or name.startswith("/") or ":" in name or ".." in name.split("/"):
                    raise BuildError(f"{archive.name} holds an unsafe member: {member.name}")
            # The 'data' filter where this Python has it (3.10.12 and later); the check above covers the rest.
            tarred.extractall(folder, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
    else:
        raise BuildError(f"{archive.name} is neither a .zip nor a .tar.gz")
    inside = list(folder.iterdir())
    return inside[0] if len(inside) == 1 and inside[0].is_dir() else folder


def bundled_defines(given: dict, work: Path, pins: dict) -> list:
    """Check, then unpack, the four bundled programs: all four or none. Every hash is checked
    before anything is unpacked."""
    if not any(given.values()):
        return []
    missing = [f"--{name}" for name, path in given.items() if not path]
    if missing:
        raise BuildError("the all-in-one package needs all four programs; missing: " + ", ".join(missing))
    archives = {name: Path(path).resolve() for name, path in given.items()}
    for archive in archives.values():
        check_bundled(archive, pins)
    return [f"/D{BUNDLED[name]}={unpack(archive, work / 'bundled' / name)}" for name, archive in archives.items()]


def java_source(given: str | None, bundling: bool, pins: dict) -> Path | None:
    """The JDK's source archive, checked against its pin: required when the programs are bundled,
    so the source of the GPL-2.0 Java can be offered from the same place as the setup file."""
    if not given:
        if bundling:
            raise BuildError("the bundled Java needs its source; give --java-source")
        return None
    path = Path(given).resolve()
    check_bundled(path, pins)
    return path


def viewer_zip(viewer: Path, dist: Path, version: str = __version__) -> Path:
    """The viewer on its own: ufviewer.exe with the tool's LICENSE and CREDITS.md, as a release file."""
    out = dist / f"UnbreakableForensics-Viewer-{version}.zip"
    dist.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zipped:
        zipped.write(viewer, "ufviewer.exe")
        zipped.write(ROOT / "LICENSE", "LICENSE")
        zipped.write(ROOT / "CREDITS.md", "CREDITS.md")
    return out


def build_wheel(out: Path, run=subprocess.run) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("unbreakableforensics-*.whl"):
        old.unlink()
    run([sys.executable, "-m", "pip", "wheel", str(ROOT), "--no-deps", "--wheel-dir", str(out)], check=True)
    wheels = sorted(out.glob("unbreakableforensics-*.whl"))
    if not wheels:
        raise BuildError("no wheel was built")
    names = zipfile.ZipFile(wheels[0]).namelist()
    missing = [name for name in ASSETS if name not in names]
    if missing:
        raise BuildError("missing from the wheel: " + ", ".join(missing))
    return wheels[0]


def find_iscc(given: str | None) -> Path:
    """An explicit path is used as given (and is an error if it is not there); without one,
    the places Inno Setup installs itself to are searched."""
    if given:
        place = Path(given)
        if place.is_file():
            return place
        raise BuildError(f"Inno Setup was not found at {given}; install it, or leave --iscc out to search "
                         "the places it installs itself to")
    for place in iscc_places():
        if place.is_file():
            return place
    raise BuildError("Inno Setup 6 (ISCC.exe) was not found; install it or give --iscc")


def viewer_rustflags(root: Path, cargo_home: Path) -> str:
    """CARGO_ENCODED_RUSTFLAGS (0x1f between flags, so a folder with a space stays whole) that keep the build
    PC's folders out of ufviewer.exe: the source folder and cargo's home, where the crate registry is, become
    short neutral names, and the linker records only the PDB's file name, not its folder."""
    return "\x1f".join((f"--remap-path-prefix={root}=uf", f"--remap-path-prefix={cargo_home}=cargo",
                         "-Clink-arg=/PDBALTPATH:%_PDB%"))


def build_viewer(root: Path = ROOT, run=subprocess.run) -> Path:
    """Build the viewer for the release with the folders remapped, and return ufviewer.exe."""
    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    env = dict(os.environ, CARGO_ENCODED_RUSTFLAGS=viewer_rustflags(root, cargo_home))
    env.pop("RUSTFLAGS", None)
    run(["cargo", "build", "--release", "--locked"], cwd=root / "viewer", env=env, check=True)
    return root / "viewer" / "target" / "release" / "ufviewer.exe"


def commit() -> str:
    done = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short=7", "HEAD"], capture_output=True, text=True)
    return done.stdout.strip() or "unknown"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the Windows setup wizard on this PC (build only).")
    parser.add_argument("--viewer", help="ufviewer.exe to include (from cargo build --release)")
    parser.add_argument("--build-viewer", action="store_true", help="build ufviewer.exe here first, with the "
                        "build folders remapped, and use it (in place of --viewer)")
    parser.add_argument("--work", default=str(ROOT / "build" / "installer-local"), help="folder for the wheel and LEMON files")
    parser.add_argument("--iscc", help="path to ISCC.exe")
    parser.add_argument("--commit", help="commit to record (default: the checked-out one)")
    for name in BUNDLED:
        parser.add_argument(f"--{name}", help=f"{name} archive for the all-in-one package, pinned in {PINNED_DOC.name}")
    parser.add_argument("--java-source", help=f"the JDK's source archive, pinned in {PINNED_DOC.name}; needed with "
                        "the bundled Java (GPL-2.0) and copied beside the setup file as a release file")
    parser.add_argument("--light", action="store_true", help="build the light setup (Python already on the PC), "
                        "the viewer ZIP and LEMON's source for the release; needs --viewer, not the four programs")
    args = parser.parse_args(argv)
    try:
        work = Path(args.work)
        given = {name: getattr(args, name) for name in BUNDLED}
        pins = pinned_hashes(PINNED_DOC.read_text(encoding="utf-8"))
        if args.build_viewer and args.viewer:
            raise BuildError("give --viewer or --build-viewer, not both")
        if args.light and (any(given.values()) or args.java_source or not (args.viewer or args.build_viewer)):
            raise BuildError("--light needs --viewer and none of --python, --java, --ghidra, --jadx, --java-source "
                             "(--build-viewer counts as --viewer)")
        # First, so a missing or wrong program stops the build before anything is made.
        defines = bundled_defines(given, work, pins)
        source = java_source(args.java_source, bool(defines), pins)
        iscc = find_iscc(args.iscc)
        if args.build_viewer:
            args.viewer = str(build_viewer())
        wheel = build_wheel(work / "wheelhouse")
        lemon = fetch_lemon(work / "lemon")
        short = (args.commit or commit())[:7]
        command = [str(iscc), "/Q", f"/DWheelFile={wheel}", f"/DAppCommit={short}", f"/DLemonDir={lemon}"] + defines
        if args.light:
            command.append(f"/F{LIGHT_NAME}-{__version__}-{short}")
        if args.viewer:
            viewer = Path(args.viewer).resolve()
            if not viewer.is_file():
                raise BuildError(f"no viewer at {viewer}")
            command.append(f"/DViewerExe={viewer}")
        command.append(str(ROOT / "installer" / "windows" / "unbreakableforensics.iss"))
        subprocess.run(command, check=True, cwd=ROOT)
        made = sorted((ROOT / "dist").glob(f"{LIGHT_NAME if args.light else 'UnbreakableForensics-Setup'}-*.exe"))
        if not made:
            raise BuildError("Inno Setup finished but no setup file is in dist")
        print(f"setup wizard: {made[-1]} ({made[-1].stat().st_size} bytes, SHA-256 {sha256_file(made[-1])})")
        if source:
            shutil.copy2(source, ROOT / "dist" / source.name)
            print(f"Java source for the release: {ROOT / 'dist' / source.name}")
        if args.light:
            print(f"viewer on its own: {viewer_zip(viewer, ROOT / 'dist')}")
            shutil.copy2(lemon / "lemon-v2.0-source.zip", ROOT / "dist" / "lemon-v2.0-source.zip")
            print(f"LEMON source for the release: {ROOT / 'dist' / 'lemon-v2.0-source.zip'}")
        return 0
    except (BuildError, subprocess.CalledProcessError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
