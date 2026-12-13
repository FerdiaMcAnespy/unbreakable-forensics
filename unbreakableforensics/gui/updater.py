"""Simple on-demand updater for Unbreakable Forensics.

Never contacts the network automatically on startup; only runs when the user
explicitly clicks 'Check for updates'. It asks GitHub's public API, with no
login and no `gh`, for the public repository's latest published release (not a
draft, a pre-release or a build of main). The request carries only a fixed
User-Agent and sends nothing about the user or their data. The release's setup
wizard is downloaded with the release's SHA256SUMS and is returned only if its
SHA-256 matches (finding 19 of the review of 9 December 2026).
Offline or on any error it says so plainly and points to the releases page.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass
from pathlib import Path

from .. import __version__, build_commit
from .. import jsonfile

REPO = "FerdiaMcAnespy/unbreakable-forensics"
API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES_PAGE = f"https://github.com/{REPO}/releases"
USER_AGENT = "UnbreakableForensics-update-check"
CHECK_TIMEOUT = 10
DOWNLOAD_TIMEOUT = 60
OFFLINE_MESSAGE = "Could not check for updates. Your copy still works. Check the releases page by hand."
SETUP_NAME = re.compile(r"UnbreakableForensics-Setup-[0-9A-Za-z.+-]+\.exe")
SUMS_NAME = "SHA256SUMS"


@dataclass(frozen=True)
class UpdateCheck:
    repo: str
    installed_commit: str
    latest_commit: str | None = None
    run_id: int | None = None
    created_at: str = ""
    run_url: str = ""
    update_available: bool = False
    error: str = ""
    installed_version: str = ""
    latest_version: str = ""
    release_tag: str = ""
    setup_url: str = ""
    sums_url: str = ""

    @property
    def tag(self) -> str:
        """The published release's tag the update installs from."""
        return self.release_tag or (f"v{self.latest_version}" if self.latest_version else "")


class InstallerRefused(RuntimeError):
    """The downloaded installer failed a check, so it must not be run."""


def parse_version(text: str) -> tuple[int, ...] | None:
    """Turn '1.10.0' or 'v1.10.0' into (1, 10, 0); None if it is not a plain dotted number."""
    match = re.fullmatch(r"v?(\d+(?:\.\d+)*)", (text or "").strip())
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def is_newer(latest: str, installed: str) -> bool:
    """True only when latest is strictly newer than installed, compared as numbers."""
    a, b = parse_version(latest), parse_version(installed)
    if a is None or b is None:
        return False
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) > b + (0,) * (width - len(b))


def _request(url: str) -> urllib.request.Request:
    """A plain GET carrying only the fixed User-Agent: no login, no token, nothing about the user."""
    return urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})


def check_latest(installed: str | None = None, installed_version: str | None = None,
                 opener=urllib.request.urlopen) -> UpdateCheck:
    """Ask the public API for the latest published release (never a draft or pre-release, never a build of
    main) and offer it only if its version is newer and it carries a setup wizard and SHA256SUMS (finding 19)."""
    have_version = installed_version if installed_version is not None else __version__
    current = (installed if installed is not None else build_commit() or "").strip()
    try:
        with opener(_request(API_URL), timeout=CHECK_TIMEOUT) as response:
            row = jsonfile.loads(response.read().decode("utf-8"))
        tag = str(row.get("tag_name") or "")
        assets = {str(asset.get("name") or ""): str(asset.get("browser_download_url") or "")
                  for asset in row.get("assets") or []}
    except Exception:  # offline, refused, rate-limited or an unexpected answer: all mean "could not check"
        return UpdateCheck(repo=REPO, installed_commit=current, run_url=RELEASES_PAGE, error=OFFLINE_MESSAGE,
                           installed_version=have_version)
    latest_version = tag[1:] if tag.startswith("v") else tag
    setups = sorted(name for name in assets if SETUP_NAME.fullmatch(name))
    error = ""
    if row.get("draft") or row.get("prerelease"):
        error = "The latest release is a draft or a pre-release, so no update is offered."
    elif parse_version(latest_version) is None:
        error = f"The latest release's tag ({tag or 'none'}) is not a version number, so no update is offered."
    elif not setups or SUMS_NAME not in assets:
        error = f"Release {tag} carries no setup wizard with its {SUMS_NAME}, so no update is offered."
    return UpdateCheck(
        repo=REPO,
        installed_commit=current,
        created_at=str(row.get("published_at") or ""),
        run_url=str(row.get("html_url") or RELEASES_PAGE),
        update_available=not error and is_newer(latest_version, have_version),
        error=error,
        installed_version=have_version,
        latest_version=latest_version,
        release_tag=tag,
        setup_url=assets[setups[-1]] if setups else "",
        sums_url=assets.get(SUMS_NAME, ""),
    )


def _fetch(url: str, dest: Path, opener) -> None:
    """Download one release file."""
    with opener(_request(url), timeout=DOWNLOAD_TIMEOUT) as response, open(dest, "wb") as handle:
        shutil.copyfileobj(response, handle)


def download_installer(result: UpdateCheck, dest_dir: Path | None = None,
                       opener=urllib.request.urlopen) -> Path:
    """Download the release's SHA256SUMS and setup wizard and return the .exe path only once its SHA-256
    matches; otherwise raise InstallerRefused and keep the file."""
    if not result.tag or not result.setup_url or not result.sums_url:
        raise RuntimeError("No release setup wizard was offered, so nothing was downloaded.")
    name = result.setup_url.rsplit("/", 1)[-1]
    if not SETUP_NAME.fullmatch(name):
        raise RuntimeError(f"Release {result.tag} holds no setup wizard .exe.")
    for url in (result.sums_url, result.setup_url):
        if not url.startswith(RELEASES_PAGE + "/download/"):
            raise RuntimeError(f"Refused to download {url}: it is not one of {REPO}'s releases.")
    target = Path(dest_dir) if dest_dir else Path(tempfile.mkdtemp(prefix="uf-update-"))
    target.mkdir(parents=True, exist_ok=True)
    _fetch(result.sums_url, target / SUMS_NAME, opener)
    exe = target / name
    _fetch(result.setup_url, exe, opener)
    verify_installer_hash(exe)
    return exe


def update_prompt_text(result: UpdateCheck, installed_label: str) -> str:
    """Text of the confirmation prompt: names the repository, the release tag and its page."""
    return (
        f"Repository: {result.repo}\n"
        f"Release tag: {result.tag} (published {result.created_at})\n"
        f"Release page: {result.run_url or RELEASES_PAGE}\n"
        f"Installed: {installed_label}\n\n"
        "Download the setup wizard from this release now? It will not run until its "
        "SHA-256 matches the release's SHA256SUMS."
    )


def _find_hash_for(exe_path: Path) -> str | None:
    """Return the published SHA-256 for exe_path from SHA256SUMS or <name>.sha256, or None."""
    name = exe_path.name
    sidecar = exe_path.with_name(name + ".sha256")
    candidates = [sidecar] + sorted(exe_path.parent.rglob("SHA256SUMS"))
    for path in candidates:
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(None, 1)
            if not parts or not re.fullmatch(r"[0-9A-Fa-f]{64}", parts[0]):
                continue
            listed = parts[1].strip().lstrip("*") if len(parts) > 1 else ""
            if path is sidecar and not listed:
                return parts[0].lower()
            if Path(listed.replace("\\", "/")).name == name:
                return parts[0].lower()
    return None


def verify_installer_hash(exe_path: Path) -> str:
    """Check the file against the hash published with the release; raise InstallerRefused if not.

    The file is kept either way. Returns the verified SHA-256.
    """
    exe_path = Path(exe_path)
    want = _find_hash_for(exe_path)
    if want is None:
        raise InstallerRefused(
            "The release publishes no SHA-256 hash for this installer (no SHA256SUMS or "
            f".sha256 file), so it was not run. The file was kept at {exe_path}.")
    digest = hashlib.sha256()
    with open(exe_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    got = digest.hexdigest()
    if got != want:
        raise InstallerRefused(
            f"The installer's SHA-256 ({got}) does not match the published hash ({want}), "
            f"so it was not run. The file was kept at {exe_path}.")
    return got


def ps_quote(text: str) -> str:
    """``text`` as a PowerShell single-quoted string: every single quote doubled, including the curly ones
    PowerShell also takes as quotes (finding 19)."""
    return "'" + re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", text) + "'"


def signature_status(exe_path: Path, runner=subprocess.run, platform: str | None = None) -> str:
    """Return 'signed', 'unsigned' or 'unknown' from Get-AuthenticodeSignature (Windows only)."""
    if not (platform or sys.platform).startswith("win"):
        return "unknown"
    script = f"(Get-AuthenticodeSignature -LiteralPath {ps_quote(str(exe_path))}).Status"
    try:
        res = runner(["powershell", "-NoProfile", "-Command", script],
                     capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if res.returncode != 0:
        return "unknown"
    status = (res.stdout or "").strip()
    if status == "NotSigned":
        return "unsigned"
    return "signed" if status == "Valid" else "unknown"


def launch_installer(exe_path: Path, silent: bool = True, popen=subprocess.Popen) -> list[str]:
    """Launch the downloaded Inno Setup wizard so it updates cleanly in one click."""
    argv = [str(exe_path)]
    if silent:
        argv += ["/SILENT", "/CLOSEAPPLICATIONS", "/RESTARTAPPLICATIONS"]
    popen(argv)
    return argv


def open_in_browser(url: str) -> bool:
    return bool(webbrowser.open(url))
