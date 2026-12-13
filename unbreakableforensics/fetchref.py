"""The separate reference fetch command: download one Google GKI build's clean kernel files.

This module is the only network code in the package. It is imported only by
the ``fetch-reference`` command, on an online analysis PC apart from the
analysis. No analysis module imports it (a test checks this), so the analysis
stays offline.

What is sent: a plain GET request for one public file of one public build on
ci.android.com. The build number is the only thing that varies. Nothing from
a capture or a device is read here, and the only request header beyond the
host is a generic user agent.

Official sources the tool knows: Google's GKI builds on ci.android.com only.
A vendor build (no ``-ab<number>`` Google build id in its kernel release) has
no official source known to the tool, and the tool refuses it without any
request.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

FORMAT_NAME = "unbreakableforensics-reference-fetch/1"
INDEX_NAME = "fetch-index.json"

# Verified on 3 December 2026 by one HTTP request without downloading:
# https://ci.android.com/builds/submitted/<number>/kernel_aarch64/latest/raw/<name> answers 307 and
# redirects to the file on storage.googleapis.com (a signed, short-lived address). The address without
# /raw/ is the build page (HTML), which is what the first real run of an earlier session fetched.
# A full real download still has to be run on the owner's PC.
ARTIFACT_URL_TEMPLATE = "https://ci.android.com/builds/submitted/{build}/{target}/latest/raw/{name}"
TARGET = "kernel_aarch64"
# Each build target and the ELF machine its vmlinux must have. The x86_64 targets were added in an earlier session for the
# emulator kernels: the Android 12 emulator's kernel (build 10550364) is listed under kernel_virt_x86_64 on its
# ci.android.com build page; kernel_x86_64 is the plain GKI x86_64 build.
TARGETS = {"kernel_aarch64": ("AArch64", 183), "kernel_x86_64": ("x86_64", 62), "kernel_virt_x86_64": ("x86_64", 62)}
FILE_NAMES = ("vmlinux", "System.map")

# Hosts a request or a redirect may reach: ci.android.com and Google's artifact store that it redirects
# to (verified 3 December 2026). Anything else is refused.
OFFICIAL_HOST_SUFFIXES = ("ci.android.com", "storage.googleapis.com")

USER_AGENT = "reference-fetch"
TIMEOUT_SECONDS = 60
CHUNK = 1024 * 1024
MAX_BYTES = 2 * 1024 * 1024 * 1024

NO_OFFICIAL_SOURCE = "no official source"

# What the bytes must look like before a download is renamed from '.part' (added in an earlier session after the
# first real run, an earlier session, stored two HTML pages as complete files).
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
MIN_VMLINUX_BYTES = 1024 * 1024
HEAD_BYTES = 64 * 1024
HTML_SCAN_BYTES = 4096
MAP_LINES_CHECKED = 20

_DIGITS = re.compile(r"^[0-9]{1,12}$")
_AB = re.compile(r"-ab([0-9]{1,12})(?![0-9A-Za-z])")
_MAP_LINE = re.compile(r"^[0-9a-fA-F]{8,16} [A-Za-z] \S+$")


class FetchError(Exception):
    """A refusal or a failed download, with a reason that is safe to print."""


class NoOfficialSource(FetchError):
    """The identifier is not a Google GKI build; no request is made."""


def derive_build(identifier: str) -> str:
    """The Google build number from a number, or from a kernel release or banner holding '-ab<number>'."""
    text = identifier.strip()
    if _DIGITS.match(text):
        return text
    found = _AB.findall(text)
    if len(set(found)) == 1:
        return found[0]
    if len(set(found)) > 1:
        raise FetchError("the identifier holds more than one '-ab<number>'; give the build number alone")
    raise NoOfficialSource(f"{NO_OFFICIAL_SOURCE}: the identifier has no Google build id ('-ab<number>'), so it is "
                           "not a Google GKI build; no request was made")


def artifact_url(build: str, name: str, target: str = TARGET) -> str:
    if not _DIGITS.match(build):
        raise FetchError("the build number must be 1 to 12 digits")
    if name not in FILE_NAMES:
        raise FetchError(f"not a known artifact name: {name}")
    if target not in TARGETS:
        raise FetchError(f"not a known build target: {target}")
    return ARTIFACT_URL_TEMPLATE.format(build=build, target=target, name=name)


def host_is_official(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host:
        return False
    return any(host == suffix or host.endswith("." + suffix) for suffix in OFFICIAL_HOST_SUFFIXES)


class _OfficialRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to an https address on an official host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not host_is_official(newurl):
            raise urllib.error.URLError("redirect to a host that is not on the official list was refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _urlopen(request: urllib.request.Request, timeout: float):
    """The one network call. Default TLS verification stays on; tests replace this function."""
    opener = urllib.request.build_opener(_OfficialRedirects())
    return opener.open(request, timeout=timeout)


def _request(url: str) -> urllib.request.Request:
    request = urllib.request.Request(url, method="GET")
    request.add_header("User-Agent", USER_AGENT)
    return request


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_vmlinux(part: Path, size: int, target: str = TARGET) -> None:
    arch, machine = TARGETS[target]
    with open(part, "rb") as handle:
        head = handle.read(64)
    if len(head) < 20 or head[:4] != ELF_MAGIC or head[4] != ELFCLASS64 or head[5] != ELFDATA2LSB \
            or int.from_bytes(head[18:20], "little") != machine:
        raise FetchError(f"not an ELF vmlinux for {arch}")
    if size < MIN_VMLINUX_BYTES:
        raise FetchError(f"not a real vmlinux: only {size:,} bytes, less than the minimum of {MIN_VMLINUX_BYTES:,}")


def _check_system_map(part: Path) -> None:
    with open(part, "rb") as handle:
        head = handle.read(HEAD_BYTES)
    start = head[:HTML_SCAN_BYTES].lstrip()
    if start.startswith(b"<") or b"<html" in head[:HTML_SCAN_BYTES].lower():
        raise FetchError("looks like an HTML page, not a System.map")
    try:
        text = head.decode("ascii")
    except UnicodeDecodeError:
        raise FetchError("not a System.map: the file is not ASCII text") from None
    lines = text.split("\n")
    if len(head) == HEAD_BYTES:
        lines = lines[:-1]
    lines = [line.rstrip("\r") for line in lines if line.strip()][:MAP_LINES_CHECKED]
    if not lines or not all(_MAP_LINE.match(line) for line in lines):
        raise FetchError("not a System.map: the first lines are not 'address type symbol'")


def _check_content(name: str, part: Path, size: int, target: str = TARGET) -> None:
    """Refuse bytes that are not what was asked for. Raises FetchError; the caller removes the '.part' file."""
    if name == "vmlinux":
        _check_vmlinux(part, size, target)
    elif name == "System.map":
        _check_system_map(part)


def _without_query(url: str) -> str:
    """The address without its query string or fragment: signed download keys are never recorded."""
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _download(url: str, final: Path, target: str = TARGET) -> dict:
    """Download url into final through a '.part' file; the name final exists only when the file is complete."""
    part = final.with_name(final.name + ".part")
    if not host_is_official(url):
        raise FetchError("the address is not on the official host list")
    digest = hashlib.sha256()
    size = 0
    try:
        with _urlopen(_request(url), TIMEOUT_SECONDS) as response:
            served_from = _without_query(response.geturl())
            if not host_is_official(response.geturl()):
                raise FetchError("the answer came from a host that is not on the official list")
            expected = response.headers.get("Content-Length")
            expected = int(expected) if expected and expected.isdigit() else None
            if expected is not None and expected > MAX_BYTES:
                raise FetchError(f"the file is larger than the limit of {MAX_BYTES:,} bytes")
            with open(part, "xb") as handle:
                while True:
                    block = response.read(CHUNK)
                    if not block:
                        break
                    size += len(block)
                    if size > MAX_BYTES:
                        raise FetchError(f"the file is larger than the limit of {MAX_BYTES:,} bytes")
                    digest.update(block)
                    handle.write(block)
            if expected is not None and size != expected:
                raise FetchError(f"truncated: {size:,} bytes received of {expected:,}")
            if size == 0:
                raise FetchError("the answer was empty")
        _check_content(final.name, part, size, target)
        part.replace(final)
    except FetchError:
        _remove(part)
        raise
    except (OSError, ValueError, urllib.error.URLError) as error:
        _remove(part)
        raise FetchError(f"{type(error).__name__}: {error}") from None
    except BaseException:
        _remove(part)
        raise
    return {"size": size, "sha256": digest.hexdigest(), "served_from": served_from}


def _remove(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def fetch(identifier: str, out: str | Path, *, dry_run: bool = False, target: str = TARGET) -> dict:
    """Fetch vmlinux and System.map of one GKI build into the new folder out; return the index document.

    Refuses (no request) a vendor identifier and an existing out. A failed file leaves no complete file
    under its name and is recorded in the index as failed.
    """
    build = derive_build(identifier)
    out = Path(out)
    if out.exists():
        raise FetchError(f"--out {out} already exists; the fetch writes only into a new folder, so choose a name "
                         "that does not exist yet")
    urls = {name: artifact_url(build, name, target) for name in FILE_NAMES}
    if dry_run:
        return {"format": FORMAT_NAME, "dry_run": True, "identifier_sent": build, "target": target, "files": [
            {"name": name, "source_url": url, "state": "not requested"} for name, url in urls.items()]}
    out.mkdir(parents=True, exist_ok=False)
    rows = []
    for name, url in urls.items():
        row = {"name": name, "source_url": url, "fetched_utc": _utc_now()}
        try:
            row.update(_download(url, out / name, target))
            row["state"] = "complete"
        except FetchError as error:
            row["state"] = "failed"
            row["reason"] = str(error)
        rows.append(row)
    document = {
        "format": FORMAT_NAME,
        "identifier_sent": build,
        "target": target,
        "source": "Google GKI build on ci.android.com",
        "complete": all(row["state"] == "complete" for row in rows),
        "files": rows,
        "note": "Only the build number was sent. A file is complete only if its state says so, which needs the "
                f"right size and the right kind of bytes (an {TARGETS[target][0]} ELF for vmlinux, address-type-symbol lines "
                "for System.map); the hash is of the bytes received, not a published hash.",
    }
    with open(out / INDEX_NAME, "x", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
    return document
