"""Hashing and hash-sidecar checks.

LiME's ``digest=`` option writes a sidecar named after the output file with
the algorithm appended (for example ``ram.lime.sha256``). Upstream main.c
feeds headers, page data and zero padding through ``write_vaddr`` before any
compression, so for an uncompressed image the sidecar should equal the hash
of the whole file.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Callable, Iterable

BLOCK_SIZE = 8 * 1024 * 1024
SIDECAR_ALGORITHMS = ("sha256", "sha1", "md5", "sha512")
_HEX_LENGTH = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}


def hash_file(
    path: str | os.PathLike,
    algorithms: Iterable[str] = ("sha256", "md5"),
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, str]:
    """Hash a file with several algorithms in one read-only pass."""
    hashers = {name: hashlib.new(name) for name in algorithms}
    total = os.path.getsize(path)
    done = 0
    with open(path, "rb") as handle:
        while True:
            block = handle.read(BLOCK_SIZE)
            if not block:
                break
            for hasher in hashers.values():
                hasher.update(block)
            done += len(block)
            if progress:
                progress(done, total)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_sidecar(path: str | os.PathLike, algorithm: str) -> str | None:
    """Return the first hex digest of the right length found in a sidecar file."""
    length = _HEX_LENGTH.get(algorithm)
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if length is None:
        match = re.search(r"[0-9a-fA-F]{32,}", text)
    else:
        match = re.search(rf"(?<![0-9a-fA-F])[0-9a-fA-F]{{{length}}}(?![0-9a-fA-F])", text)
    return match.group(0).lower() if match else None


def check_sidecars(image_path: str | os.PathLike, computed: dict[str, str]) -> list[dict]:
    """Compare any ``<image>.<algorithm>`` sidecar files with the computed hashes."""
    results = []
    for algorithm in SIDECAR_ALGORITHMS:
        sidecar = Path(f"{os.fspath(image_path)}.{algorithm}")
        if not sidecar.is_file():
            continue
        expected = read_sidecar(sidecar, algorithm)
        actual = computed.get(algorithm) or hash_file(image_path, (algorithm,))[algorithm]
        results.append(
            {
                "sidecar": str(sidecar),
                "algorithm": algorithm,
                "expected": expected,
                "actual": actual,
                "match": expected is not None and expected == actual,
            }
        )
    return results


def write_sidecar(image_path: str | os.PathLike, algorithm: str, digest: str) -> Path:
    """Write ``<image>.<algorithm>`` in the same one-line form LiME uses."""
    sidecar = Path(f"{os.fspath(image_path)}.{algorithm}")
    with open(sidecar, "x", encoding="ascii", newline="\n") as handle:  # "x": a sidecar is never replaced
        handle.write(digest + "\n")
    return sidecar


SUMS_NAME = "SHA256SUMS"
SUMS_SKIP = (SUMS_NAME, "case_log.jsonl")  # the case log is written after the sums and records their hash


def write_sha256sums(folder: str | os.PathLike, names: Iterable[str] | None = None) -> str:
    """Write ``SHA256SUMS`` in ``folder`` over ``names`` (default: every file under it, bar itself and the case
    log), in sha256sum's own form with forward slashes. It is never replaced. Returns its own SHA-256, for the
    case log entry that follows it."""
    folder = Path(folder)
    if names is None:
        names = sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*")
                       if path.is_file() and path.name not in SUMS_SKIP)
    lines = "".join(f"{hash_file(folder / name, ('sha256',))['sha256']}  {name}\n" for name in names)
    with open(folder / SUMS_NAME, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(lines)
    return sha256_bytes(lines.encode("utf-8"))


def save_sidecars(image_path: str | os.PathLike, computed: dict[str, str]) -> list[dict]:
    """Write the computed hashes to ``<image>.<algorithm>`` sidecars that are missing.

    A sidecar that is already there is never rewritten: one that matches is left
    alone, and one that does not match is reported so the examiner can decide.
    """
    results = []
    for algorithm in SIDECAR_ALGORITHMS:
        digest = computed.get(algorithm)
        if digest is None:
            continue
        sidecar = Path(f"{os.fspath(image_path)}.{algorithm}")
        if not sidecar.is_file():
            write_sidecar(image_path, algorithm, digest)
            action = "written"
        elif read_sidecar(sidecar, algorithm) == digest:
            action = "already there and matches"
        else:
            action = "NOT overwritten (does not match)"
        results.append({"sidecar": str(sidecar), "algorithm": algorithm, "action": action})
    return results
