"""The acquisition log (``acquisition_log.jsonl``): a hash per chunk of the image as it arrives.

The acquirer is LEMON, used as its authors release it. This module changes nothing inside it; it records what
reaches this PC. One JSON line per entry, each holding the SHA-256 of the entry before it (as the case log
does), so a capture that stops half way still leaves a prefix that checks. A chunk is a fixed span of stream
offset (16 MiB), not whatever the socket happened to deliver, so the same image always gives the same chunk
hashes and damage can later be placed to within one chunk.

Signing, and its limits. The standard library has no public-key signature, so the log is closed with an
HMAC-SHA256 of the chain's head under a key kept outside the case folder. To someone who holds the key this
shows the log has not changed since it was closed. It does not show who made the log or when, and anyone with
the key can make another. Where OpenSSH is installed a detached ``ssh-keygen -Y sign`` signature can be added;
that is an outside program started as a process, not a Python dependency. Nothing is signed on the phone.
Standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path

from .. import build_commit, tool_id
from ..caselog import GENESIS, _entry_hash, utc_now
from .. import jsonfile

FORMAT = "unbreakableforensics-acquisition-log/1"
LOG_NAME = "acquisition_log.jsonl"
CHUNK_BYTES = 16 * 1024 * 1024
SSH_NAMESPACE = "unbreakableforensics-acquisition-log"
NO_SIGNATURE = "no public-key signature"
MIN_KEY_BYTES = 16
# The chain holds no secret, so anyone can write it again; the keyed hash is the only part that cannot be.
NO_KEYED_HASH = ("a key was given but the log carries no keyed hash: it was removed, the log was closed without a "
                 "key, or the closing entry is missing, so nothing shows that the log has not been written again")
# Written into the log's own first entry and into the guides.
LIMITS = (
    "nothing is signed on the phone: the chain starts when bytes reach this PC",
    "a kernel rootkit on the phone can change what is sent before then",
    "the keyed hash (HMAC-SHA256) shows, to someone who holds the key, that the log has not changed since it "
    "was closed; it does not show who made it, and anyone with the key can make another",
    "neither the keyed hash nor a public-key signature proves the time",
    "the key is kept on the PC that made the capture",
)


class AcquisitionLogError(ValueError):
    """The log cannot be made, or its key cannot be used."""


class AcquisitionLog:
    """Append-only and hash-chained; a new file every time (an earlier log is never replaced)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        if self.path.exists():
            raise AcquisitionLogError(f"{self.path} already exists; an acquisition log is never replaced")
        self.head = GENESIS
        self.seq = 0
        self.closed = False
        self._lock = threading.Lock()  # chunk entries come from the receiver's thread

    def append(self, kind: str, **fields) -> dict:
        with self._lock:
            if self.closed:
                raise AcquisitionLogError("the acquisition log is closed")
            entry = {"seq": self.seq + 1, "kind": kind, "utc": utc_now(), **fields, "prev_sha256": self.head}
            entry["entry_sha256"] = _entry_hash(entry)
            with open(self.path, "a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n")
            self.seq, self.head = entry["seq"], entry["entry_sha256"]
            return entry

    def open_log(self, chunk_bytes: int = CHUNK_BYTES, public_key_signature: str = NO_SIGNATURE, **fields) -> dict:
        """The first entry: the format, the tool, the chunk size and the limits."""
        return self.append("header", format=FORMAT, tool=tool_id(), commit=build_commit(), chunk_bytes=chunk_bytes,
                           public_key_signature=public_key_signature, limits=list(LIMITS), **fields)

    def seal(self, key: bytes | None) -> dict:
        """The last entry: the chain's head, and its HMAC-SHA256 when a key was given."""
        head = self.head
        if key is None:
            entry = self.append("seal", head_sha256=head, hmac_sha256=None,
                                keyed_hash="none: no key was given, so the log is hash-chained only")
        else:
            entry = self.append("seal", head_sha256=head, hmac_sha256=keyed_hash(key, head),
                                keyed_hash="HMAC-SHA256 of head_sha256 under a key kept outside the case folder")
        self.closed = True
        return entry


def keyed_hash(key: bytes, head: str) -> str:
    return hmac.new(key, head.encode("ascii"), hashlib.sha256).hexdigest()


class ChunkHasher:
    """Fed the stream block by block; writes one log entry per fixed chunk of stream offset."""

    def __init__(self, log: AcquisitionLog, chunk_bytes: int = CHUNK_BYTES, source: str = "stream"):
        self.log = log
        self.chunk_bytes = chunk_bytes
        self.source = source
        self.offset = 0  # stream offset of the next byte
        self.count = 0  # chunks written
        self.times: list[tuple[str, float]] = []  # (UTC, monotonic seconds) each chunk was complete
        self._digest = hashlib.sha256()
        self._filled = 0

    def update(self, block: bytes) -> None:
        view = memoryview(block)
        while len(view):
            take = min(self.chunk_bytes - self._filled, len(view))
            self._digest.update(view[:take])
            self._filled += take
            self.offset += take
            view = view[take:]
            if self._filled == self.chunk_bytes:
                self._emit()

    def _emit(self) -> None:
        clock = time.monotonic()
        entry = self.log.append("chunk", chunk=self.count, offset=self.offset - self._filled, length=self._filled,
                                sha256=self._digest.hexdigest(), monotonic=round(clock, 6), source=self.source)
        self.times.append((entry["utc"], clock))
        self.count += 1
        self._digest = hashlib.sha256()
        self._filled = 0

    def finish(self) -> dict:
        """Write the last, shorter chunk if there is one; the totals."""
        if self._filled:
            self._emit()
        return {"chunks": self.count, "bytes": self.offset, "chunk_bytes": self.chunk_bytes}


def hash_file_chunks(path: str | Path, log: AcquisitionLog, chunk_bytes: int = CHUNK_BYTES) -> dict:
    """Chunk entries for a file already on this PC (disk mode): the times are of the hashing, not of arrival."""
    hasher = ChunkHasher(log, chunk_bytes, source="file hashed after it was pulled, not as it arrived")
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            hasher.update(block)
    return hasher.finish()


# ---- the key ----

def load_key(path: str | Path, case_folder: str | Path | None = None, create: bool = False) -> bytes:
    """The key in ``path``; with ``create`` a new random key is written there first if the file is not there.

    A key inside the case folder would travel with the log it protects, so it is refused.
    """
    path = Path(path)
    if case_folder is not None:
        folder = Path(case_folder).resolve()
        if folder == path.resolve().parent or folder in path.resolve().parents:
            raise AcquisitionLogError(f"the log key {path.name} is inside the case folder; keep it somewhere else")
    if not path.exists():
        if not create:
            raise AcquisitionLogError(f"the log key {path.name} was not found")
        with open(path, "x", encoding="ascii", newline="\n") as handle:
            handle.write(secrets.token_hex(32) + "\n")
    key = path.read_bytes().strip()
    if len(key) < MIN_KEY_BYTES:
        raise AcquisitionLogError(f"the log key {path.name} is shorter than {MIN_KEY_BYTES} bytes")
    return key


# ---- reading and checking ----

MAX_CHUNK_BYTES = 1 << 30  # the most one chunk entry may make verify read at once

def read_entries(path: str | Path) -> tuple[list[dict], list[str]]:
    """Every entry up to the first that breaks the chain, and the problems found."""
    entries: list[dict] = []
    problems: list[str] = []
    previous = GENESIS
    # undecodable bytes are replaced, so a changed byte breaks the chain at its line instead of stopping the read
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                entry = jsonfile.loads(line)
                good = (isinstance(entry, dict) and entry.get("seq") == len(entries) + 1
                        and entry.get("prev_sha256") == previous and entry.get("entry_sha256") == _entry_hash(entry))
            except (ValueError, RecursionError, TypeError):
                good = False
            if not good:
                problems.append(f"line {number} breaks the chain: it was changed, removed or added after it was "
                                f"written; the {len(entries)} entries before it check")
                break
            if entries and entries[-1].get("kind") == "seal":
                problems.append(f"line {number} comes after the log was closed")
                break
            entries.append(entry)
            previous = entry["entry_sha256"]
    if not entries and not problems:
        problems.append("the log is empty")
    return entries, problems


def verify(image: str | Path, log_path: str | Path | None = None, key: bytes | None = None) -> dict:
    """Check an image against the log beside it: the chain, each chunk, the whole hash and the keyed hash.

    ``first_bad_chunk`` places damage to within one chunk. ``ok`` means nothing checked failed; the keyed hash is
    reported apart, because without the key it cannot be checked at all. When a key is given, a log with no
    keyed hash is a problem: otherwise removing the keyed hash would defeat it.
    """
    image = Path(image)
    log_path = Path(log_path) if log_path else image.parent / LOG_NAME
    entries, problems = read_entries(log_path)
    header = entries[0] if entries and entries[0].get("kind") == "header" else {}
    if entries and header.get("format") != FORMAT:
        problems.append(f"the first entry is not a {FORMAT} header")
    chunk_bytes = header.get("chunk_bytes")
    if type(chunk_bytes) is not int or not 0 < chunk_bytes <= MAX_CHUNK_BYTES:  # the log is untrusted until checked
        chunk_bytes = CHUNK_BYTES
    chunks = [entry for entry in entries if entry.get("kind") == "chunk"]
    result = {"log": log_path.name, "entries": len(entries), "chunks_logged": len(chunks), "chunks_checked": 0,
              "first_bad_chunk": None, "first_bad_offset": None, "whole_sha256_matches": None, "problems": problems}
    expected = 0
    for position, entry in enumerate(chunks):
        length = entry.get("length")
        if (entry.get("chunk") != position or type(entry.get("offset")) is not int or entry["offset"] != expected
                or type(length) is not int or not 0 < length <= chunk_bytes):
            problems.append(f"chunk entries are out of order at chunk {position}: refused")
            chunks = chunks[:position]
            break
        expected += entry["length"]
    whole = hashlib.sha256()
    size = 0
    with open(image, "rb") as handle:
        for entry in chunks:
            data = handle.read(entry["length"])
            size += len(data)
            whole.update(data)
            if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
                result["first_bad_chunk"], result["first_bad_offset"] = entry["chunk"], entry["offset"]
                problems.append(f"chunk {entry['chunk']} (offset {entry['offset']:,}, {entry['length']:,} bytes) does "
                                "not match the log: the image differs from what arrived somewhere in this chunk")
                break
            result["chunks_checked"] += 1
        else:
            for block in iter(lambda: handle.read(1 << 20), b""):
                size += len(block)
                whole.update(block)
            if size != expected:
                problems.append(f"the image is {size:,} bytes but the log's chunks cover {expected:,}")
            recorded = next((e for e in entries if e.get("kind") == "image"), None)
            if recorded is not None:
                result["whole_sha256_matches"] = recorded.get("sha256") == whole.hexdigest()
                if not result["whole_sha256_matches"]:
                    problems.append("the image's SHA-256 is not the one in the log")
    seal = entries[-1] if entries and entries[-1].get("kind") == "seal" else None
    if seal is None:
        result["keyed_hash"] = "not present: the log was not closed, so only the chained prefix is checked"
        if key is not None:
            problems.append(NO_KEYED_HASH)
    elif seal.get("head_sha256") != seal.get("prev_sha256"):
        result["keyed_hash"] = "FAILED: the closing entry does not name the chain's head"
        problems.append("the closing entry does not name the chain's head")
    elif not seal.get("hmac_sha256"):
        result["keyed_hash"] = "not present: the log was closed without a key"
        if key is not None:
            problems.append(NO_KEYED_HASH)
    elif key is None:
        result["keyed_hash"] = "not checked: no key was given"
    elif hmac.compare_digest(keyed_hash(key, seal["head_sha256"]), str(seal["hmac_sha256"])):
        result["keyed_hash"] = "verified: the log has not changed since it was closed by someone holding this key"
    else:
        result["keyed_hash"] = "FAILED: the log was changed after it was closed, or this is not its key"
        problems.append("the keyed hash does not verify")
    result["closed"] = seal is not None
    result["head_sha256"] = entries[-1]["entry_sha256"] if entries else None
    result["ok"] = not problems
    return result


# ---- the optional public-key signature (OpenSSH, an outside program) ----

def _quiet() -> dict:
    return {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "timeout": 60}


def ssh_sign(log_path: str | Path, key_path: str | Path, runner=subprocess.run, program: str | None = None) -> str:
    """Ask ``ssh-keygen -Y sign`` for a detached signature (``<log>.sig``); returns what happened, in words."""
    program = program or shutil.which("ssh-keygen")
    if not program:
        return NO_SIGNATURE + ": ssh-keygen was not found on this PC"
    signature = Path(str(log_path) + ".sig")
    if signature.exists():
        return NO_SIGNATURE + f": {signature.name} already exists and is never replaced"
    try:
        done = runner([program, "-Y", "sign", "-f", str(key_path), "-n", SSH_NAMESPACE, str(log_path)],
                      stdin=subprocess.DEVNULL, **_quiet())
    except (OSError, subprocess.SubprocessError) as error:
        return NO_SIGNATURE + f": ssh-keygen could not be run ({type(error).__name__})"
    if done.returncode != 0 or not signature.is_file():
        return NO_SIGNATURE + f": ssh-keygen exited with code {done.returncode}"
    return f"detached signature written by ssh-keygen -Y sign: {signature.name}"


def ssh_verify(log_path: str | Path, allowed_signers: str | Path | None = None, identity: str | None = None,
               runner=subprocess.run, program: str | None = None) -> str:
    """Check ``<log>.sig``. With a list of allowed signers and an identity this is ``-Y verify``; without them
    only ``-Y check-novalidate``, which shows the signature fits the key inside it, not whose key that is."""
    signature = Path(str(log_path) + ".sig")
    if not signature.is_file():
        return "not present: there is no " + signature.name
    program = program or shutil.which("ssh-keygen")
    if not program:
        return "not checked: ssh-keygen was not found on this PC"
    if allowed_signers and identity:
        argv = [program, "-Y", "verify", "-f", str(allowed_signers), "-I", identity, "-n", SSH_NAMESPACE,
                "-s", str(signature)]
        good = f"verified by ssh-keygen -Y verify for {identity}"
    else:
        argv = [program, "-Y", "check-novalidate", "-n", SSH_NAMESPACE, "-s", str(signature)]
        good = ("the signature fits the public key inside it (ssh-keygen -Y check-novalidate); whose key that is "
                "was not checked, because no list of allowed signers was given")
    try:
        with open(log_path, "rb") as handle:
            done = runner(argv, stdin=handle, **_quiet())
    except (OSError, subprocess.SubprocessError) as error:
        return f"not checked: ssh-keygen could not be run ({type(error).__name__})"
    return good if done.returncode == 0 else f"FAILED: ssh-keygen exited with code {done.returncode}"
