"""More RAM capture formats: Qualcomm crash ramdump sets, region-file folders, AVML, compressed kdump and
LiME written with compress=1.

Each was built from its published description and tested on synthetic files made in the tests. The only
real files read are kdump files that QEMU wrote for a Linux lab machine; no
phone's capture in any of these formats has been read. Each reader returns the path whose bytes stand for the
capture (hashed before and after a run), the ranges, warnings, and a store that decodes the data on
demand. A range's ``data_offset`` is then a position in the decoded data, not in any file.

Qualcomm crash ramdump set (``qualcomm``)
    A folder, or a zip of one, holding memory region files (``DDRCS0_0.BIN``, ``OCIMEM.BIN`` and so on)
    and a Lauterbach script ``load.cmm`` whose ``d.load.binary <file> <address> /noclear`` lines give
    each file's first physical address. Qualcomm's own reader takes the same lines: four words, the
    file name second and the address third, in hexadecimal (``AutoDumpInfoCMM`` in
    linux-ramdump-parser-v2/ramdump.py, lines 90-104 at commit a53bbcb:
    https://git.codelinaro.org/clo/la/platform/vendor/qcom-opensource/tools/-/blob/caf_migration/LA.AU.0.0.1_rb1.22/linux-ramdump-parser-v2/ramdump.py).
    As there, every other line (CPU, MMU and register setup in real scripts) is skipped; here each one is
    counted in a warning. A load line itself is checked strictly: a file name must be a plain name in the
    same folder, and a zip member must be stored, not compressed.

AVML (``avml``)
    Microsoft's acquirer writes LiME-style 32-byte headers with magic 0x4C4D5641 ("AVML" on disk) and
    version 2; each range's bytes follow as one Snappy framed stream, then a little-endian u64 giving
    the stream's length in bytes (src/image.rs and src/io/snappy.rs at commit 58cf55c:
    https://github.com/microsoft/avml/blob/main/src/image.rs, https://github.com/microsoft/avml/blob/main/src/io/snappy.rs).
    Snappy is decoded by ``snappy.py`` in pure Python, with each chunk's CRC-32C checked, so reading is slow.

Compressed kdump (``kdump``)
    makedumpfile's format, signature ``KDUMP   ``: a ``disk_dump_header`` block, a sub-header of
    ``sub_hdr_size`` blocks, ``bitmap_blocks`` of bitmaps and then one 24-byte ``page_desc`` per dumped page
    (diskdump_mod.h at commit 3de162a: https://github.com/makedumpfile/makedumpfile/blob/master/diskdump_mod.h).
    The pages dumped are the set bits of the second bitmap when the bitmap is twice the size one needs,
    else of the only one, and page n's descriptor is the n-th set bit's (crash's diskdump.c, functions
    ``dump_is_partial``, ``pfn_to_pos`` and ``cache_page`` at commit 852e850:
    https://github.com/crash-utility/crash/blob/master/diskdump.c). zlib, Snappy (raw, as makedumpfile
    writes it), LZO1X (``lzo.py``) and uncompressed pages are read; zstd, split dumps and the old
    ``DISKDUMP`` form are refused by name. Only 64-bit little-endian machines are read. The flattened
    form (``makedumpfile -F``, and QEMU's ``dump-guest-memory`` for every ``kdump-*`` choice) is read
    through a map of its records, as ``makedumpfile -R`` would rearrange it (``makedumpfile.h`` at commit
    3de162a: https://github.com/makedumpfile/makedumpfile/blob/master/makedumpfile.h. A 4096-byte header
    starts with ``makedumpfile``, type 1 and version 1, then records of a big-endian 64-bit offset and
    length followed by that many bytes, ending with an offset of -1).

Region-file folders (``regions``)
    A folder of raw region files with no ``load.cmm``. Either the file names carry the addresses, as SUC
    (bkerler/sboot_dump, ``samupload.py`` at commit 8c9f6eb: https://github.com/bkerler/sboot_dump) writes
    Samsung upload-mode areas, ``<name>_<start>_<end>.lst`` in hexadecimal with ``<end>`` inclusive, or a
    list ``regions.txt`` written by the examiner gives one ``FILE@ADDRESS`` per line, the form crash takes
    region files in (``ramdump.c`` at commit 852e850: https://github.com/crash-utility/crash/blob/master/ramdump.c).
    Overlapping areas are refused. Gaps between them are listed.

LiME written with ``compress=1`` (``lime-zlib``)
    LiME deflates its whole output, headers included, as one zlib stream (``src/deflate.c``:
    https://github.com/504ensicsLabs/LiME/blob/master/src/deflate.c). The stream is inflated once into a
    read-only temporary file, with its SHA-256, and that file is read as LiME. It is deleted at exit.
"""

from __future__ import annotations

import atexit
import bisect
import hashlib
import os
import re
import shutil
import stat
import struct
import tempfile
import zipfile
import zlib
from array import array
from collections import OrderedDict

from . import lzo, snappy
from .lime import HEADER, HEADER_SIZE, LIME_MAGIC, MAX_RANGES, LimeFormatError, MemoryRange, read_lime_headers

SYNTHETIC_NOTE = "built on synthetic data; no real capture of this format has been read"
NOTES = {"kdump": "built on synthetic data, and read on kdump files that QEMU wrote for a Linux lab machine; "
                  "no phone's kdump has been read"}
DECODED_NOTE = "offsets shown for this image are positions in the decoded data, not file offsets"
CACHE_BLOCKS = 16  # decoded chunks or pages kept per open handle, as crash keeps 16 pages


class StoreFile:
    """A read-only handle over a store's decoded data, with the calls the image readers use on a file."""

    def __init__(self, store):
        self._store = store
        self._pos = 0
        self.files: dict = {}
        self.cache: OrderedDict = OrderedDict()

    def handle(self, path):
        found = self.files.get(path)
        if found is None:
            found = self.files[path] = open(path, "rb")
        return found

    def cached(self, key, decode):
        data = self.cache.get(key)
        if data is None:
            data = self.cache[key] = decode()
            if len(self.cache) > CACHE_BLOCKS:
                self.cache.popitem(last=False)
        else:
            self.cache.move_to_end(key)
        return data

    def read_at(self, offset: int, length: int) -> bytes:
        parts = []
        while length > 0:
            piece = self._store.piece(self, offset, length)
            if not piece:
                break
            parts.append(piece)
            offset += len(piece)
            length -= len(piece)
        return b"".join(parts)

    def seek(self, position: int, whence: int = 0) -> int:
        if whence != 0:
            raise ValueError("a decoded image is only seeked from its start")
        self._pos = position
        return position

    def tell(self) -> int:
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            raise ValueError("a decoded image is read in bounded pieces")
        data = self.read_at(self._pos, size)
        self._pos += len(data)
        return data

    def readinto(self, view) -> int:
        data = self.read(len(view))
        view[: len(data)] = data
        return len(data)

    def __getitem__(self, key: slice) -> bytes:
        return self.read_at(key.start, key.stop - key.start)

    def find(self, needle: bytes, start: int, end: int) -> int:
        # shortcut: only an empty needle is searched through the map (PhysicalMemory.find_all reads windows)
        if needle:
            raise ValueError("a decoded image is searched in windows, not through a map")
        return start if start <= end else -1

    def close(self) -> None:
        for item in self.files.values():
            item.close()
        self.files.clear()
        self.cache.clear()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _refuse_overlaps(ranges: list[MemoryRange], what: str) -> None:
    ordered = sorted(ranges, key=lambda item: item.start)
    for before, after in zip(ordered, ordered[1:]):
        if after.start <= before.end:
            raise LimeFormatError(f"two {what} overlap at {after.start:#x} (ranges {before.index} and "
                                  f"{after.index}), so the image is refused")


# ---- Qualcomm crash ramdump sets ----

MAX_CMM_BYTES = 1 << 20  # load.cmm is a few hundred bytes in the layout Qualcomm's reader expects
MAX_REGION_FILES = 4096
MAX_ZIP_ENTRIES = 100_000
LOAD_COMMAND = re.compile(r"d(?:ata)?\.load\.binary\b", re.IGNORECASE)
MAX_SKIPPED_NAMED = 10  # skipped commands named by their first word in the warning
LOAD_LINE = re.compile(r"d(?:ata)?\.load\.binary\s+(\S+)\s+(?:0x)?([0-9a-f]{1,16})\s+/noclear", re.IGNORECASE)
PLAIN_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,254}")


class SegmentStore:
    """Decoded data made of byte runs in files: (decoded start, length, file path, file offset)."""

    def __init__(self, segments: list[tuple[int, int, str, int]]):
        self.segments = segments
        self.starts = [item[0] for item in segments]

    def open(self) -> StoreFile:
        return StoreFile(self)

    def piece(self, handle: StoreFile, offset: int, length: int) -> bytes:
        index = bisect.bisect_right(self.starts, offset) - 1
        if index < 0:
            return b""
        start, size, path, file_offset = self.segments[index]
        if offset >= start + size:
            return b""
        source = handle.handle(path)
        source.seek(file_offset + offset - start)
        return source.read(min(length, start + size - offset))


def parse_load_cmm(text: str) -> tuple[list[tuple[str, int]], list[str]]:
    """The (file name, physical address) pairs of a load.cmm, and the first word of each other command.

    A line that is not a load command is skipped, as Qualcomm's reader skips it; a load command that does
    not have the form 'd.load.binary <file> <address> /noclear' is refused by name."""
    pairs = []
    skipped = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith((";", "//")):
            continue
        if not LOAD_COMMAND.match(stripped):
            skipped.append(stripped.split()[0][:40])
            continue
        found = LOAD_LINE.fullmatch(stripped)
        if not found:
            raise LimeFormatError(f"load.cmm line {number} is a load command but not of the form 'd.load.binary "
                                  f"<file> <address> /noclear', so the set is refused: {stripped[:80]!r}")
        name = found.group(1)
        if not PLAIN_NAME.fullmatch(name):
            raise LimeFormatError(f"load.cmm line {number} names {name[:80]!r}, which is not a plain file name in "
                                  "the dump folder; paths outside the folder are refused")
        if any(name.lower() == seen.lower() for seen, _ in pairs):
            raise LimeFormatError(f"load.cmm names {name} twice, so the set is refused")
        pairs.append((name, int(found.group(2), 16)))
        if len(pairs) > MAX_REGION_FILES:
            raise LimeFormatError(f"load.cmm names more than {MAX_REGION_FILES:,} region files")
    if not pairs:
        raise LimeFormatError("load.cmm has no 'd.load.binary' lines")
    return pairs, skipped


def skipped_warning(skipped: list[str]) -> list[str]:
    """One warning naming how many load.cmm lines were skipped, with the first words of at most ten."""
    if not skipped:
        return []
    named = ", ".join(skipped[:MAX_SKIPPED_NAMED]) + (", ..." if len(skipped) > MAX_SKIPPED_NAMED else "")
    return [f"load.cmm: {len(skipped):,} lines that are not 'd.load.binary' lines were skipped; only the load "
            f"lines were used (skipped commands: {named})"]


def _zip_member_offset(path: str, info: zipfile.ZipInfo, zip_size: int) -> int:
    """Where a stored member's bytes start in the zip, from its local header (APPNOTE 4.3.7)."""
    if info.compress_type != zipfile.ZIP_STORED or info.flag_bits & 1:
        raise LimeFormatError(f"zip member {info.filename} is compressed or encrypted; only stored members are "
                              "read (unzip the set and open the folder)")
    with open(path, "rb") as handle:
        handle.seek(info.header_offset)
        local = handle.read(30)
    if len(local) < 30 or local[:4] != b"PK\x03\x04":
        raise LimeFormatError(f"zip member {info.filename} has no local header where the zip says")
    name_len, extra_len = struct.unpack_from("<HH", local, 26)
    start = info.header_offset + 30 + name_len + extra_len
    if info.compress_size != info.file_size or start + info.file_size > zip_size:
        raise LimeFormatError(f"zip member {info.filename} runs past the end of the zip")
    return start


def read_qualcomm(path: str) -> tuple[str, list[MemoryRange], list[str], SegmentStore]:
    """Open a Qualcomm ramdump set from a folder, its load.cmm, or a zip of it."""
    warnings: list[str] = []
    files: list[tuple[str, int, str, int, int]] = []  # name, address, file path, file offset, size
    if zipfile.is_zipfile(path):
        hashed = path
        zip_size = os.path.getsize(path)
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) > MAX_ZIP_ENTRIES:
                raise LimeFormatError(f"the zip holds more than {MAX_ZIP_ENTRIES:,} members")
            scripts = [m for m in members if m.filename.replace("\\", "/").rsplit("/", 1)[-1].lower() == "load.cmm"]
            if len(scripts) != 1:
                raise LimeFormatError(f"the zip holds {len(scripts)} load.cmm files; exactly one is read")
            if scripts[0].file_size > MAX_CMM_BYTES:
                raise LimeFormatError(f"load.cmm is larger than {MAX_CMM_BYTES:,} bytes")
            with archive.open(scripts[0]) as handle:
                text = handle.read(MAX_CMM_BYTES + 1).decode("ascii", "replace")
            folder = scripts[0].filename.replace("\\", "/").rpartition("/")[0]
            by_name = {m.filename: m for m in members}
            pairs, skipped = parse_load_cmm(text)
            warnings += skipped_warning(skipped)
            for name, start in pairs:
                member = by_name.get(f"{folder}/{name}" if folder else name)
                if member is None:
                    raise LimeFormatError(f"load.cmm names {name}, which is not in the zip")
                files.append((name, start, path, _zip_member_offset(path, member, zip_size), member.file_size))
    else:
        script = os.path.join(path, "load.cmm") if os.path.isdir(path) else path
        folder = os.path.dirname(os.path.abspath(script))
        if not os.path.isfile(script):
            raise LimeFormatError("the folder has no load.cmm")
        if os.path.getsize(script) > MAX_CMM_BYTES:
            raise LimeFormatError(f"load.cmm is larger than {MAX_CMM_BYTES:,} bytes")
        with open(script, "rb") as handle:
            text = handle.read(MAX_CMM_BYTES + 1).decode("ascii", "replace")
        hashed = script
        pairs, skipped = parse_load_cmm(text)
        warnings += skipped_warning(skipped)
        for name, start in pairs:
            region = os.path.join(folder, name)
            if os.path.islink(region) or not os.path.isfile(region):
                raise LimeFormatError(f"load.cmm names {name}, which is not a regular file in the folder")
            files.append((name, start, region, 0, os.path.getsize(region)))
        warnings.append("the hashes before and after cover load.cmm only, not the region files; a zip of the "
                        "set is hashed whole")
    ranges, store = _region_ranges(files, warnings, "named in load.cmm")
    return hashed, ranges, warnings, store


def _region_ranges(files: list[tuple[str, int, str, int, int]], warnings: list[str], where: str):
    """Ranges and a store for region files (name, address, file path, file offset, size), in that order.
    Overlapping files are refused by name, and every file is listed in a warning."""
    ranges: list[MemoryRange] = []
    segments: list[tuple[int, int, str, int]] = []
    decoded = 0
    names = []
    for name, start, source, file_offset, size in files:
        if size == 0:
            warnings.append(f"region file {name} is empty and is skipped")
            continue
        end = start + size - 1
        if end > 0xFFFF_FFFF_FFFF_FFFF:
            raise LimeFormatError(f"region file {name} at {start:#x} runs past the 64-bit address space")
        ranges.append(MemoryRange(len(ranges), start, end, decoded, None))
        segments.append((decoded, size, source, file_offset))
        names.append(name)
        decoded += size
    if not ranges:
        raise LimeFormatError(f"every region file {where} is empty")
    ordered = sorted(ranges, key=lambda item: item.start)
    for before, after in zip(ordered, ordered[1:]):
        if after.start <= before.end:
            raise LimeFormatError(f"region files {names[before.index]} and {names[after.index]} overlap at "
                                  f"{after.start:#x}, so the set is refused")
    warnings.append("region files: " + ", ".join(f"range {n} {name}" for n, name in enumerate(names)))
    return ranges, SegmentStore(segments)


# ---- region-file folders without load.cmm ----

REGIONS_LIST = "regions.txt"
SUC_NAME = re.compile(r"(.+)_(?:0x)?([0-9a-f]{1,16})_(?:0x)?([0-9a-f]{1,16})\.lst", re.IGNORECASE)
LIST_LINE = re.compile(r"(\S+)@(?:0x)?([0-9a-f]{1,16})", re.IGNORECASE)
REGION_SUFFIXES = (".lst", ".bin")  # a file with one of these and no address in its name is refused
MAX_GAPS_NAMED = 10


def is_region_folder(path: str) -> bool:
    """A folder holding regions.txt or at least one SUC region file (name_start_end.lst)."""
    if os.path.isfile(os.path.join(path, REGIONS_LIST)):
        return True
    with os.scandir(path) as entries:
        return any(entry.is_file() and SUC_NAME.fullmatch(entry.name) for entry in entries)


def _regular(folder: str, name: str) -> str:
    region = os.path.join(folder, name)
    if os.path.islink(region) or not os.path.isfile(region):
        raise LimeFormatError(f"{name} is not a regular file in the folder")
    return region


def parse_regions_list(text: str) -> list[tuple[str, int]]:
    """The (file name, address) pairs of an examiner's list: one FILE@ADDRESS per line, address in
    hexadecimal; blank lines and lines starting with # are skipped."""
    pairs: list[tuple[str, int]] = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        found = LIST_LINE.fullmatch(stripped)
        if not found:
            raise LimeFormatError(f"{REGIONS_LIST} line {number} is not of the form FILE@ADDRESS (address in "
                                  f"hexadecimal), so the list is refused: {stripped[:80]!r}")
        name, address = found.group(1), int(found.group(2), 16)
        if not PLAIN_NAME.fullmatch(name):
            raise LimeFormatError(f"{REGIONS_LIST} line {number} names {name[:80]!r}, which is not a plain file name "
                                  "in the list's folder; paths outside the folder are refused")
        if any(name.lower() == seen.lower() for seen, _ in pairs):
            raise LimeFormatError(f"{REGIONS_LIST} names {name} twice, so the list is refused")
        if any(address == seen for _, seen in pairs):
            raise LimeFormatError(f"{REGIONS_LIST} gives the address {address:#x} twice, so the list is refused")
        pairs.append((name, address))
        if len(pairs) > MAX_REGION_FILES:
            raise LimeFormatError(f"{REGIONS_LIST} names more than {MAX_REGION_FILES:,} region files")
    if not pairs:
        raise LimeFormatError(f"{REGIONS_LIST} has no FILE@ADDRESS lines")
    return pairs


def read_regions(path: str) -> tuple[str, list[MemoryRange], list[str], SegmentStore]:
    """Open a folder of region files: from the examiner's regions.txt if there is one (or if ``path`` is the
    list itself), else from SUC's name_start_end.lst file names."""
    warnings: list[str] = []
    files: list[tuple[str, int, str, int, int]] = []
    listed = path if os.path.isfile(path) else os.path.join(path, REGIONS_LIST)
    if os.path.isfile(listed):
        folder = os.path.dirname(os.path.abspath(listed))
        if os.path.getsize(listed) > MAX_CMM_BYTES:
            raise LimeFormatError(f"{REGIONS_LIST} is larger than {MAX_CMM_BYTES:,} bytes")
        with open(listed, "rb") as handle:
            text = handle.read(MAX_CMM_BYTES + 1).decode("ascii", "replace")
        for name, start in parse_regions_list(text):
            region = _regular(folder, name)
            files.append((name, start, region, 0, os.path.getsize(region)))
        hashed = listed
        warnings.append(f"addresses supplied by the examiner in {os.path.basename(listed)}, not read from the "
                        "capture")
        warnings.append(f"the hashes before and after cover {os.path.basename(listed)} only, not the region files")
    else:
        if not os.path.isdir(path):
            raise LimeFormatError("a region set is a folder, or a regions.txt list of FILE@ADDRESS lines")
        others = []
        with os.scandir(path) as entries:
            names = sorted(entry.name for entry in entries)
        for name in names:
            found = SUC_NAME.fullmatch(name)
            if found is None:
                if name.lower().endswith(REGION_SUFFIXES):
                    raise LimeFormatError(f"{name} has no address in its name; write a {REGIONS_LIST} with one "
                                          "FILE@ADDRESS line per region file")
                others.append(name)
                continue
            region = _regular(path, name)
            start, end = int(found.group(2), 16), int(found.group(3), 16)
            size = os.path.getsize(region)
            if end < start or size != end - start + 1:
                raise LimeFormatError(f"{name} holds {size:,} bytes, but its name gives {start:#x} to {end:#x} "
                                      f"({max(end - start + 1, 0):,} bytes), so the set is refused")
            files.append((name, start, region, 0, size))
            if len(files) > MAX_REGION_FILES:
                raise LimeFormatError(f"the folder holds more than {MAX_REGION_FILES:,} region files")
        if not files:
            raise LimeFormatError(f"the folder holds no {REGIONS_LIST} and no region file named name_start_end.lst")
        hashed = max(files, key=lambda item: (item[4], item[0]))[2]
        warnings.append("addresses read from the region file names (name_start_end.lst, end inclusive, as SUC "
                        "writes them)")
        warnings.append(f"the hashes before and after cover {os.path.basename(hashed)} only, the largest region "
                        "file, not the others")
        if others:
            warnings.append(f"{len(others):,} other files in the folder were not read: " + ", ".join(others[:10])
                            + (", ..." if len(others) > 10 else ""))
    ranges, store = _region_ranges(files, warnings, "in the set")
    ordered = sorted(ranges, key=lambda item: item.start)
    gaps = [f"{before.end + 1:#x}-{after.start - 1:#x}" for before, after in zip(ordered, ordered[1:])
            if after.start > before.end + 1]
    if gaps:
        warnings.append(f"gaps: {len(gaps):,} between the region files, not in the image: "
                        + ", ".join(gaps[:MAX_GAPS_NAMED]) + (", ..." if len(gaps) > MAX_GAPS_NAMED else ""))
    return hashed, ranges, warnings, store


# ---- LiME written with compress=1 ----

INFLATE_STEP = 1 << 24  # bytes inflated at a time, so one hostile block cannot fill memory
_SIDE_FOLDERS: list[str] = []


def starts_as_lime_zlib(path: str) -> bool:
    """True when the file starts with a zlib header whose first inflated bytes are a LiME header."""
    with open(path, "rb") as handle:
        head = handle.read(65536)
    if len(head) < 2 or head[0] & 0x0F != 8 or head[0] >> 4 > 7 or (head[0] << 8 | head[1]) % 31:
        return False
    try:
        return zlib.decompressobj().decompress(head, 4) == struct.pack("<I", LIME_MAGIC)
    except zlib.error:
        return False


def _remove_side(folder: str) -> None:
    for name in os.listdir(folder) if os.path.isdir(folder) else ():
        os.chmod(os.path.join(folder, name), stat.S_IREAD | stat.S_IWRITE)
    shutil.rmtree(folder, ignore_errors=True)


@atexit.register
def _remove_sides() -> None:
    while _SIDE_FOLDERS:
        _remove_side(_SIDE_FOLDERS.pop())


def read_lime_zlib(path: str) -> tuple[str, list[MemoryRange], list[str], SegmentStore]:
    """Inflate a LiME image written with compress=1 into a read-only temporary file and read that as LiME."""
    if not starts_as_lime_zlib(path):
        raise LimeFormatError("the file is not a zlib stream that starts with a LiME header, so it is not LiME "
                              "written with compress=1")
    folder = tempfile.mkdtemp(prefix="uf-lime-zlib-")
    side = os.path.join(folder, "inflated.lime")
    digest = hashlib.sha256()
    inflater = zlib.decompressobj()
    written = trailing = 0
    try:
        with open(path, "rb") as source, open(side, "xb") as target:
            while not inflater.eof:
                block = source.read(1 << 20)
                if not block:
                    raise LimeFormatError("the zlib stream is cut short: the file ends before the stream does")
                while block and not inflater.eof:
                    data = inflater.decompress(block, INFLATE_STEP)
                    digest.update(data)
                    target.write(data)
                    written += len(data)
                    block = inflater.unconsumed_tail
            trailing = len(inflater.unused_data) + os.path.getsize(path) - source.tell()
        os.chmod(side, stat.S_IREAD)
        ranges, warnings = read_lime_headers(side, strict=True)
    except zlib.error as error:
        _remove_side(folder)
        raise LimeFormatError(f"zlib refused the stream ({error})") from None
    except OSError as error:
        _remove_side(folder)
        raise LimeFormatError(f"the inflated copy could not be written to {folder}: {error}") from None
    except LimeFormatError:
        _remove_side(folder)
        raise
    _SIDE_FOLDERS.append(folder)
    warnings.insert(0, f"LiME written with compress=1: inflated to a read-only temporary file of {written:,} bytes, "
                       f"SHA-256 {digest.hexdigest()}; the hashes before and after cover the compressed file")
    if trailing:
        warnings.append(f"{trailing:,} bytes after the zlib stream are not read")
    return path, ranges, warnings, SegmentStore([(0, written, side, 0)])


# ---- AVML ----

AVML_MAGIC = 0x4C4D5641  # "AVML" on disk
AVML_MAGIC_BYTES = struct.pack("<I", AVML_MAGIC)
AVML_VERSION = 2
MAX_AVML_CHUNKS = 1 << 22  # 64 KiB each: 256 GiB of memory


class AvmlStore:
    """Decoded data of an AVML image: one entry per Snappy data chunk, decoded and checked when read."""

    def __init__(self, path: str):
        self.path = path
        self.starts = array("Q")  # decoded offset of each chunk
        self.offsets = array("Q")  # file offset of the chunk's data (after its 4-byte chunk header)
        self.lengths = array("I")  # bytes of chunk data in the file
        self.sizes = array("I")  # bytes it decodes to
        self.kinds = array("B")

    def open(self) -> StoreFile:
        return StoreFile(self)

    def _decode(self, handle: StoreFile, index: int) -> bytes:
        source = handle.handle(self.path)
        source.seek(self.offsets[index])
        body = source.read(self.lengths[index])
        try:
            if len(body) != self.lengths[index]:
                raise snappy.SnappyError("the chunk is cut short")
            data = snappy.frame_chunk(self.kinds[index], body)
        except snappy.SnappyError as error:
            raise LimeFormatError(f"AVML chunk at file offset {self.offsets[index]:#x}: {error}") from None
        if len(data) != self.sizes[index]:
            raise LimeFormatError(f"AVML chunk at file offset {self.offsets[index]:#x} decodes to a length it "
                                  "did not say")
        return data

    def piece(self, handle: StoreFile, offset: int, length: int) -> bytes:
        index = bisect.bisect_right(self.starts, offset) - 1
        if index < 0 or offset >= self.starts[index] + self.sizes[index]:
            return b""
        data = handle.cached(index, lambda: self._decode(handle, index))
        start = offset - self.starts[index]
        return data[start:start + length]


def read_avml(path: str) -> tuple[str, list[MemoryRange], list[str], AvmlStore]:
    size = os.path.getsize(path)
    store = AvmlStore(path)
    ranges: list[MemoryRange] = []
    decoded = 0
    offset = 0
    with open(path, "rb") as handle:

        def take(at: int, count: int, what: str) -> bytes:
            handle.seek(at)
            data = handle.read(count)
            if len(data) != count:
                raise LimeFormatError(f"AVML image cut short: {what} at file offset {at:#x}")
            return data

        while offset < size:
            index = len(ranges)
            if index >= MAX_RANGES:
                raise LimeFormatError(f"the AVML image has more than {MAX_RANGES:,} range headers")
            magic, version, start, end, padding = HEADER.unpack(take(offset, HEADER_SIZE, "a range header"))
            if magic == LIME_MAGIC:
                raise LimeFormatError(f"a LiME header at file offset {offset:#x} inside an AVML image; mixed images "
                                      "are not read")
            if magic != AVML_MAGIC or version != AVML_VERSION:
                raise LimeFormatError(f"no AVML header (magic {magic:#010x}, version {version}) at file offset "
                                      f"{offset:#x}")
            if padding != bytes(8):
                raise LimeFormatError(f"AVML range {index}: the padding is not zero (AVML refuses this too)")
            if end < start:
                raise LimeFormatError(f"AVML range {index}: end {end:#x} is before start {start:#x}")
            total = end - start + 1
            first = decoded
            stream = position = offset + HEADER_SIZE
            produced = 0
            while produced < total:
                head = take(position, 4, "a Snappy chunk header")
                kind, length = head[0], int.from_bytes(head[1:], "little")
                body = position + 4
                if body + length > size:
                    raise LimeFormatError(f"AVML image cut short: a Snappy chunk at file offset {position:#x} runs "
                                          "past the end of the file")
                if position == stream and kind != 0xFF:
                    raise LimeFormatError(f"AVML range {index}: the Snappy stream does not start with its identifier")
                if kind == 0xFF:
                    if take(body, length, "a stream identifier") != snappy.STREAM_IDENTIFIER:
                        raise LimeFormatError(f"AVML range {index}: a Snappy stream identifier is not 'sNaPpY'")
                elif kind in (0, 1):
                    if length < 5:
                        raise LimeFormatError(f"AVML range {index}: a Snappy data chunk at {position:#x} is too short")
                    if kind == 1:
                        out = length - 4
                    else:
                        try:
                            out = snappy.uncompressed_length(take(body + 4, min(5, length - 4), "a Snappy length"))[0]
                        except snappy.SnappyError as error:
                            raise LimeFormatError(f"AVML chunk at file offset {position:#x}: {error}") from None
                    if out > snappy.MAX_FRAME_DATA or produced + out > total:
                        raise LimeFormatError(f"AVML chunk at file offset {position:#x} decodes past its limit or "
                                              "past the range end")
                    if len(store.starts) >= MAX_AVML_CHUNKS:
                        raise LimeFormatError(f"the AVML image has more than {MAX_AVML_CHUNKS:,} Snappy chunks")
                    if out:
                        store.starts.append(decoded)
                        store.offsets.append(body)
                        store.lengths.append(length)
                        store.sizes.append(out)
                        store.kinds.append(kind)
                    decoded += out
                    produced += out
                elif 0x02 <= kind <= 0x7F:
                    raise LimeFormatError(f"AVML chunk at file offset {position:#x} has reserved type {kind:#04x}, "
                                          "which a Snappy reader must refuse")
                position = body + length
            stated = struct.unpack("<Q", take(position, 8, "the compressed-length trailer"))[0]
            if stated != position - stream:
                raise LimeFormatError(f"AVML range {index}: the trailer says {stated:,} compressed bytes, but "
                                      f"{position - stream:,} were read")
            ranges.append(MemoryRange(index, start, end, first, offset))
            offset = position + 8
    if not ranges:
        raise LimeFormatError("the file is empty")
    _refuse_overlaps(ranges, "AVML ranges")
    return path, ranges, ["each Snappy chunk's CRC-32C is checked when it is read; pure Python decoding is slow"], store


# ---- compressed kdump (makedumpfile) ----

KDUMP_SIGNATURE = b"KDUMP   "
KDUMP_HEADER = struct.Struct("<IiiII")  # status, block_size, sub_hdr_size, bitmap_blocks, max_mapnr at 424
PAGE_DESC = struct.Struct("<qIIQ")  # offset, size, flags, page_flags: 24 bytes
ZLIB, LZO, SNAPPY, INCOMPLETE, ZSTD = 0x1, 0x2, 0x4, 0x8, 0x20
MAX_KDUMP_PFNS = 1 << 26  # page frames; 256 GiB of 4 KiB pages, an 8 MiB bitmap
DESC_BATCH = 65536


FLAT_SIGNATURE = b"makedumpfile"
FLAT_HEADER_SIZE = 4096
FLAT_RECORD = struct.Struct(">qq")  # offset, length: big-endian, as crash byte-swaps them on a little-endian host
MAX_FLAT_RECORDS = 1 << 22


class FlatIndex:
    """Where each record of a flattened kdump puts its bytes: sorted by offset in the rearranged file."""

    def __init__(self, path: str):
        size = os.path.getsize(path)
        records = []
        with open(path, "rb") as handle:
            head = handle.read(FLAT_HEADER_SIZE)
            if len(head) < FLAT_HEADER_SIZE:
                raise LimeFormatError("the flattened kdump header is cut short")
            kind, version = struct.unpack_from(">qq", head, 16)
            if kind != 1 or version != 1:
                raise LimeFormatError(f"the flattened kdump header has type {kind} and version {version}; type 1 "
                                      "version 1 is read")
            position = FLAT_HEADER_SIZE
            while True:
                raw = handle.read(FLAT_RECORD.size)
                if len(raw) < FLAT_RECORD.size:
                    raise LimeFormatError("the flattened kdump has no end record (offset -1): it is cut short or "
                                          "not finished")
                offset, length = FLAT_RECORD.unpack(raw)
                if offset == -1:
                    break
                body = position + FLAT_RECORD.size
                if offset < 0 or length <= 0:
                    raise LimeFormatError(f"the flattened kdump record at file offset {position:#x} has offset "
                                          f"{offset} and length {length}")
                if body + length > size:
                    raise LimeFormatError(f"the flattened kdump is cut short: the record at file offset {position:#x}"
                                          " runs past the end of the file")
                if len(records) >= MAX_FLAT_RECORDS:
                    raise LimeFormatError(f"the flattened kdump has more than {MAX_FLAT_RECORDS:,} records")
                records.append((offset, length, body))
                position = body + length
                handle.seek(position)
        records.sort()
        for (first, length, _), (second, _l, _b) in zip(records, records[1:]):
            if second < first + length:
                raise LimeFormatError(f"two records of the flattened kdump overlap at offset {second:#x}, so it is "
                                      "refused")
        self.starts = array("Q", (item[0] for item in records))
        self.lengths = array("Q", (item[1] for item in records))
        self.bodies = array("Q", (item[2] for item in records))
        self.size = self.starts[-1] + self.lengths[-1] if records else 0
        self.count = len(records)


class FlatFile:
    """The rearranged file a flattened kdump stands for, read through its index; holes read as zero bytes."""

    def __init__(self, raw, index: FlatIndex):
        self.raw, self.index, self.pos = raw, index, 0

    def seek(self, position: int) -> int:
        self.pos = position
        return position

    def read(self, size: int) -> bytes:
        index, parts = self.index, []
        end = min(self.pos + size, index.size)
        at = self.pos
        while at < end:
            number = bisect.bisect_right(index.starts, at) - 1
            if number >= 0 and at < index.starts[number] + index.lengths[number]:
                stop = min(end, index.starts[number] + index.lengths[number])
                self.raw.seek(index.bodies[number] + at - index.starts[number])
                parts.append(self.raw.read(stop - at))
            else:
                stop = min(end, index.starts[number + 1]) if number + 1 < index.count else end
                parts.append(bytes(stop - at))
            at = stop
        self.pos = at
        return b"".join(parts)


class KdumpStore:
    """Decoded data of a compressed kdump: dumped page n at n * block_size, decoded when read."""

    def __init__(self, path: str, block_size: int, desc_base: int, flat: FlatIndex | None = None):
        self.path, self.block_size, self.desc_base, self.flat = path, block_size, desc_base, flat

    def open(self) -> StoreFile:
        return StoreFile(self)

    def _decode(self, handle: StoreFile, number: int) -> bytes:
        source = handle.handle(self.path)
        if self.flat is not None:
            source = FlatFile(source, self.flat)
        source.seek(self.desc_base + number * PAGE_DESC.size)
        offset, size, flags, _ = PAGE_DESC.unpack(source.read(PAGE_DESC.size))
        source.seek(offset)
        body = source.read(size)
        where = f"kdump page descriptor {number}"
        if len(body) != size or size > self.block_size:
            raise LimeFormatError(f"{where}: its page is cut short or too large")
        if flags & ZLIB:
            inflater = zlib.decompressobj()
            try:
                data = inflater.decompress(body, self.block_size)
            except zlib.error as error:
                raise LimeFormatError(f"{where}: zlib refused the page ({error})") from None
            if not inflater.eof or inflater.unconsumed_tail:
                raise LimeFormatError(f"{where}: the zlib page does not end at one page")
        elif flags & SNAPPY:
            try:
                data = snappy.decompress(body, self.block_size)
            except snappy.SnappyError as error:
                raise LimeFormatError(f"{where}: {error}") from None
        elif flags & LZO:
            try:
                data = lzo.decompress(body, self.block_size)
            except lzo.LzoError as error:
                raise LimeFormatError(f"{where}: the LZO page is refused ({error})") from None
        else:
            data = body
        if len(data) != self.block_size:
            raise LimeFormatError(f"{where}: the page decodes to {len(data):,} bytes, not one page")
        return data

    def piece(self, handle: StoreFile, offset: int, length: int) -> bytes:
        number, start = divmod(offset, self.block_size)
        data = handle.cached(number, lambda: self._decode(handle, number))
        return data[start:start + length]


def _set_bits(bitmap: bytes, limit: int):
    for found in re.finditer(rb"[^\x00]", bitmap):
        byte, base = bitmap[found.start()], found.start() * 8
        for bit in range(8):
            if byte >> bit & 1:
                if base + bit >= limit:
                    return
                yield base + bit


def _end_run(ranges: list[MemoryRange], run: list[int] | None, block_size: int) -> None:
    """Add a run of dumped page frames [first pfn, last pfn, first descriptor number] as one range."""
    if run is not None:
        ranges.append(MemoryRange(len(ranges), run[0] * block_size, (run[1] + 1) * block_size - 1,
                                  run[2] * block_size, None))


def read_kdump(path: str) -> tuple[str, list[MemoryRange], list[str], KdumpStore]:
    size = os.path.getsize(path)
    warnings: list[str] = []
    flat = None
    with open(path, "rb") as raw:
        if raw.read(12) == FLAT_SIGNATURE:
            flat = FlatIndex(path)
            size = flat.size
            warnings.append(f"makedumpfile's flattened form: {flat.count:,} records read in place, as makedumpfile -R "
                            "would rearrange them; nothing is written")
        raw.seek(0)
        handle = raw if flat is None else FlatFile(raw, flat)
        head = handle.read(464)
        if head[:8] == b"DISKDUMP":
            raise LimeFormatError("this is the old diskdump form (DISKDUMP), which is not read")
        if head[:8] != KDUMP_SIGNATURE or len(head) < 464:
            raise LimeFormatError("no compressed kdump signature 'KDUMP   ' at offset 0")
        version = struct.unpack_from("<i", head, 8)[0]
        machine = head[12 + 65 * 4:12 + 65 * 5].split(b"\0")[0].decode("ascii", "replace")
        if machine == "Unknown":  # QEMU's dump-guest-memory writes this for an x86_64 guest
            warnings.append("the kdump names its machine 'Unknown', as QEMU's dump-guest-memory writes it; the header "
                            "is read with the 64-bit little-endian layout, which its page size field must then fit")
        elif machine not in ("x86_64", "aarch64"):
            raise LimeFormatError(f"the kdump is from machine {machine[:20]!r}; only 64-bit little-endian x86_64 "
                                  "and aarch64 dumps are read")
        status, block_size, sub_blocks, bitmap_blocks, max_mapnr = KDUMP_HEADER.unpack_from(head, 424)
        if block_size not in (4096, 16384, 65536):
            raise LimeFormatError(f"the kdump block size {block_size} is not a page size of 4, 16 or 64 KiB")
        if sub_blocks < 1 or bitmap_blocks < 1:
            raise LimeFormatError("the kdump header has no sub-header or no bitmap")
        handle.seek(block_size)
        sub = handle.read(104)
        if len(sub) < 104:
            raise LimeFormatError("the kdump is cut short inside its sub-header")
        if version >= 2 and struct.unpack_from("<i", sub, 12)[0]:
            raise LimeFormatError("this kdump is one part of a split dump, which is not read")
        if version >= 6:
            max_mapnr = struct.unpack_from("<Q", sub, 96)[0]
        if not 0 < max_mapnr <= MAX_KDUMP_PFNS:
            raise LimeFormatError(f"the kdump says {max_mapnr:,} page frames; between 1 and {MAX_KDUMP_PFNS:,} are read")
        needed = -(-max_mapnr // 8)
        half_blocks = -(-needed // block_size)
        if bitmap_blocks > 2 * half_blocks:
            raise LimeFormatError(f"the kdump bitmap of {bitmap_blocks:,} blocks is larger than its "
                                  f"{max_mapnr:,} page frames need")
        bitmap_at = block_size * (1 + sub_blocks)
        bitmap_len = block_size * bitmap_blocks
        if bitmap_at + bitmap_len > size:
            raise LimeFormatError("the kdump is cut short inside its bitmap")
        partial = bitmap_blocks >= 2 * half_blocks  # crash's dump_is_partial: the second bitmap holds the dumped pages
        handle.seek(bitmap_at + (bitmap_len // 2 if partial else 0))
        bitmap = handle.read(needed)
        if len(bitmap) != needed:
            raise LimeFormatError("the kdump bitmap is shorter than its page frames need")
        count = (int.from_bytes(bitmap, "little") & ((1 << max_mapnr) - 1)).bit_count()
        desc_base = block_size * (1 + sub_blocks + bitmap_blocks)
        if desc_base + count * PAGE_DESC.size > size:
            raise LimeFormatError(f"the kdump is cut short: {count:,} page descriptors do not fit in the file")
        if status & INCOMPLETE:
            warnings.append("the kdump header marks the dump as incomplete")
        ranges: list[MemoryRange] = []
        run: list[int] | None = None  # first pfn, last pfn, first descriptor number
        missing = 0
        batch: list = []
        for number, pfn in enumerate(_set_bits(bitmap, max_mapnr)):
            if number % DESC_BATCH == 0:
                handle.seek(desc_base + number * PAGE_DESC.size)
                batch = list(PAGE_DESC.iter_unpack(handle.read(min(DESC_BATCH, count - number) * PAGE_DESC.size)))
            offset, length, flags, _ = batch[number % DESC_BATCH]
            if offset <= 0:  # crash treats a zero offset as a page the dump does not hold
                missing += 1
                _end_run(ranges, run, block_size)
                run = None
                continue
            kinds = flags & (ZLIB | LZO | SNAPPY | ZSTD)
            if kinds & ZSTD:
                raise LimeFormatError("the kdump has zstd-compressed pages, which are not read")
            if kinds not in (0, ZLIB, SNAPPY, LZO) or not 0 < length <= block_size or (not kinds and length != block_size):
                raise LimeFormatError(f"kdump page descriptor {number} (page frame {pfn:#x}) is malformed")
            if offset + length > size:
                raise LimeFormatError(f"kdump page descriptor {number} points past the end of the file")
            if run is not None and pfn == run[1] + 1:
                run[1] = pfn
                continue
            _end_run(ranges, run, block_size)
            if len(ranges) >= MAX_RANGES:
                raise LimeFormatError(f"the kdump has more than {MAX_RANGES:,} runs of dumped pages")
            run = [pfn, pfn, number]
        _end_run(ranges, run, block_size)
    if missing:
        warnings.append(f"{missing:,} dumped pages have no data in the file (descriptor offset zero) and are left out")
    if not ranges:
        raise LimeFormatError("the kdump holds no dumped pages")
    return path, ranges, warnings, KdumpStore(path, block_size, desc_base, flat)
