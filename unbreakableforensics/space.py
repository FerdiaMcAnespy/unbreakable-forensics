"""Free-space checks shared by the capture, the command line and the window.

Every figure here is an estimate and is said to be one where it is shown. A full disk in the middle of a capture
loses the capture, so the capture refuses to start without room; the analysis commands refuse a folder on a
disk that cannot hold their estimate. Free space that cannot be read is not a refusal: it is unknown.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

MIB = 1024 * 1024
ANALYSIS_ESTIMATE = "64 MiB plus a tenth of the image's size"
CAPTURE_ESTIMATE = "the phone's System RAM plus one sixteenth and 64 MiB"


def analysis_space_needed(image_bytes: int) -> int:
    """A conservative guess of what an analysis command writes: 10 per cent of the image plus 64 MiB.

    The largest outputs are the per-page tables of ``survey`` and ``ram-map``. This is a guess, not a
    measurement; the measured size on one emulator capture is recorded in docs/gui/README.md.
    """
    return 64 * MIB + image_bytes // 10


def capture_space_needed(system_ram_bytes: int) -> int:
    """Room for the image alone: System RAM (from /proc/iomem) plus one sixteenth for the LiME headers and
    anything the collector adds, plus 64 MiB for the records beside it."""
    return system_ram_bytes + system_ram_bytes // 16 + 64 * MIB


def free_bytes(folder: str | os.PathLike, disk_usage=None) -> int | None:
    """Free space on the disk that holds ``folder`` (or its nearest existing parent); None when it cannot be read."""
    path = Path(folder).absolute()
    for candidate in (path, *path.parents):
        if candidate.is_dir():
            try:
                return (disk_usage or shutil.disk_usage)(candidate).free
            except OSError:
                return None
    return None


def free_space_problem(folder: str | os.PathLike, needed_bytes: int, estimate: str,
                       disk_usage=None) -> str | None:
    """A sentence saying there is not room for ``needed_bytes`` where ``folder`` is, or None (room, or unknown)."""
    free = free_bytes(folder, disk_usage)
    if free is None or free >= needed_bytes:
        return None
    return (f"not enough free space for {folder}: {free / MIB:,.0f} MiB free, about {needed_bytes / MIB:,.0f} MiB "
            f"needed (an estimate: {estimate})")
