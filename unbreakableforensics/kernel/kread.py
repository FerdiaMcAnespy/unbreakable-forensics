"""Read kernel virtual memory from a capture: page tables first, the kernel image copy as a fallback.

Shared by the exception vector check and the clean-kernel build verification.
"""

from __future__ import annotations

import struct


class KernelReader:
    """Read kernel memory through the page tables; for kernel image addresses, fall back to the image copy.

    ``ctx`` is a ``pages.PageContext`` (or anything with ``read_kva``), or None when the page tables cannot be
    used; then only image-copy reads (``image=True``) can succeed.
    """

    def __init__(self, profile, ctx):
        self.profile = profile
        self.ctx = ctx

    def read(self, va: int, length: int, image: bool = False) -> bytes | None:
        if self.ctx is not None:
            data = self.ctx.read_kva(va, length)
            if data is not None and len(data) == length:
                return data
        if not image:
            return None
        try:
            data = self.profile.memory.read(self.profile.image_pa(va), length)
        except (ValueError, KeyError, TypeError):
            return None
        return data if data is not None and len(data) == length else None

    def u64(self, va: int, image: bool = False) -> int | None:
        data = self.read(va, 8, image)
        return None if data is None else struct.unpack("<Q", data)[0]

    def u32(self, va: int, image: bool = False) -> int | None:
        data = self.read(va, 4, image)
        return None if data is None else struct.unpack("<I", data)[0]

    def kva(self, va: int) -> int | None:
        translate = getattr(self.ctx, "kva", None)
        if translate is None:
            return None
        try:
            return translate(va)
        except (ValueError, KeyError):
            return None
