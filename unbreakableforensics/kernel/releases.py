"""Which Linux releases the kernel analysis accepts, and on what evidence: the one table every check asks.

Before this table the same knowledge sat in six places (profile.SUPPORTED_RELEASES, the refusal texts in
rammap.py and cli.py, the window's requirement check and its text match on the refusal, and the layout
checks in hooktables.py and vectors.py).  adds 6.6, 5.10 and 6.12 here, each as "experimental,
synthetic only" until a capture of that release has been checked.
"""

from __future__ import annotations

PHONE = "checked on a phone"
SYNTHETIC = "experimental, synthetic only"

# (release prefix, memory region structure, evidence, where it was checked)
RELEASES = (
    ("6.1.", "maple", PHONE, "Pixel 6a (android14-6.1)"),
    ("5.15.", "list", PHONE, "OnePlus 11 (vendor 5.15)"),
    # an earlier session: read against the v6.6 source and Google's android15-6.6 build 16736937
    # x86_64 emulator captures of 6.6 (Android 15 and 16 images) were analysed; no phone.
    ("6.6.", "maple", SYNTHETIC, "synthetic tests, the readiness report on GKI build 16736937 and x86_64 emulator "
     "captures; no phone capture"),
    # android13-5.10 GKI build 17126803. android12-5.10 GKI kernels are built without
    # CONFIG_DEBUG_INFO_BTF, so the tool cannot read them.
    ("5.10.", "list", SYNTHETIC, "synthetic tests and the readiness report on GKI android13-5.10 build 17126803 "
     "(android12-5.10 kernels have no BTF); no capture of any kind"),
    # android16-6.12 GKI build 16367734; the LSM part of the hook tables is unknown there.
    ("6.12.", "maple", SYNTHETIC, "synthetic tests, the readiness report on GKI android16-6.12 build 16367734 and "
     "an x86_64 emulator capture (Android 17 image); the LSM hooks are not read; no phone capture"),
    # Ubuntu 24.04's 6.8.0-147-generic under QEMU, x86_64. The release table was the only
    # refusal; offsets come from the capture's own BTF. The fixed values the tool keeps are as in 6.6: page_type
    # (v6.8 include/linux/page-flags.h lines 931-937) and vmap_area_list with vmap_area_root (v6.8 mm/vmalloc.c
    # lines 734-735; 6.9 replaces them with per-node trees, and arm64's page array moves in 6.9, kernel/arch.py).
    ("6.8.", "maple", SYNTHETIC, "synthetic tests and one QEMU Linux capture (Ubuntu 24.04, 6.8.0-147-generic, "
     "x86_64); no Android emulator or phone capture"),
)

# The hook table and exception vector layouts were read against this release's source only.
LAYOUT_VERIFIED = "6.1."

# page->page_type values. Linux 5.10 still has PG_kmemcg at 0x200, so PG_table and PG_guard sit one bit higher
# (https://raw.githubusercontent.com/torvalds/linux/v5.10/include/linux/page-flags.h lines 716-720, the same in
# Android's android13-5.10); from 5.11 PG_kmemcg is gone (v5.15 lines 718-721, v6.1 lines 940-943, v6.6 lines
# 920-923).
PAGE_TYPES = {"buddy": 0x80, "offline": 0x100, "table": 0x200, "guard": 0x400}
PAGE_TYPES_BEFORE_5_11 = {"buddy": 0x80, "offline": 0x100, "kmemcg": 0x200, "table": 0x400, "guard": 0x800}


def page_types(release: str) -> dict:
    """The page_type values for a kernel release; the 5.11-on values when the release cannot be parsed."""
    try:
        major, minor = (int(part) for part in release.split(".")[:2])
    except ValueError:
        return dict(PAGE_TYPES)
    return dict(PAGE_TYPES_BEFORE_5_11 if (major, minor) < (5, 11) else PAGE_TYPES)


# The first words of every refusal line; the window recognises a refusal by them (gui/core.py).
REFUSAL_LEAD = "the kernel analysis supports"


def find(release: str) -> tuple | None:
    """The table row for a kernel release string, or None when the release is not accepted."""
    for row in RELEASES:
        if release.startswith(row[0]):
            return row
    return None


def accepted() -> str:
    """The accepted releases in words, such as "Linux 6.1 and 5.15"."""
    names = [row[0].rstrip(".") for row in RELEASES]
    return "Linux " + (" and ".join(names) if len(names) < 3 else ", ".join(names[:-1]) + " and " + names[-1])


PHONE_ARCH = "arm64"  # both phones the PHONE rows were checked on are arm64


def support(release: str, architecture: str | None = None) -> dict:
    """What the outputs record about a release: whether it is accepted, and on what evidence. With the capture's
    ``architecture``, a release checked on a phone is marked when this capture is of another architecture (an
    x86_64 emulator running a phone-checked release has not itself been checked on a phone)."""
    row = find(release)
    found = {"release": release, "accepted": row is not None, "evidence": row[2] if row else "",
             "checked_on": row[3] if row else ""}
    if architecture is not None:
        found["architecture"] = architecture
        found["architecture_checked"] = bool(row) and row[2] == PHONE and architecture == PHONE_ARCH
    return found


def refusal_line() -> str:
    """The line printed when a kernel step refuses a release; it starts with REFUSAL_LEAD."""
    return (f"{REFUSAL_LEAD} {accepted()} on x86_64 and arm64 so far (and, as experimental, arm64 with "
            "16 KiB pages, 32-bit ARM and 32-bit x86); the plain search commands (scan, survey, "
            "sms) still work on this image")
