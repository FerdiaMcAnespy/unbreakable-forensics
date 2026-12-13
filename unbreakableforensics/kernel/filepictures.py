"""The file-cache pages of picture files, with each page's place in its file, from the kernel's records.

A file the phone has read keeps its pages in the page cache, one page frame for
each page of the file. Those frames are seldom next to each other in physical
memory, so carving across them mixes files. The kernel records, for every
page-cache frame, the file it belongs to (``page->mapping``, an
``address_space`` whose ``host`` is the inode) and the page's place in that
file (``page->index``): ``include/linux/mm_types.h`` at v6.1,
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/include/linux/mm_types.h?h=v6.1.
``pages.classify`` already keeps ``mapping`` per frame; this module keeps the
files whose path ends in a picture extension and reads each frame's index
(through its head page for a compound tail, ``codepages._page``), so that
``carve.rebuild_pictures`` can put the pages back in order. A frame whose record
now names another file is counted, not used.
"""

from __future__ import annotations

import collections

PICTURE_EXTENSIONS = (".jpg", ".jpeg", ".png", ".webp", ".gif", ".heic", ".heif")


def gather(pm, ctx, paths, page_of) -> list[dict]:
    """[{path, inode, size, pages: {index: physical address}, mismatched}] for the picture files in the cache.

    shortcut: files are chosen by the path's extension, so a picture with no path found (deleted, or a dentry
    no longer cached) is missed; read each mapping's index-0 page for a signature if that matters."""
    host_off = ctx.p.offset("address_space", "host")
    frames = collections.defaultdict(list)
    for pfn, mapping in pm.mapping_of.items():
        frames[mapping].append(pfn)
    found = []
    for mapping, pfns in frames.items():
        host = ctx.u64(mapping + host_off)
        if not host:
            continue
        summary = paths.inode_summary(host)
        path = summary.get("path") or ""
        if not path.lower().endswith(PICTURE_EXTENSIONS):
            continue
        pages, mismatched = {}, 0
        for pfn in sorted(pfns):
            record = page_of(pfn)
            if record is None or record[0] != mapping or record[1] in pages:
                mismatched += 1
                continue
            pages[record[1]] = pfn * ctx.frame
        found.append({"path": path, "inode": summary.get("inode"), "size": summary.get("size"), "pages": pages,
                      "mismatched": mismatched})
    return found


def picture_files(image, kallsyms_text=None, btf_data=None) -> tuple[list[dict], int]:
    """(the picture files in the page cache, the kernel's page size); raises ProfileError when not readable."""
    from . import codepages, files, pages
    from . import profile as profile_mod
    from .memory import PhysicalMemory
    from .rammap import supported

    profile = profile_mod.build(PhysicalMemory(image), kallsyms_text, btf_data)
    supported(profile)
    pm, ctx = pages.classify(profile)
    offsets = codepages.Offsets(ctx.p)
    if None in (offsets.mapping, offsets.index, offsets.compound_head):
        raise profile_mod.ProfileError("the profile has no page.mapping, page.index or page.compound_head, so "
                                       "the file-cache pages cannot be put in order")
    found = gather(pm, ctx, files.PathResolver(ctx), lambda pfn: codepages._page(ctx, offsets, pfn))
    return found, ctx.frame
