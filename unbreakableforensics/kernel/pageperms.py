"""Kernel page permissions read from the kernel's own page tables.

An attacker can leave kernel code as it is and change the permissions in the page tables instead, for example to
make read-only data writable or data executable. PageDumper records such changes on a running system by reading
page table entries (Parida and Das, 2021, https://link.springer.com/article/10.1007/s10207-020-00520-9; abstract
read only). The clean-kernel comparison (textcmp.py) compares the bytes of kernel code and does not see a change
of this kind. This check reads the permissions from the image.

What is read: every mapping under the kernel's top-level table (``swapper_pg_dir`` on arm64, ``init_top_pgt`` on
x86_64), with the permissions the walk in arch.py or memory.py combines across the levels. Each listed row is one
of five words:

- "as expected": inside a text or read-only section of the clean build, with the permissions that section predicts;
- "writable and executable": the kernel can both write and run the mapping;
- "differs from the clean build": inside a text or read-only section of the clean build, and the mapping is looser
  than that section (writable where the section is read-only, or executable where it is not executable);
- "not compared": no clean kernel was given, the section is not in it, the clean build marks the section writable,
  the mapping is stricter than the section (not executable where the section's flags say executable, as Linux 6.1
  on arm64 maps the code in ``.rodata.text`` on purpose), or the row is another mapping of the kernel image's
  physical pages (the linear map's copy), for which no rule is written yet;
- "unknown": a table could not be read, so the range under it was not read; a table maps memory outside the
  image's memory as writable and executable, so the whole table is taken as read while it changed during the copy
  and none of its leaves is compared (a page-table page freed and reused under a live capture reads as a table of
  random words; dress rehearsal); or a mapping inside the kernel image's addresses
  points outside the image's memory.

A mapping outside the image's memory that is not writable and executable is counted (a kernel can map device or
reserved memory the image does not hold; a paused copy of the emulator has such mappings) and, outside the kernel
image's addresses, not listed.

Mappings outside the kernel image that are not writable and executable are counted and not listed. Adjacent
mappings with the same result are joined into one row. Every row is an indicator to investigate or a record of
what was read, never proof: a kernel can map memory writable and executable for its own reasons, and a row that
no source explains is "not explained". An empty list is never reported as a clean result. A change of permissions
that was made, used and put back before the capture leaves nothing here. Standard library only.
"""

from __future__ import annotations

import itertools

from . import arch as arch_mod
from .syscalls import FOUND, NONE_FOUND, NOT_PROOF, OWN_KERNEL, UNKNOWN

AS_EXPECTED = "as expected"
WRITABLE_EXECUTABLE = "writable and executable"
DIFFERS = "differs from the clean build"
NOT_COMPARED = "not compared"
RESULTS = (AS_EXPECTED, WRITABLE_EXECUTABLE, DIFFERS, NOT_COMPARED, UNKNOWN)
DIFFERS_TEXT = "permissions differ from the clean build's section"
NO_CLEAN = "no clean kernel was given"
NOT_ACCEPTED = "the clean kernel was not accepted as this capture's build, so its sections are not used"
NOT_IN_CLEAN = "no section of the clean kernel covers this address"
SECTION_WRITABLE = "the clean build marks this section writable, so no permission is predicted for it"
STRICTER = ("stricter than the clean build's section: mapped not executable where the section's flags say "
            "executable. A kernel can map code it never runs through this mapping read-only and not executable on "
            "purpose (Linux 6.1 on arm64 does so for .rodata.text), so this is not counted as a difference")
OTHER_MAPPING = ("another mapping of the kernel image's physical pages; the rule for it is not written, so it is "
                 "listed and not compared")
TORN_TABLE = ("table read during the copy points outside the image: not compared. A leaf of this table maps "
              "memory outside the image's memory as writable and executable, so the table is taken as changed "
              "while it was copied and every leaf of it is unknown")
OUTSIDE_LEAF = "the physical address is outside the image's memory: not compared"
HEAD_UNMAPPED = ("in the kernel image's header (_text to _stext), which arm64 does not map as part of the image "
                 "(map_kernel maps from _stext: "
                 "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/arch/arm64/mm/mmu.c?h=v6.1), "
                 "so vmalloc can hand these addresses out; the section's permissions do not apply")
HEAD_EXECUTABLE = ("executable in the kernel image's header (_text to _stext), which arm64 does not map as part of "
                   "the image, so this is not part of the kernel image, not explained (no other check compares it)")
NOT_EXPLAINED = "not explained: no source yet names this as a normal writable and executable kernel mapping"
MAX_ROWS = 5000
FILE = "kernel-page-permissions.csv"
COLUMNS = ("result", "virtual_start", "virtual_end", "physical_address", "bytes", "mappings", "level", "writable",
           "executable", "section", "expected", "ram_map_class", "reason")
LIMITS = (
    "Only the page table entries in the image are read. Processor state that changes what they mean (SCTLR_EL1.WXN, "
    "TCR_EL1.HPD1 and hardware dirty-state management on arm64; CR0.WP and IA32_EFER.NXE on x86_64) is not in the "
    "image and is taken as Linux sets it.",
    "A kernel may map memory writable and executable for its own reasons, and the linear map's copy of kernel text "
    "may differ from the text mapping by design, so a row is an indicator to investigate or a record of what was "
    "read. A row that no source explains is not explained.",
    "A change of permissions that was made, used and put back before the capture leaves nothing for this check.",
    "The RAM map class is that of the first page of the row.",
)


def _permissions(writable: bool, executable: bool) -> str:
    return (("writable" if writable else "read-only") + " and "
            + ("executable" if executable else "not executable"))


def _judge(va, end, writable, executable, in_image, expected, not_compared):
    """(result, section names, expected permissions, reason) for one mapping that is listed."""
    both = writable and executable
    if not in_image:
        return (WRITABLE_EXECUTABLE, "", "", NOT_EXPLAINED) if both else (NOT_COMPARED, "", "", OTHER_MAPPING)
    if expected is None:
        if both:
            return WRITABLE_EXECUTABLE, "", "", f"{NOT_EXPLAINED}; not compared with a clean build: {not_compared}"
        return NOT_COMPARED, "", "", not_compared
    over = [item for item in expected if item[1] < end and va < item[2]]
    names = ", ".join(item[0] for item in over)
    compared = [item for item in over if not item[3]]
    if compared:
        wanted = "; ".join(sorted({_permissions(False, item[4]) for item in compared}))
        # Only a loosening is a difference; a mapping stricter than the section's flags is not compared.
        differing = [item for item in compared if writable or (executable and not item[4])]
        if differing:
            return (DIFFERS, names, wanted,
                    f"{DIFFERS_TEXT} ({', '.join(item[0] for item in differing)}; expected from "
                    f"{differing[0][5]}): found {_permissions(writable, executable)}")
        stricter = [item[0] for item in compared if item[4] and not executable]
        if stricter:
            return (NOT_COMPARED, names, wanted,
                    f"{STRICTER} ({', '.join(stricter)}): found {_permissions(writable, executable)}")
        return AS_EXPECTED, names, wanted, ""
    if both:
        return WRITABLE_EXECUTABLE, names, "", NOT_EXPLAINED
    return NOT_COMPARED, names, "", SECTION_WRITABLE if over else NOT_IN_CLEAN


def check(arch, memory, root_pa: int, *, expected=None, not_compared: str = NO_CLEAN, image=None, image_phys=None,
          classify=None, row_cap: int = MAX_ROWS, in_memory=None,
          unmapped_head=None) -> tuple[dict, list[dict]]:
    """(check section, rows) for the kernel half of the page tables under ``root_pa``.

    ``expected`` is a list of ``(name, start, end, writable, executable, source)`` at the capture's virtual
    addresses (cleanref.expected_permissions with the slide added), or None when no clean kernel can be used, with
    the reason in ``not_compared``. ``image`` and ``image_phys`` are the kernel image's virtual and physical
    ``(start, end)``. ``classify`` gives the RAM map's class for a physical address. ``in_memory`` tells whether a
    physical address is in the image's memory; a table with a writable and executable leaf outside it is unknown
    as a whole (TORN_TABLE). ``unmapped_head`` is the ``(start, end)`` of the image's header that the kernel does
    not map as part of the image (arm64): a mapping wholly inside it is not compared with a section (it is not
    the image, so "as expected" would be as wrong as "differs"), and one that is writable and executable stays an
    indicator. One that is executable is compared by no other check, so it is listed as
    differing, with HEAD_EXECUTABLE as its reason."""
    try:
        mappings = arch.kernel_mappings(memory, root_pa)
        first = next(mappings, None)
    except arch_mod.ArchitectureError as error:
        return _unknown(str(error)), []
    counts = {name: 0 for name in ("mappings", "bytes", "writable_and_executable", "as_expected", "differs",
                                   "differs_writable_and_executable", "not_compared", "unknown", "not_listed",
                                   "outside_image", "torn_tables", "torn_indicator_leaves")}
    key_of = {AS_EXPECTED: "as_expected", WRITABLE_EXECUTABLE: "writable_and_executable", DIFFERS: "differs",
              NOT_COMPARED: "not_compared"}
    listed: dict[bool, list[dict]] = {True: [], False: []}  # indicator rows first, so a cap never drops them
    made = {True: 0, False: 0}  # rows of each kind, kept or not: neither list ever holds more than the cap
    last = None

    def add(result, va, pa, size, level, writable, executable, section, wanted, cls, reason):
        nonlocal last
        same = (result, level, writable, executable, section, wanted, cls, reason)
        if (last is not None and last["_same"] == same and last["_end"] == va
                and (pa is None or last["_pa_end"] == pa)):
            last["_end"] += size
            last["bytes"] += size
            last["mappings"] += 1
            if pa is not None:
                last["_pa_end"] += size
            return
        last = {"result": result, "_start": va, "_end": va + size, "_pa": pa,
                "_pa_end": None if pa is None else pa + size, "bytes": size, "mappings": 1, "level": level,
                "writable": writable, "executable": executable, "section": section, "expected": wanted,
                "ram_map_class": cls, "reason": reason, "_same": same}
        indicator = result in (WRITABLE_EXECUTABLE, DIFFERS)
        made[indicator] += 1
        if len(listed[indicator]) < row_cap:
            listed[indicator].append(last)

    def judge(va, pa, size, level, writable, executable, outside=False):
        end = va + size
        both = writable and executable
        in_image = image is not None and va < image[1] and image[0] < end
        other = (not in_image and image_phys is not None and pa < image_phys[1] and image_phys[0] < pa + size)
        if outside and (both or in_image or other):
            counts["unknown"] += 1
            add(UNKNOWN, va, pa, size, level, writable, executable, "", "",
                classify(pa) if classify is not None else "", OUTSIDE_LEAF)
            return
        counts["mappings"] += 1
        counts["bytes"] += size
        if not (both or in_image or other):
            counts["not_listed"] += 1
            return
        result, section, wanted, reason = _judge(va, end, writable, executable, in_image, expected, not_compared)
        if (in_image and not both and unmapped_head is not None
                and unmapped_head[0] <= va and end <= unmapped_head[1]):
            # An executable page here is compared by nothing else, so it is reported (review point 6).
            result, wanted, reason = (DIFFERS, "", HEAD_EXECUTABLE) if executable else (NOT_COMPARED, "", HEAD_UNMAPPED)
        if both and other and not in_image:
            reason = f"{reason}; {OTHER_MAPPING}"
        counts[key_of[result]] += 1
        if result == DIFFERS and both:  # the row keeps the more specific word; this count says it is also both
            counts["differs_writable_and_executable"] += 1
        add(result, va, pa, size, level, writable, executable, section, wanted,
            classify(pa) if classify is not None else "", reason)

    def flush(table):
        outside = [in_memory is not None and not in_memory(leaf[1]) for leaf in table]
        counts["outside_image"] += sum(outside)
        if not any(gone and leaf[4] and leaf[5] for gone, leaf in zip(outside, table)):
            for gone, leaf in zip(outside, table):
                judge(*leaf, outside=gone)
            return
        counts["torn_tables"] += 1
        counts["unknown"] += len(table)
        # The torn-table rule stands, but one bad entry must not hide a real change in the same table: count the
        # leaves inside the image's memory that would have been writable and executable or differing.
        for gone, (va, pa, size, level, writable, executable) in zip(outside, table):
            in_image = image is not None and va < image[1] and image[0] < va + size
            if not gone and ((writable and executable) or (in_image and _judge(
                    va, va + size, writable, executable, True, expected, not_compared)[0] == DIFFERS)):
                counts["torn_indicator_leaves"] += 1
        for va, pa, size, level, writable, executable in table:
            add(UNKNOWN, va, pa, size, level, writable, executable, "", "",
                classify(pa) if classify is not None else "", TORN_TABLE)

    # Leaves of one table come one after another in the walk; a group is the leaves of one level whose addresses
    # fall in one table's span. shortcut: blocks and tables below them in one table split it into several groups.
    entries = (1 << getattr(arch, "page_shift", 12)) // 8
    table, key = [], None
    for va, pa, size, level, writable, executable, note in itertools.chain(() if first is None else (first,),
                                                                           mappings):
        if pa is None:
            flush(table)
            table, key = [], None
            counts["unknown"] += 1
            add(UNKNOWN, va, None, size, level, None, None, "", "", "", note)
            continue
        if (level, va // (size * entries)) != key:
            flush(table)
            table, key = [], (level, va // (size * entries))
        table.append((va, pa, size, level, writable, executable))
    flush(table)

    rows = [_row(item) for item in (listed[True] + listed[False])[:row_cap]]
    indicators, rows_total = len(listed[True]), made[True] + made[False]
    if not counts["mappings"]:
        section = _unknown("no kernel mapping was read"
                           + (f"; {counts['unknown']:,} tables could not be read" if counts["unknown"] else ""))
        section.update(counts=counts, rows_total=rows_total)
        return section, rows
    status = FOUND if made[True] else NONE_FOUND  # not the kept rows: a cap must never hide an indicator
    judged = "" if not counts["unknown"] else (
        f"; {counts['unknown']:,} not judged ({counts['torn_indicator_leaves']:,} of them in tables read during the "
        "copy read as writable and executable or as differing from the clean build, so a real permission change "
        "there may be hidden)")
    summary = (f"{status}{judged}: {counts['writable_and_executable']:,} kernel mappings writable and executable; "
               f"{counts['differs']:,} with permissions that differ from the clean build's section "
               f"({counts['differs_writable_and_executable']:,} of these are also writable and executable); {counts['as_expected']:,} as expected; "
               f"{counts['not_compared']:,} not compared; {counts['unknown']:,} unknown (a table could not be read, a "
               f"table read during the copy points outside the image ({counts['torn_tables']:,} tables), or a "
               f"kernel image address maps outside the image); {counts['outside_image']:,} kernel mappings point "
               "outside the image's memory; "
               f"{counts['mappings']:,} kernel mappings read")
    notes = [f"{counts['not_listed']:,} kernel mappings outside the kernel image are not writable and executable; "
             "they are counted and not listed", *LIMITS]
    if expected is None:
        notes.insert(0, f"No row was compared with a clean build: {not_compared}.")
    if rows_total > row_cap:
        notes.append(f"{rows_total:,} rows; the first {row_cap:,} are written, the writable and executable rows and "
                     "the rows that differ first")
    return {"status": status, "summary": summary, "result": summary, "reason": "",
            "indicators": [{key: row[key] for key in ("result", "virtual_start", "virtual_end", "physical_address",
                                                      "bytes", "level", "section", "ram_map_class", "reason")}
                           for row in rows[:indicators]][:200],
            "counts": counts, "rows_total": rows_total, "file": FILE, "words": list(RESULTS), "notes": notes,
            "sentences": [NOT_PROOF, OWN_KERNEL]}, rows


def _unknown(reason: str) -> dict:
    return {"status": UNKNOWN, "summary": f"{UNKNOWN} ({reason})", "result": f"{UNKNOWN} ({reason})",
            "reason": reason, "indicators": [], "counts": {}, "rows_total": 0, "file": FILE,
            "words": list(RESULTS), "notes": list(LIMITS), "sentences": [NOT_PROOF, OWN_KERNEL]}


def _yes_no(value) -> str:
    return "" if value is None else ("yes" if value else "no")


def _row(item: dict) -> dict:
    return {"result": item["result"], "virtual_start": f"{item['_start']:#x}", "virtual_end": f"{item['_end']:#x}",
            "physical_address": "" if item["_pa"] is None else f"{item['_pa']:#x}", "bytes": item["bytes"],
            "mappings": item["mappings"], "level": item["level"], "writable": _yes_no(item["writable"]),
            "executable": _yes_no(item["executable"]), "section": item["section"], "expected": item["expected"],
            "ram_map_class": item["ram_map_class"], "reason": item["reason"]}


def csv_rows(rows):
    yield list(COLUMNS)
    for row in rows:
        yield [row[column] for column in COLUMNS]


def run(profile, ctx, pm=None, clean=None, text_result=None) -> tuple[dict, list[dict]]:
    """The check for one capture inside ram-map. ``clean`` is the clean kernel reference when one was given, and
    ``text_result`` the result of its comparison, which holds the slide when the reference was accepted."""
    from . import cleanref

    expected, why = None, NO_CLEAN
    if clean is not None:
        slide = (text_result or {}).get("slide")
        if slide is None:
            why = NOT_ACCEPTED
        else:
            expected = [(name, start + slide, end + slide, writable, executable, source)
                        for name, start, end, writable, executable, source in cleanref.expected_permissions(clean)]
    symbols = profile.symbols
    image = image_phys = None
    if "_text" in symbols and "_end" in symbols:
        image = (symbols["_text"], symbols["_end"])
        image_phys = (profile.image_pa(image[0]), profile.image_pa(image[1]))
    classify = None if pm is None else (lambda pa: pm.name(pa >> pm.shift))
    head = None
    if image is not None and getattr(ctx.arch, "name", "") == "arm64" and "_stext" in symbols:
        head = (symbols["_text"], symbols["_stext"])
    return check(ctx.arch, ctx.memory, ctx.cr3, expected=expected, not_compared=why, image=image,
                 image_phys=image_phys, classify=classify, in_memory=getattr(ctx.memory, "contains", None),
                 unmapped_head=head)


def markdown(section: dict | None) -> list[str]:
    """The lines ram-map.md gives this check: the summary, the count of each word and the limits."""
    if not isinstance(section, dict) or "words" not in section:
        return []
    counts = section.get("counts") or {}
    lines = ["## Kernel page permissions", "",
             "Read from the kernel's own page tables (`kernel-page-permissions.csv`). " + section.get("summary", ""),
             ""]
    if counts:
        lines += ["| Result | Mappings |", "|---|---:|",
                  f"| writable and executable | {counts.get('writable_and_executable', 0):,} |",
                  f"| differs from the clean build | {counts.get('differs', 0):,} |",
                  f"| as expected | {counts.get('as_expected', 0):,} |",
                  f"| not compared | {counts.get('not_compared', 0):,} |",
                  f"| unknown | {counts.get('unknown', 0):,} |", ""]
    mark = (section.get("capture_trust") or {}).get("mark")
    if mark:
        lines += [f"Capture trust: {mark}.", ""]
    lines += [f"- {note}" for note in section.get("notes") or []]
    lines += [f"- {sentence}" for sentence in section.get("sentences") or []]
    lines.append("")
    return lines
