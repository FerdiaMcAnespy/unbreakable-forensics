"""Write a synthetic run folder, its viewer bundle and a matching LiME image for the Rust tests.

Usage: python viewer/tests/make_fixture.py OUT_FOLDER [--rich [--phone] [--kernel-text] [--indicators]]
Prints the bundle path and the image path. Synthetic data only: the phone numbers
are in the 07700 900 range Ofcom keeps for drama, and every value is made up.
--rich adds keyboard, clipboard, login, SMS, process, mapping and app-memory rows
so every view of the viewer has something to show. --phone (with --rich) also
makes a synthetic phone storage run (an SMS database, Wi-Fi settings and a
Bluetooth file in a reiko_acquisition style Dump/ archive) and links it with
the RAM run, so the Phone storage and RAM and storage views have rows.
--kernel-text (with --rich) adds what ram-map writes with a clean kernel: a kernel_text
check, kernel-text-differences.csv, kernel-text.json and the kernel image offset in
ram-map.json, plus an exception vector indicator and a flagged system call entry, so
the Kernel code view and the Threat checks view's Go to have rows (bundle format /6), and
one changed code page in a process with its bytes before and after, for the code view
(bundle format /10), and three kernel page-permission rows with their check (bundle format /11).
--rich also writes the 1.19.0 per-process columns (start time, parent chain and
started-from file), open-files.csv and one hidden process check row, so the
per-process page has every kind of value to show (bundle format /7).
--indicators (with --rich) adds an indicator-matches.json from a ram-map run (two hits, one of them
by name only) and one from an app-memory run (one domain hit) with invented indicator values, so the
per-process page has hits to show (bundle format /9).
The kernel addresses and words are made up; the RAM words of the hook are also
written into the image at the physical address the offset gives.
"""

import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

from unbreakableforensics import bundle

LIME_MAGIC = 0x4C694D45


def write_csv(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def put(body, at, text):
    data = text.encode("ascii")
    body[at:at + len(data)] = data


def _module_checks():
    """The module section the tool really writes (one area at no listed module)."""
    from unbreakableforensics.kernel import modcheck
    from unbreakableforensics.kernel.modules import Module
    from unbreakableforensics.kernel.vmalloc import VM_ALLOC, VmArea
    modules = [Module("wlan", 0xFFFF800000000000, 0x1000, 0x4000)]
    areas = [VmArea(0x1000, 0x5000, VM_ALLOC, "module_alloc+0x40", [1]),
             VmArea(0x9000, 0xD000, VM_ALLOC, "module_alloc+0x40", [1])]
    return modcheck.check_modules(areas, modules, {"supported": True}, True)


def phone_run(out):
    """A synthetic phone storage run, read with phone-process from a Dump/data tar."""
    import sqlite3
    import tarfile
    from unbreakableforensics.phone import process
    root = Path(out) / "phone-src" / "Dump" / "data"
    dbdir = root / "data" / "com.android.providers.telephony" / "databases"
    dbdir.mkdir(parents=True)
    db = sqlite3.connect(dbdir / "mmssms.db")
    db.execute("CREATE TABLE sms (_id INTEGER, thread_id INTEGER, address TEXT, date INTEGER, date_sent INTEGER,"
               " type INTEGER, read INTEGER, body TEXT)")
    db.executemany("INSERT INTO sms VALUES (?,?,?,?,?,?,?,?)", [
        (1, 1, "+447700900111", 1793524500000, 0, 1, 1, "Running late, see you at the station"),
        (2, 1, "+447700900111", 1793524590000, 0, 2, 1, "Ok"),
        (3, 2, "+447700900333", 1793600000000, 0, 1, 1, "Only kept on storage"),
    ])
    db.commit()
    db.close()
    wifi = root / "misc" / "apexdata" / "com.android.wifi"
    wifi.mkdir(parents=True)
    (wifi / "WifiConfigStore.xml").write_text(
        "<?xml version='1.0' encoding='utf-8'?><WifiConfigStoreData><NetworkList><Network><WifiConfiguration>"
        "<string name=\"SSID\">&quot;SyntheticNet&quot;</string><string name=\"PreSharedKey\">&quot;"
        "synthetic-key&quot;</string></WifiConfiguration></Network></NetworkList></WifiConfigStoreData>",
        encoding="utf-8")
    archive = Path(out) / "extraction.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(Path(out) / "phone-src" / "Dump", arcname="Dump")
    return Path(process.process(archive, Path(out) / "phone-run")["out"])


# Kernel image offset for --kernel-text: virtual 0xffffffc008000000 is physical 0x400000 (range 1).
KIMAGE_VIRTUAL = 0xFFFFFFC008000000
KIMAGE_PHYSICAL = 0x400000
HOOK_VIRTUAL = KIMAGE_VIRTUAL + 0x1000
VECTOR_TARGET = KIMAGE_VIRTUAL + 0x1800
TEXT_COLUMNS = ("region", "address", "physical_address", "length", "symbol", "symbol_offset", "at_function_start",
                "result", "kind", "mechanism_note", "clean_hex", "predicted_hex", "ram_hex", "ram_sha256",
                "hook_shape", "hook_target", "hook_target_class", "page_table_copy_differs", "change_shape")
# Clean: STP X29, X30 to the stack with pre-index write-back, MOV X29, SP, then two NOPs.
# RAM: LDR X17, #8, BR X17 and an 8-byte literal (KernelPatch's literal jump shape).
CLEAN_WORDS = (0xA9BF7BFD, 0x910003FD, 0xD503201F, 0xD503201F)
HOOK_WORDS = (0x58000051, 0xD61F0220, 0x00401000, 0xFFFFFFC0)
NOP = 0xD503201F


def words_hex(words):
    return b"".join(struct.pack("<I", w) for w in words).hex()


def kernel_text(folder, checks, body, base):
    """The kernel_text outputs of ram-map with a clean kernel (synthetic)."""
    import hashlib
    hook = b"".join(struct.pack("<I", w) for w in HOOK_WORDS)
    at = KIMAGE_PHYSICAL + (HOOK_VIRTUAL - KIMAGE_VIRTUAL) - base
    body[at:at + len(hook)] = hook
    long_clean = [NOP] * 16
    long_ram = [NOP] * 5 + [0xD503233F] + [NOP] * 10
    rows = [
        {"region": "kernel text", "address": f"0x{KIMAGE_VIRTUAL + 0x4000:016x}",
         "physical_address": hex(KIMAGE_PHYSICAL + 0x4000), "length": 128, "symbol": "do_alternative",
         "symbol_offset": 16, "at_function_start": "no",
         "result": "not explained (mechanism not yet modelled: alternatives)", "kind": "changed",
         "mechanism_note": "at a site of alternatives, which this version does not predict",
         "clean_hex": words_hex(long_clean), "predicted_hex": words_hex(long_clean), "ram_hex": words_hex(long_ram),
         "ram_sha256": "cd" * 32, "hook_shape": "", "hook_target": "", "hook_target_class": "",
         "page_table_copy_differs": "no", "change_shape": ""},
        {"region": "kernel text", "address": f"0x{HOOK_VIRTUAL:016x}",
         "physical_address": hex(KIMAGE_PHYSICAL + 0x1000), "length": 16, "symbol": "invoke_syscall",
         "symbol_offset": 0, "at_function_start": "yes", "result": "possible inline hook", "kind": "changed",
         "mechanism_note": "literal jump to a module", "clean_hex": words_hex(CLEAN_WORDS),
         "predicted_hex": words_hex(CLEAN_WORDS), "ram_hex": hook.hex(), "ram_sha256": hashlib.sha256(hook).hexdigest(),
         "hook_shape": "literal jump", "hook_target": "0xffffffc000401000", "hook_target_class": "module evil",
         "page_table_copy_differs": "no", "change_shape": ""},
        # PACIASP (0xd503233f) in the clean kernel, NOP in RAM: the change shape 1.19.2 names (synthetic)
        {"region": "kernel text", "address": f"0x{KIMAGE_VIRTUAL + 0x5000:016x}",
         "physical_address": hex(KIMAGE_PHYSICAL + 0x5000), "length": 4, "symbol": "tcp_init_sock",
         "symbol_offset": 0, "at_function_start": "yes", "result": "not explained", "kind": "changed",
         "mechanism_note": "", "clean_hex": words_hex([0xD503233F]), "predicted_hex": words_hex([0xD503233F]),
         "ram_hex": words_hex([NOP]), "ram_sha256": "ef" * 32, "hook_shape": "", "hook_target": "",
         "hook_target_class": "", "page_table_copy_differs": "no",
         "change_shape": "pointer authentication removed (NOP where the clean kernel has PACIASP)"},
    ]
    write_csv(folder / "kernel-text-differences.csv", list(TEXT_COLUMNS), rows)
    # One changed code page in a process (bundle format /10): NOP, NOP, RET before; NOP, B ., RET in RAM.
    from unbreakableforensics.kernel import codepages
    page = {"pid": 4242, "process": "com.example.app", "file": "/data/app/x/lib/arm64/libexample.so",
            "file_offset": 0x101000, "address": 0x7A1C001000, "state": codepages.COPY, "ksm": False,
            "explanation": codepages.NOT_EXPLAINED, "zygote": codepages.OWN, "reasons": "", "arch": "arm64",
            "window_offset": 0x1C0, "before_source": codepages.FROM_ZYGOTE,
            "before_hex": words_hex([NOP, NOP, 0xD65F03C0]), "after_hex": words_hex([NOP, 0x14000000, 0xD65F03C0])}
    with open(folder / "code-pages.csv", "w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(codepages.csv_rows([page], True))
    checks["kernel_text"] = {
        "status": "found an indicator", "reason": "",
        "summary": "found an indicator: 1 possible inline hook (invoke_syscall+0x0)",
        "indicators": [{"address": f"0x{HOOK_VIRTUAL:016x}", "symbol": "invoke_syscall", "symbol_offset": 0,
                        "result": "possible inline hook", "hook_shape": "literal jump",
                        "hook_target": "0xffffffc000401000", "hook_target_class": "module evil"}],
        "counts": {}, "rows_total": 3, "file": "kernel-text.json", "notes": []}
    # The kernel page-permission rows (bundle format /11): one writable and executable mapping, one read-only
    # data section found writable, and one range under a table that could not be read (synthetic).
    from unbreakableforensics.kernel import pageperms
    base_row = {"bytes": 0x1000, "mappings": 1, "level": 3, "section": "", "expected": "",
                "ram_map_class": "kernel_image", "reason": ""}
    perm_rows = [
        dict(base_row, result=pageperms.WRITABLE_EXECUTABLE, virtual_start="0xffffffc00a000000",
             virtual_end="0xffffffc00a001000", physical_address="0x600000", writable="yes", executable="yes",
             ram_map_class="kernel_other", reason=pageperms.NOT_EXPLAINED),
        dict(base_row, result=pageperms.DIFFERS, virtual_start=f"0x{KIMAGE_VIRTUAL + 0x10000:x}",
             virtual_end=f"0x{KIMAGE_VIRTUAL + 0x11000:x}", physical_address=hex(KIMAGE_PHYSICAL + 0x10000),
             writable="yes", executable="no", section=".rodata", expected="read-only and not executable",
             reason=pageperms.DIFFERS_TEXT + " (.rodata; expected from the clean build): found writable and not "
                                            "executable"),
        dict(base_row, result=pageperms.UNKNOWN, virtual_start="0xffffffc00b000000",
             virtual_end="0xffffffc00b200000", physical_address="", writable="", executable="", level=2,
             ram_map_class="", reason="a table could not be read"),
    ]
    with open(folder / pageperms.FILE, "w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(pageperms.csv_rows(perm_rows))
    checks["kernel_page_permissions"] = {
        "status": "found an indicator", "reason": "",
        "summary": ("found an indicator; 1 not judged (0 of them in tables read during the copy read as "
                    "writable and executable or as differing from the clean build, so a real permission change "
                    "there may be hidden): 1 kernel mappings writable and executable; 1 with permissions that "
                    "differ"),
        "indicators": [], "counts": {"writable_and_executable": 1, "differs": 1, "unknown": 1}, "rows_total": 3,
        "file": pageperms.FILE, "notes": []}
    checks["syscall_table"] = {"status": "found an indicator", "reason": "",
                               "summary": "found an indicator: native: 1 flagged, 0 weaker",
                               "tables": [{"table": "native", "flagged": 1}]}
    checks["exception_vectors"] = {
        "status": "found an indicator", "reason": "", "summary": "found an indicator: CPU 2 (synthetic)",
        "indicators": [{"part": "per-CPU vector pointer", "cpu": 2, "target": f"0x{VECTOR_TARGET:016x}",
                        "symbol": "", "where": "not explained", "detail": ""}]}
    write_csv(folder / "syscall-table.csv",
              ["table", "index", "target", "classification", "symbol", "flag", "copies_differ", "detail"],
              [{"table": "native", "index": "5", "target": "0xffffffc000402000", "classification": "module evil",
                "symbol": "", "flag": "flagged", "copies_differ": "no", "detail": ""}])
    (folder / "ram-map.json").write_text(json.dumps({"kernel": {"kernel_image": {
        "virtual_minus_physical": KIMAGE_VIRTUAL - KIMAGE_PHYSICAL, "text_virtual": KIMAGE_VIRTUAL}}}),
        encoding="utf-8")
    (folder / "kernel-text.json").write_text(json.dumps({
        "format": "unbreakableforensics-kernel-text/1",
        "regions": [{"name": "kernel text", "start": f"0x{KIMAGE_VIRTUAL:016x}",
                     "end": f"0x{KIMAGE_VIRTUAL + 0x20000:016x}"}]}), encoding="utf-8")


HIT_NOTE = ("An indicator to investigate, not proof. This value from the indicator file equals a value the tool "
            "read from the RAM image. It does not show that the phone is compromised, that the app or process is "
            "malware, or that a connection was made.")
TEXT_NOTE = ("Bytes with this value were in memory this process maps at the capture. That does not show who "
             "wrote them, when, or that the name was ever contacted.")


def indicator_docs(run):
    """Two synthetic indicator-matches.json files, written as ram-map and app-memory write them."""
    header = {"indicator_files": [{"file_name": "invented.stix2", "sha256": "cd" * 32, "indicators_loaded": 4}],
              "refused_files": []}
    ram_row = {"pid": 4242, "process": "com.samsung.android.honeyboard", "kind": "app:id",
               "value": "com.samsung.android.honeyboard", "basis": "package folder in a path",
               "where_found": "mapped file", "matched_text": "[path withheld]", "strength": "indicator",
               "note": "", "collections": "Invented family", "listed": "listed in invented.stix2 under Invented family",
               "indicator_file": "invented.stix2", "indicator_file_sha256": "cd" * 32, "wording": HIT_NOTE}
    name_row = dict(ram_row, pid=5150, process="com.android.chrome", kind="process:name", value="com.android.chrome",
                    basis="process name", where_found="name", matched_text="com.android.chrome",
                    note="by name only; a process chooses its own name")
    text_row = {"pid": 4242, "process": "com.samsung.android.honeyboard", "kind": "domain-name:value",
                "value": "invented.example", "basis": "exact host", "where_found": "memory (single-byte text)",
                "encoding": "single-byte", "matched_text": "invented.example", "region": "[anon:dalvik-main space]",
                "region_start": "0x70000000", "region_end": "0x70100000", "virtual_address": "0x70001500",
                "physical_first": hex(0x101500), "physical_last": hex(0x10150f), "crosses_pages": "no",
                "physical_pages": hex(0x101000), "processes_mapping_page": 1, "collections": "Invented family",
                "listed": "listed in invented.stix2 under Invented family", "indicator_file": "invented.stix2",
                "indicator_file_sha256": "cd" * 32, "wording": HIT_NOTE + " " + TEXT_NOTE}
    ram_limits = ["zram is not decompressed: a page swapped to zram is a gap for this check.",
                  "A page that is not present, or that the image does not hold, is a gap."]
    docs = {
        run / "05-indicators" / "indicator-matches.json": {
            "format": "unbreakableforensics-indicator-matches/1", "header": header, "summary": "2 hit(s).",
            "hits": 2, "rows": [ram_row, name_row], "limits": ram_limits,
            "kinds": [{"kind": "app:id", "state": "checked", "reason": "", "indicators": 1},
                      {"kind": "domain-name:value", "state": "not checked",
                       "reason": "text in memory is matched by a later step, not by the record matcher",
                       "indicators": 1},
                      {"kind": "file:hashes.sha256", "state": "not checked",
                       "reason": "nothing is hashed from RAM", "indicators": 1}]},
        run / "06-app-memory" / "indicator-matches.json": {
            "format": "unbreakableforensics-indicator-matches/1", "source": "app-memory", "header": header,
            "summary": "1 hit(s).", "hits": 1, "rows": [text_row], "limits": ram_limits,
            "kinds": [{"kind": "domain-name:value", "state": "checked", "reason": "", "indicators": 1}],
            "gaps": {"gap_pages": 3, "gap_ranges": 1}}}
    for path, document in docs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document), encoding="utf-8")


def rich(out, phone=False, with_kernel_text=False, with_indicators=False):
    """A 2-range image with text at known places and a run folder that points at it."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    r0, r1 = 0x100000, 0x400000
    b0, b1 = bytearray(0x40000), bytearray(0x20000)
    items = [
        # (range body, offset in range, text, finder, kind, extra fields)
        (0, 0x1000, "typedWord=meetmeat", "keyboard", "typed-word", {"label": "typedWord", "value": "meetmeat"}),
        (0, 0x1100, "lastWord=tonight", "keyboard", "last-word", {"label": "lastWord", "value": "tonight"}),
        (0, 0x1200, "suggestions=station,stadium", "keyboard", "suggestion",
         {"label": "suggestions", "value": "station,stadium"}),
        (0, 0x1300, "clipData=parcel code 4471", "keyboard", "clipboard",
         {"label": "clipData", "value": "parcel code 4471"}),
        (0, 0x5000, "password=Synthetic-Pass-01", "keyboard", "password",
         {"label": "password", "value": "Synthetic-Pass-01"}),
        (0, 0x5100, "pin=2580", "keyboard", "pin", {"label": "pin", "value": "2580"}),
        (0, 0x9000, "google.com/search?q=late+trains", "search", "google-search",
         {"engine": "google", "value": "late trains"}),
        (0, 0xA000, "$GPGGA,time,7711.11,N,07711.11,W,1,", "location", "nmea-fix",
         {"provider": "gps", "latitude": "7.711111", "longitude": "-7.711111",
          "time_utc": "2026-11-20T10:11:12Z", "since_boot_seconds": "4321"}),
        (0, 0xA100, "Location[gps 7.722222,-7.722222 hAcc=5]", "location", "location-record",
         {"provider": "gps", "latitude": "7.722222", "longitude": "-7.722222", "time_utc": ""}),
        (0, 0xA200, '{"latitudeE7":77333333,"longitudeE7":-77333333}', "location", "e7-pair",
         {"provider": "", "latitude": "7.733333", "longitude": "-7.733333",
          "time_utc": "2026-11-20T11:02:03Z", "since_boot_seconds": "7654"}),
        (0, 0xA300, '{"latitude": 7.744444, "longitude": -7.744444}', "location", "json-pair",
         {"provider": "fused", "latitude": "7.744444", "longitude": "-7.744444"}),
        (1, 0x2000, "wa marker", "messaging", "whatsapp", {"value": "wa marker"}),
    ]
    for body_i, at, text, *_ in items:
        put(b0 if body_i == 0 else b1, at, text)
    sms = [
        (0x3000, "+447700900111", "2026-11-01T09:15:00+00:00", "Running late, see you at the station"),
        (0x3200, "+447700900111", "2026-11-01T09:16:30+00:00", "Ok"),
        (0xB400, "+447700900111", "2026-11-02T18:02:00+00:00", "Bring the parcel"),
        (0xB600, "+447700900222", "2026-11-03T21:40:00+01:00", "Who is this"),
    ]
    for at, _, _, text in sms:
        put(b0, at, text)
    checks = {
        "format": "unbreakableforensics-kernel-checks/1",
        "syscall_table": {"status": "none found in what was read", "reason": "",
                          "summary": "none found in what was read", "tables": [{"table": "native", "flagged": 0}]},
        "selinux": {"status": "not enforcing", "result": "not enforcing (indicator)", "reason": ""},
        "hidden_processes": {"status": "unknown", "reason": "no pid table", "summary": "unknown (no pid table)",
                             "indicators": [],
                             "rows": [{"kind": "in the task list but not in the PID table", "indicator": True,
                                       "pid": 6001, "task": "0xffffff8000123000", "comm": "com.whatsapp",
                                       "detail": "synthetic row", "timing": ""}]},
        "module_checks": _module_checks()}
    if with_kernel_text:
        kernel_text(out / "run" / "04-ram-map", checks, b1, r1)
    utf16 = "see you at the station".encode("utf-16-le")
    b0[0x1400:0x1400 + len(utf16)] = utf16
    image = out / "fixture.lime"
    with open(image, "wb") as handle:
        handle.write(struct.pack("<IIQQ8s", LIME_MAGIC, 1, r0, r0 + len(b0) - 1, b"\0" * 8))
        handle.write(b0)
        handle.write(struct.pack("<IIQQ8s", LIME_MAGIC, 1, r1, r1 + len(b1) - 1, b"\0" * 8))
        handle.write(b1)
    sha = bundle.sha256(image)
    run = out / "run"

    def offset(body_i, at):
        return (32 + at) if body_i == 0 else (32 + len(b0) + 32 + at)

    by_finder = {}
    for body_i, at, text, finder, kind, extra in items:
        base = r0 if body_i == 0 else r1
        row = {"address_hex": hex(base + at), "file_offset": str(offset(body_i, at)), "range_index": str(body_i),
               "form": "ascii", "kind": kind, "length": str(len(text)), "matched": text}
        row.update(extra)
        by_finder.setdefault(finder, []).append(row)
    for finder, rows in by_finder.items():
        fields = sorted({k for r in rows for k in r})
        write_csv(run / ("05-" + finder) / (finder + "_candidates.csv"), fields, rows)
    # The first PDU carries a made-up service-centre number, which the viewer shows apart from the sender.
    write_csv(run / "02-sms" / "sms_candidates.csv",
              ["address", "file_offset", "range_index", "form", "sender", "timestamp", "text", "smsc",
               "smsc_basis"],
              [{"address": str(r0 + at), "file_offset": str(offset(0, at)), "range_index": "0", "form": "deliver",
                "sender": sender, "timestamp": when, "text": text,
                "smsc": "+447700900999" if at == 0x3000 else "", "smsc_basis": "inferred" if at == 0x3000 else ""}
               for at, sender, when, text in sms])
    # One picture carve saved (a made-up 1 x 1 PNG) and one truncated one, which the bundle leaves out.
    picture = (b"\x89PNG\r\n\x1a\n" + bytes.fromhex("0000000d49484452000000010000000108000000003a7e9b55")
               + bytes.fromhex("0000000a49444154789c63600000000200015e2e6a32") + bytes.fromhex("0000000049454e44ae426082"))
    carved = run / "09-camera" / "pictures" / "carved"
    carved.mkdir(parents=True)
    (carved / "0x00000000c000_png.png").write_bytes(picture)
    (run / "09-camera" / "pictures" / "carve.json").write_text(json.dumps({"items": [
        {"kind": "png", "address": 0xC000, "file_offset": 64, "range_index": 0, "status": "complete",
         "size": len(picture), "sha256": hashlib.sha256(picture).hexdigest(),
         "path": "/elsewhere/carved/0x00000000c000_png.png", "reason": ""},
        {"kind": "jpeg", "address": 0xD000, "file_offset": 128, "range_index": 0, "status": "truncated",
         "size": None, "sha256": None, "path": None, "reason": "ran off the range"}]}), encoding="utf-8")
    (run / "02-sms" / "sms_candidates.json").write_text(json.dumps({"integrity": {"before": {"sha256": sha}}}),
                                                         encoding="utf-8")
    kb = "4242 com.samsung.android.honeyboard"
    write_csv(run / "04-ram-map" / "page-runs.csv",
              ["first_physical_address", "end_physical_address", "pages", "class", "detail"],
              [{"first_physical_address": hex(a), "end_physical_address": hex(b), "pages": str((b - a) // 4096),
                "class": c, "detail": d} for a, b, c, d in [
                  (r0, r0 + 0x8000, "anon", kb),
                  (r0 + 0x8000, r0 + 0xA000, "anon", "5150 com.android.chrome"),
                  (r0 + 0xA000, r0 + 0x20000, "file", "page cache"),
                  (r0 + 0x20000, r0 + 0x30000, "zsmalloc", "zram"),
                  (r0 + 0x30000, r0 + 0x40000, "free_buddy", "free"),
                  (r1, r1 + 0x10000, "anon", "6001 com.whatsapp"),
                  (r1 + 0x10000, r1 + 0x20000, "slab", "kernel"),
              ]])
    kthread = "not read (kernel thread: it has no memory of its own)"
    write_csv(run / "04-ram-map" / "processes.csv",
              ["pid", "ppid", "name", "uid", "state", "threads", "kernel_thread", "start_seconds", "parent_chain",
               "exe_path"],
              [{"pid": p, "ppid": pp, "name": n, "uid": u, "state": "S", "threads": t, "kernel_thread": k,
                "start_seconds": st, "parent_chain": ch, "exe_path": ex}
               for p, pp, n, u, t, k, st, ch, ex in [
                   ("1", "0", "init", "0", "1", "no", "0.2", "0", "/system/bin/init"),
                   ("2", "0", "kthreadd", "0", "1", "yes", "0.0", "0", kthread),
                   ("700", "1", "zygote64", "0", "6", "no", "4.5", "1", "/system/bin/app_process64"),
                   ("4242", "700", "com.samsung.android.honeyboard", "10123", "31", "no", "61.0", "700 > 1",
                    "/system/bin/app_process64"),
                   ("5150", "700", "com.android.chrome", "10140", "48", "no", "3605.5", "700 > 1",
                    "/system/bin/app_process64"),
                   ("6001", "700", "com.whatsapp", "10155", "77", "no", "7300.0", "700 > 1",
                    "unknown (the pointer to the file could not be followed)")]])
    write_csv(run / "04-ram-map" / "open-files.csv", ["pid", "process", "fd", "kind", "name"],
              [{"pid": "4242", "process": "com.samsung.android.honeyboard", "fd": fd, "kind": kind, "name": name}
               for fd, kind, name in [("0", "character device", "/dev/null"), ("5", "character device",
                                                                                    "/dev/binderfs/binder"),
                                      ("31", "socket", "socket (UNIX)"),
                                      ("40", "file", "/data/app/~~synthetic/base.apk")]])
    (run / "04-ram-map" / "kernel-checks.json").write_text(json.dumps(checks), encoding="utf-8")
    write_csv(run / "04-ram-map" / "regions.csv", ["pid", "process", "start", "end", "permissions", "name"],
              [{"pid": "4242", "process": "com.samsung.android.honeyboard", "start": "0x70000000",
                "end": "0x70100000", "permissions": "rw-p", "name": "[anon:dalvik-main space]"},
               {"pid": "4242", "process": "com.samsung.android.honeyboard", "start": "0x7f000000",
                "end": "0x7f010000", "permissions": "r-xp", "name": "libhoneyboard.so"}])
    appmem = run / "06-app-memory"
    write_csv(appmem / "values.csv", ["pid", "process", "physical_address", "virtual_address", "kind", "text"],
              [{"pid": "4242", "process": "com.samsung.android.honeyboard", "physical_address": hex(r0 + 0x1400),
                "virtual_address": "0x70001400", "kind": "utf16le", "text": "see you at the station"}])
    (appmem / "app-memory.json").write_text(json.dumps({"synthetic": True}), encoding="utf-8")
    if with_indicators:
        indicator_docs(run)
    summary = bundle.build(run, out / "viewer", phone_dir=phone_run(out) if phone else None)
    print(summary["bundle"])
    print(image)


def main(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    # Two ranges: 0x1000..0x1fff and 0x10000..0x10fff. A JPEG header sits at physical 0x1010.
    body = bytearray(0x1000)
    body[0x10:0x13] = b"\xff\xd8\xff"
    body[0x40:0x42] = b"\xff\xd9"
    image = out / "fixture.lime"
    with open(image, "wb") as handle:
        handle.write(struct.pack("<IIQQ8s", LIME_MAGIC, 1, 0x1000, 0x1FFF, b"\0" * 8))
        handle.write(body)
        handle.write(struct.pack("<IIQQ8s", LIME_MAGIC, 1, 0x10000, 0x10FFF, b"\0" * 8))
        handle.write(b"LRMARK" + bytes(0x1000 - 6))
    sha = bundle.sha256(image)
    run = out / "run"
    write_csv(run / "02-sms" / "sms_candidates.csv", ["address", "file_offset", "form", "text"], [
        {"address": str(0x1010), "file_offset": str(0x30), "form": "hex", "text": "fixture"}])
    (run / "02-sms" / "sms_candidates.json").write_text(json.dumps({"integrity": {"before": {"sha256": sha}}}),
                                                         encoding="utf-8")
    write_csv(run / "04-ram-map" / "page-runs.csv",
              ["first_physical_address", "end_physical_address", "pages", "class", "detail"],
              [{"first_physical_address": "0x1000", "end_physical_address": "0x2000", "pages": "1",
                "class": "anon", "detail": "4242 com.samsung.android.honeyboard"}])
    summary = bundle.build(run, out / "viewer")
    print(summary["bundle"])
    print(image)


if __name__ == "__main__":
    if "--rich" in sys.argv[2:]:
        rich(sys.argv[1], phone="--phone" in sys.argv[2:], with_kernel_text="--kernel-text" in sys.argv[2:],
             with_indicators="--indicators" in sys.argv[2:])
    else:
        main(sys.argv[1])
