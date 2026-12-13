"""Tests for the arm64 exception vector indicator.

Every input is a small synthetic kernel built by the test itself: a flat
buffer for the kernel image and the per-CPU areas, a fake profile with a few
symbols, and a fake context that maps the image, a module and the KPTI
trampoline alias. Nothing here comes from a real capture.
"""

import struct
import types

from unbreakableforensics.kernel import kallsyms
from unbreakableforensics.kernel import vectors
from unbreakableforensics.kernel.modules import Module

BASE = 0xFFFF800008000000
STEXT = BASE + 0x1000
VECTORS = BASE + 0x2000
BP_HARDEN = BASE + 0x3000
AFTER_BP = BASE + 0x4800
TRAMP_START = BASE + 0x6000
TRAMP_EXIT = BASE + 0x8000
TRAMP_END = BASE + 0x9000
ETEXT = BASE + 0xA000
SDEI_TRAMP = BASE + 0x8800
SDEI_HANDLER = BASE + 0x5000
CPU_VECTOR = BASE + 0xB000
OFFSETS = BASE + 0xC000
NR_CPU_IDS = BASE + 0xC100
POSSIBLE = BASE + 0xC200
PERCPU_DELTA = 0x10000
PERCPU_STRIDE = 0x1000
MODULE_BASE = 0xFFFF800010000000
MODULE_PA = 0x30000
TRAMP_VALIAS = 0xFFFFFFFFFE000000
SLOT = 0x800
IMAGE_END = BASE + 0x20000
UNMAPPED = 0xFFFF000012345000


class FakeMemory:
    def __init__(self, buffer):
        self.buffer = buffer

    def read(self, address, length):
        if address < 0 or address + length > len(self.buffer):
            raise ValueError("outside the image")
        return bytes(self.buffer[address:address + length])


class FakeCtx:
    """Image addresses map linearly; the trampoline alias maps to the trampoline text; one module is mapped."""

    def __init__(self, buffer, unreadable=()):
        self.buffer = buffer
        self.unreadable = list(unreadable)

    def kva(self, va):
        for start, end in self.unreadable:
            if start <= va < end:
                return None
        if TRAMP_VALIAS <= va < TRAMP_VALIAS + 0x3000:
            return TRAMP_START - BASE + (va - TRAMP_VALIAS)
        if MODULE_BASE <= va < MODULE_BASE + 0x4000:
            return MODULE_PA + (va - MODULE_BASE)
        if BASE <= va < BASE + len(self.buffer):
            return va - BASE
        return None

    def read_kva(self, va, length):
        pa = self.kva(va)
        last = self.kva(va + length - 1)
        if pa is None or last is None or pa + length > len(self.buffer):
            return None
        return bytes(self.buffer[pa:pa + length])


def make_symbols(drop=(), extra=None, kpti=True, sdei=False):
    symbols = {"_text": BASE, "_end": IMAGE_END, "_stext": STEXT, "_etext": ETEXT, "vectors": VECTORS,
               "__bp_harden_el1_vectors": BP_HARDEN, "cpu_switch_to": AFTER_BP,
               "this_cpu_vector": CPU_VECTOR, "__per_cpu_offset": OFFSETS,
               "nr_cpu_ids": NR_CPU_IDS, "__cpu_possible_mask": POSSIBLE,
               "__relocate_kernel": STEXT + 0x200}
    if kpti:
        symbols.update({"__entry_tramp_text_start": TRAMP_START, "tramp_vectors": TRAMP_START,
                        "tramp_exit_native": TRAMP_EXIT, "__entry_tramp_text_end": TRAMP_END})
    if sdei:
        symbols.update({"__sdei_asm_entry_trampoline": SDEI_TRAMP, "__sdei_asm_handler": SDEI_HANDLER})
    symbols.update(extra or {})
    for name in drop:
        symbols.pop(name, None)
    return symbols


def make_profile(symbols, release="6.1.99-android14", arch="arm64"):
    buffer = bytearray(0x40000)
    table = [kallsyms.Symbol(address, "T", name) for name, address in symbols.items()]
    banner = f"Linux version {release} (build@host) #1 SMP\n".encode()
    profile = types.SimpleNamespace(
        memory=FakeMemory(buffer), symbols=symbols, image_offset=BASE, banner=banner,
        kallsyms=types.SimpleNamespace(symbols=table), arch=types.SimpleNamespace(name=arch),
        image_pa=lambda va: va - BASE)
    return profile, buffer


def put(buffer, va, value, fmt="<Q"):
    struct.pack_into(fmt, buffer, va - BASE, value)


def percpu_address(cpu):
    return CPU_VECTOR + PERCPU_DELTA + PERCPU_STRIDE * cpu


def write_cpus(buffer, pointers, possible=None, nr_cpu_ids=None):
    """pointers: {cpu: this_cpu_vector value}. possible: the CPUs set in __cpu_possible_mask."""
    possible = sorted(pointers) if possible is None else possible
    put(buffer, NR_CPU_IDS, nr_cpu_ids if nr_cpu_ids is not None else max(possible) + 1, "<I")
    mask = 0
    for cpu in possible:
        mask |= 1 << cpu
    put(buffer, POSSIBLE, mask)
    for cpu, pointer in pointers.items():
        put(buffer, OFFSETS + 8 * cpu, PERCPU_DELTA + PERCPU_STRIDE * cpu)
        put(buffer, percpu_address(cpu), pointer)


def write_tramp_data(buffer, words):
    for index, word in enumerate(words):
        put(buffer, TRAMP_END + 8 * index, word)


CLEAN_POINTERS = {0: VECTORS, 1: BP_HARDEN + SLOT, 2: TRAMP_VALIAS + 3 * SLOT, 3: VECTORS}


def clean_kernel(pointers=None, **kwargs):
    release = kwargs.pop("release", "6.1.99-android14")
    profile, buffer = make_profile(make_symbols(**kwargs), release=release)
    write_cpus(buffer, CLEAN_POINTERS if pointers is None else pointers)
    write_tramp_data(buffer, [VECTORS, CPU_VECTOR])
    return profile, buffer


def evil_module():
    return [Module("evil_mod", 0, MODULE_BASE, 0x4000, [(MODULE_BASE, 0x100, "evil_vectors")])]


def test_every_cpu_at_a_known_vector_table_finds_no_indicator():
    profile, buffer = clean_kernel()
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    assert result["indicators"] == []
    assert [row["cpu"] for row in result["cpus"]] == [0, 1, 2, 3]
    assert [row["verdict"] for row in result["cpus"]] == ["known vector table"] * 4
    assert result["cpus"][1]["symbol"] == "__bp_harden_el1_vectors+0x800"
    assert result["cpus"][2]["symbol"] == "tramp_vectors+0x1800 (through the trampoline alias)"
    assert result["trampoline_data"]["status"] == "matches"
    assert "VBAR_EL1" in result["caveat"]
    assert result["caveat"] in result["notes"]
    assert "compared with a clean kernel when --clean-kernel is given" in result["caveat"]
    assert "later stage" not in result["caveat"]
    assert "This is an indicator to investigate, not proof of compromise." in result["sentences"]


def test_a_cpu_pointing_into_a_module_is_an_indicator_naming_the_cpu_and_target():
    pointers = dict(CLEAN_POINTERS)
    pointers[2] = MODULE_BASE + 0x40
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=evil_module())
    assert result["status"] == "found an indicator"
    assert len(result["indicators"]) == 1
    indicator = result["indicators"][0]
    assert indicator["cpu"] == 2
    assert indicator["target"] == f"0x{MODULE_BASE + 0x40:016x}"
    assert indicator["symbol"] == "evil_vectors+0x40 [evil_mod]"
    assert indicator["where"] == "module evil_mod"
    assert "CPU 2" in result["summary"]
    assert "evil_vectors+0x40 [evil_mod]" in result["summary"]


def test_a_cpu_pointing_at_mapped_memory_no_symbol_explains_is_not_explained():
    pointers = dict(CLEAN_POINTERS)
    pointers[0] = BASE + 0x20000
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "found an indicator"
    indicator = result["indicators"][0]
    assert indicator["cpu"] == 0
    assert indicator["where"] == "not explained"


def test_a_pointer_into_the_middle_of_the_hardened_vectors_is_an_indicator():
    pointers = dict(CLEAN_POINTERS)
    pointers[1] = BP_HARDEN + 0x100
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["symbol"] == "__bp_harden_el1_vectors+0x100"
    assert result["indicators"][0]["where"] == "kernel text"


def test_a_fourth_hardened_slot_is_not_a_value_the_kernel_writes():
    pointers = dict(CLEAN_POINTERS)
    pointers[1] = BP_HARDEN + 3 * SLOT
    profile, buffer = clean_kernel(pointers, drop=("cpu_switch_to",))
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["cpu"] == 1


def test_a_trampoline_alias_past_tramp_vectors_is_an_indicator():
    pointers = dict(CLEAN_POINTERS)
    pointers[3] = TRAMP_VALIAS + 4 * SLOT
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "found an indicator"
    indicator = result["indicators"][0]
    assert indicator["cpu"] == 3
    assert indicator["symbol"] == "tramp_exit_native (through the trampoline alias)"


def test_all_per_cpu_areas_unreadable_is_unknown_not_none_found():
    profile, buffer = clean_kernel()
    ctx = FakeCtx(buffer, unreadable=[(percpu_address(0), percpu_address(4))])
    result = vectors.check_exception_vectors(profile, ctx, modules=[])
    assert result["status"] == "unknown"
    assert "could not be read" in result["reason"]
    assert result["indicators"] == []
    assert [row["verdict"] for row in result["cpus"]] == ["unknown"] * 4


def test_one_unreadable_cpu_is_named_and_the_rest_are_still_checked():
    profile, buffer = clean_kernel()
    ctx = FakeCtx(buffer, unreadable=[(percpu_address(1), percpu_address(1) + 8)])
    result = vectors.check_exception_vectors(profile, ctx, modules=[])
    assert result["status"] == "none found in what was read"
    assert result["cpus"][1]["verdict"] == "unknown"
    assert any("CPU 1" in note for note in result["notes"])


def test_a_missing_this_cpu_vector_symbol_is_unknown_with_the_reason():
    profile, buffer = clean_kernel(drop=("this_cpu_vector",))
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert "this_cpu_vector" in result["reason"]
    assert "CONFIG_KALLSYMS_ALL" in result["reason"]
    assert "VBAR_EL1" in result["caveat"]


def test_a_missing_vectors_symbol_is_unknown_with_the_reason():
    profile, buffer = clean_kernel(drop=("vectors",))
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert "vectors" in result["reason"]


def test_a_missing_per_cpu_offset_symbol_is_unknown_with_the_reason():
    profile, buffer = clean_kernel(drop=("__per_cpu_offset",))
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert "__per_cpu_offset" in result["reason"]


def test_an_x86_64_profile_is_unknown():
    profile, buffer = make_profile(make_symbols(), arch="x86_64")
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert result["reason"] == "this check is written for arm64 phones"
    assert result["cpus"] == []


def test_only_possible_cpus_are_read():
    profile, buffer = make_profile(make_symbols())
    write_cpus(buffer, {0: VECTORS, 1: VECTORS, 3: VECTORS}, possible=[0, 1, 3])
    put(buffer, OFFSETS + 16, 0x7777777777777777)
    write_tramp_data(buffer, [VECTORS, CPU_VECTOR])
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    assert [row["cpu"] for row in result["cpus"]] == [0, 1, 3]


def test_an_implausible_nr_cpu_ids_is_unknown():
    profile, buffer = clean_kernel()
    put(buffer, NR_CPU_IDS, 0, "<I")
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert "nr_cpu_ids" in result["reason"]


def test_a_patched_trampoline_data_word_is_an_indicator():
    profile, buffer = clean_kernel()
    write_tramp_data(buffer, [MODULE_BASE + 0x40, CPU_VECTOR])
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=evil_module())
    assert result["status"] == "found an indicator"
    assert result["trampoline_data"]["status"] == "does not match"
    indicator = result["indicators"][0]
    assert indicator["cpu"] is None
    assert indicator["part"] == "trampoline data"
    assert indicator["symbol"] == "evil_vectors+0x40 [evil_mod]"


def test_the_trampoline_data_in_either_order_matches():
    profile, buffer = clean_kernel()
    write_tramp_data(buffer, [CPU_VECTOR, VECTORS])
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["trampoline_data"]["status"] == "matches"


def test_the_trampoline_data_includes_the_sdei_handler_when_sdei_is_built_in():
    profile, buffer = clean_kernel(sdei=True)
    write_tramp_data(buffer, [VECTORS, CPU_VECTOR, SDEI_HANDLER])
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["trampoline_data"]["status"] == "matches"
    write_tramp_data(buffer, [VECTORS, CPU_VECTOR, BASE + 0x20000])
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "found an indicator"
    assert result["trampoline_data"]["status"] == "does not match"


def test_unreadable_trampoline_data_is_unknown_for_that_part_only():
    profile, buffer = clean_kernel()
    ctx = FakeCtx(buffer, unreadable=[(TRAMP_END, TRAMP_END + 0x1000)])
    profile.memory = FakeMemory(bytearray(0))
    result = vectors.check_exception_vectors(profile, ctx, modules=[])
    assert result["status"] == "none found in what was read"
    assert result["trampoline_data"]["status"] == "unknown"
    assert any("trampoline data" in note for note in result["notes"])


def test_a_kernel_without_kpti_skips_the_trampoline_and_still_flags_a_stray_pointer():
    pointers = {0: VECTORS, 1: TRAMP_VALIAS}
    profile, buffer = clean_kernel(pointers, kpti=False)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["trampoline_data"]["status"] == "not checked"
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["cpu"] == 1


def test_an_alias_that_cannot_be_compared_with_the_trampoline_is_unknown_not_an_indicator():
    profile, buffer = clean_kernel(drop=("__entry_tramp_text_start",))
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    assert result["cpus"][2]["verdict"] == "unknown"
    assert "__entry_tramp_text_start" in result["cpus"][2]["detail"]


def test_a_pointer_that_does_not_translate_is_unknown():
    # This test used NULL as its untranslatable pointer. NULL now has its own test (it is named in the
    # detail), so an unmapped address outside the kernel image and every module stands in here.
    pointers = dict(CLEAN_POINTERS)
    pointers[0] = UNMAPPED
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["cpus"][0]["verdict"] == "unknown"
    assert result["status"] == "none found in what was read"


def test_another_release_checks_the_cpus_and_skips_the_trampoline_data():
    profile, buffer = clean_kernel(release="5.15.110-android14")
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    assert result["trampoline_data"]["status"] == "not checked"
    assert any("6.1" in note for note in result["notes"])


def test_another_release_says_not_verified_in_the_summary():
    profile, buffer = clean_kernel(release="5.15.110-android14")
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["layout_verified"] is False
    assert "; not verified: " in result["summary"] and "5.15.110-android14" in result["summary"]
    profile, buffer = clean_kernel()
    assert vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])["layout_verified"] is True


def test_a_kernel_not_shown_to_be_relocatable_skips_the_trampoline_data():
    profile, buffer = clean_kernel(drop=("__relocate_kernel",))
    write_tramp_data(buffer, [MODULE_BASE + 0x40, CPU_VECTOR])
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=evil_module())
    assert result["status"] == "none found in what was read"
    assert result["trampoline_data"]["status"] == "not checked"
    assert "__relocate_kernel" in result["trampoline_data"]["reason"]


def test_the_explanation_and_report_show_exception_vectors(tmp_path):
    from test_explain import RUNS, SUMMARY, add_ram_map
    from test_kernel_checks_outputs import GOOD, kernel_item
    from test_process_indicators_outputs import PROCESSES
    from test_runreport import make_run, row

    from unbreakableforensics import runreport

    section = {"status": "found an indicator", "summary": "found an indicator: CPU 2 points outside the kernel's vectors",
               "result": "found an indicator: CPU 2 points outside the kernel's vectors", "indicators": [{"cpu": 2}]}
    checks = dict(GOOD, exception_vectors=section)
    assert "Exception vectors: found an indicator: CPU 2 points outside" in kernel_item(checks)["text"]
    assert "Exception vectors: unknown (not recorded)" in kernel_item(GOOD)["text"]
    summary = dict(SUMMARY)
    summary["kernel_checks"] = checks
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), runs=RUNS, processes=PROCESSES, summary=summary)
    out = run / "report-test"
    runreport.build(run, out)
    page = (out / "run-report.html").read_text(encoding="utf-8")
    assert "Exception vectors: found an indicator: CPU 2 points outside" in page


def clean_with_offsets(offsets, extra=None, template=None):
    """Four CPUs, CPU n's offset taken from ``offsets[n]``; ``template`` is written at this_cpu_vector itself."""
    profile, buffer = make_profile(make_symbols(extra=extra))
    write_cpus(buffer, CLEAN_POINTERS)
    write_tramp_data(buffer, [VECTORS, CPU_VECTOR])
    for cpu, offset in offsets.items():
        put(buffer, OFFSETS + 8 * cpu, offset)
    if template is not None:
        put(buffer, CPU_VECTOR, template)
    return profile, buffer


def test_a_zero_per_cpu_offset_is_unknown_not_the_template_value():
    profile, buffer = clean_with_offsets({1: 0}, template=VECTORS)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["cpus"][1]["verdict"] == "unknown"
    assert "__per_cpu_offset[1] is 0" in result["cpus"][1]["detail"]
    assert result["cpus"][0]["verdict"] == "known vector table"


def test_a_per_cpu_address_inside_the_template_section_is_unknown():
    extra = {"__per_cpu_start": CPU_VECTOR, "__per_cpu_end": CPU_VECTOR + 0x1000}
    profile, buffer = clean_with_offsets({1: 0x100}, extra=extra)
    put(buffer, CPU_VECTOR + 0x100, VECTORS)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["cpus"][1]["verdict"] == "unknown"
    assert "__per_cpu_start" in result["cpus"][1]["detail"]
    assert result["cpus"][0]["verdict"] == "known vector table"


def test_two_cpus_sharing_a_per_cpu_offset_are_both_unknown():
    profile, buffer = clean_with_offsets({3: PERCPU_DELTA + PERCPU_STRIDE * 1})
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["cpus"][1]["verdict"] == "unknown"
    assert result["cpus"][3]["verdict"] == "unknown"
    assert "shared with CPU 3" in result["cpus"][1]["detail"]
    assert "shared with CPU 1" in result["cpus"][3]["detail"]
    assert result["cpus"][0]["verdict"] == "known vector table"


def test_a_null_pointer_is_unknown_and_named_null():
    pointers = dict(CLEAN_POINTERS)
    pointers[0] = 0
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["cpus"][0]["verdict"] == "unknown"
    assert "NULL" in result["cpus"][0]["detail"]
    assert result["indicators"] == []


def test_an_untranslatable_pointer_into_kernel_text_is_an_indicator():
    pointers = dict(CLEAN_POINTERS)
    pointers[0] = STEXT + 0x100
    profile, buffer = clean_kernel(pointers)
    ctx = FakeCtx(buffer, unreadable=[(STEXT, STEXT + 0x200)])
    result = vectors.check_exception_vectors(profile, ctx, modules=[])
    assert result["status"] == "found an indicator"
    assert result["cpus"][0]["verdict"] == "indicator"
    assert result["indicators"][0]["where"] == "kernel text"


def test_an_untranslatable_pointer_into_a_listed_module_is_an_indicator():
    pointers = dict(CLEAN_POINTERS)
    pointers[2] = MODULE_BASE + 0x40
    profile, buffer = clean_kernel(pointers)
    ctx = FakeCtx(buffer, unreadable=[(MODULE_BASE, MODULE_BASE + 0x4000)])
    result = vectors.check_exception_vectors(profile, ctx, modules=evil_module())
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["cpu"] == 2
    assert result["indicators"][0]["where"] == "module evil_mod"


def test_a_translating_pointer_into_kernel_text_outside_the_tables_is_an_indicator():
    pointers = dict(CLEAN_POINTERS)
    pointers[3] = STEXT + 0x100
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["cpu"] == 3
    assert result["indicators"][0]["where"] == "kernel text"


def test_the_image_address_of_tramp_vectors_is_not_a_stored_value():
    pointers = dict(CLEAN_POINTERS)
    pointers[2] = TRAMP_START + SLOT
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "found an indicator"
    assert result["cpus"][2]["verdict"] == "indicator"
    assert result["indicators"][0]["cpu"] == 2


def test_the_summary_leads_with_the_cpu_counts_and_marks_a_partial_result():
    profile, buffer = clean_kernel()
    ctx = FakeCtx(buffer, unreadable=[(percpu_address(1), percpu_address(4))])
    result = vectors.check_exception_vectors(profile, ctx, modules=[])
    assert result["status"] == "none found in what was read"
    assert result["summary"].startswith("none found in what was read (1 of 4 CPUs checked; 3 unknown)")
    assert result["partial"] is True
    assert result["counts"]["cpus_possible"] == 4
    assert result["counts"]["cpus_checked"] == 1
    assert result["counts"]["cpus_unknown"] == 3


def test_a_complete_result_is_not_partial():
    profile, buffer = clean_kernel()
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["summary"].startswith("none found in what was read (4 of 4 CPUs checked; 0 unknown)")
    assert result["partial"] is False
    assert result["counts"]["cpus_unknown"] == 0
    assert result["counts"]["trampoline_unknown"] == 0


def test_unknown_trampoline_data_marks_the_result_partial():
    profile, buffer = clean_kernel(sdei=True, drop=("__sdei_asm_handler",))
    write_tramp_data(buffer, [VECTORS, CPU_VECTOR, SDEI_HANDLER])
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    assert result["trampoline_data"]["status"] == "unknown"
    assert "__sdei_asm_handler" in result["trampoline_data"]["reason"]
    assert result["partial"] is True
    assert result["counts"]["trampoline_unknown"] == 1
    assert "partial" in result["summary"]


def test_the_cpu_counts_reach_the_bundle_row(tmp_path):
    import json

    from test_kernel_checks_bundle import CHECKS, write_checks

    profile, buffer = clean_kernel()
    ctx = FakeCtx(buffer, unreadable=[(percpu_address(1), percpu_address(4))])
    result = vectors.check_exception_vectors(profile, ctx, modules=[])
    rows = write_checks(tmp_path, json.dumps(dict(CHECKS, exception_vectors=result)))
    row = [r for r in rows if r[0] == "exception_vectors"][0]
    assert row[1] == "none found in what was read"
    assert "(1 of 4 CPUs checked; 3 unknown)" in row[2]


def test_a_profile_without_symbols_is_unknown_without_raising():
    result = vectors.check_exception_vectors(object(), object(), modules=[])
    assert result["status"] == "unknown"
    assert "symbols" in result["reason"]


def test_alias_slots_0_1_and_2_are_accepted():
    pointers = {0: TRAMP_VALIAS, 1: TRAMP_VALIAS + SLOT, 2: TRAMP_VALIAS + 2 * SLOT}
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    assert [row["verdict"] for row in result["cpus"]] == ["known vector table"] * 3


def test_an_alias_pointer_in_the_middle_of_a_slot_is_an_indicator():
    pointers = dict(CLEAN_POINTERS)
    pointers[2] = TRAMP_VALIAS + SLOT + 0x100
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["cpu"] == 2


def test_hardened_slot_2_is_accepted():
    pointers = dict(CLEAN_POINTERS)
    pointers[1] = BP_HARDEN + 2 * SLOT
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    assert result["cpus"][1]["symbol"] == "__bp_harden_el1_vectors+0x1000"


def test_vectors_plus_one_slot_is_an_indicator():
    pointers = dict(CLEAN_POINTERS)
    pointers[0] = VECTORS + SLOT
    profile, buffer = clean_kernel(pointers)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["cpu"] == 0


def test_an_unreadable_per_cpu_offset_is_unknown_for_that_cpu():
    profile, buffer = clean_kernel()
    profile.memory = FakeMemory(bytearray(0))
    ctx = FakeCtx(buffer, unreadable=[(OFFSETS + 8, OFFSETS + 16)])
    result = vectors.check_exception_vectors(profile, ctx, modules=[])
    assert result["cpus"][1]["verdict"] == "unknown"
    assert "__per_cpu_offset[1] could not be read" in result["cpus"][1]["detail"]
    assert result["cpus"][0]["verdict"] == "known vector table"


def test_an_unreadable_possible_mask_is_unknown():
    profile, buffer = clean_kernel()
    profile.memory = FakeMemory(bytearray(0))
    ctx = FakeCtx(buffer, unreadable=[(POSSIBLE, POSSIBLE + 8)])
    result = vectors.check_exception_vectors(profile, ctx, modules=[])
    assert result["status"] == "unknown"
    assert "__cpu_possible_mask could not be read" in result["reason"]


def test_an_empty_possible_mask_is_unknown():
    profile, buffer = clean_kernel()
    put(buffer, POSSIBLE, 0)
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert "__cpu_possible_mask has no CPU set" in result["reason"]


def test_nr_cpu_ids_above_4096_is_unknown():
    profile, buffer = clean_kernel()
    put(buffer, NR_CPU_IDS, 4097, "<I")
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "unknown"
    assert "4097" in result["reason"]


def test_nr_cpu_ids_above_64_reads_a_multi_word_mask():
    profile, buffer = make_profile(make_symbols())
    put(buffer, NR_CPU_IDS, 100, "<I")
    put(buffer, POSSIBLE, 1)
    put(buffer, POSSIBLE + 8, 1 << (70 - 64))
    put(buffer, OFFSETS, PERCPU_DELTA)
    put(buffer, OFFSETS + 8 * 70, PERCPU_DELTA + PERCPU_STRIDE)
    put(buffer, percpu_address(0), VECTORS)
    put(buffer, percpu_address(1), BP_HARDEN)
    write_tramp_data(buffer, [VECTORS, CPU_VECTOR])
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["status"] == "none found in what was read"
    assert [row["cpu"] for row in result["cpus"]] == [0, 70]
    assert [row["verdict"] for row in result["cpus"]] == ["known vector table"] * 2


def test_a_possible_bit_at_or_above_nr_cpu_ids_is_ignored():
    profile, buffer = make_profile(make_symbols())
    write_cpus(buffer, {0: VECTORS, 1: VECTORS}, possible=[0, 1, 5], nr_cpu_ids=2)
    write_tramp_data(buffer, [VECTORS, CPU_VECTOR])
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert [row["cpu"] for row in result["cpus"]] == [0, 1]


def test_a_failing_image_pa_leaves_an_alias_pointer_unknown():
    profile, buffer = clean_kernel()

    def broken(va):
        raise ValueError("no image mapping")

    profile.image_pa = broken
    result = vectors.check_exception_vectors(profile, FakeCtx(buffer), modules=[])
    assert result["cpus"][2]["verdict"] == "unknown"
    assert "physical address of the KPTI trampoline" in result["cpus"][2]["detail"]
    assert result["cpus"][0]["verdict"] == "known vector table"
