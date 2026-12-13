"""Tests for the module integrity indicators, on synthetic module and vmalloc area lists."""

import json
import types

import pytest

from unbreakableforensics.kernel import modcheck, rammap
from unbreakableforensics.kernel.modules import Module, ModuleList
from unbreakableforensics.kernel.syscalls import NOT_PROOF, OWN_KERNEL
from unbreakableforensics.kernel.vmalloc import VM_ALLOC, VmArea

SUPPORTED = {"supported": True}
BTF = "a" * 64
OTHER_BTF = "b" * 64


def module(name, base, size=0x4000):
    return Module(name, 0xFFFF800000000000, base, size)


def area(start, caller):
    return VmArea(start, start + 0x4000, VM_ALLOC, caller, [1, 2, 3, 4])


def test_a_module_area_that_starts_at_no_module_is_an_indicator():
    modules = [module("wlan", 0x1000)]
    areas = [area(0x1000, "module_alloc+0x40"), area(0x9000, "module_alloc+0x40")]
    result = modcheck.check_module_memory(areas, modules, SUPPORTED)
    assert result["status"] == "found an indicator"
    assert [row["start"] for row in result["indicators"]] == ["0x9000"]
    assert NOT_PROOF in result["sentences"] and OWN_KERNEL in result["sentences"]


def test_modules_that_match_their_areas_give_none_found():
    result = modcheck.check_module_memory([area(0x1000, "load_module+0x8")], [module("wlan", 0x1000)], SUPPORTED)
    assert result["status"] == "none found in what was read"


def test_a_bpf_area_is_excluded_and_the_result_says_so():
    areas = [area(0x9000, "bpf_prog_pack_alloc+0x10"), area(0xA000, "bpf_jit_alloc_exec+0x10")]
    result = modcheck.check_module_memory(areas, [], SUPPORTED)
    assert result["indicators"] == []
    assert result["bpf_areas_excluded"] == 2
    assert "BPF programs" in result["summary"]
    assert any("eBPF-based capture tool such as LEMON" in note for note in result["notes"])


def test_unlistable_areas_or_modules_are_unknown():
    unsupported = modcheck.check_module_memory([], [], {"supported": False, "reason": "vmap_area_list is missing"})
    assert unsupported["result"] == "unknown (vmap_area_list is missing)"
    no_symbol = modcheck.check_module_memory([], [], SUPPORTED, modules_known=False)
    assert no_symbol["status"] == "unknown"


def test_a_baseline_flags_an_extra_module_and_a_changed_size_but_only_notes_a_missing_one():
    modules = [module("wlan", 0x1000, 0x5000), module("extra", 0x2000), module("kernelsu", 0x3000)]
    baseline = {"btf_sha256": BTF, "modules": {"wlan": 0x4000, "vendor_only": 0x1000}}
    result = modcheck.compare_baseline(modules, baseline, BTF)
    kinds = {row["module"]: row["kind"] for row in result["indicators"]}
    assert kinds == {"wlan": "module size differs from the baseline", "extra": "module not in the baseline",
                     "kernelsu": "module not in the baseline"}
    labelled = [row for row in result["indicators"] if row["module"] == "kernelsu"][0]
    assert labelled["known_tool"] == "KernelSU, a root tool"
    assert any("vendor_only" in note and "not an indicator" in note for note in result["notes"])


def test_a_baseline_from_another_build_is_refused_with_a_reason():
    result = modcheck.compare_baseline([module("wlan", 0x1000)], {"btf_sha256": OTHER_BTF, "modules": {}}, BTF)
    assert result["status"] == "unknown" and result["refused"] is True
    assert "different build" in result["result"]
    assert result["indicators"] == []


def test_the_module_section_combines_both_checks_and_names_root_tools():
    modules = [module("kernelsu", 0x1000)]
    section = modcheck.check_modules([area(0x1000, "module_alloc")], modules, SUPPORTED, True)
    assert section["status"] == "none found in what was read" and "no baseline given" in section["summary"]
    assert section["known_tools"] == [{"module": "kernelsu", "label": "KernelSU, a root tool"}]
    refused = modcheck.check_modules([area(0x1000, "module_alloc")], modules, SUPPORTED, True,
                                     {"btf_sha256": OTHER_BTF, "modules": {}}, BTF)
    assert refused["baseline"]["status"] == "unknown"


def test_a_baseline_file_round_trips_and_a_damaged_one_is_refused(tmp_path):
    document = modcheck.baseline_document([module("wlan", 0x1000, 0x5000)], BTF)
    assert document == {"btf_sha256": BTF, "modules": {"wlan": 0x5000}}
    good = tmp_path / "good.json"
    good.write_text(json.dumps(document), encoding="utf-8")
    assert modcheck.read_baseline(good) == document
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ValueError):
        modcheck.read_baseline(bad)


def test_the_new_checks_never_stop_the_kernel_checks_run(monkeypatch):
    from unbreakableforensics.kernel import pidtable, selinux, syscalls

    def broken(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(pidtable, "check_hidden_processes", broken)
    monkeypatch.setattr(modcheck, "check_modules", broken)
    monkeypatch.setattr(selinux, "check_selinux_enforcing", lambda profile: {"status": "enforcing", "result": "enforcing"})
    monkeypatch.setattr(syscalls, "check_syscall_table",
                        lambda *a, **k: {"status": "none found in what was read", "summary": "ok", "tables": []})
    monkeypatch.setattr(syscalls, "result_rows", lambda result: [])
    profile = types.SimpleNamespace(symbols={}, btf_sha256=BTF)
    checks, _rows = rammap.kernel_checks(profile, object(), [], [], SUPPORTED)
    assert checks["hidden_processes"]["status"] == "unknown"
    assert "RuntimeError" in checks["hidden_processes"]["reason"]
    assert checks["module_checks"]["status"] == "unknown"
    assert checks["selinux"]["result"] == "enforcing"


def test_the_missing_document_has_both_new_sections():
    document = rammap.kernel_checks_missing()
    assert document["hidden_processes"]["status"] == "unknown"
    assert document["module_checks"]["status"] == "unknown"


INSTANT = ("The capture was not taken in one instant; a process starting or ending during it can appear "
           "in one view only.")


def test_the_module_memory_result_says_the_capture_was_not_taken_in_one_instant():
    result = modcheck.check_module_memory([area(0x1000, "module_alloc")], [module("wlan", 0x1000)], SUPPORTED)
    assert INSTANT in result["notes"]


def test_no_module_areas_found_although_modules_are_loaded_is_unknown():
    result = modcheck.check_module_memory([area(0x9000, "bpf_prog_pack_alloc")], [module("wlan", 0x1000)], SUPPORTED)
    assert result["status"] == "unknown"
    assert "no module-allocator areas were found" in result["result"]


def test_a_module_list_that_did_not_return_to_its_head_is_unknown():
    modules = ModuleList([module("wlan", 0x1000)])
    modules.complete = False
    modules.incomplete_reason = "the module list did not return to its head"
    result = modcheck.check_module_memory([area(0x9000, "module_alloc")], modules, SUPPORTED)
    assert result["status"] == "unknown"
    assert "did not return to its head" in result["result"]


def test_a_module_with_a_core_base_of_zero_is_unknown():
    modules = [module("wlan", 0x1000), module("broken", 0)]
    result = modcheck.check_module_memory([area(0x9000, "module_alloc")], modules, SUPPORTED)
    assert result["status"] == "unknown"
    assert "broken" in result["result"] and "core base of 0" in result["result"]


def test_an_area_at_a_modules_init_layout_base_belongs_to_that_module():
    loaded = module("wlan", 0x1000)
    loaded.init_base = 0x5000
    result = modcheck.check_module_memory([area(0x1000, "module_alloc"), area(0x5000, "module_alloc")],
                                          [loaded], SUPPORTED)
    assert result["status"] == "none found in what was read"
    assert result["indicators"] == []


def test_an_area_at_no_core_or_init_base_is_still_an_indicator():
    loaded = module("wlan", 0x1000)
    loaded.init_base = 0x5000
    result = modcheck.check_module_memory([area(0x1000, "module_alloc"), area(0x7000, "module_alloc")],
                                          [loaded], SUPPORTED)
    assert [row["start"] for row in result["indicators"]] == ["0x7000"]


class WalkContext:
    """A fake page context holding one struct module at 0x1000 whose list link goes to the given next node."""

    def __init__(self, next_node):
        offsets = {("module", "list"): 0, ("module", "name"): 16, ("module", "core_layout.base"): 80,
                   ("module", "core_layout.size"): 88, ("module", "kallsyms"): 96,
                   ("module", "init_layout.base"): 104, ("mod_kallsyms", "symtab"): 0,
                   ("mod_kallsyms", "num_symtab"): 8, ("mod_kallsyms", "strtab"): 16}
        self.p = types.SimpleNamespace(symbols={"modules": 0x900}, offset=lambda s, f: offsets[(s, f)],
                                       symbol=lambda name: 0x900, has_field=lambda s, f: (s, f) in offsets)
        self.words = {0x900: 0x1000, 0x1000: next_node, 0x1000 + 80: 0x5000, 0x1000 + 104: 0x7000}

    def u64(self, address):
        return self.words.get(address, 0)

    def read_kva(self, address, length):
        if address == 0x1000 + 16:
            return b"wlan" + bytes(52)
        if address == 0x1000 + 88:
            return (0x4000).to_bytes(4, "little")
        return None

    def cstring(self, address, limit):
        return ""


def test_list_modules_reads_the_init_base_and_notes_a_walk_that_returns_to_the_head():
    from unbreakableforensics.kernel import modules as modules_mod
    found = modules_mod.list_modules(WalkContext(0x900))
    assert found.complete is True
    assert (found[0].core_base, found[0].init_base) == (0x5000, 0x7000)


def test_list_modules_notes_a_walk_that_did_not_return_to_the_head():
    from unbreakableforensics.kernel import modules as modules_mod
    found = modules_mod.list_modules(WalkContext(0x1000))
    assert found.complete is False
    assert found.incomplete_reason


def test_an_identical_baseline_finds_nothing():
    modules = [module("wlan", 0x1000, 0x5000), module("audio", 0x2000, 0x3000)]
    baseline = modcheck.baseline_document(modules, BTF)
    result = modcheck.compare_baseline(modules, baseline, BTF)
    assert result["status"] == "none found in what was read"
    assert result["indicators"] == []
    assert result["notes"] == []
    assert result["result"] == "none found in what was read: 0 differ from the baseline; 2 baseline modules, 2 loaded"


def test_a_baseline_with_a_bool_size_or_no_btf_hash_is_refused(tmp_path):
    modules = [module("wlan", 0x1000, 1)]
    bool_size = {"btf_sha256": BTF, "modules": {"wlan": True}}
    refused = modcheck.compare_baseline(modules, bool_size, BTF)
    assert refused["status"] == "unknown" and refused["refused"] is True
    assert "name to size" in refused["result"]
    no_hash = {"modules": {"wlan": 1}}
    refused = modcheck.compare_baseline(modules, no_hash, BTF)
    assert refused["status"] == "unknown" and refused["refused"] is True
    assert "no btf_sha256" in refused["result"]
    for name, document in (("bool.json", bool_size), ("nohash.json", no_hash)):
        path = tmp_path / name
        path.write_text(json.dumps(document), encoding="utf-8")
        with pytest.raises(ValueError):
            modcheck.read_baseline(path)


def test_the_fixed_sentences_do_not_call_the_capture_a_phone_or_name_lemon_as_the_only_collector():
    assert "phone" not in OWN_KERNEL
    assert "LEMON's own" not in modcheck.BPF_EXCLUSION
    assert "such as LEMON" in modcheck.BPF_EXCLUSION


def caller_area(start, caller, address, pages=3):
    return VmArea(start, start + pages * 0x1000, VM_ALLOC, caller, list(range(pages)), address)


def test_an_unmatched_module_area_gives_its_caller_symbol_offset_shared_count_and_pages():
    core_site, init_site = 0xFFFFFFC008123010, 0xFFFFFFC008123080
    modules = [Module("wlan", 0xFFFF800000000000, 0x1000, 0x3000), Module("bt", 0xFFFF800000000000, 0x5000, 0x3000)]
    modules[1].init_base = 0x9000
    areas = [caller_area(0x1000, "load_module+0x1010", core_site),
             caller_area(0x5000, "load_module+0x1010", core_site),
             caller_area(0x9000, "load_module+0x1080", init_site),
             caller_area(0xD000, "load_module+0x1010", core_site)]
    result = modcheck.check_module_memory(areas, modules, SUPPORTED)
    assert result["status"] == "found an indicator"
    assert len(result["indicators"]) == 1
    row = result["indicators"][0]
    assert row["kind"] == "module memory with no module (not explained)"
    assert row["start"] == "0xd000" and row["end"] == "0x10000"
    assert row["caller_address"] == "0xffffffc008123010"
    assert row["caller_symbol"] == "load_module" and row["caller_offset"] == "0x1010"
    assert row["matched_areas_same_caller"] == 2
    assert row["matched_core_areas_same_caller"] == 2 and row["matched_init_areas_same_caller"] == 0
    assert row["pages"] == 3
    assert row["detail"] == ("0xd000 to 0x10000, 3 pages, allocated by the code at 0xffffffc008123010 "
                             "(load_module+0x1010); 2 matched module areas share this caller (2 at a module's "
                             "core base, 0 at a module's init base)")


def test_an_unmatched_area_with_an_unnamed_caller_says_so_and_stays_an_indicator():
    areas = [caller_area(0x9000, "module_alloc", 0), caller_area(0x1000, "module_alloc", 0)]
    result = modcheck.check_module_memory(areas, [module("wlan", 0x1000)], SUPPORTED)
    row = result["indicators"][0]
    assert result["status"] == "found an indicator"
    assert row["caller_address"] == "unknown"
    assert row["caller_symbol"] == "module_alloc" and row["caller_offset"] == "0x0"
    assert row["matched_areas_same_caller"] == 1


def test_caller_parts_reads_names_module_suffixes_and_bare_addresses():
    assert modcheck.caller_parts("load_module+0x1010") == ("load_module", "0x1010")
    assert modcheck.caller_parts("helper+0x8 [vendor_mod]") == ("helper [vendor_mod]", "0x8")
    assert modcheck.caller_parts("0xffffffc008123010") == ("", "")
    assert modcheck.caller_parts("unknown") == ("", "")


VMEMMAP = 0xFFFFFFC008000000
ARRAY_CALLER = "load_module+0x1010"
ARRAY_ADDRESS = 0xFFFFFFC008123010


def page_array_image(owner_frames, slots_pages=1, tail=0, change=None):
    """Bytes of an array area: the owner's page pointers in order, then zeros; one slot may be changed."""
    slots = [VMEMMAP + frame * 64 for frame in owner_frames]
    slots += [0] * (slots_pages * 512 - len(slots))
    if tail:
        slots[-1] = tail
    if change is not None:
        slots[change[0]] = change[1]
    return b"".join(slot.to_bytes(8, "little") for slot in slots)


def array_scene(array_caller=ARRAY_CALLER, **image_options):
    """A listed module with a 600-page area, and a 2-page area at no module that may hold its page array."""
    owner_frames = list(range(100, 700))
    owner = VmArea(0x100000, 0x100000 + 601 * 0x1000, VM_ALLOC, ARRAY_CALLER, owner_frames, ARRAY_ADDRESS)
    holder = VmArea(0x900000, 0x903000, VM_ALLOC, array_caller, [1, 2], ARRAY_ADDRESS)
    image = page_array_image(owner_frames, slots_pages=2, **image_options)
    return [owner, holder], image


def reader_for(image, start=0x900000):
    def read(address, length):
        if address == start and length == len(image):
            return image
        return None
    return read


def test_an_area_that_equals_another_module_areas_page_list_is_explained_as_its_page_array():
    areas, image = array_scene()
    result = modcheck.check_module_memory(areas, [module("wlan", 0x100000)], SUPPORTED, True,
                                          reader_for(image), VMEMMAP)
    assert result["status"] == "none found in what was read"
    assert result["indicators"] == []
    assert len(result["explained"]) == 1
    row = result["explained"][0]
    assert row["kind"] == "page array of another module area"
    assert row["start"] == "0x900000" and row["owner_start"] == "0x100000"
    assert row["owner_end"] == "0x359000" and row["owner_pages"] == 600 and row["slots_matched"] == 600
    assert "1 more is a page array of other module areas (explained)" in result["summary"]


def test_one_differing_slot_leaves_the_area_an_indicator():
    areas, image = array_scene(change=(300, VMEMMAP + 64 * 9999))
    result = modcheck.check_module_memory(areas, [module("wlan", 0x100000)], SUPPORTED, True,
                                          reader_for(image), VMEMMAP)
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["kind"] == "module memory with no module (not explained)"
    assert "explained" not in result


def test_a_non_zero_slot_after_the_last_page_leaves_the_area_an_indicator():
    areas, image = array_scene(tail=VMEMMAP + 64 * 5)
    result = modcheck.check_module_memory(areas, [module("wlan", 0x100000)], SUPPORTED, True,
                                          reader_for(image), VMEMMAP)
    assert result["status"] == "found an indicator"
    assert "explained" not in result


def test_a_matching_array_with_a_different_caller_stays_an_indicator():
    areas, image = array_scene(array_caller="module_alloc+0x40")
    result = modcheck.check_module_memory(areas, [module("wlan", 0x100000)], SUPPORTED, True,
                                          reader_for(image), VMEMMAP)
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["start"] == "0x900000"
    assert "explained" not in result


def test_an_area_that_cannot_be_read_stays_an_indicator_as_before():
    areas, image = array_scene()
    result = modcheck.check_module_memory(areas, [module("wlan", 0x100000)], SUPPORTED, True,
                                          lambda address, length: None, VMEMMAP)
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["kind"] == "module memory with no module (not explained)"
    assert "explained" not in result
    without_reader = modcheck.check_module_memory(areas, [module("wlan", 0x100000)], SUPPORTED)
    assert without_reader["indicators"] == result["indicators"]
    assert without_reader["summary"] == result["summary"]


def test_with_no_unmatched_areas_the_output_has_no_explained_entry():
    areas, image = array_scene()
    result = modcheck.check_module_memory(areas[:1], [module("wlan", 0x100000)], SUPPORTED, True,
                                          reader_for(image), VMEMMAP)
    assert result["status"] == "none found in what was read"
    assert "explained" not in result
    assert result["summary"] == ("none found in what was read: 0 of 1 module-allocator areas start at no listed "
                                 "module; 0 in the BPF programs group excluded")


class SplitMemoryContext:
    """A fake page context with one Linux 6.4+ struct module at 0x1000: mem[] of 16-byte module_memory entries."""

    TYPES = {"MOD_TEXT": 0, "MOD_DATA": 1, "MOD_RODATA": 2, "MOD_RO_AFTER_INIT": 3, "MOD_INIT_TEXT": 4,
             "MOD_INIT_DATA": 5, "MOD_INIT_RODATA": 6}

    def __init__(self, regions):
        offsets = {("module", "list"): 0, ("module", "name"): 16, ("module", "kallsyms"): 96, ("module", "mem"): 128,
                   ("module_memory", "base"): 0, ("module_memory", "size"): 8, ("mod_kallsyms", "symtab"): 0,
                   ("mod_kallsyms", "num_symtab"): 8, ("mod_kallsyms", "strtab"): 16}
        self.p = types.SimpleNamespace(symbols={"modules": 0x900}, offset=lambda s, f: offsets[(s, f)],
                                       symbol=lambda name: 0x900, has_field=lambda s, f: (s, f) in offsets,
                                       size=lambda name: 16, enum=lambda name: dict(self.TYPES))
        self.words = {0x900: 0x1000, 0x1000: 0x900}
        self.sizes = {}
        for kind, (base, size) in regions.items():
            entry = 0x1000 + 128 + 16 * self.TYPES[kind]
            self.words[entry] = base
            self.sizes[entry + 8] = size

    def u64(self, address):
        return self.words.get(address, 0)

    def read_kva(self, address, length):
        if address == 0x1000 + 16:
            return b"wlan" + bytes(52)
        if address in self.sizes:
            return self.sizes[address].to_bytes(4, "little")
        return None

    def cstring(self, address, limit):
        return ""


def split_module():
    from unbreakableforensics.kernel import modules as modules_mod
    return modules_mod.list_modules(SplitMemoryContext({"MOD_TEXT": (0x5000, 0x2000), "MOD_DATA": (0x9000, 0x1000),
                                                        "MOD_RODATA": (0xB000, 0x1000),
                                                        "MOD_INIT_TEXT": (0xD000, 0x1000)}))


def test_from_linux_6_4_a_module_s_core_is_its_text_and_every_region_is_listed():
    found = split_module()
    wlan = found[0]
    assert (wlan.core_base, wlan.core_size, wlan.init_base) == (0x5000, 0x2000, 0xD000)
    assert wlan.regions == [("MOD_TEXT", 0x5000, 0x2000), ("MOD_DATA", 0x9000, 0x1000),
                            ("MOD_RODATA", 0xB000, 0x1000), ("MOD_INIT_TEXT", 0xD000, 0x1000)]


def test_from_linux_6_4_each_separately_allocated_region_matches_its_module_area():
    areas = [area(start, "module_alloc") for start in (0x5000, 0x9000, 0xB000, 0xD000)]
    result = modcheck.check_module_memory(areas, split_module(), SUPPORTED)
    assert result["status"] == "none found in what was read"
    assert result["indicators"] == []
    extra = modcheck.check_module_memory(areas + [area(0xF000, "module_alloc")], split_module(), SUPPORTED)
    assert [row["start"] for row in extra["indicators"]] == ["0xf000"]


def lime_module(size=0x4000, symbols=("write_lime_header", "setup_disk")):
    found = module("lime", 0x2000, size)
    found.symbols = [(0x2000 + index * 0x40, 0x40, name) for index, name in enumerate(symbols)]
    return found


def test_the_lime_capture_module_with_its_own_functions_is_the_acquisition_tool_footprint_and_still_named():
    result = modcheck.compare_baseline([module("wlan", 0x1000), lime_module()],
                                       {"btf_sha256": BTF, "modules": {"wlan": 0x4000}}, BTF)
    assert result["indicators"] == [] and result["status"] == "none found in what was read"
    assert result["expected"] == [{"module": "lime", "size": 0x4000, "label": modcheck.LIME_FOOTPRINT}]
    assert modcheck.LIME_FOOTPRINT.startswith("acquisition tool footprint (expected)")
    assert "write_lime_header" in modcheck.LIME_FOOTPRINT
    assert any("lime" in note and "acquisition tool footprint (expected)" in note for note in result["notes"])
    section = modcheck.check_modules([area(0x1000, "module_alloc")], [lime_module()], SUPPORTED, True)
    assert section["known_tools"] == [{"module": "lime", "label": modcheck.LIME_FOOTPRINT}]


def test_a_module_named_lime_without_lime_functions_is_worth_a_look_and_an_indicator():
    # Review of 13 December 2026, point 5: any module can take the name lime.
    result = modcheck.compare_baseline([module("wlan", 0x1000), lime_module(symbols=("hide_task", "init_module"))],
                                       {"btf_sha256": BTF, "modules": {"wlan": 0x4000}}, BTF)
    assert result["expected"] == []
    assert result["status"] == "found an indicator"
    row = result["indicators"][0]
    assert row["module"] == "lime" and row["label"] == "worth a look"
    assert row["known_tool"] == modcheck.KNOWN_TOOLS["lime"]
    assert "the name alone is not evidence" in row["detail"]
    section = modcheck.check_modules([area(0x1000, "module_alloc")], [lime_module(symbols=())], SUPPORTED, True)
    assert section["known_tools"] == [{"module": "lime", "label": modcheck.KNOWN_TOOLS["lime"]}]
    assert not modcheck.KNOWN_TOOLS["lime"].startswith("acquisition tool footprint")


def test_a_module_named_lime_whose_symbols_were_not_read_is_worth_a_look():
    result = modcheck.compare_baseline([lime_module(symbols=())], {"btf_sha256": BTF, "modules": {}}, BTF)
    assert result["expected"] == [] and result["indicators"][0]["label"] == "worth a look"
