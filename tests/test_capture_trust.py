"""Capture trust (unbreakableforensics/kernel/trust.py)."""
import copy

from unbreakableforensics import run_status
from unbreakableforensics.kernel import rammap, trust


def consistent(architecture="arm64"):
    """A ram-map result whose redundant records all agree."""
    return {
        "kernel": {"architecture": architecture},
        "capture_seconds": 40.0,
        "pages": {"free_but_mapped": 0},
        "processes": [{"pid": 700, "page_classes": {"anon": 10, "file": 5}}],
        "counters": [{"what": "vmalloc pages", "difference": 0, "kernel_counter": "nr_vmalloc_pages"},
                     {"what": "Slab", "difference": -1200, "kernel_counter": "NR_SLAB_RECLAIMABLE_B"}],
        "kernel_checks": {
            "hidden_processes": {"status": "none found", "indicators": [],
                                 "counts": {"not_in_task_list": 0, "not_in_pid_table": 0, "in_skipped_runs": 0}},
            "module_checks": {"status": "none found", "indicators": []},
            "process_trees": {"status": "none found", "indicators": []},
        },
        "list_links": {name: {"nodes": 5, "back_mismatches": 0, "complete": True, "reason": ""}
                       for name in ("tasks", "modules", "vmalloc_areas")},
    }


def states(table):
    return {row["check"]: row["state"] for row in table["checks"]}


def test_a_consistent_capture_has_no_disagreement_and_no_mark():
    table = trust.build(consistent(), "phone", "test")
    assert set(states(table).values()) == {"agree"}
    assert table["marks"] == {} and trust.sentences(table) == []
    assert all(row["paused_reference"] == trust.NO_PAUSED_PHONE for row in table["checks"])


def test_each_planted_disagreement_is_found_and_nothing_else():
    plants = {
        "free_pages_mapped": lambda r: (r["pages"].update(free_but_mapped=3),
                                        r["processes"][0]["page_classes"].update(free_buddy=3)),
        "task_list_and_pid_table": lambda r: r["kernel_checks"]["hidden_processes"]["counts"].update(
            in_skipped_runs=12),
        "vmalloc_pages_and_counter": lambda r: r["counters"][0].update(difference=-7),
        "list_back_links": lambda r: r["list_links"]["modules"].update(back_mismatches=2),
    }
    for name, plant in plants.items():
        result = consistent()
        plant(result)
        table = trust.build(result)
        assert table["disagreeing"] == [name], name
        assert {check for check, state in states(table).items() if state == "disagree"} == {name}, name
    table = trust.build(dict(consistent(), pages={"free_but_mapped": 3},
                             processes=[{"pid": 700, "page_classes": {"free_buddy": 3}}]))
    assert table["checks"][0]["processes"] == [700]


def test_the_approximate_counters_never_raise_a_mark():
    table = trust.build(consistent())  # the slab row differs by 1,200 pages
    assert [row["check"] for row in table["approximate"]] == ["counter: Slab"]
    assert table["marks"] == {}


def test_a_mark_sits_beside_a_result_and_changes_nothing_else():
    result = consistent()
    result["kernel_checks"]["hidden_processes"].update(status="found an indicator", indicators=[{"pid": 9}])
    result["kernel_checks"]["hidden_processes"]["counts"]["in_skipped_runs"] = 12
    before = copy.deepcopy(result["kernel_checks"])
    table = trust.build(result)
    trust.mark(result["kernel_checks"], table)
    hidden = result["kernel_checks"]["hidden_processes"]
    assert hidden["capture_trust"]["checks"] == ["task_list_and_pid_table"]
    del hidden["capture_trust"]
    assert result["kernel_checks"]["process_trees"].pop("capture_trust")["checks"] == ["task_list_and_pid_table"]
    assert result["kernel_checks"] == before  # status, indicators and counts untouched
    assert "module_checks" not in table["marks"]


def test_every_result_ram_map_gives_names_the_records_it_is_built_on():
    results = set(rammap.kernel_checks_missing()) - {"format"} | {"kernel_text", "page_map", "processes"}
    missing = results - set(trust.RESULT_RECORDS)
    assert not missing, f"results with no entry in trust.RESULT_RECORDS: {sorted(missing)}"
    for name, check in trust.CHECKS.items():
        assert any(set(check["records"]) & set(records) for records in trust.RESULT_RECORDS.values()), name


def test_figures_that_were_not_read_are_not_read_not_agree():
    table = trust.build({"kernel": {"architecture": "x86_64"}}, "emulator", "test")
    assert set(states(table).values()) == {"not read"}
    assert all(row["paused_reference"] == trust.PAUSED_EMULATOR for row in table["checks"])


def test_read_this_first_names_the_disagreement_and_what_it_cannot_tell():
    result = consistent()
    result["pages"]["free_but_mapped"] = 4
    result["capture_trust"] = trust.build(result)
    warnings = run_status.build({"partial_reasons": []}, result)["warnings"]
    line = next(w for w in warnings if w.startswith("Capture trust"))
    assert "4 disagreements in free pages mapped" in line and "tampering" in line and "processes" in line


class Memory:
    """A stand-in for the kernel reader: 8-byte words by virtual address."""

    def __init__(self):
        self.words = {}

    def u64(self, address):
        return self.words.get(address)


def circular(memory, nodes):
    """A doubly linked list_head ring through ``nodes`` (the first is the head)."""
    for index, node in enumerate(nodes):
        memory.words[node] = nodes[(index + 1) % len(nodes)]
        memory.words[node + 8] = nodes[index - 1]


def test_a_list_walked_both_ways_counts_back_pointers_that_do_not_agree():
    from unbreakableforensics.kernel import links

    memory = Memory()
    nodes = [0x1000, 0x2000, 0x3000, 0x4000]
    circular(memory, nodes)
    assert links.walk_both_ways(memory, 0x1000) == {"nodes": 3, "back_mismatches": 0, "complete": True,
                                                    "reason": "", "distances": []}
    memory.words[0x3000 + 8] = 0x9000  # 0x2000's next points at 0x3000, whose prev no longer points back
    assert links.walk_both_ways(memory, 0x1000)["back_mismatches"] == 1
    memory.words[0x2000] = 0  # an unreadable next pointer cuts the walk
    cut = links.walk_both_ways(memory, 0x1000)
    assert not cut["complete"] and cut["reason"] == "a next pointer could not be read"
    assert links.walk_both_ways(memory, None)["back_mismatches"] is None


def test_lists_not_read_leave_the_check_not_read():
    result = consistent()
    result["list_links"] = {"error": "KeyError: 'modules'"}
    assert states(trust.build(result))["list_back_links"] == "not read"


def test_a_cut_vmalloc_walk_says_why():
    from unbreakableforensics.kernel import links

    class Profile:
        symbols = {}

        def symbol(self, name):
            raise KeyError(name)

    memory = Memory()
    circular(memory, [0x1000, 0x2000, 0x3000])
    memory.words[0x2000] = 0
    walked = links.kernel_lists(memory, Profile(), [0x1000])["vmalloc_areas"]
    assert not walked["complete"] and walked["reason"] == "a next pointer could not be read"


def test_each_disagreeing_back_pointer_keeps_its_distance_in_the_image():
    from unbreakableforensics.kernel import links

    memory = Memory()
    circular(memory, [0x1000, 0x2000, 0x3000])
    memory.words[0x3000 + 8] = 0x9000
    walked = links.walk_both_ways(memory, 0x1000, locate=lambda va: va * 2)  # a stand-in image layout
    assert walked["distances"] == [abs((0x3000 + 8) * 2 - 0x2000 * 2)]


def test_the_distance_summary_gives_bytes_and_rough_seconds():
    summary = trust.distance_summary([8, 4096 * 10, 100], 1 << 30, 60.0)
    assert summary["disagreements_located"] == 3 and summary["same_4k_page"] == 2
    assert summary["min_bytes"] == 8 and summary["max_bytes"] == 40960
    assert summary["approx_seconds_max"] == round(40960 * 60.0 / (1 << 30), 3)
    assert trust.distance_summary([], 1, 1) is None
    assert "approx_seconds_min" not in trust.distance_summary([8], None, 60.0)


def test_the_capture_length_comes_from_the_hidden_process_check():
    result = consistent()
    result.pop("capture_seconds")
    result["kernel_checks"]["hidden_processes"]["capture_seconds"] = 62.0
    assert trust.capture_seconds(result) == 62.0 and trust.build(result)["capture_seconds"] == 62.0


def test_the_x86_walker_reports_where_each_entry_sits():
    import struct

    from unbreakableforensics.kernel import memory as memory_mod

    class Tables:
        """Page-table pages by physical address."""

        def __init__(self):
            self.pages = {}

        def table(self, address):
            base = address & memory_mod.PHYS_MASK
            return self.pages.get(base) or (0,) * 512

    tables, present = Tables(), memory_mod.PRESENT
    pgd, pud, pmd, pte = 0x1000, 0x2000, 0x3000, 0x4000
    tables.pages[pgd] = (pud | present,) + (0,) * 511
    tables.pages[pud] = (pmd | present,) + (0,) * 511
    tables.pages[pmd] = (pte | present,) + (0,) * 511
    tables.pages[pte] = (0, 0x9000 | present) + (0,) * 510
    plain = list(memory_mod.user_mappings(tables, pgd))
    located = list(memory_mod.user_mappings(tables, pgd, with_entry=True))
    assert plain == [(0x1000, 0x9000, 4096)]
    assert located == [(0x1000, 0x9000, 4096, pte + 8)]
    assert struct.calcsize("<Q") == 8


def test_free_pages_mapped_carries_its_distance_in_the_image():
    result = consistent()
    result["pages"].update(free_but_mapped=2, bytes=1 << 30)
    result["free_mapped_distances"] = [64, 1 << 20]
    row = next(r for r in trust.build(result)["checks"] if r["check"] == "free_pages_mapped")
    assert row["distance_in_image"]["disagreements_located"] == 2 and row["distance_in_image"]["same_4k_page"] == 1


def test_a_busy_phone_is_said_above_the_threshold_and_not_below():
    calm = consistent()
    calm["pages"].update(frames=1_500_000, free_but_mapped=388)  # the Pixel's share, 0.026%
    table = trust.build(calm)
    assert table["busy_phone"]["busy"] is False
    assert not any(line.startswith("The phone was busy") for line in trust.sentences(table))
    busy = consistent()
    busy["pages"].update(frames=1_891_693, free_but_mapped=84_570)  # the OnePlus's share, 4.5%
    table = trust.build(busy)
    assert table["busy_phone"]["busy"] is True
    line = trust.sentences(table)[0]
    assert line.startswith("The phone was busy") and "84,570" in line and "4.5%" in line
    assert trust.build(consistent())["busy_phone"]["busy"] is False  # no frame count: not judged


def test_the_paused_reference_follows_the_capture_kind_not_the_architecture():
    # review of 9 December 2026, finding 7: an arm64 emulator is not a phone, an x86_64 image is not always the
    # measured emulator, and the Android 13 figure is from another capture
    arm64 = {"kernel": {"architecture": "arm64"}}
    x86 = {"kernel": {"architecture": "x86_64"}}
    assert {r["paused_reference"] for r in trust.build(arm64, "emulator", "b")["checks"]} == {trust.PAUSED_EMULATOR}
    assert {r["paused_reference"] for r in trust.build(x86)["checks"]} == {trust.KIND_UNKNOWN}
    assert {r["paused_reference"] for r in trust.build(x86, "phone", "b")["checks"]} == {trust.NO_PAUSED_PHONE}
    assert trust.PAUSED_EMULATOR.startswith("measured on another capture only")
    assert trust.build(x86, "emulator", "why")["capture_kind"] == {"kind": "emulator", "basis": "why"}
    assert trust.build(x86)["capture_kind"] == {"kind": "unknown", "basis": "not recorded"}


def test_a_partial_task_list_is_said_beside_its_count():
    result = consistent()
    result["kernel_checks"]["hidden_processes"]["counts"].update(task_list_partial=True, task_list_tasks=312)
    result["kernel_checks"]["hidden_processes"]["task_list_end"] = "the task list led back to an earlier entry"
    row = next(r for r in trust.build(result)["checks"] if r["check"] == "task_list_and_pid_table")
    assert row["state"] == "agree"
    assert row["partial"] == ("the task list was read only in part (the task list led back to an earlier entry; "
                              "312 tasks read), so this count covers only the part read")


def test_a_complete_task_list_has_no_partial_note():
    row = next(r for r in trust.build(consistent())["checks"] if r["check"] == "task_list_and_pid_table")
    assert "partial" not in row
