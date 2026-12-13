"""executable memory with no file behind it, saved program counters, and unusual process trees.

Every input is synthetic and built here, in the layouts the Linux v6.1 sources
describe (task_pt_regs at the top of a 16 KiB kernel stack, x86_64 struct
pt_regs with ip at byte 128 and cs at byte 136). These check the logic only.
"""

import csv
import json
import struct

from unbreakableforensics import cli, process_indicators
from unbreakableforensics.kernel import rammap, tasks, unbacked
from unbreakableforensics.lime import write_lime

from test_kernel import MM, OFFSETS, TASK_FIELDS, FakeContext, FakeProfile, kva
from test_process_indicators_outputs import stub_ram_map

STACK_OFFSET = 8 * len(TASK_FIELDS)
VDSO_OFFSET = 0x130
PT_REGS_SIZE = 168
LEADER, SECOND = kva(0x40000), kva(0x40800)
STACK = kva(0x60000)
OFFSETS_WITH_STACK = dict(OFFSETS)
OFFSETS_WITH_STACK.update({("task_struct", "stack"): STACK_OFFSET, ("pt_regs", "ip"): 128, ("pt_regs", "cs"): 136,
                           ("mm_struct", "context.vdso"): VDSO_OFFSET})


class StackProfile(FakeProfile):
    def size(self, name):
        assert name == "pt_regs"
        return PT_REGS_SIZE


def context(with_stack=True):
    ctx = FakeContext(offsets=OFFSETS_WITH_STACK if with_stack else OFFSETS)
    ctx.p = StackProfile(OFFSETS_WITH_STACK if with_stack else OFFSETS)
    group = OFFSETS[("task_struct", "thread_group")]
    ctx.put(LEADER + group, SECOND + group)
    ctx.put(SECOND + group, LEADER + group)
    ctx.put_bytes(LEADER + OFFSETS[("task_struct", "pid")], struct.pack("<i", 4397))
    ctx.put_bytes(SECOND + OFFSETS[("task_struct", "pid")], struct.pack("<i", 4410))
    return ctx


def save_registers(ctx, task, pc, cs=0x33):
    ctx.put(task + STACK_OFFSET, STACK)
    regs = STACK + unbacked.THREAD_SIZE - PT_REGS_SIZE
    ctx.put(regs + 128, pc, cs)


def process_with(regions):
    process = tasks.Process(4397, 500, "chat", 10120, LEADER, MM)
    process.regions = regions
    return process


def rx(start, end, name):
    return tasks.Region(start, end, 0x5, name)


def run(ctx, regions):
    return unbacked.check(tasks.TaskReader(ctx), [process_with(regions)], lambda name: name)


def test_the_kind_of_memory_with_no_file_is_named_from_the_region_name():
    assert unbacked.kind("") == "anonymous"
    assert unbacked.kind("[anon:dalvik-jit-code-cache]") == "anonymous"
    assert unbacked.kind("/memfd:jit-cache") == "memfd"
    assert unbacked.kind("/dev/ashmem/payload") == "ashmem"
    assert unbacked.kind("/system/lib64/libc.so") is None
    assert unbacked.kind("[file]") is None


def test_executable_regions_with_no_file_are_listed_and_file_backed_or_non_executable_ones_are_not():
    ctx = context()
    save_registers(ctx, LEADER, 0x10010)
    regions = [rx(0x10000, 0x12000, ""), rx(0x30000, 0x31000, "/system/lib64/libc.so"),
               tasks.Region(0x40000, 0x41000, 0x3, ""), rx(0x60000, 0x61000, "/dev/ashmem/payload")]
    section, rows = run(ctx, regions)
    assert [(r["start"], r["kind"], r["size_bytes"]) for r in rows] == [("0x10000", "anonymous", 0x2000),
                                                                        ("0x60000", "ashmem", 0x1000)]
    assert section["status"] == "found an indicator"
    assert section["counts"]["not_labelled"] == 2
    assert "To check by hand" in section["line"]


def test_a_thread_whose_saved_counter_lies_in_the_region_is_named_with_its_address():
    ctx = context()
    save_registers(ctx, LEADER, 0x10010)
    section, rows = run(ctx, [rx(0x10000, 0x12000, "")])
    assert rows[0]["threads_with_saved_pc_here"] == "4397 at 0x10010"
    assert rows[0]["saved_pc_read"] == f"1 of 2 threads; {unbacked.NO_STACK}"
    assert section["counts"]["not_labelled_with_a_thread"] == 1


def test_a_saved_counter_outside_user_mode_is_unknown_not_guessed():
    ctx = context()
    save_registers(ctx, LEADER, 0x10010, cs=0x10)  # privilege level 0: not a user entry
    _, rows = run(ctx, [rx(0x10000, 0x12000, "")])
    assert rows[0]["threads_with_saved_pc_here"] == ""
    assert unbacked.NOT_USER in rows[0]["saved_pc_read"]


def test_without_the_stack_field_the_counters_are_not_read_and_say_why():
    ctx = context(with_stack=False)
    section, rows = run(ctx, [rx(0x10000, 0x12000, "")])
    assert rows[0]["saved_pc_read"] == f"0 of 2 threads; {unbacked.NO_FIELDS}"
    assert any(unbacked.NO_FIELDS in note for note in section["notes"])


LIBART = tasks.Region(0x70000, 0x71000, 0x5, "/apex/com.android.art/lib64/libart.so")


def art_cache(name="/memfd:jit-cache", exec_flags=0xD, data_flags=0x9, data_name=None, size=0x1000):
    """ART's dual view as jit_memory_region.cc maps it: a read-only data view, then the code view at its end."""
    return [tasks.Region(0x20000 - size, 0x20000, data_flags, data_name or name),
            tasks.Region(0x20000, 0x20000 + size, exec_flags, name)]


def test_the_art_jit_cache_and_the_vdso_are_labelled_with_a_source_but_still_listed():
    ctx = context()
    ctx.put(MM + VDSO_OFFSET, 0x50000)
    section, rows = run(ctx, art_cache() + [rx(0x50000, 0x51000, ""), LIBART])
    assert len(rows) == 2
    assert rows[0]["known_normal"].startswith("ART JIT code cache")
    assert rows[0]["known_source"].startswith("https://android.googlesource.com/platform/art/")
    assert rows[1]["known_normal"].startswith("[vdso]")
    assert section["status"] == "none found in what was read"
    assert section["counts"]["known_normal"] == 2
    assert rows[0]["not_explained"] == ""


def test_a_private_memfd_named_jit_cache_is_not_explained_as_art_s_cache():
    # Pixel group 3: Vector's library sat in a private r-xp memfd named jit-cache.
    ctx = context()
    _, rows = run(ctx, art_cache(exec_flags=0x5, data_flags=0x1) + [LIBART])
    assert rows[0]["known_normal"] == ""
    assert "private" in rows[0]["not_explained"]


def test_a_shared_jit_cache_without_its_paired_data_view_is_not_explained():
    ctx = context()
    _, rows = run(ctx, [tasks.Region(0x20000, 0x21000, 0xD, "/memfd:jit-cache"), LIBART])
    assert rows[0]["known_normal"] == ""
    assert "data view" in rows[0]["not_explained"]


def test_a_paired_data_view_of_another_size_is_not_art_s_pattern():
    ctx = context()
    regions = [tasks.Region(0x1E000, 0x20000, 0x9, "/memfd:jit-cache"),
               tasks.Region(0x20000, 0x21000, 0xD, "/memfd:jit-cache"), LIBART]
    _, rows = run(ctx, regions)
    assert rows[0]["known_normal"] == ""


def test_a_jit_cache_in_a_process_without_libart_is_not_explained():
    ctx = context()
    _, rows = run(ctx, art_cache())
    assert rows[0]["known_normal"] == ""
    assert "libart.so" in rows[0]["not_explained"]


def test_a_jit_cache_larger_than_art_allows_is_not_explained():
    ctx = context()
    _, rows = run(ctx, art_cache(size=unbacked.ART_MAX_CODE + 0x1000) + [LIBART])
    assert rows[0]["known_normal"] == ""
    assert "larger" in rows[0]["not_explained"]


def test_the_single_view_anonymous_cache_needs_its_data_region_and_libart():
    ctx = context()
    good = art_cache("[anon:dalvik-jit-code-cache]", exec_flags=0x5, data_flags=0x3,
                     data_name="[anon:dalvik-data-code-cache]")
    _, rows = run(ctx, good + [LIBART])
    assert rows[0]["known_normal"].startswith("ART JIT code cache without a memfd")
    _, rows = run(ctx, [good[1], LIBART])
    assert rows[0]["known_normal"] == ""


def test_other_unlabelled_regions_have_no_not_explained_text():
    ctx = context()
    _, rows = run(ctx, [rx(0x10000, 0x12000, "")])
    assert rows[0]["not_explained"] == ""


def test_a_file_backed_region_with_a_jit_name_is_not_listed_at_all():
    ctx = context()
    _, rows = run(ctx, [rx(0x20000, 0x21000, "/data/local/tmp/jit-cache")])
    assert rows == []


def test_the_thread_walk_is_shared_with_the_thread_count():
    ctx = context()
    reader = tasks.TaskReader(ctx)
    assert reader.thread_tasks(LEADER) == [LEADER, SECOND]
    assert reader._count_threads(LEADER) == 2


def test_a_failure_in_the_check_becomes_unknown_and_never_stops_ram_map():
    section, rows = rammap.unbacked_exec(None, [], False)
    assert section["status"] == "unknown"
    assert rows == []


# --- unusual process trees ----------------------------------------------------------


def row(pid, ppid, name, uid, exe="", chain=""):
    return {"pid": str(pid), "ppid": str(ppid), "name": name, "uid": str(uid), "kernel_thread": "0",
            "exe_path": exe, "parent_chain": chain}


TREE = [
    row(1, 0, "/system/bin/init", 0, "/system/bin/init"),
    row(500, 1, "zygote64", 0, "/system/bin/app_process64"),
    row(600, 500, "webview_zygote", 1053, "/system/bin/app_process64"),
    row(4397, 500, "com.example.chat", 10120, "/system/bin/app_process64"),
    row(4500, 4397, "com.example.chat:remote", 10120),
    row(9001, 4397, "/system/bin/sh", 10120),
    row(7000, 1, "com.example.helper", 10200),
    row(99001, 600, "com.example.chat:sandboxed", 99001),
    row(7200, 8888, "com.example.orphan", 10300),
]


def test_a_shell_under_an_app_is_found_with_its_chain_of_names_and_pids():
    found = process_indicators.tree_check(TREE)
    hits = [hit for hit in found["rows"] if hit["rule"] == "interpreter_under_app"]
    assert [hit["pid"] for hit in hits] == ["9001"]
    assert hits[0]["chain"] == "9001 /system/bin/sh > 4397 com.example.chat > 500 zygote64 > 1 /system/bin/init"


def test_an_app_whose_parent_is_not_zygote_or_its_own_app_is_found():
    found = process_indicators.tree_check(TREE)
    hits = [hit for hit in found["rows"] if hit["rule"] == "app_unusual_parent"]
    assert [(hit["pid"], hit["parent_name"]) for hit in hits] == [("7000", "/system/bin/init")]
    assert found["unchecked"]["app_unusual_parent"] == 1  # 7200: its parent is not in the list


def test_the_parent_chain_names_the_parent_process_when_a_thread_forked_the_child():
    rows = TREE[:4] + [row(9001, 4401, "/system/bin/sh", 10120, chain="4397 > 500 > 1")]
    found = process_indicators.tree_check(rows)
    assert [(hit["pid"], hit["parent_pid"]) for hit in found["rows"]] == [("9001", "4397")]


def test_the_interpreter_list_is_kept_in_one_place_and_includes_the_shell_list():
    assert process_indicators.SHELLS <= process_indicators.INTERPRETERS
    assert {"su", "busybox", "toybox", "sh"} <= process_indicators.INTERPRETERS


def test_app_process_or_dalvikvm_started_by_an_app_is_an_interpreter_under_it():
    rows = TREE + [row(9100, 4397, "app_process64", 10120), row(9200, 4397, "dalvikvm64", 10120)]
    found = process_indicators.tree_check(rows)
    hits = [hit["pid"] for hit in found["rows"] if hit["rule"] == "interpreter_under_app"]
    assert hits == ["9001", "9100", "9200"]


def test_an_app_under_init_stays_an_indicator_and_says_a_crash_handler_looks_the_same():
    found = process_indicators.tree_check(TREE)
    hit = [h for h in found["rows"] if h["pid"] == "7000"][0]
    assert hit["rule"] == "app_unusual_parent" and "crash handler" in hit["what"]
    others = [h for h in found["rows"] if h["pid"] != "7000"]
    assert all("crash handler" not in h["what"] for h in others)


def test_the_tree_section_has_a_plain_language_line_and_counts():
    section = process_indicators.tree_section(process_indicators.tree_check(TREE))
    assert section["status"] == "found an indicator"
    assert section["counts_by_rule"] == {"interpreter_under_app": 1, "app_unusual_parent": 1}
    assert "To check by hand" in section["line"]


def test_ram_map_writes_both_new_files_and_their_sections(tmp_path, monkeypatch):
    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    with open(out / "unbacked-exec.csv", newline="", encoding="utf-8") as handle:
        assert next(csv.reader(handle)) == unbacked.FIELDS
    with open(out / "process-trees.csv", newline="", encoding="utf-8") as handle:
        assert next(csv.reader(handle)) == process_indicators.TREE_FIELDS
    checks = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert checks["process_trees"]["status"] == "none found in what was read"
    assert checks["unbacked_exec"]["status"] == "unknown"


# The kernel's [uprobes] page: one page, execute only, VM_EXEC | VM_MAYEXEC | VM_DONTCOPY | VM_IO
# (kernel/events/uprobes.c, xol_add_vma, Linux v6.1).
XOL_FLAGS = 0x4 | 0x40 | 0x20000 | 0x4000


def xol_page():
    return tasks.Region(0x7FFFFFF000, 0x8000000000, XOL_FLAGS, "")


def test_the_capture_program_s_uprobes_page_is_its_own_footprint_and_still_listed():
    ctx = context()
    process = process_with([xol_page()])
    process.exe_path = "/data/local/tmp/lemon"
    section, rows = unbacked.check(tasks.TaskReader(ctx), [process], lambda name: name)
    assert len(rows) == 1
    assert rows[0]["known_normal"].startswith(unbacked.FOOTPRINT)
    assert "[uprobes]" in rows[0]["known_normal"]
    assert "uprobes.c" in rows[0]["known_source"]
    assert section["status"] == "none found in what was read"
    assert section["counts"]["acquisition_tool_footprint"] == 1


def test_the_same_page_in_another_process_stays_unlabelled_and_says_what_it_looks_like():
    ctx = context()
    section, rows = run(ctx, [xol_page()])
    assert rows[0]["known_normal"] == ""
    assert "[uprobes]" in rows[0]["not_explained"]
    assert section["status"] == "found an indicator"


def test_an_execute_only_page_without_the_kernel_s_flags_is_not_the_uprobes_page():
    ctx = context()
    process = process_with([tasks.Region(0x7FFFFFF000, 0x8000000000, 0x4, "")])
    process.exe_path = "/data/local/tmp/lemon"
    _section, rows = unbacked.check(tasks.TaskReader(ctx), [process], lambda name: name)
    assert rows[0]["known_normal"] == "" and rows[0]["not_explained"] == ""
