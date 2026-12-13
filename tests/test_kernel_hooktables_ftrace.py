"""The ftrace callbacks part of the hook tables check (kernel/hooktables.py, part 5), on a synthetic kernel."""
from unbreakableforensics.kernel import hooktables

from test_kernel_hooktables import BASE, UNEXPLAINED, Kernel, fn, part

OPS_LIST = BASE + 0x47000
LIST_END = BASE + 0x47100
FTRACE_CALL = fn(50)
CALLBACK = fn(40)


def bl(pc, target):
    return 0x94000000 | (((target - pc) >> 2) & 0x3FFFFFF)


def ftrace_kernel(callbacks=(CALLBACK,), tracer=CALLBACK, drop=()):
    """ftrace built: ftrace_caller and ftrace_call listed, one ftrace_ops per callback on ftrace_ops_list."""
    kernel = Kernel()
    kernel.symbols.update({"ftrace_caller": fn(49), "ftrace_call": FTRACE_CALL, "ftrace_ops_list": OPS_LIST,
                           "ftrace_list_end": LIST_END, "ftrace_stub": fn(48)})
    for name in drop:
        kernel.symbols.pop(name)
    kernel.put(LIST_END, fn(48))
    following = LIST_END
    for callback in reversed(callbacks):
        ops = kernel.alloc(24)
        kernel.put(ops, callback)
        kernel.put(ops + 8, following)
        kernel.put(ops + 16, 0x3)  # enabled, dynamic
        following = ops
    kernel.put(OPS_LIST, following)
    kernel.put32(FTRACE_CALL, bl(FTRACE_CALL, tracer))
    return kernel


def test_without_ftrace_caller_the_part_says_not_built_and_is_not_counted():
    result = Kernel().check()
    ftrace = part(result, "ftrace")
    assert ftrace["built"] is False and ftrace["status"] == "none found in what was read"
    assert "ftrace is not built" in ftrace["summary"]
    assert "not built: ftrace callbacks" in result["summary"]


def test_each_registered_callback_is_listed_with_where_it_and_its_ops_lie():
    result = ftrace_kernel(callbacks=(CALLBACK, fn(41))).check()
    ftrace = part(result, "ftrace")
    assert ftrace["status"] == "none found in what was read" and ftrace["built"] is True
    assert [row["callback_lies_in"] for row in ftrace["ops"]] == ["kernel text", "kernel text"]
    assert ftrace["ops"][0]["flag_names"] == ["enabled", "dynamic"]
    assert ftrace["counts"]["ops"] == 2
    assert "2 registered ftrace callbacks" in ftrace["summary"]
    assert ftrace["tracer"].endswith("kernel text")
    assert "5 of 5 parts checked" in result["summary"]


def test_a_callback_outside_the_kernel_and_every_module_is_an_indicator():
    result = ftrace_kernel(callbacks=(UNEXPLAINED,)).check()
    ftrace = part(result, "ftrace")
    assert ftrace["status"] == "found an indicator"
    assert "callback" in ftrace["indicators"][0]["detail"]
    assert result["status"] == "found an indicator"


def test_a_tracer_at_ftrace_call_outside_the_kernel_is_an_indicator():
    ftrace = part(ftrace_kernel(tracer=UNEXPLAINED).check(), "ftrace")
    assert ftrace["status"] == "found an indicator"
    assert "the tracer called at ftrace_call" in ftrace["indicators"][0]["detail"]


def test_a_word_at_ftrace_call_that_is_not_a_bl_is_noted_and_partial():
    kernel = ftrace_kernel()
    kernel.put32(FTRACE_CALL, 0xD503201F)
    ftrace = part(kernel.check(), "ftrace")
    assert ftrace["tracer"] == "0xd503201f (not a BL)"
    assert ftrace["partial"] is True


def test_ftrace_built_without_ftrace_ops_list_in_kallsyms_is_unknown():
    ftrace = part(ftrace_kernel(drop=("ftrace_ops_list",)).check(), "ftrace")
    assert ftrace["status"] == "unknown"
    assert "ftrace_ops_list" in ftrace["reason"] and "CONFIG_KALLSYMS_ALL" in ftrace["reason"]


def test_a_cycle_in_ftrace_ops_list_stops_the_walk_and_is_partial():
    kernel = ftrace_kernel()
    first = kernel.u64(OPS_LIST)
    kernel.put(first + 8, first)
    ftrace = part(kernel.check(), "ftrace")
    assert ftrace["partial"] is True
    assert any("cycle" in note for note in ftrace["notes"])


def test_bl_targets_decode_forwards_and_backwards():
    assert hooktables._bl_target(0x1000, bl(0x1000, 0x2000)) == 0x2000
    assert hooktables._bl_target(0x2000, bl(0x2000, 0x1000)) == 0x1000
    assert hooktables._bl_target(0x1000, 0xD503201F) is None


def test_from_linux_6_4_a_module_s_text_and_data_regions_are_told_apart():
    from unbreakableforensics.kernel.modules import Module
    wlan = Module("wlan", 0x1000, 0x5000, 0x2000,
                  regions=[("MOD_TEXT", 0x5000, 0x2000), ("MOD_DATA", 0x9000, 0x1000), ("MOD_INIT_TEXT", 0xD000, 0x100)])
    notes = []
    spans = hooktables._module_spans(None, None, [wlan], notes)
    assert spans == [("wlan", 0x5000, 0x7000, 0x7000), ("wlan", 0x9000, 0x9000, 0xA000)]
    assert notes == []


def test_a_kernel_with_lsm_static_calls_says_why_the_lsm_part_is_unknown():
    kernel = Kernel()
    kernel.symbols.pop("security_hook_heads")
    kernel.symbols["static_calls_table"] = BASE + 0x48000
    lsm = part(kernel.check(), "lsm")
    assert lsm["status"] == "unknown" and "static calls" in lsm["reason"]
