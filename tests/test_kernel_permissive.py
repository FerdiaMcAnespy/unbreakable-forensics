"""Tests for the permissive SELinux domain indicator, on a synthetic kernel whose layout comes from real BTF."""

import json
import struct

from test_kernel import BtfBuilder
from test_kernel_checks_outputs import GOOD, kernel_item, run_with
from test_explain import RUNS, SUMMARY, add_ram_map
from test_process_indicators_outputs import PROCESSES
from test_runreport import make_run, row

from unbreakableforensics import runreport
from unbreakableforensics.kernel import btf as btf_mod
from unbreakableforensics.kernel import pidtable, rammap, selinux, syscalls
from unbreakableforensics.kernel.profile import KernelProfile

BASE = 0xFFFF800008000000
STATE = BASE + 0x100
POLICY = BASE + 0x1000
NAMES = BASE + 0x2000
STRINGS = BASE + 0x3000
NODES = BASE + 0x4000

# Offsets fixed by the BTF built below (64-bit, EBITMAP_UNIT_NUMS = 6).
STATE_POLICY = 16
POLICYDB = 8
SYMTAB = 8
SYMTAB_SIZE = 32
NPRIM = 24
SYM_VAL_TO_NAME = 264
PERMISSIVE_MAP = 336
NODE_NEXT, NODE_MAPS, NODE_STARTBIT, NODE_SIZE = 0, 8, 56, 64


def policy_btf():
    """The selinux_state, selinux_policy, policydb, symtab and ebitmap layouts of v6.1 and v5.15, cut down."""
    b = BtfBuilder()
    int_id = b.int_type("int", 4)  # 1
    u32 = b.int_type("unsigned int", 4)  # 2
    ulong = b.int_type("long unsigned int", 8)  # 3
    char = b.int_type("char", 1)  # 4
    bool_id = b.int_type("_Bool", 1)  # 5
    maps = b.array(ulong, int_id, 6)  # 6
    node = b.struct_type("ebitmap_node", NODE_SIZE,
                         [("next", 8, NODE_NEXT), ("maps", maps, NODE_MAPS), ("startbit", u32, NODE_STARTBIT)])  # 7
    b.pointer(node)  # 8
    ebitmap = b.struct_type("ebitmap", 16, [("node", 8, 0), ("highbit", u32, 8)])  # 9
    opaque = b.array(char, int_id, 24)  # 10
    symtab = b.struct_type("symtab", SYMTAB_SIZE, [("table", opaque, 0), ("nprim", u32, NPRIM)])  # 11
    symtabs = b.array(symtab, int_id, 8)  # 12
    char_p = b.pointer(char)  # 13
    char_pp = b.pointer(char_p)  # 14
    names = b.array(char_pp, int_id, 8)  # 15
    policydb = b.struct_type("policydb", 352, [("mls_enabled", int_id, 0), ("symtab", symtabs, SYMTAB),
                                               ("sym_val_to_name", names, SYM_VAL_TO_NAME),
                                               ("permissive_map", ebitmap, PERMISSIVE_MAP)])  # 16
    policy = b.struct_type("selinux_policy", 8 + 352, [("sidtab", 8, 0), ("policydb", policydb, POLICYDB)])  # 17
    policy_p = b.pointer(policy)  # 18
    b.struct_type("selinux_state", 32, [("initialized", bool_id, 1), ("policy", policy_p, STATE_POLICY)])
    return btf_mod.parse(b.blob())


class Kernel:
    """A flat buffer mapped at BASE, with the context calls the check uses."""

    def __init__(self, types, permissive, policy_pointer=POLICY, initialized=1):
        self.buffer = bytearray(0x8000)
        self.buffer[STATE - BASE + 1] = initialized
        self.put(STATE + STATE_POLICY, policy_pointer)
        db = POLICY + POLICYDB
        struct.pack_into("<I", self.buffer, db + SYMTAB + 3 * SYMTAB_SIZE + NPRIM - BASE, len(types))
        self.put(db + SYM_VAL_TO_NAME + 3 * 8, NAMES)
        at = STRINGS
        for index, name in enumerate(types):
            if name is None:
                continue
            self.put(NAMES + index * 8, at)
            self.put_bytes(at, name.encode() + b"\0")
            at += len(name) + 1
        self.nodes = []
        for value in sorted(permissive):
            start = value - value % 384
            if not self.nodes or self.nodes[-1][1] != start:
                self.nodes.append((NODES + len(self.nodes) * NODE_SIZE, start))
                struct.pack_into("<I", self.buffer, self.nodes[-1][0] + NODE_STARTBIT - BASE, start)
            address = self.nodes[-1][0]
            word = (value - start) // 64
            old = self.u64(address + NODE_MAPS + word * 8)
            self.put(address + NODE_MAPS + word * 8, old | (1 << ((value - start) % 64)))
        for (address, _start), following in zip(self.nodes, self.nodes[1:] + [(0, 0)]):
            self.put(address + NODE_NEXT, following[0])
        self.put(db + PERMISSIVE_MAP, self.nodes[0][0] if self.nodes else 0)

    def read_kva(self, va, length):
        pa = va - BASE
        if pa < 0 or pa + length > len(self.buffer):
            return None
        return bytes(self.buffer[pa:pa + length])

    def u64(self, va):
        data = self.read_kva(va, 8)
        return None if data is None else struct.unpack("<Q", data)[0]

    def put(self, va, value):
        struct.pack_into("<Q", self.buffer, va - BASE, value)

    def put_bytes(self, va, data):
        self.buffer[va - BASE:va - BASE + len(data)] = data


def profile():
    return KernelProfile(None, policy_btf(), 0, "", [], None, {"selinux_state": STATE}, BASE, b"")


TYPES = ["kernel", "init", "untrusted_app", "magisk", "evil_t"]  # type values 1 to 5


def check(kernel):
    return selinux.check_permissive_domains(profile(), kernel)


def test_one_permissive_type_that_is_not_a_root_tool_is_a_named_indicator():
    result = check(Kernel(TYPES, [5]))
    assert result["status"] == "found an indicator"
    assert [(d["value"], d["name"]) for d in result["indicators"]] == [(5, "evil_t")]
    assert "evil_t" in result["summary"]
    assert syscalls.NOT_PROOF in result["sentences"] and syscalls.OWN_KERNEL in result["sentences"]


def test_a_permissive_magisk_domain_is_labelled_and_never_none_found():
    result = check(Kernel(TYPES, [4]))
    assert result["status"] == "found: root tool domain (by name only; not verified)"
    assert result["status"] != "none found in what was read"
    assert result["indicators"] == []
    assert result["counts"]["root_tool"] == 1
    assert [d["name"] for d in result["domains"]] == ["magisk"]
    assert "by name only" in result["domains"][0]["kind"]
    assert "not verified" in result["domains"][0]["kind"]
    assert "magisk" in result["summary"]


def test_a_permissive_su_domain_is_a_root_tool_finding_not_none_found():
    result = check(Kernel(["kernel", "su"], [2]))
    assert result["status"] == "found: root tool domain (by name only; not verified)"
    assert result["indicators"] == []


def test_a_root_tool_domain_beside_another_permissive_domain_is_an_indicator():
    result = check(Kernel(TYPES, [4, 5]))
    assert result["status"] == "found an indicator"
    assert [d["name"] for d in result["indicators"]] == ["evil_t"]
    assert "magisk" in result["summary"] and "by name only" in result["summary"]


def test_a_policy_pointer_to_a_zeroed_page_is_unknown_not_none_found():
    result = check(Kernel(TYPES, [], policy_pointer=BASE + 0x6000))
    assert result["status"] == "unknown"
    assert "nprim" in result["reason"]


def test_an_implausible_type_count_is_unknown():
    kernel = Kernel(TYPES, [])
    struct.pack_into("<I", kernel.buffer, POLICY + POLICYDB + SYMTAB + 3 * SYMTAB_SIZE + NPRIM - BASE, 70000)
    result = check(kernel)
    assert result["status"] == "unknown"
    assert "70000" in result["reason"]


def test_a_null_names_pointer_is_unknown_not_none_found():
    kernel = Kernel(TYPES, [])
    kernel.put(POLICY + POLICYDB + SYM_VAL_TO_NAME + 3 * 8, 0)
    result = check(kernel)
    assert result["status"] == "unknown"
    assert "sym_val_to_name" in result["reason"]


def test_an_empty_permissive_map_is_none_found():
    result = check(Kernel(TYPES, []))
    assert result["status"] == "none found in what was read"
    assert result["domains"] == []


def test_types_in_a_second_ebitmap_node_are_read():
    names = TYPES + [f"t{n}" for n in range(6, 401)]
    result = check(Kernel(names, [2, 400]))
    assert [(d["value"], d["name"]) for d in result["indicators"]] == [(2, "init"), (400, "t400")]


def test_an_unreadable_policy_pointer_is_unknown():
    result = check(Kernel(TYPES, [5], policy_pointer=BASE + 0x100000))
    assert result["status"] == "unknown"
    assert result["result"].startswith("unknown (")
    assert "policy" in result["reason"]


def test_a_null_policy_pointer_is_unknown():
    result = check(Kernel(TYPES, [5], policy_pointer=0))
    assert result["status"] == "unknown"


def test_an_ebitmap_node_cycle_is_unknown_not_none_found():
    kernel = Kernel(TYPES, [5])
    first = kernel.nodes[0][0]
    kernel.put(first + NODE_NEXT, first)
    result = check(kernel)
    assert result["status"] == "unknown"
    assert "cycle" in result["reason"]


def test_too_many_ebitmap_nodes_is_unknown(monkeypatch):
    monkeypatch.setattr(selinux, "MAX_EBITMAP_NODES", 1)
    names = TYPES + [f"t{n}" for n in range(6, 401)]
    result = check(Kernel(names, [2, 400]))
    assert result["status"] == "unknown"
    assert "limit" in result["reason"]


def test_a_type_with_no_name_is_reported_by_number_and_not_called_clean():
    result = check(Kernel(["kernel", None, "init"], [2]))
    assert [(d["value"], d["name"]) for d in result["domains"]] == [(2, None)]
    assert "type 2" in result["summary"]
    assert result["status"] == "unknown"


def test_a_btf_without_the_policy_field_is_unknown():
    b = BtfBuilder()
    bool_id = b.int_type("_Bool", 1)
    b.struct_type("selinux_state", 16, [("enforcing", bool_id, 0)])
    bare = KernelProfile(None, btf_mod.parse(b.blob()), 0, "", [], None, {"selinux_state": STATE}, BASE, b"")
    result = selinux.check_permissive_domains(bare, Kernel(TYPES, [5]))
    assert result["status"] == "unknown"
    assert "selinux_state.policy" in result["reason"]


FOUND_SECTION = {"status": "found an indicator", "summary": "found an indicator: 1 permissive domain (evil_t)"}


def test_kernel_checks_carries_the_permissive_domains_section(monkeypatch):
    monkeypatch.setattr(syscalls, "check_syscall_table",
                        lambda *a, **k: {"status": "none found in what was read", "summary": "ok", "tables": []})
    monkeypatch.setattr(syscalls, "result_rows", lambda result: [])
    monkeypatch.setattr(selinux, "check_selinux_enforcing", lambda p: {"status": "enforcing", "result": "enforcing"})
    monkeypatch.setattr(pidtable, "check_hidden_processes", lambda p, c: {"status": "unknown"})
    monkeypatch.setattr(selinux, "check_permissive_domains", lambda p, c: FOUND_SECTION)
    checks, _rows = rammap.kernel_checks(object(), object(), [])
    assert checks["permissive_domains"] == FOUND_SECTION
    assert rammap.kernel_checks_missing()["permissive_domains"]["status"] == "unknown"


def test_an_exception_in_the_permissive_check_is_recorded_as_unknown(monkeypatch):
    def broken(p, c):
        raise RuntimeError("boom")

    monkeypatch.setattr(selinux, "check_permissive_domains", broken)
    checks, _rows = rammap.kernel_checks(object(), object(), [])
    assert checks["permissive_domains"]["status"] == "unknown"
    assert "RuntimeError" in checks["permissive_domains"]["reason"]


def test_ram_map_writes_the_permissive_domains_section(tmp_path, monkeypatch):
    out = run_with(tmp_path, monkeypatch, dict(GOOD, permissive_domains=FOUND_SECTION), [])
    document = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert document["permissive_domains"]["status"] == "found an indicator"


def test_the_explanation_and_report_show_permissive_domains(tmp_path):
    checks = dict(GOOD, permissive_domains=FOUND_SECTION)
    assert "Permissive SELinux domains: found an indicator: 1 permissive domain (evil_t)" in kernel_item(checks)["text"]
    assert "Permissive SELinux domains: unknown (not recorded)" in kernel_item(GOOD)["text"]
    summary = dict(SUMMARY)
    summary["kernel_checks"] = checks
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), runs=RUNS, processes=PROCESSES, summary=summary)
    out = run / "report-test"
    runreport.build(run, out)
    page = (out / "run-report.html").read_text(encoding="utf-8")
    assert "Permissive SELinux domains: found an indicator" in page


def test_root_tool_domain_label_says_by_name_only():
    result = check(Kernel(TYPES, [4]))
    assert result["domains"][0]["kind"] == "root tool (by name only; not verified)"
    assert "root tool (by name only; not verified)" in result["summary"]


def test_selinux_never_initialised_lists_no_domains_and_is_not_unknown():
    result = check(Kernel(TYPES, [], policy_pointer=0, initialized=0))
    assert result["status"] == "not in use"
    assert "SELinux not initialised" in result["summary"]
    assert result["domains"] == []
