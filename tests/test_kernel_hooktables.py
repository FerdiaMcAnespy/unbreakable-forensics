"""Tests for the kernel hook table check, on a synthetic arm64 kernel whose layout comes from BTF built here.

The structure layouts below are cut down from Linux v6.1 (see unbreakableforensics/kernel/hooktables.py for the
sources). Several are placed in a different field order from the source on purpose, so a check that assumed
the source order instead of reading the BTF would fail.
"""

import struct

from test_kernel import BtfBuilder

from unbreakableforensics.kernel import arch as arch_mod
from unbreakableforensics.kernel import btf as btf_mod
from unbreakableforensics.kernel import hooktables
from unbreakableforensics.kernel.modules import Module, ModuleList
from unbreakableforensics.kernel.profile import KernelProfile
from unbreakableforensics.kernel.syscalls import NOT_PROOF, OWN_KERNEL

BASE = 0xFFFF800008000000
STEXT = BASE + 0x10000
ETEXT = BASE + 0x30000
END = BASE + 0x80000
HEAP = BASE + 0x90000
UNEXPLAINED = BASE + 0xF0000  # readable memory that is neither text, the image nor a module
MODULE_BASE = BASE + 0xC0000
UNREADABLE = BASE + 0x400000

HEADS = BASE + 0x40000
PROC_ROOT = BASE + 0x41000
PROC_ROOT_OPS = BASE + 0x41100
PROC_ROOT_IOPS = BASE + 0x41200
INIT_NET = BASE + 0x42000
NET_LIST = BASE + 0x43000
DUMMY_OPS = BASE + 0x43100
KPROBE_TABLE = BASE + 0x44000
ALL_DISARMED = BASE + 0x44400
STRINGS = BASE + 0x45000
MODULES_HEAD = BASE + 0x46000
IMAGE_DATA = BASE + 0x60000  # kernel image data (inside _text.._end, outside the text): the LSM nodes

BRK4 = 0xD4200080


def fn(n):
    return STEXT + n * 0x100


FUNCTIONS = {"generic_read_dir": fn(1), "proc_root_readdir": fn(2), "generic_file_llseek": fn(3),
             "proc_root_lookup": fn(4), "proc_root_getattr": fn(5), "accept_all": fn(6),
             "aggr_pre_handler": fn(7), "aggr_post_handler": fn(8), "selinux_file_open": fn(10),
             "selinux_task_kill": fn(11), "selinux_capable": fn(12), "cap_capable": fn(13),
             "ipv4_conntrack_in": fn(20), "ipv4_conntrack_local": fn(21), "nf_hook_ipv6": fn(22),
             "do_sys_open": fn(30), "kprobe_dispatcher": fn(31), "simulate_b_bl": fn(32)}

# struct security_hook_list, placed lsm, hook, list, head (not the source order)
HL_LSM, HL_HOOK, HL_LIST, HL_HEAD, HL_SIZE = 0, 8, 16, 32, 40
HOOK_NAMES = ("file_open", "task_kill", "capable", "bprm_check_security")  # one hlist_head each, 8 bytes apart
# struct proc_dir_entry, file_operations, inode_operations
PDE_IOPS, PDE_DIR_OPS = 8, 16
FOPS = {"owner": 0, "llseek": 8, "read": 16, "open": 24, "iterate_shared": 32}
IOPS = {"lookup": 0, "getattr": 8, "permission": 16}
# netfilter
NFE_NUM, NFE_HOOKS, ENTRY_SIZE = 0, 8, 16
OPS_HOOK, OPS_PRIORITY, OPS_SIZE = 0, 32, 40
NET_LIST_OFF, NET_NF = 8, 32
NF_IPV4, NF_IPV6, NF_ARP = 8, 48, 88
# struct kprobe
KP_HLIST, KP_LIST, KP_ADDR, KP_SYMBOL, KP_PRE, KP_POST, KP_OPCODE, KP_FLAGS, KP_SIZE = 0, 16, 40, 48, 64, 72, 80, 120, 128
# struct kprobe's ainsn (struct arch_specific_insn holding struct arch_probe_insn api): insn, pstate_cc, handler,
# restore, as in v6.1
KP_AINSN = 88
# struct module with core_layout (struct module_layout: base, size, text_size), placed after the name
MOD_CORE, MOD_SIZE = 64, 96
LAYOUT_BASE, LAYOUT_SIZE, LAYOUT_TEXT_SIZE = 0, 8, 12


def build_btf(drop=()):
    """The v6.1 structures the check reads, cut down; a name in ``drop`` is left out of the BTF."""
    b = BtfBuilder()
    int_id = b.int_type("int", 4)  # 1
    u16 = b.int_type("short unsigned int", 2)  # 2
    u32 = b.int_type("unsigned int", 4)  # 3
    ulong = b.int_type("long unsigned int", 8)  # 4
    char = b.int_type("char", 1)  # 5
    u8 = b.int_type("unsigned char", 1)  # 6
    void_p = b.pointer(0)  # 7
    char_p = b.pointer(char)  # 8
    proto = b.add("", 13, 0, int_id)  # 9, int (*)(void)
    fn_p = b.pointer(proto)  # 10
    hookfn = b.typedef("nf_hookfn", proto)  # 11
    hookfn_p = b.pointer(hookfn)  # 12
    hlist_node = b.struct_type("hlist_node", 16, [("next", void_p, 0), ("pprev", void_p, 8)])
    b.struct_type("hlist_head", 8, [("first", void_p, 0)])
    list_head = b.struct_type("list_head", 16, [("next", void_p, 0), ("prev", void_p, 8)])
    if "security_hook_heads" not in drop:
        b.struct_type("security_hook_heads", 8 * len(HOOK_NAMES),
                      [(name, void_p, 8 * index) for index, name in enumerate(HOOK_NAMES)])
    options = b.struct_type("security_list_options", 8, [(name, fn_p, 0) for name in HOOK_NAMES], kind=5)
    if "security_hook_list" not in drop:
        b.struct_type("security_hook_list", HL_SIZE, [("lsm", char_p, HL_LSM), ("hook", options, HL_HOOK),
                                                      ("list", hlist_node, HL_LIST), ("head", void_p, HL_HEAD)])
    if "file_operations" not in drop:
        b.struct_type("file_operations", 40, [(name, void_p if name == "owner" else fn_p, off)
                                              for name, off in FOPS.items()])
    b.struct_type("inode_operations", 24, [(name, fn_p, off) for name, off in IOPS.items()])
    union = b.struct_type("", 8, [("proc_ops", void_p, 0), ("proc_dir_ops", void_p, 0)], kind=5)
    if "proc_dir_entry" not in drop:
        b.struct_type("proc_dir_entry", 32, [("in_use", int_id, 0), ("proc_iops", void_p, PDE_IOPS),
                                             ("", union, PDE_DIR_OPS), ("name", char_p, 24)])
    entry = b.struct_type("nf_hook_entry", ENTRY_SIZE, [("hook", hookfn_p, 0), ("priv", void_p, 8)])
    entries = b.array(entry, int_id, 0)
    if "nf_hook_entries" not in drop:
        b.struct_type("nf_hook_entries", 8, [("num_hook_entries", u16, NFE_NUM), ("hooks", entries, NFE_HOOKS)])
    b.struct_type("nf_hook_ops", OPS_SIZE, [("hook", hookfn_p, OPS_HOOK), ("dev", void_p, 8), ("priv", void_p, 16),
                                            ("pf", u8, 24), ("hooknum", u32, 28), ("priority", int_id, OPS_PRIORITY)])
    five = b.array(void_p, int_id, 5)
    three = b.array(void_p, int_id, 3)
    netns_nf = b.struct_type("netns_nf", 112, [("proc_netfilter", void_p, 0), ("hooks_ipv4", five, NF_IPV4),
                                               ("hooks_ipv6", five, NF_IPV6), ("hooks_arp", three, NF_ARP)])
    if "net" not in drop:
        b.struct_type("net", 144, [("passive", int_id, 0), ("list", list_head, NET_LIST_OFF), ("nf", netns_nf, NET_NF)])
    pre_t = b.typedef("kprobe_pre_handler_t", fn_p)
    layout = b.struct_type("module_layout", 24, [("base", void_p, LAYOUT_BASE), ("size", u32, LAYOUT_SIZE),
                                                 ("text_size", u32, LAYOUT_TEXT_SIZE), ("ro_size", u32, 16)])
    if "module" not in drop:
        b.struct_type("module", MOD_SIZE, [("state", int_id, 0), ("core_layout", layout, MOD_CORE)])
    api = b.struct_type("arch_probe_insn", 32, [("insn", void_p, 0), ("pstate_cc", void_p, 8),
                                                ("handler", void_p, 16), ("restore", ulong, 24)])
    asi = b.struct_type("arch_specific_insn", 32, [("api", api, 0)])
    if "kprobe" not in drop:
        fields = [("hlist", hlist_node, KP_HLIST), ("list", list_head, KP_LIST), ("nmissed", ulong, 32),
                  ("addr", void_p, KP_ADDR), ("symbol_name", char_p, KP_SYMBOL), ("offset", u32, 56),
                  ("pre_handler", pre_t, KP_PRE), ("post_handler", fn_p, KP_POST), ("opcode", u32, KP_OPCODE),
                  ("flags", u32, KP_FLAGS)]
        if "ainsn" not in drop:
            fields.append(("ainsn", asi, KP_AINSN))
        b.struct_type("kprobe", KP_SIZE, fields)
    if "ftrace_ops" not in drop:
        b.struct_type("ftrace_ops", 24, [("func", fn_p, 0), ("next", void_p, 8), ("flags", ulong, 16)])
    return btf_mod.parse(b.blob())


class FakeMemory:
    def read(self, address, length):
        raise ValueError("no image copy in this synthetic kernel")


class Kernel:
    """A flat buffer mapped at BASE with a clean kernel's four hook tables; tests change it afterwards."""

    def __init__(self):
        self.buffer = bytearray(0x100000)
        self.heap = HEAP
        self.image_data = IMAGE_DATA
        self.strings = STRINGS
        self.symbols = {"_text": BASE, "_stext": STEXT, "_etext": ETEXT, "_end": END,
                        "security_hook_heads": HEADS, "proc_root": PROC_ROOT,
                        "proc_root_operations": PROC_ROOT_OPS, "proc_root_inode_operations": PROC_ROOT_IOPS,
                        "init_net": INIT_NET, "net_namespace_list": NET_LIST, "dummy_ops": DUMMY_OPS,
                        "kprobe_table": KPROBE_TABLE, "kprobes_all_disarmed": ALL_DISARMED, "modules": MODULES_HEAD}
        self.symbols.update(FUNCTIONS)
        self.modules = []
        self.drop = set()
        self.release = "6.1.99-android14"
        self.arch = arch_mod.ARM64
        self.lsm_nodes = {}
        # LSM: capability then selinux on capable, selinux alone on file_open and task_kill.
        self.lsm("capable", "capability", fn(13))
        self.lsm("capable", "selinux", fn(12))
        self.lsm("file_open", "selinux", fn(10))
        self.lsm("task_kill", "selinux", fn(11))
        # /proc
        self.put(PROC_ROOT + PDE_IOPS, PROC_ROOT_IOPS)
        self.put(PROC_ROOT + PDE_DIR_OPS, PROC_ROOT_OPS)
        self.put(PROC_ROOT_OPS + FOPS["read"], fn(1))
        self.put(PROC_ROOT_OPS + FOPS["iterate_shared"], fn(2))
        self.put(PROC_ROOT_OPS + FOPS["llseek"], fn(3))
        self.put(PROC_ROOT_IOPS + IOPS["lookup"], fn(4))
        self.put(PROC_ROOT_IOPS + IOPS["getattr"], fn(5))
        # netfilter: init_net and one more namespace, linked through net_namespace_list
        self.put(DUMMY_OPS + OPS_HOOK, fn(6))
        struct.pack_into("<i", self.buffer, DUMMY_OPS + OPS_PRIORITY - BASE, -2 ** 31)
        self.second_net = self.alloc(144)
        self.put(NET_LIST, INIT_NET + NET_LIST_OFF)
        self.put(INIT_NET + NET_LIST_OFF, self.second_net + NET_LIST_OFF)
        self.put(self.second_net + NET_LIST_OFF, NET_LIST)
        self.ipv4 = self.chain(INIT_NET, NF_IPV4, 0, [(fn(20), -400), "dummy", (fn(21), 100)])
        self.chain(INIT_NET, NF_IPV6, 1, [(fn(22), 0)])
        self.chain(self.second_net, NF_IPV4, 3, [(fn(20), -400)])
        # kprobes: none registered yet

    # --- memory ---
    def read_kva(self, va, length):
        pa = va - BASE
        if pa < 0 or pa + length > len(self.buffer):
            return None
        return bytes(self.buffer[pa:pa + length])

    def u64(self, va):
        data = self.read_kva(va, 8)
        return None if data is None else struct.unpack("<Q", data)[0]

    def kva(self, va):
        return va - BASE if 0 <= va - BASE < len(self.buffer) else None

    def put(self, va, value):
        struct.pack_into("<Q", self.buffer, va - BASE, value)

    def put32(self, va, value):
        struct.pack_into("<I", self.buffer, va - BASE, value)

    def alloc(self, size):
        address = self.heap
        self.heap += (size + 15) // 16 * 16
        return address

    def alloc_image(self, size):
        address = self.image_data
        self.image_data += (size + 15) // 16 * 16
        return address

    def module(self, name, base, size, text_size):
        """A listed module whose struct module records core_layout.text_size."""
        address = self.alloc(MOD_SIZE)
        self.put(address + MOD_CORE + LAYOUT_BASE, base)
        self.put32(address + MOD_CORE + LAYOUT_SIZE, size)
        self.put32(address + MOD_CORE + LAYOUT_TEXT_SIZE, text_size)
        return Module(name, address, base, size)

    def string(self, text):
        address = self.strings
        self.buffer[address - BASE:address - BASE + len(text) + 1] = text.encode() + b"\0"
        self.strings += len(text) + 1
        return address

    # --- LSM ---
    def lsm(self, hook, name, function):
        node = self.alloc_image(HL_SIZE)
        self.put(node + HL_LSM, self.string(name))
        self.put(node + HL_HOOK, function)
        head = HEADS + 8 * HOOK_NAMES.index(hook)
        self.put(node + HL_HEAD, head)
        last = head
        while self.u64(last):
            last = self.u64(last)
        # last is the head or the hlist_node of the last entry; both keep the next pointer at offset 0
        self.put(last, node + HL_LIST)
        self.put(node + HL_LIST + 8, last)
        self.lsm_nodes.setdefault(hook, []).append(node)
        return node

    # --- netfilter ---
    def chain(self, net, family, hooknum, items):
        """items: (hook, priority) pairs or "dummy"; each hooks[i].hook equals its orig_ops[i]->hook."""
        count = len(items)
        blob = self.alloc(8 + count * ENTRY_SIZE + count * 8 + 32)
        self.buffer[blob - BASE:blob - BASE + 2] = struct.pack("<H", count)
        for index, item in enumerate(items):
            if item == "dummy":
                ops, hook = DUMMY_OPS, fn(6)
            else:
                hook, priority = item
                ops = self.alloc(OPS_SIZE)
                self.put(ops + OPS_HOOK, hook)
                struct.pack_into("<i", self.buffer, ops + OPS_PRIORITY - BASE, priority)
            self.put(blob + NFE_HOOKS + index * ENTRY_SIZE, hook)
            self.put(blob + NFE_HOOKS + count * ENTRY_SIZE + index * 8, ops)
        self.put(net + NET_NF + family + 8 * hooknum, blob)
        return blob

    def entry(self, blob, index):
        return blob + NFE_HOOKS + index * ENTRY_SIZE

    def orig_ops(self, blob, index):
        count = struct.unpack("<H", self.read_kva(blob, 2))[0]
        return self.u64(blob + NFE_HOOKS + count * ENTRY_SIZE + index * 8)

    # --- kprobes ---
    def kprobe(self, addr, pre=None, post=0, flags=0, bucket=5, opcode=0xA9BF7BFD, armed_brk=True, ainsn=None):
        """A registered probe; ``ainsn`` is (insn, pstate_cc, handler, restore), by default a simulated
        instruction with simulate_b_bl as its handler."""
        probe = self.alloc(KP_SIZE)
        for index, value in enumerate(ainsn if ainsn is not None else (0, 0, fn(32), 0)):
            self.put(probe + KP_AINSN + 8 * index, value)
        self.put(probe + KP_ADDR, addr)
        self.put(probe + KP_SYMBOL, self.string("do_sys_open"))
        self.put(probe + KP_PRE, fn(31) if pre is None else pre)
        self.put(probe + KP_POST, post)
        self.put32(probe + KP_OPCODE, opcode)
        self.put32(probe + KP_FLAGS, flags)
        self.put(probe + KP_LIST, probe + KP_LIST)
        self.put(probe + KP_LIST + 8, probe + KP_LIST)
        head = KPROBE_TABLE + 8 * bucket
        first = self.u64(head)
        self.put(probe + KP_HLIST, first)
        self.put(probe + KP_HLIST + 8, head)
        self.put(head, probe + KP_HLIST)
        if armed_brk:
            self.put32(addr, BRK4)
        return probe

    # --- running ---
    def profile(self):
        banner = f"Linux version {self.release} (build@host) #1 SMP\n".encode()
        symbols = {name: value for name, value in self.symbols.items() if name not in self.drop}
        return KernelProfile(FakeMemory(), build_btf(self.drop), 0, "", [], None, symbols, BASE, banner,
                             arch=self.arch)

    def check(self):
        return hooktables.check_hook_tables(self.profile(), self, modules=self.modules)


def part(result, name):
    return result["parts"][name]


# --- the whole check ---------------------------------------------------------

def test_a_clean_kernel_is_none_found_in_every_part():
    result = Kernel().check()
    assert result["status"] == "none found in what was read"
    assert result["indicators"] == []
    for name in ("lsm", "proc", "netfilter", "kprobes"):
        assert part(result, name)["status"] == "none found in what was read", name
    assert result["partial"] is False
    assert result["summary"].startswith(
        "none found in what was read (4 of 4 parts checked; 0 unknown; not built: ftrace callbacks)")
    assert NOT_PROOF in result["sentences"] and OWN_KERNEL in result["sentences"]


def test_a_kernel_that_is_not_arm64_is_unknown():
    kernel = Kernel()
    kernel.arch = arch_mod.UNKNOWN
    result = kernel.check()
    assert result["status"] == "unknown"
    assert "arm64" in result["reason"]


def test_a_profile_without_symbols_is_unknown_and_does_not_raise():
    result = hooktables.check_hook_tables(object(), object(), modules=[])
    assert result["status"] == "unknown"
    assert result["reason"]


def test_missing_text_bounds_make_the_check_unknown():
    kernel = Kernel()
    kernel.drop.add("_etext")
    result = kernel.check()
    assert result["status"] == "unknown"
    assert "_etext" in result["reason"]


def test_every_part_unknown_makes_the_whole_check_unknown():
    kernel = Kernel()
    kernel.drop.update({"security_hook_heads", "proc_root", "init_net", "kprobe_table"})
    result = kernel.check()
    assert result["status"] == "unknown"
    assert result["status"] != "none found in what was read"
    assert "0 of 4 parts checked" in result["summary"]


def test_one_unknown_part_leaves_the_rest_none_found_and_marked_partial():
    kernel = Kernel()
    kernel.drop.add("kprobe_table")
    result = kernel.check()
    assert result["status"] == "none found in what was read"
    assert result["partial"] is True
    assert part(result, "kprobes")["status"] == "unknown"
    assert "kprobe_table" in part(result, "kprobes")["reason"]
    assert "3 of 4 parts checked; 1 unknown" in result["summary"]
    assert "partial" in result["summary"]


def test_an_unverified_release_is_noted():
    kernel = Kernel()
    kernel.release = "5.15.123-android13"
    result = kernel.check()
    assert any("5.15.123-android13" in note for note in result["notes"])


def test_an_unverified_release_is_said_in_the_summary_and_recorded():
    kernel = Kernel()
    kernel.release = "5.15.123-android13"
    result = kernel.check()
    assert result["layout_verified"] is False
    assert "; not verified: the hook table layouts were verified against the Linux 6.1 source only" in (
        result["summary"])
    assert Kernel().check()["layout_verified"] is True
    assert "not verified" not in Kernel().check()["summary"]


# --- LSM hooks -----------------------------------------------------------------

def test_the_lsm_part_records_which_security_modules_are_present():
    lsm = part(Kernel().check(), "lsm")
    assert lsm["lsms"] == {"capability": 1, "selinux": 3}
    assert lsm["counts"]["nodes"] == 4
    assert lsm["counts"]["lists"] == len(HOOK_NAMES)


def test_an_lsm_hook_pointing_into_unexplained_memory_is_an_indicator():
    kernel = Kernel()
    kernel.put(kernel.lsm_nodes["file_open"][0] + HL_HOOK, UNEXPLAINED)
    result = kernel.check()
    assert result["status"] == "found an indicator"
    found = part(result, "lsm")["indicators"]
    assert len(found) == 1
    assert found[0]["where"] == "not explained"
    assert found[0]["target"] == f"0x{UNEXPLAINED:016x}"
    assert "file_open" in found[0]["detail"] and "selinux" in found[0]["detail"]


def test_an_lsm_hook_in_a_listed_module_is_an_indicator():
    kernel = Kernel()
    kernel.modules = [kernel.module("vendor_lsm", MODULE_BASE, 0x1000, 0x800)]
    kernel.put(kernel.lsm_nodes["task_kill"][0] + HL_HOOK, MODULE_BASE + 0x40)
    lsm = part(kernel.check(), "lsm")
    assert lsm["status"] == "found an indicator"
    found = lsm["indicators"]
    assert len(found) == 1
    assert found[0]["where"] == "module vendor_lsm"
    assert "security_add_hooks" in found[0]["detail"]


def test_an_lsm_hook_in_the_kernel_image_outside_the_text_is_an_indicator():
    kernel = Kernel()
    kernel.put(kernel.lsm_nodes["task_kill"][0] + HL_HOOK, BASE + 0x50000)
    found = part(kernel.check(), "lsm")["indicators"]
    assert found[0]["where"] == "kernel image (outside the text)"


def test_an_lsm_node_whose_head_points_to_another_list_is_an_indicator():
    kernel = Kernel()
    kernel.put(kernel.lsm_nodes["file_open"][0] + HL_HEAD, HEADS + 8 * HOOK_NAMES.index("task_kill"))
    result = kernel.check()
    assert result["status"] == "found an indicator"
    found = part(result, "lsm")["indicators"]
    assert len(found) == 1
    assert "task_kill" in found[0]["detail"] and "file_open" in found[0]["detail"]


def test_a_cycle_in_an_lsm_list_is_unknown_for_that_list_not_none_found():
    kernel = Kernel()
    first, second = kernel.lsm_nodes["capable"]
    kernel.put(second + HL_LIST, first + HL_LIST)  # the last node leads back to the first
    lsm = part(kernel.check(), "lsm")
    assert lsm["status"] == "none found in what was read"
    assert lsm["partial"] is True
    assert lsm["counts"]["lists_unknown"] == 1
    assert any("capable" in note and "cycle" in note for note in lsm["notes"])


def test_an_unreadable_lsm_node_is_unknown_for_that_list():
    kernel = Kernel()
    kernel.put(kernel.lsm_nodes["task_kill"][0] + HL_LIST, UNREADABLE)
    lsm = part(kernel.check(), "lsm")
    assert lsm["partial"] is True
    assert lsm["counts"]["lists_unknown"] == 1
    assert any("task_kill" in note and "could not be read" in note for note in lsm["notes"])


def test_every_lsm_list_unreadable_is_unknown():
    kernel = Kernel()
    kernel.symbols["security_hook_heads"] = UNREADABLE
    lsm = part(kernel.check(), "lsm")
    assert lsm["status"] == "unknown"
    assert "could not be read" in lsm["reason"]


def test_a_missing_security_hook_list_type_is_unknown_with_the_reason():
    kernel = Kernel()
    kernel.drop.add("security_hook_list")
    lsm = part(kernel.check(), "lsm")
    assert lsm["status"] == "unknown"
    assert "security_hook_list" in lsm["reason"]


def test_a_missing_security_hook_heads_symbol_is_unknown():
    kernel = Kernel()
    kernel.drop.add("security_hook_heads")
    lsm = part(kernel.check(), "lsm")
    assert lsm["status"] == "unknown"
    assert "security_hook_heads" in lsm["reason"]


# --- /proc -------------------------------------------------------------------

def test_the_proc_root_operations_are_checked_against_the_source():
    proc = part(Kernel().check(), "proc")
    assert proc["status"] == "none found in what was read"
    assert proc["counts"]["tables_checked"] == 2
    assert proc["counts"]["functions_checked"] == 5


def test_replaced_proc_root_directory_operations_are_an_indicator():
    kernel = Kernel()
    fake = kernel.alloc(40)
    kernel.put(fake + FOPS["read"], fn(1))
    kernel.put(fake + FOPS["iterate_shared"], UNEXPLAINED)
    kernel.put(fake + FOPS["llseek"], fn(3))
    kernel.put(PROC_ROOT + PDE_DIR_OPS, fake)
    result = kernel.check()
    assert result["status"] == "found an indicator"
    details = " | ".join(i["detail"] for i in part(result, "proc")["indicators"])
    assert "proc_root_operations" in details
    assert "iterate_shared" in details


def test_a_proc_root_function_swapped_for_another_kernel_function_is_an_indicator():
    kernel = Kernel()
    kernel.put(PROC_ROOT_IOPS + IOPS["lookup"], fn(5))  # proc_root_getattr in the lookup slot
    found = part(kernel.check(), "proc")["indicators"]
    assert len(found) == 1
    assert "lookup" in found[0]["detail"] and "proc_root_lookup" in found[0]["detail"]


def test_proc_root_functions_reached_through_their_cfi_jump_table_stubs_are_not_an_indicator():
    kernel = Kernel()
    stubs = {"generic_read_dir": (FOPS["read"], PROC_ROOT_OPS),
             "proc_root_readdir": (FOPS["iterate_shared"], PROC_ROOT_OPS),
             "generic_file_llseek": (FOPS["llseek"], PROC_ROOT_OPS),
             "proc_root_lookup": (IOPS["lookup"], PROC_ROOT_IOPS),
             "proc_root_getattr": (IOPS["getattr"], PROC_ROOT_IOPS)}
    for number, (name, (slot, table)) in enumerate(stubs.items(), start=40):
        kernel.symbols[name + ".cfi_jt"] = fn(number)
        kernel.put(table + slot, fn(number))
    proc = part(kernel.check(), "proc")
    assert proc["status"] == "none found in what was read"
    assert proc["indicators"] == []
    assert proc["weak_flags"] == []
    assert proc["counts"]["functions_checked"] == 5


def test_the_cfi_jump_table_stub_of_another_function_is_still_an_indicator():
    kernel = Kernel()
    kernel.symbols["proc_root_getattr.cfi_jt"] = fn(40)
    kernel.put(PROC_ROOT_IOPS + IOPS["lookup"], fn(40))  # the stub of proc_root_getattr in the lookup slot
    found = part(kernel.check(), "proc")["indicators"]
    assert len(found) == 1
    assert "lookup" in found[0]["detail"] and "proc_root_lookup" in found[0]["detail"]


def test_a_pointer_part_way_into_a_cfi_jump_table_stub_is_still_an_indicator():
    kernel = Kernel()
    kernel.symbols["proc_root_lookup.cfi_jt"] = fn(40)
    kernel.put(PROC_ROOT_IOPS + IOPS["lookup"], fn(40) + 8)  # inside the stub, not at its start
    proc = part(kernel.check(), "proc")
    assert len(proc["indicators"]) == 1 and "lookup" in proc["indicators"][0]["detail"]


def test_a_proc_root_function_the_source_leaves_empty_is_an_indicator():
    kernel = Kernel()
    kernel.put(PROC_ROOT_OPS + FOPS["open"], fn(3))
    found = part(kernel.check(), "proc")["indicators"]
    assert len(found) == 1
    assert "open" in found[0]["detail"]


def test_without_the_static_ops_symbols_the_functions_are_still_checked():
    kernel = Kernel()
    kernel.drop.update({"proc_root_operations", "proc_root_inode_operations"})
    kernel.put(PROC_ROOT_OPS + FOPS["iterate_shared"], UNEXPLAINED)
    proc = part(kernel.check(), "proc")
    assert proc["status"] == "found an indicator"
    assert any("CONFIG_KALLSYMS_ALL" in note for note in proc["notes"])


def test_an_unreadable_proc_operations_pointer_is_unknown():
    kernel = Kernel()
    kernel.put(PROC_ROOT + PDE_DIR_OPS, UNREADABLE)
    proc = part(kernel.check(), "proc")
    assert proc["status"] == "found an indicator"  # it is not proc_root_operations
    assert proc["partial"] is True
    assert proc["counts"]["tables_unknown"] == 1


def test_a_missing_proc_dir_entry_type_is_unknown():
    kernel = Kernel()
    kernel.drop.add("proc_dir_entry")
    proc = part(kernel.check(), "proc")
    assert proc["status"] == "unknown"
    assert "proc_dir_entry" in proc["reason"]


def test_a_missing_file_operations_type_leaves_that_table_unknown():
    kernel = Kernel()
    kernel.drop.add("file_operations")
    proc = part(kernel.check(), "proc")
    assert proc["status"] == "none found in what was read"
    assert proc["partial"] is True
    assert any("file_operations" in note for note in proc["notes"])


# --- netfilter ---------------------------------------------------------------

def test_netfilter_hooks_in_both_namespaces_are_read():
    nf = part(Kernel().check(), "netfilter")
    assert nf["status"] == "none found in what was read"
    assert nf["counts"]["namespaces"] == 2
    assert nf["counts"]["hooks"] == 5
    assert nf["counts"]["unregistered"] == 1
    assert nf["partial"] is False


def test_a_netfilter_hook_that_differs_from_its_orig_ops_is_an_indicator():
    kernel = Kernel()
    kernel.put(kernel.entry(kernel.ipv4, 0), fn(22))
    result = kernel.check()
    assert result["status"] == "found an indicator"
    found = part(result, "netfilter")["indicators"]
    assert len(found) == 1
    assert "orig_ops" in found[0]["detail"]
    assert "ipv4" in found[0]["detail"]


def test_netfilter_priorities_out_of_order_are_an_indicator():
    kernel = Kernel()
    ops = kernel.orig_ops(kernel.ipv4, 2)
    struct.pack_into("<i", kernel.buffer, ops + OPS_PRIORITY - BASE, -500)
    found = part(kernel.check(), "netfilter")["indicators"]
    assert len(found) == 1
    assert "priority" in found[0]["detail"]


def test_an_unregistered_entry_does_not_break_the_priority_order():
    nf = part(Kernel().check(), "netfilter")
    assert nf["indicators"] == []


def test_a_netfilter_hook_outside_the_kernel_text_is_an_indicator():
    kernel = Kernel()
    ops = kernel.orig_ops(kernel.ipv4, 0)
    kernel.put(ops + OPS_HOOK, UNEXPLAINED)
    kernel.put(kernel.entry(kernel.ipv4, 0), UNEXPLAINED)
    found = part(kernel.check(), "netfilter")["indicators"]
    assert len(found) == 1
    assert found[0]["where"] == "not explained"


def test_an_unreadable_orig_ops_pointer_is_unknown_for_that_entry():
    kernel = Kernel()
    first_orig_ops = kernel.ipv4 + NFE_HOOKS + 3 * ENTRY_SIZE
    kernel.put(first_orig_ops, UNREADABLE)
    nf = part(kernel.check(), "netfilter")
    assert nf["status"] == "none found in what was read"
    assert nf["partial"] is True
    assert nf["counts"]["entries_unknown"] == 1


def test_an_implausible_hook_count_is_unknown_for_that_chain():
    kernel = Kernel()
    kernel.buffer[kernel.ipv4 - BASE:kernel.ipv4 - BASE + 2] = struct.pack("<H", 5000)
    nf = part(kernel.check(), "netfilter")
    assert nf["partial"] is True
    assert nf["counts"]["chains_unknown"] == 1
    assert any("5000" in note for note in nf["notes"])


def test_a_namespace_list_cycle_is_bounded_and_partial():
    kernel = Kernel()
    kernel.put(kernel.second_net + NET_LIST_OFF, INIT_NET + NET_LIST_OFF)  # never returns to the head
    nf = part(kernel.check(), "netfilter")
    assert nf["counts"]["namespaces"] == 2
    assert nf["partial"] is True
    assert any("net_namespace_list" in note for note in nf["notes"])


def test_without_the_namespace_list_only_init_net_is_checked():
    kernel = Kernel()
    kernel.drop.add("net_namespace_list")
    nf = part(kernel.check(), "netfilter")
    assert nf["counts"]["namespaces"] == 1
    assert nf["partial"] is True


def test_a_missing_nf_hook_entries_type_is_unknown():
    kernel = Kernel()
    kernel.drop.add("nf_hook_entries")
    nf = part(kernel.check(), "netfilter")
    assert nf["status"] == "unknown"
    assert "nf_hook_entries" in nf["reason"]


# --- kprobes -----------------------------------------------------------------

def test_no_registered_kprobes_is_none_found():
    kp = part(Kernel().check(), "kprobes")
    assert kp["status"] == "none found in what was read"
    assert kp["kprobes"] == []


def test_an_armed_kprobe_with_brk_is_a_note_with_its_saved_opcode():
    kernel = Kernel()
    kernel.kprobe(fn(30))
    kp = part(kernel.check(), "kprobes")
    assert kp["status"] == "none found in what was read"
    assert kp["indicators"] == []
    probe = kp["kprobes"][0]
    assert probe["address"] == f"0x{fn(30):016x}"
    assert probe["saved_opcode"] == "0xa9bf7bfd"
    assert probe["instruction"] == f"0x{BRK4:08x}"
    assert probe["state"] == "armed, BRK #4 in place"
    assert any("kprobe" in note and "tracing" in note for note in kp["notes"])


def test_an_armed_kprobe_without_brk_is_an_indicator():
    kernel = Kernel()
    kernel.kprobe(fn(30), armed_brk=False)
    result = kernel.check()
    assert result["status"] == "found an indicator"
    found = part(result, "kprobes")["indicators"]
    assert len(found) == 1
    assert "BRK" in found[0]["detail"]


def test_a_disabled_kprobe_without_brk_is_not_an_indicator():
    kernel = Kernel()
    kernel.kprobe(fn(30), flags=2, armed_brk=False)
    kp = part(kernel.check(), "kprobes")
    assert kp["indicators"] == []
    assert kp["kprobes"][0]["state"].startswith("disarmed")


def test_when_all_kprobes_are_disarmed_a_missing_brk_is_not_an_indicator():
    kernel = Kernel()
    kernel.buffer[ALL_DISARMED - BASE] = 1
    kernel.kprobe(fn(30), armed_brk=False)
    kp = part(kernel.check(), "kprobes")
    assert kp["indicators"] == []


def test_without_kprobes_all_disarmed_a_missing_brk_is_unknown_not_an_indicator():
    kernel = Kernel()
    kernel.drop.add("kprobes_all_disarmed")
    kernel.kprobe(fn(30), armed_brk=False)
    kp = part(kernel.check(), "kprobes")
    assert kp["indicators"] == []
    assert kp["partial"] is True
    assert kp["kprobes"][0]["state"].startswith("unknown")


def test_a_kprobe_handler_outside_the_text_is_an_indicator():
    kernel = Kernel()
    kernel.kprobe(fn(30), post=UNEXPLAINED)
    found = part(kernel.check(), "kprobes")["indicators"]
    assert len(found) == 1
    assert "post_handler" in found[0]["detail"]
    assert found[0]["where"] == "not explained"


def test_the_handlers_of_an_aggregated_kprobe_are_checked():
    kernel = Kernel()
    kernel.symbols["aggr_pre_handler"] = fn(7)
    aggregator = kernel.kprobe(fn(30), pre=fn(7), post=fn(8))
    child = kernel.alloc(KP_SIZE)
    kernel.put(child + KP_ADDR, fn(30))
    kernel.put(child + KP_PRE, UNEXPLAINED)
    kernel.put(aggregator + KP_LIST, child + KP_LIST)
    kernel.put(child + KP_LIST, aggregator + KP_LIST)
    found = part(kernel.check(), "kprobes")["indicators"]
    assert len(found) == 1
    assert "pre_handler" in found[0]["detail"]


def test_a_cycle_in_a_kprobe_bucket_is_unknown_for_that_bucket():
    kernel = Kernel()
    probe = kernel.kprobe(fn(30))
    kernel.put(probe + KP_HLIST, probe + KP_HLIST)
    kp = part(kernel.check(), "kprobes")
    assert kp["partial"] is True
    assert kp["counts"]["buckets_unknown"] == 1
    assert any("cycle" in note for note in kp["notes"])


def test_an_unreadable_kprobe_is_unknown_for_that_bucket():
    kernel = Kernel()
    kernel.put(KPROBE_TABLE + 8 * 9, UNREADABLE)
    kp = part(kernel.check(), "kprobes")
    assert kp["partial"] is True
    assert kp["counts"]["buckets_unknown"] == 1


def test_a_missing_kprobe_type_is_unknown():
    kernel = Kernel()
    kernel.drop.add("kprobe")
    kp = part(kernel.check(), "kprobes")
    assert kp["status"] == "unknown"
    assert "kprobe" in kp["reason"]


# --- review fixes: netfilter orig_ops ---------------------------------------

def test_a_netfilter_hook_with_a_null_orig_ops_is_an_indicator_and_its_target_is_judged():
    kernel = Kernel()
    kernel.put(kernel.entry(kernel.ipv4, 0), UNEXPLAINED + 0x100)
    kernel.put(kernel.ipv4 + NFE_HOOKS + 3 * ENTRY_SIZE, 0)  # orig_ops[0]
    nf = part(kernel.check(), "netfilter")
    assert nf["status"] == "found an indicator"
    details = [item["detail"] for item in nf["indicators"]]
    assert any("orig_ops[0] is NULL" in detail for detail in details)
    assert any(item["where"] == "not explained" for item in nf["indicators"])


def test_a_null_orig_ops_is_an_indicator_even_when_the_hook_is_kernel_text():
    kernel = Kernel()
    kernel.put(kernel.ipv4 + NFE_HOOKS + 3 * ENTRY_SIZE, 0)
    nf = part(kernel.check(), "netfilter")
    assert len(nf["indicators"]) == 1
    assert "NULL" in nf["indicators"][0]["detail"]


def test_an_unreadable_orig_ops_still_has_its_hook_target_judged():
    kernel = Kernel()
    kernel.put(kernel.entry(kernel.ipv4, 0), UNEXPLAINED + 0x100)
    kernel.put(kernel.ipv4 + NFE_HOOKS + 3 * ENTRY_SIZE, UNREADABLE)
    nf = part(kernel.check(), "netfilter")
    assert nf["status"] == "found an indicator"
    assert nf["indicators"][0]["where"] == "not explained"
    assert nf["partial"] is True
    assert nf["counts"]["entries_unknown"] == 1
    assert "1 entries unknown" in nf["summary"]


def test_unknown_netfilter_entries_are_counted_in_the_part_summary():
    kernel = Kernel()
    kernel.put(kernel.ipv4 + NFE_HOOKS + 3 * ENTRY_SIZE, UNREADABLE)
    nf = part(kernel.check(), "netfilter")
    assert nf["status"] == "none found in what was read"
    assert "1 entries unknown" in nf["summary"]


# --- review fixes: an incomplete module list ---------------------------------

def _set_hook(kernel, target):
    kernel.put(kernel.entry(kernel.ipv4, 0), target)
    kernel.put(kernel.orig_ops(kernel.ipv4, 0) + OPS_HOOK, target)


def test_an_incomplete_module_list_makes_an_outside_target_not_explained_not_an_indicator():
    kernel = Kernel()
    modules = ModuleList()
    modules.complete = False
    modules.incomplete_reason = "the module list did not return to its head"
    kernel.modules = modules
    _set_hook(kernel, MODULE_BASE + 0x100)
    result = kernel.check()
    nf = part(result, "netfilter")
    assert nf["indicators"] == []
    assert nf["partial"] is True
    assert nf["counts"]["not_explained"] == 1
    assert any("the module list is incomplete, so a module cannot be ruled out" in note for note in nf["notes"])
    assert any("module list is incomplete" in note for note in result["notes"])
    assert result["partial"] is True
    assert result["status"] == "none found in what was read"


def test_without_the_modules_symbol_the_module_list_counts_as_incomplete():
    kernel = Kernel()
    kernel.drop.add("modules")
    _set_hook(kernel, MODULE_BASE + 0x100)
    result = kernel.check()
    assert part(result, "netfilter")["indicators"] == []
    assert part(result, "netfilter")["partial"] is True
    assert any("modules" in note and "incomplete" in note for note in result["notes"])


def test_with_a_complete_module_list_an_outside_target_is_an_indicator():
    kernel = Kernel()
    _set_hook(kernel, MODULE_BASE + 0x100)
    nf = part(kernel.check(), "netfilter")
    assert len(nf["indicators"]) == 1
    assert nf["indicators"][0]["where"] == "not explained"


def test_an_lsm_hook_outside_the_image_stays_an_indicator_with_an_incomplete_module_list():
    kernel = Kernel()
    kernel.drop.add("modules")
    kernel.put(kernel.lsm_nodes["file_open"][0] + HL_HOOK, UNEXPLAINED)
    lsm = part(kernel.check(), "lsm")
    assert len(lsm["indicators"]) == 1
    assert lsm["indicators"][0]["where"] == "not explained"


# --- review fixes: LSM nodes and names -----------------------------------------

def _inject_lsm_node(kernel, node, function, hook="bprm_check_security"):
    head = HEADS + 8 * HOOK_NAMES.index(hook)
    kernel.put(node + HL_HOOK, function)
    kernel.put(node + HL_HEAD, head)
    kernel.put(node + HL_LSM, kernel.string("selinux"))
    kernel.put(node + HL_LIST, kernel.u64(head))
    kernel.put(head, node + HL_LIST)


def test_an_lsm_node_outside_the_kernel_image_is_an_indicator():
    kernel = Kernel()
    _inject_lsm_node(kernel, UNEXPLAINED + 0x800, fn(30))
    lsm = part(kernel.check(), "lsm")
    assert lsm["status"] == "found an indicator"
    assert len(lsm["indicators"]) == 1
    assert "outside the kernel image" in lsm["indicators"][0]["detail"]


def test_an_lsm_node_ending_at_the_image_end_is_accepted():
    kernel = Kernel()
    _inject_lsm_node(kernel, END - HL_SIZE, fn(30))
    assert part(kernel.check(), "lsm")["indicators"] == []


def test_an_lsm_node_crossing_the_image_end_is_an_indicator():
    kernel = Kernel()
    _inject_lsm_node(kernel, END - HL_SIZE + 8, fn(30))
    assert len(part(kernel.check(), "lsm")["indicators"]) == 1


def test_an_lsm_node_starting_before_the_image_is_an_indicator():
    kernel = Kernel()
    kernel.symbols["_text"] = BASE + 0x100
    _inject_lsm_node(kernel, BASE + 0xC0, fn(30))
    assert len(part(kernel.check(), "lsm")["indicators"]) == 1


def test_an_lsm_node_at_the_image_start_is_accepted():
    kernel = Kernel()
    kernel.symbols["_text"] = BASE + 0x100
    _inject_lsm_node(kernel, BASE + 0x100, fn(30))
    assert part(kernel.check(), "lsm")["indicators"] == []


def test_selinux_missing_beside_another_lsm_is_a_note_not_an_indicator():
    kernel = Kernel()
    kernel.put(HEADS + 8 * HOOK_NAMES.index("file_open"), 0)
    kernel.put(HEADS + 8 * HOOK_NAMES.index("task_kill"), 0)
    capability = kernel.lsm_nodes["capable"][0]
    kernel.put(capability + HL_LIST, 0)
    lsm = part(kernel.check(), "lsm")
    assert lsm["lsms"] == {"capability": 1}
    assert lsm["indicators"] == []
    assert lsm["status"] == "none found in what was read"
    assert any("selinux" in note and "removed" in note for note in lsm["notes"])


def test_selinux_present_gives_no_missing_selinux_note():
    lsm = part(Kernel().check(), "lsm")
    assert not any("no selinux" in note for note in lsm["notes"])


def test_the_caveat_says_removed_lsm_hooks_are_not_detected():
    assert "removed" in hooktables.CAVEAT and "LSM" in hooktables.CAVEAT


# --- review fixes: silent skips ------------------------------------------------

def test_a_missing_proc_source_function_symbol_is_noted_and_partial():
    kernel = Kernel()
    kernel.drop.add("proc_root_readdir")
    proc = part(kernel.check(), "proc")
    assert proc["status"] == "none found in what was read"
    assert proc["partial"] is True
    assert any("proc_root_readdir" in note for note in proc["notes"])


def test_aggregated_kprobe_children_are_walked_without_the_aggr_pre_handler_symbol():
    kernel = Kernel()
    kernel.drop.add("aggr_pre_handler")
    aggregator = kernel.kprobe(fn(30), pre=fn(7), post=fn(8))
    child = kernel.alloc(KP_SIZE)
    kernel.put(child + KP_PRE, UNEXPLAINED + 0x40)
    kernel.put(aggregator + KP_LIST, child + KP_LIST)
    kernel.put(child + KP_LIST, aggregator + KP_LIST)
    kp = part(kernel.check(), "kprobes")
    assert len(kp["indicators"]) == 1
    assert "aggregated" in kp["indicators"][0]["detail"]
    assert any("aggr_pre_handler" in note for note in kp["notes"])


# --- review fixes: /proc root ----------------------------------------------------

def test_without_the_ops_symbol_a_table_outside_the_kernel_image_is_an_indicator():
    kernel = Kernel()
    kernel.drop.add("proc_root_operations")
    copy = kernel.alloc(40)
    kernel.buffer[copy - BASE:copy - BASE + 40] = kernel.buffer[PROC_ROOT_OPS - BASE:PROC_ROOT_OPS - BASE + 40]
    kernel.put(PROC_ROOT + PDE_DIR_OPS, copy)
    proc = part(kernel.check(), "proc")
    assert proc["status"] == "found an indicator"
    assert len(proc["indicators"]) == 1
    assert "outside the kernel image" in proc["indicators"][0]["detail"]


def test_without_the_ops_symbols_the_tables_in_the_image_are_accepted():
    kernel = Kernel()
    kernel.drop.update({"proc_root_operations", "proc_root_inode_operations"})
    proc = part(kernel.check(), "proc")
    assert proc["status"] == "none found in what was read"


def test_the_caveat_says_the_proc_root_inode_is_not_read():
    assert "fs/proc/inode.c" in hooktables.CAVEAT
    assert "fs/proc/inode.c" in hooktables.__doc__


# --- review fixes: module text ---------------------------------------------------

def test_a_hook_in_module_data_beyond_its_text_is_an_indicator():
    kernel = Kernel()
    kernel.modules = [kernel.module("vendor", MODULE_BASE, 0x4000, 0x2000)]
    _set_hook(kernel, MODULE_BASE + 0x3000)
    found = part(kernel.check(), "netfilter")["indicators"]
    assert len(found) == 1
    assert found[0]["where"] == "module vendor data (outside its text)"


def test_a_hook_on_the_last_word_of_module_text_is_accepted():
    kernel = Kernel()
    kernel.modules = [kernel.module("vendor", MODULE_BASE, 0x4000, 0x2000)]
    _set_hook(kernel, MODULE_BASE + 0x1FFC)
    assert part(kernel.check(), "netfilter")["indicators"] == []


def test_a_hook_at_the_module_text_end_is_an_indicator():
    kernel = Kernel()
    kernel.modules = [kernel.module("vendor", MODULE_BASE, 0x4000, 0x2000)]
    _set_hook(kernel, MODULE_BASE + 0x2000)
    assert len(part(kernel.check(), "netfilter")["indicators"]) == 1


def test_a_hook_at_the_module_core_end_is_not_in_the_module():
    kernel = Kernel()
    kernel.modules = [Module("vendor", 0, MODULE_BASE, 0x4000)]  # text size unreadable
    _set_hook(kernel, MODULE_BASE + 0x4000)
    found = part(kernel.check(), "netfilter")["indicators"]
    assert len(found) == 1
    assert found[0]["where"] == "not explained"


def test_without_the_text_size_the_module_core_is_accepted_with_a_note():
    kernel = Kernel()
    kernel.modules = [Module("vendor", 0, MODULE_BASE, 0x4000)]
    _set_hook(kernel, MODULE_BASE + 0x3000)
    result = kernel.check()
    assert part(result, "netfilter")["indicators"] == []
    assert any("vendor" in note and "text size" in note for note in result["notes"])


def test_an_implausible_module_core_size_is_not_used():
    kernel = Kernel()
    kernel.modules = [kernel.module("huge", MODULE_BASE, 0x40000000, 0x1000)]
    _set_hook(kernel, MODULE_BASE + 0x100)
    result = kernel.check()
    found = part(result, "netfilter")["indicators"]
    assert len(found) == 1
    assert found[0]["where"] == "not explained"
    assert any("huge" in note and "size" in note for note in result["notes"])


# --- review fixes: kprobe rows -----------------------------------------------------

def test_kprobe_rows_record_their_handlers_and_owners():
    kernel = Kernel()
    kernel.modules = [kernel.module("tracer", MODULE_BASE, 0x4000, 0x2000)]
    kernel.kprobe(fn(30), pre=MODULE_BASE + 0x10, post=UNEXPLAINED)
    probe = part(kernel.check(), "kprobes")["kprobes"][0]
    assert probe["pre_handler"] == f"0x{MODULE_BASE + 0x10:016x}"
    assert probe["pre_handler_owner"] == "module tracer"
    assert probe["post_handler"] == f"0x{UNEXPLAINED:016x}"
    assert probe["post_handler_owner"] == "not explained"


def test_a_kprobe_row_with_no_post_handler_has_an_empty_owner():
    kernel = Kernel()
    kernel.kprobe(fn(30))
    probe = part(kernel.check(), "kprobes")["kprobes"][0]
    assert probe["pre_handler_owner"] == "kernel text"
    assert probe["post_handler"] == f"0x{0:016x}"
    assert probe["post_handler_owner"] == ""


# --- review fixes: mid-function targets ----------------------------------------------

def test_a_hook_into_the_middle_of_a_kernel_function_is_a_weaker_flag():
    kernel = Kernel()
    _set_hook(kernel, fn(30) + 4)
    result = kernel.check()
    nf = part(result, "netfilter")
    assert nf["indicators"] == []
    assert nf["status"] == "none found in what was read"
    assert len(nf["weak_flags"]) == 1
    assert nf["counts"]["weak_flags"] == 1
    assert "do_sys_open+0x4" in nf["weak_flags"][0]["detail"]
    assert result["counts"]["weak_flags"] == 1
    assert "1 weaker flag" in result["summary"]


def test_an_lsm_hook_into_the_middle_of_a_kernel_function_is_a_weaker_flag():
    kernel = Kernel()
    kernel.put(kernel.lsm_nodes["file_open"][0] + HL_HOOK, fn(10) + 8)
    lsm = part(kernel.check(), "lsm")
    assert lsm["indicators"] == []
    assert lsm["counts"]["weak_flags"] == 1


def test_the_caveat_names_the_within_text_redirect_limit():
    assert "inside kernel text" in hooktables.CAVEAT


# --- review fixes: netfilter without dummy_ops and accept_all ----------------------

def test_without_dummy_ops_and_accept_all_an_int_min_entry_is_possibly_unregistered():
    kernel = Kernel()
    kernel.drop.update({"dummy_ops", "accept_all"})
    nf = part(kernel.check(), "netfilter")
    assert nf["indicators"] == []
    assert nf["counts"]["possibly_unregistered"] == 1
    assert any("possibly unregistered" in note for note in nf["notes"])


def test_without_dummy_ops_the_accept_all_entry_is_unregistered():
    kernel = Kernel()
    kernel.drop.add("dummy_ops")
    nf = part(kernel.check(), "netfilter")
    assert nf["indicators"] == []
    assert nf["counts"]["unregistered"] == 1


# --- review fixes: bridge wording ----------------------------------------------------

def test_the_caveat_says_where_the_bridge_chains_are_checked():
    assert "ext_net" in hooktables.CAVEAT
    assert "netns_nf" in hooktables.CAVEAT


# --- review fixes: surviving mutants -----------------------------------------------------

def test_every_lsm_list_unreadable_makes_the_part_unknown():
    kernel = Kernel()
    for index in range(len(HOOK_NAMES)):
        kernel.put(HEADS + 8 * index, UNREADABLE)
    lsm = part(kernel.check(), "lsm")
    assert lsm["status"] == "unknown"
    assert lsm["counts"]["lists_unknown"] == len(HOOK_NAMES)


def test_an_unreadable_field_of_an_lsm_node_is_unknown_for_that_list():
    kernel = Kernel()
    node = BASE + len(kernel.buffer) - 16  # its next pointer is readable, its head beyond the buffer is not
    kernel.put(HEADS + 8 * HOOK_NAMES.index("bprm_check_security"), node)
    lsm = part(kernel.check(), "lsm")
    assert lsm["partial"] is True
    assert lsm["counts"]["lists_unknown"] == 1
    assert any("bprm_check_security" in note and "could not be read" in note for note in lsm["notes"])


def test_unreadable_netfilter_entries_make_the_chain_unknown():
    kernel = Kernel()
    blob = BASE + len(kernel.buffer) - 8  # the count is readable, the entries beyond the buffer are not
    kernel.buffer[blob - BASE:blob - BASE + 2] = struct.pack("<H", 1)
    kernel.put(INIT_NET + NET_NF + NF_ARP, blob)
    nf = part(kernel.check(), "netfilter")
    assert nf["counts"]["chains_unknown"] == 1
    assert nf["partial"] is True


def test_an_unreadable_kprobe_struct_is_unknown_for_that_bucket():
    kernel = Kernel()
    probe = BASE + len(kernel.buffer) - 16  # its hlist link is readable, its fields are not
    kernel.put(KPROBE_TABLE + 8 * 9, probe + KP_HLIST)
    kp = part(kernel.check(), "kprobes")
    assert kp["counts"]["buckets_unknown"] == 1
    assert kp["partial"] is True


def test_an_unreadable_aggregated_probe_list_is_unknown_for_that_bucket():
    kernel = Kernel()
    aggregator = kernel.kprobe(fn(30), pre=fn(7), post=fn(8))
    child = kernel.alloc(KP_SIZE)
    kernel.put(aggregator + KP_LIST, child + KP_LIST)
    kernel.put(child + KP_LIST, UNREADABLE)
    kp = part(kernel.check(), "kprobes")
    assert kp["counts"]["buckets_unknown"] == 1
    assert kp["partial"] is True


def test_an_unreadable_kprobe_instruction_makes_the_part_partial():
    kernel = Kernel()
    kernel.kprobe(UNREADABLE, armed_brk=False)
    kp = part(kernel.check(), "kprobes")
    assert kp["indicators"] == []
    assert kp["kprobes"][0]["state"].startswith("unknown")
    assert kp["partial"] is True


def test_a_partial_part_makes_the_whole_check_partial():
    kernel = Kernel()
    first, second = kernel.lsm_nodes["capable"]
    kernel.put(second + HL_LIST, first + HL_LIST)
    result = kernel.check()
    assert result["counts"]["parts_unknown"] == 0
    assert result["partial"] is True


def test_equal_netfilter_priorities_are_in_order():
    kernel = Kernel()
    kernel.chain(INIT_NET, NF_IPV4, 2, [(fn(20), 0), (fn(21), 0)])
    assert part(kernel.check(), "netfilter")["indicators"] == []


def test_a_proc_function_outside_the_text_is_an_indicator_without_its_source_symbol():
    kernel = Kernel()
    kernel.drop.add("proc_root_readdir")
    kernel.put(PROC_ROOT_OPS + FOPS["iterate_shared"], UNEXPLAINED)
    found = part(kernel.check(), "proc")["indicators"]
    assert len(found) == 1
    assert found[0]["where"] == "not explained"


def test_an_empty_proc_function_the_source_sets_is_an_indicator():
    kernel = Kernel()
    kernel.put(PROC_ROOT_OPS + FOPS["read"], 0)
    found = part(kernel.check(), "proc")["indicators"]
    assert len(found) == 1
    assert "empty" in found[0]["detail"] and "generic_read_dir" in found[0]["detail"]


def test_a_kprobe_through_ftrace_without_brk_is_not_an_indicator():
    kernel = Kernel()
    kernel.kprobe(fn(30), flags=8, armed_brk=False)
    kp = part(kernel.check(), "kprobes")
    assert kp["indicators"] == []
    assert kp["kprobes"][0]["state"] == "through ftrace (no BRK expected)"


def test_a_gone_kprobe_without_brk_is_not_an_indicator():
    kernel = Kernel()
    kernel.kprobe(fn(30), flags=1, armed_brk=False)
    kp = part(kernel.check(), "kprobes")
    assert kp["indicators"] == []
    assert kp["kprobes"][0]["state"].startswith("disarmed")


def test_an_arp_netfilter_hook_outside_the_text_is_an_indicator():
    kernel = Kernel()
    kernel.chain(INIT_NET, NF_ARP, 0, [(UNEXPLAINED, 0)])
    found = part(kernel.check(), "netfilter")["indicators"]
    assert len(found) == 1
    assert "arp" in found[0]["detail"]


def test_kprobes_in_the_first_and_last_buckets_are_read():
    kernel = Kernel()
    kernel.kprobe(fn(30), bucket=0)
    kernel.kprobe(fn(31), bucket=63, post=UNEXPLAINED)
    kp = part(kernel.check(), "kprobes")
    assert len(kp["kprobes"]) == 2
    assert len(kp["indicators"]) == 1
    assert "post_handler" in kp["indicators"][0]["detail"]


def test_a_hook_at_stext_is_kernel_text():
    kernel = Kernel()
    _set_hook(kernel, STEXT)
    nf = part(kernel.check(), "netfilter")
    assert nf["indicators"] == [] and nf["weak_flags"] == []


def test_a_hook_just_before_stext_is_outside_the_text():
    kernel = Kernel()
    _set_hook(kernel, STEXT - 4)
    found = part(kernel.check(), "netfilter")["indicators"]
    assert found[0]["where"] == "kernel image (outside the text)"


def test_a_hook_at_etext_is_outside_the_text():
    kernel = Kernel()
    _set_hook(kernel, ETEXT)
    found = part(kernel.check(), "netfilter")["indicators"]
    assert found[0]["where"] == "kernel image (outside the text)"


# --- review fixes: second mutation round -------------------------------------------------

def test_a_hook_at_the_module_base_is_in_the_module_text():
    kernel = Kernel()
    kernel.modules = [kernel.module("vendor", MODULE_BASE, 0x4000, 0x2000)]
    _set_hook(kernel, MODULE_BASE)
    assert part(kernel.check(), "netfilter")["indicators"] == []


def test_a_text_size_larger_than_the_core_is_noted_and_the_core_accepted():
    kernel = Kernel()
    kernel.modules = [kernel.module("odd", MODULE_BASE, 0x1000, 0x2000)]
    _set_hook(kernel, MODULE_BASE + 0x800)
    result = kernel.check()
    assert part(result, "netfilter")["indicators"] == []
    assert any("odd" in note and "larger than its core size" in note for note in result["notes"])


def test_without_the_image_bounds_the_lsm_node_check_is_partial():
    kernel = Kernel()
    kernel.drop.add("_end")
    lsm = part(kernel.check(), "lsm")
    assert lsm["partial"] is True
    assert any("_end" in note for note in lsm["notes"])


def test_without_the_ops_symbol_a_table_at_the_image_end_is_an_indicator():
    kernel = Kernel()
    kernel.drop.add("proc_root_operations")
    kernel.buffer[END - BASE:END - BASE + 40] = kernel.buffer[PROC_ROOT_OPS - BASE:PROC_ROOT_OPS - BASE + 40]
    kernel.put(PROC_ROOT + PDE_DIR_OPS, END)
    found = part(kernel.check(), "proc")["indicators"]
    assert len(found) == 1
    assert "outside the kernel image" in found[0]["detail"]


def test_a_proc_function_part_way_into_a_kernel_function_is_a_weaker_flag():
    kernel = Kernel()
    kernel.drop.add("proc_root_readdir")
    kernel.put(PROC_ROOT_OPS + FOPS["iterate_shared"], fn(30) + 4)
    proc = part(kernel.check(), "proc")
    assert proc["indicators"] == []
    assert proc["counts"]["weak_flags"] == 1


def test_a_null_orig_ops_gives_both_its_own_indicator_and_one_for_its_target():
    kernel = Kernel()
    kernel.put(kernel.entry(kernel.ipv4, 0), UNEXPLAINED + 0x100)
    kernel.put(kernel.ipv4 + NFE_HOOKS + 3 * ENTRY_SIZE, 0)
    found = part(kernel.check(), "netfilter")["indicators"]
    assert len(found) == 2
    assert sum("orig_ops[0] is NULL" in item["detail"] for item in found) == 1


def test_an_incomplete_module_list_alone_makes_the_check_partial():
    kernel = Kernel()
    kernel.drop.add("modules")
    result = kernel.check()
    assert result["status"] == "none found in what was read"
    assert all(not item["partial"] for item in result["parts"].values())
    assert result["partial"] is True
    assert "partial: the module list is incomplete" in result["summary"]


def test_the_whole_summary_explains_a_weaker_flag():
    kernel = Kernel()
    _set_hook(kernel, fn(30) + 4)
    summary = kernel.check()["summary"]
    assert "1 weaker flag (a hook target inside kernel text but not at the start of a function)" in summary
