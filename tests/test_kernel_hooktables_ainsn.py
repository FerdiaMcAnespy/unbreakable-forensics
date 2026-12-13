"""The hook tables check's kprobes part: where BRK #4 is in place, the probe's ainsn must be what
arch_prepare_kprobe leaves (an instruction slot or a simulation handler). Synthetic kernel from
test_kernel_hooktables."""

from unbreakableforensics.kernel import arch as arch_mod

from test_kernel_hooktables import BASE, MODULE_BASE, PROC_ROOT, UNEXPLAINED, Kernel, fn, part

OPCODE = 0xA9BF7BFD          # stp x29, x30, [sp, #-16] with writeback (the default saved opcode)
BRK_6 = 0xD42000C0           # brk #6, the second word of an instruction slot
SLOT = BASE + 0xE0000        # past _end (BASE + 0x80000), inside VMALLOC_START .. VMALLOC_END for 48 bits


def slot_kernel(words=(OPCODE, BRK_6), restore=None, handler=0, slot=SLOT):
    kernel = Kernel()
    kernel.arch = arch_mod.ARM64_48
    kernel.put32(SLOT, words[0])
    kernel.put32(SLOT + 4, words[1])
    kernel.kprobe(fn(30), ainsn=(slot, 0, handler, fn(30) + 4 if restore is None else restore))
    return kernel


def test_an_armed_kprobe_with_a_simulation_handler_is_not_an_indicator():
    kernel = Kernel()
    kernel.kprobe(fn(30))
    kp = part(kernel.check(), "kprobes")
    assert kp["indicators"] == []
    assert kp["kprobes"][0]["ainsn"] == "as arch_prepare_kprobe leaves it"


def test_an_armed_kprobe_whose_handler_is_in_a_module_is_an_indicator():
    kernel = Kernel()
    kernel.kprobe(fn(30), ainsn=(0, 0, MODULE_BASE + 0x10, 0))
    kp = part(kernel.check(), "kprobes")
    assert len(kp["indicators"]) == 1
    assert "simulation handler" in kp["indicators"][0]["detail"]
    assert kp["kprobes"][0]["ainsn"].startswith("not explained")


def test_an_armed_kprobe_with_a_return_address_and_no_slot_is_an_indicator():
    kernel = Kernel()
    kernel.kprobe(fn(30), ainsn=(0, 0, fn(32), UNEXPLAINED))
    kp = part(kernel.check(), "kprobes")
    assert len(kp["indicators"]) == 1
    assert "restore must be 0" in kp["indicators"][0]["detail"]


def test_an_armed_kprobe_with_its_instruction_slot_is_not_an_indicator():
    kp = part(slot_kernel().check(), "kprobes")
    assert kp["indicators"] == []
    assert kp["kprobes"][0]["ainsn"] == "as arch_prepare_kprobe leaves it"


def test_an_instruction_slot_holding_another_instruction_is_an_indicator():
    kp = part(slot_kernel(words=(0xD503201F, BRK_6)).check(), "kprobes")
    assert len(kp["indicators"]) == 1
    assert "instruction slot" in kp["indicators"][0]["detail"]


def test_an_instruction_slot_inside_the_kernel_image_is_an_indicator():
    kp = part(slot_kernel(slot=BASE + 0x70000).check(), "kprobes")
    assert len(kp["indicators"]) == 1
    assert "inside the kernel image" in kp["indicators"][0]["detail"]


def test_a_slot_with_no_virtual_address_size_is_partial_not_an_indicator():
    kernel = slot_kernel()
    kernel.arch = arch_mod.ARM64
    result = kernel.check()
    kp = part(result, "kprobes")
    assert kp["indicators"] == []
    assert kp["partial"] is True
    assert kp["kprobes"][0]["ainsn"].startswith("not checked")


def test_without_ainsn_in_the_btf_the_part_is_partial():
    kernel = Kernel()
    kernel.drop.add("ainsn")
    kernel.kprobe(fn(30), ainsn=(0, 0, 0, 0))
    kp = part(kernel.check(), "kprobes")
    assert kp["indicators"] == []
    assert kp["partial"] is True
    assert kp["kprobes"][0]["ainsn"] == "not read (the BTF has no kprobe.ainsn.api.insn)"


def test_a_disarmed_kprobe_without_brk_is_not_judged_by_its_ainsn():
    kernel = Kernel()
    kernel.kprobe(fn(30), flags=2, armed_brk=False, ainsn=(0, 0, 0, 0))
    kp = part(kernel.check(), "kprobes")
    assert kp["indicators"] == []
    assert "ainsn" not in kp["kprobes"][0]


def test_a_breakpoint_at_an_ftrace_kprobe_with_no_ainsn_is_an_indicator():
    # an ftrace kprobe writes no breakpoint; a BRK #4 at its address still leads the kernel into the probe, here
    # one with neither an instruction slot nor a simulation handler
    kernel = Kernel()
    kernel.kprobe(fn(30), flags=8, ainsn=(0, 0, 0, 0))
    kp = part(kernel.check(), "kprobes")
    assert len(kp["indicators"]) == 1
    assert "neither an instruction slot nor a simulation handler" in kp["indicators"][0]["detail"]


def test_a_pstate_check_at_a_named_symbol_outside_kernel_text_is_an_indicator():
    # proc_root is a listed symbol in the kernel image's data, not a function in kernel text
    kernel = Kernel()
    kernel.kprobe(fn(30), ainsn=(0, PROC_ROOT, fn(32), 0))
    kp = part(kernel.check(), "kprobes")
    assert len(kp["indicators"]) == 1
    assert "pstate_cc" in kp["indicators"][0]["detail"]
