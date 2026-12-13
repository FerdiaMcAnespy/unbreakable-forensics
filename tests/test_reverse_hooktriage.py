"""The hook triage (unbreakableforensics/reverse/hooktriage.py and reverse-hook)."""
import json
import struct
import types

from unbreakableforensics.reverse import hooktriage

from test_kernel_textcmp import BR_X17, LDR_X17_8

TEXT, ETEXT = 0xFFFFFFC008010000, 0xFFFFFFC009000000
MODULE_BASE, AREA_BASE = 0xFFFFFFC001000000, 0xFFFFFFC00A000000


def jump(target):
    return struct.pack("<IIQ", LDR_X17_8, BR_X17, target)


class Ctx:
    def __init__(self, memory):
        self.memory = memory  # address -> bytes, page-sized pieces

    def read_kva(self, address, length):
        page, offset = address & ~0xFFF, address & 0xFFF
        data = self.memory.get(page)
        if data is None or offset + length > len(data):
            return None
        return data[offset:offset + length]

    def kva(self, address):
        page = address & ~0xFFF
        return None if page not in self.memory else page - 0xFFFFFFC000000000 + (address & 0xFFF)


def scene():
    """A hooked function in kernel text jumping to a module, whose code jumps on to a vmalloc area of plain code."""
    function = TEXT + 0x1000
    memory = {
        function: jump(MODULE_BASE) + b"\x1f\x20\x03\xd5" * 1020,   # the hook, then NOPs
        MODULE_BASE: jump(AREA_BASE) + b"\0" * 4080,
        AREA_BASE: b"\x1f\x20\x03\xd5" * 1024,                       # no jump shape: the chain ends
    }
    profile = types.SimpleNamespace(symbols={"_stext": TEXT, "_etext": ETEXT, "hooked_function": function,
                                             "next_function": function + 0x800})
    module = types.SimpleNamespace(name="kpm_example", core_base=MODULE_BASE, core_size=0x1000, regions=[])
    area = types.SimpleNamespace(start=AREA_BASE, end=AREA_BASE + 0x1000, caller="module_alloc+0x40")
    row = {"address": f"{function:#018x}", "symbol": "hooked_function", "hook_shape": "literal jump",
           "hook_target": f"{MODULE_BASE:#018x}"}
    return Ctx(memory), profile, [module], [area], [row]


def test_the_chain_is_followed_with_each_owner_named_until_no_shape():
    ctx, profile, modules, areas, rows = scene()
    record = hooktriage.triage(ctx, profile, modules, areas, rows)[0]
    assert record["function"]["name"] == "hooked_function" and len(record["function"]["ram"]) == 0x800
    hops = record["hops"]
    assert [(h["owner"], h["ends"] or h["next"]) for h in hops] == [
        ("module kpm_example", f"{AREA_BASE:#018x}"),
        ("vmalloc area (caller module_alloc+0x40)", hooktriage.CHAIN_ENDS)]
    assert record["function"]["clean_and_predicted"] == hooktriage.NO_REFERENCE
    assert record["function"]["clean"] == b"" and record["function"]["predicted"] == b""


def test_a_target_that_cannot_be_read_ends_the_chain_with_that_reason():
    ctx, profile, modules, areas, rows = scene()
    rows[0]["hook_target"] = "0xffffff8000000000"
    hops = hooktriage.triage(ctx, profile, modules, areas, rows)[0]["hops"]
    assert [(h["owner"], h["ends"]) for h in hops] == [("not explained", hooktriage.NOT_READABLE)]


def test_the_folder_holds_the_bytes_hook_json_and_sha256sums(tmp_path):
    ctx, profile, modules, areas, rows = scene()
    records = hooktriage.triage(ctx, profile, modules, areas, rows)
    out = tmp_path / "hooks"
    hooktriage.write(records, out, {"format": "test"})
    document = json.loads((out / "hook.json").read_text(encoding="utf-8"))
    assert document["hooks"][0]["files"]["function_ram"] == "hook-001/function-ram.bin"
    assert [h["bytes"] for h in document["hooks"][0]["hops"]] == [4096, 4096]
    assert "hook.json" in (out / "SHA256SUMS").read_text(encoding="utf-8")


SLIDE = 0x200000


def text_result(link_start, length):
    """A kernel text comparison's result whose images start at a link address: clean bytes count up, predicted
    is the clean image with every byte plus one."""
    clean = bytes(i % 251 for i in range(length))
    return {"slide": SLIDE, "images": {"start": link_start, "clean": clean,
                                       "predicted": bytes((b + 1) % 256 for b in clean)},
            "document": {"verification": {"result": "accepted", "reason": "", "checks": []}}}


def test_the_clean_and_predicted_sides_are_cut_at_the_function_with_the_slide_removed(tmp_path):
    ctx, profile, modules, areas, rows = scene()
    function = TEXT + 0x1000
    link_start = TEXT - SLIDE
    text = text_result(link_start, 0x4000)
    record = hooktriage.triage(ctx, profile, modules, areas, rows, text)[0]
    clean, predicted = record["function"]["clean"], record["function"]["predicted"]
    assert clean == text["images"]["clean"][0x1000:0x1800] and len(clean) == len(record["function"]["ram"])
    assert predicted == text["images"]["predicted"][0x1000:0x1800]
    assert record["function"]["clean_and_predicted"] == hooktriage.WRITTEN
    out = tmp_path / "hooks"
    hooktriage.write([record], out, {"format": "test"})
    assert (out / "hook-001" / "clean.bin").read_bytes() == clean
    assert (out / "hook-001" / "predicted.bin").read_bytes() == predicted
    sums = (out / "SHA256SUMS").read_text(encoding="utf-8")
    assert "hook-001/clean.bin" in sums and "hook-001/predicted.bin" in sums
    assert function - SLIDE - link_start == 0x1000


def test_a_function_past_the_compared_images_gets_no_sides():
    ctx, profile, modules, areas, rows = scene()
    record = hooktriage.triage(ctx, profile, modules, areas, rows, text_result(TEXT - SLIDE, 0x1400))[0]
    assert record["function"]["clean_and_predicted"] == hooktriage.OUTSIDE
    assert record["function"]["clean"] == b""


def test_a_refused_reference_is_named_and_no_sides_are_written():
    ctx, profile, modules, areas, rows = scene()
    refused = {"document": {"verification": {"result": "refused", "reason": "the build IDs differ"}}}
    record = hooktriage.triage(ctx, profile, modules, areas, rows, refused)[0]
    assert "the build IDs differ" in record["function"]["clean_and_predicted"]
    assert record["function"]["predicted"] == b""


def test_every_page_read_is_listed_with_its_physical_address(tmp_path):
    ctx, profile, modules, areas, rows = scene()
    record = hooktriage.triage(ctx, profile, modules, areas, rows)[0]
    function = TEXT + 0x1000
    assert record["function"]["pages"] == [[f"{function:#018x}", f"{function - 0xFFFFFFC000000000:#x}"]]
    rows[0]["hook_target"] = "0xffffff8000000000"
    record = hooktriage.triage(ctx, profile, modules, areas, rows)[0]
    assert record["hops"][0]["pages"] == [["0xffffff8000000000", None]]
    out = tmp_path / "hooks"
    hooktriage.write([record], out, {"format": "test"})
    document = json.loads((out / "hook.json").read_text(encoding="utf-8"))
    assert document["hooks"][0]["function"]["pages"][0][1] == f"{function - 0xFFFFFFC000000000:#x}"
    assert document["hooks"][0]["hops"][0]["pages"] == [["0xffffff8000000000", None]]
