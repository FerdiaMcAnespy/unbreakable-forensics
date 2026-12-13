"""Tests for the SELinux enforcing indicator, on a small synthetic profile built from real BTF."""

from test_kernel import BtfBuilder

from unbreakableforensics.kernel import btf as btf_mod
from unbreakableforensics.kernel import selinux
from unbreakableforensics.kernel.profile import KernelProfile

BASE = 0xFFFF800008000000
STATE = BASE + 0x100
FIELDS = ("disabled", "enforcing", "checkreqprot", "initialized")  # one bool each, in this order


class FakeMemory:
    def __init__(self, buffer):
        self.buffer = buffer

    def read(self, address, length):
        if address < 0 or address + length > len(self.buffer):
            raise ValueError("outside the image")
        return bytes(self.buffer[address:address + length])


def state_btf(fields=FIELDS, with_struct=True):
    """``struct selinux_state`` with one bool per named field, at offsets 0, 1, 2 and so on."""
    b = BtfBuilder()
    bool_id = b.int_type("_Bool", 1)
    if with_struct:
        b.struct_type("selinux_state", 16, [(name, bool_id, index) for index, name in enumerate(fields)])
    else:
        b.struct_type("selinux_other", 16, [("enforcing", bool_id, 0)])
    return btf_mod.parse(b.blob())


def make_profile(values=None, fields=FIELDS, with_struct=True, symbol=True, size=0x400):
    """``values`` maps a field name to the byte written at its offset; fields not given stay 0."""
    buffer = bytearray(size)
    if "initialized" in fields and STATE - BASE + fields.index("initialized") < size:
        buffer[STATE - BASE + fields.index("initialized")] = 1  # a loaded policy unless the test says otherwise
    for name, value in (values or {}).items():
        at = STATE - BASE + fields.index(name)
        if at < size:
            buffer[at] = value
    symbols = {"selinux_state": STATE} if symbol else {}
    return KernelProfile(FakeMemory(buffer), state_btf(fields, with_struct), 0, "", [], None, symbols, BASE, b"")


def test_a_one_byte_is_enforcing():
    result = selinux.check_selinux_enforcing(make_profile({"enforcing": 1}))
    assert result["result"] == "enforcing"
    assert "This is an indicator to investigate, not proof of compromise." in result["sentences"]
    assert "The capture was taken through the captured system's own kernel; a rootkit could have hidden from it." in result["sentences"]


def test_a_zero_byte_is_not_enforcing_and_an_indicator():
    result = selinux.check_selinux_enforcing(make_profile({"enforcing": 0}))
    assert result["result"] == "not enforcing (indicator)"


def test_enforcing_is_read_from_its_own_field_not_a_neighbour():
    off = selinux.check_selinux_enforcing(make_profile({"enforcing": 0, "checkreqprot": 1, "initialized": 1}))
    assert off["result"] == "not enforcing (indicator)"
    on = selinux.check_selinux_enforcing(make_profile({"enforcing": 1, "checkreqprot": 0, "initialized": 1}))
    assert on["result"] == "enforcing"


def test_a_btf_without_the_field_means_always_enforcing():
    profile = make_profile({"initialized": 1}, fields=("disabled", "checkreqprot", "initialized"))
    result = selinux.check_selinux_enforcing(profile)
    assert result["result"] == "no enforcing switch in this build (always enforcing unless SELinux was disabled)"


def test_a_btf_without_struct_selinux_state_is_unknown():
    result = selinux.check_selinux_enforcing(make_profile({"enforcing": 1}, with_struct=False))
    assert result["status"] == "unknown"
    assert result["result"] == "unknown (the BTF has no struct selinux_state)"


def test_a_missing_symbol_is_unknown_with_the_reason():
    result = selinux.check_selinux_enforcing(make_profile({"enforcing": 1}, symbol=False))
    assert result["result"].startswith("unknown (")
    assert "selinux_state" in result["reason"]


def test_an_unreadable_byte_is_unknown():
    result = selinux.check_selinux_enforcing(make_profile({"enforcing": 1}, size=0x10))
    assert result["status"] == "unknown"
    assert "could not be read" in result["reason"]


def test_a_byte_that_is_neither_zero_nor_one_is_unknown():
    result = selinux.check_selinux_enforcing(make_profile({"enforcing": 7}))
    assert result["status"] == "unknown"


def make_disabled_profile(disabled_byte):
    return make_profile({"disabled": disabled_byte}, fields=("disabled", "checkreqprot", "initialized"))


def test_a_disabled_selinux_is_an_indicator_when_the_field_exists():
    result = selinux.check_selinux_enforcing(make_disabled_profile(1))
    assert result["status"] == "disabled"
    assert result["result"] == "disabled (indicator)"


def test_a_not_disabled_selinux_without_an_enforcing_switch_keeps_the_reworded_text():
    result = selinux.check_selinux_enforcing(make_disabled_profile(0))
    assert result["result"] == "no enforcing switch in this build (always enforcing unless SELinux was disabled)"


def test_selinux_never_initialised_is_not_in_use_and_not_an_indicator():
    result = selinux.check_selinux_enforcing(make_profile({"enforcing": 0, "initialized": 0}))
    assert result["status"] == "not in use"
    assert result["result"] == "not in use (SELinux not initialised)"
    assert "indicator)" not in result["result"]


def test_not_initialised_wins_over_an_enforcing_byte_of_one():
    result = selinux.check_selinux_enforcing(make_profile({"enforcing": 1, "initialized": 0}))
    assert result["result"] == "not in use (SELinux not initialised)"


def test_initialised_and_enforcing_zero_is_still_an_indicator():
    result = selinux.check_selinux_enforcing(make_profile({"enforcing": 0, "initialized": 1}))
    assert result["result"] == "not enforcing (indicator)"


def test_a_btf_without_initialized_keeps_the_indicator_and_says_the_state_is_unknown():
    profile = make_profile({"enforcing": 0}, fields=("disabled", "enforcing", "checkreqprot"))
    result = selinux.check_selinux_enforcing(profile)
    assert result["status"] == "not enforcing"
    assert result["result"].startswith("not enforcing (indicator;")
    assert "initialised state unknown" in result["result"]


def test_the_readiness_table_lists_selinux_state_initialized_as_optional():
    from unbreakableforensics.kernel import readiness

    rows = [row for row in readiness.ROWS if "initialized" in repr(row)]
    assert rows
