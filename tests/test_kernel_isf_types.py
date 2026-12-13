"""Tests for the types that the Volatility symbol file attaches to symbols.

The BTF here is built by the test (layouts from Documentation/bpf/btf.rst) and
holds no capture data. The symbol "type" entries follow the forms of
``type_descriptor`` in the Volatility 3 schema-6.2.0.json.
"""

import struct

from test_kernel import BtfBuilder
from unbreakableforensics.kernel import btf as btf_mod
from unbreakableforensics.kernel import isf as isf_mod
from unbreakableforensics.kernel.kallsyms import Symbol


def add_var(builder, name, type_id):
    return builder.add(name, 14, 0, type_id, struct.pack("<I", 1))


def add_datasec(builder, name, entries):
    extra = b"".join(struct.pack("<III", var_id, offset, size) for var_id, offset, size in entries)
    return builder.add(name, 15, len(entries), 0, extra)


def make_btf():
    b = BtfBuilder()
    int_id = b.int_type("int", 4)  # 1
    long_id = b.int_type("long unsigned int", 8)  # 2
    cpu = b.struct_type("cpuinfo_arm64", 16, [("reg_ctr", long_id, 0), ("reg_cntfrq", long_id, 8)])  # 3
    ptr = b.pointer(cpu)  # 4
    table = b.array(long_id, int_id, 4)  # 5
    first = add_var(b, "boot_cpu_data", cpu)  # 6
    second = add_var(b, "cpu_ptr", ptr)  # 7
    third = add_var(b, "cpu_table", table)  # 8
    add_datasec(b, ".data", [(first, 0x1000, 16), (second, 0x1010, 8), (third, 0x1018, 32)])
    return btf_mod.parse(b.blob())


SYMBOLS = [
    Symbol(0x1000, "D", "boot_cpu_data"),
    Symbol(0x1010, "D", "cpu_ptr"),
    Symbol(0x1018, "D", "cpu_table"),
    Symbol(0x2000, "D", "no_var_record"),
]


def build():
    return isf_mod.build_isf(make_btf(), SYMBOLS, b"Linux version test\n", "synthetic")


def test_a_var_gets_its_struct_type():
    isf, notes = build()
    assert isf["symbols"]["boot_cpu_data"]["type"] == {"kind": "struct", "name": "cpuinfo_arm64"}
    assert "cpuinfo_arm64" in isf["user_types"]
    assert notes["boot_cpu_data_type"] == {"kind": "struct", "name": "cpuinfo_arm64"}


def test_a_pointer_var_and_an_array_var_get_their_forms():
    isf, _notes = build()
    assert isf["symbols"]["cpu_ptr"]["type"] == {
        "kind": "pointer", "subtype": {"kind": "struct", "name": "cpuinfo_arm64"}}
    assert isf["symbols"]["cpu_table"]["type"] == {
        "kind": "array", "count": 4, "subtype": {"kind": "base", "name": "long unsigned int"}}


def test_a_symbol_without_a_var_record_keeps_no_type():
    isf, _notes = build()
    assert isf["symbols"]["no_var_record"] == {"address": 0x2000}


def test_the_counts_say_how_many_symbols_got_types():
    _isf, notes = build()
    assert notes["symbols_typed_from_btf_vars"] == 3
    assert notes["symbols_typed_total"] == 3
    assert notes["symbols_without_type"] == 1
    assert notes["var_names_with_conflicting_types_left_untyped"] == []


def conflicting_btf():
    b = BtfBuilder()
    int_id = b.int_type("int", 4)  # 1
    long_id = b.int_type("long unsigned int", 8)  # 2
    first = add_var(b, "debug", int_id)  # 3
    second = add_var(b, "debug", long_id)  # 4
    add_datasec(b, ".data", [(first, 0x3000, 4), (second, 0x3008, 8)])
    return btf_mod.parse(b.blob())


def test_a_name_with_two_types_is_typed_only_by_its_datasec_address():
    isf, notes = isf_mod.build_isf(conflicting_btf(), [Symbol(0x3008, "d", "debug")], b"x", "synthetic")
    assert isf["symbols"]["debug"]["type"] == {"kind": "base", "name": "long unsigned int"}
    assert notes["symbols_typed_from_btf_vars"] == 1


def test_a_name_with_two_types_and_no_matching_address_stays_untyped():
    isf, notes = isf_mod.build_isf(conflicting_btf(), [Symbol(0x4000, "d", "debug")], b"x", "synthetic")
    assert "type" not in isf["symbols"]["debug"]
    assert notes["var_names_with_conflicting_types_left_untyped"] == ["debug"]


def no_var_btf(with_struct=True):
    b = BtfBuilder()
    long_id = b.int_type("long unsigned int", 8)  # 1
    if with_struct:
        b.struct_type("cpuinfo_arm64", 16, [("reg_ctr", long_id, 0), ("reg_cntfrq", long_id, 8)])
    return btf_mod.parse(b.blob())


def test_boot_cpu_data_without_a_var_record_is_typed_by_name_when_the_struct_exists():
    isf, notes = isf_mod.build_isf(no_var_btf(), [Symbol(0x1000, "D", "boot_cpu_data")], b"x", "synthetic")
    assert isf["symbols"]["boot_cpu_data"]["type"] == {"kind": "struct", "name": "cpuinfo_arm64"}
    assert notes["boot_cpu_data_type"] == {"kind": "struct", "name": "cpuinfo_arm64"}
    assert notes["known_data_symbols_typed_by_name"] == ["boot_cpu_data"]
    assert notes["known_data_symbols_skipped"] == {}


def test_boot_cpu_data_stays_untyped_when_the_struct_is_not_in_the_btf():
    isf, notes = isf_mod.build_isf(no_var_btf(False), [Symbol(0x1000, "D", "boot_cpu_data")], b"x", "synthetic")
    assert "type" not in isf["symbols"]["boot_cpu_data"]
    assert notes["boot_cpu_data_type"] is None
    assert "not among the BTF types" in notes["known_data_symbols_skipped"]["boot_cpu_data"]


def test_a_btf_var_type_is_not_replaced_and_is_reported_as_skipped():
    _isf, notes = build()
    assert notes["known_data_symbols_typed_by_name"] == []
    assert notes["known_data_symbols_skipped"] == {"boot_cpu_data": "already typed from BTF"}


def duplicate_name_btf():
    b = BtfBuilder()
    int_id = b.int_type("int", 4)  # 1
    var = add_var(b, "counter", int_id)  # 2
    add_datasec(b, ".data", [(var, 0x5000, 4)])
    return btf_mod.parse(b.blob())


def test_a_name_duplicated_in_kallsyms_stays_untyped_without_a_datasec_address():
    symbols = [Symbol(0x6000, "d", "counter"), Symbol(0x7000, "d", "counter")]
    isf, notes = isf_mod.build_isf(duplicate_name_btf(), symbols, b"x", "synthetic")
    assert "type" not in isf["symbols"]["counter"]
    assert notes["duplicate_symbol_names_skipped"] == 1
    assert notes["duplicate_names_left_untyped"] == ["counter"]
    assert notes["symbols_typed_from_btf_vars"] == 0


def test_a_name_duplicated_in_kallsyms_is_typed_when_a_datasec_confirms_its_address():
    symbols = [Symbol(0x5000, "d", "counter"), Symbol(0x7000, "d", "counter")]
    isf, notes = isf_mod.build_isf(duplicate_name_btf(), symbols, b"x", "synthetic")
    assert isf["symbols"]["counter"]["address"] == 0x5000
    assert isf["symbols"]["counter"]["type"] == {"kind": "base", "name": "int"}
    assert notes["duplicate_names_left_untyped"] == []


def test_va_bits_symbol_is_written_with_the_profiles_value():
    isf, notes = isf_mod.build_isf(make_btf(), SYMBOLS, b"Linux version test\n", "synthetic", va_bits=39)
    assert isf["symbols"]["__lemon_va_bits"] == {"address": 39}
    assert notes["va_bits_symbol"]["name"] == "__lemon_va_bits"
    assert "written with value 39" in notes["va_bits_symbol"]["status"]


def test_va_bits_symbol_is_absent_when_the_profile_did_not_decide():
    isf, notes = build()
    assert "__lemon_va_bits" not in isf["symbols"]
    assert notes["va_bits_symbol"]["status"].startswith("not written")


def test_va_bits_symbol_does_not_replace_one_the_kernel_list_has():
    symbols = SYMBOLS + [Symbol(0x3000, "D", "__lemon_va_bits")]
    isf, notes = isf_mod.build_isf(make_btf(), symbols, b"Linux version test\n", "synthetic", va_bits=48)
    assert isf["symbols"]["__lemon_va_bits"] == {"address": 0x3000}
    assert "already has" in notes["va_bits_symbol"]["status"]
