"""kernel-readiness: which kernel symbols, BTF types and fields the version 2 checks need, and which are present.

The kallsyms text, the BTF and the clean reference are built here from the requirement table itself, so a
requirement added to the table is covered at once. The completeness tests read the kernel modules' source and
fail when a symbol or BTF name that they look up is missing from the table.
"""

from __future__ import annotations

import ast
import json
import pathlib

import pytest

from test_kernel import BtfBuilder
from unbreakableforensics import cli
from unbreakableforensics.kernel import altcallbacks, cleanref, hooktables, kprobesites, readiness

import clean_kernel_fixture as fx

KERNEL_DIR = pathlib.Path(readiness.__file__).parent
SCANNED = ("syscalls", "selinux", "pidtable", "modcheck", "vectors", "hooktables", "textcmp", "alternatives",
           "jumplabels", "dynscs", "kprobesites", "ftracesites", "altcallbacks", "hyprelocs", "textmech",
           "cleanref", "tasks", "modules", "vmalloc")


# ---- synthetic inputs built from the table ----

def capture_names(skip=()):
    names = {row.name for row in readiness.ROWS if row.kind == readiness.SYMBOL}
    for group in readiness.GROUPS:
        for option in group.options:
            names |= {name for kind, name in option if kind == readiness.SYMBOL}
    return sorted(names - set(skip))


def kallsyms_text(names, twice=()):
    lines = []
    for index, name in enumerate(names):
        lines.append(f"ffffffc008{index:06x} T {name}")
        if name in twice:
            lines.append(f"ffffffc009{index:06x} t {name}")
    return "\n".join(lines) + "\n"


def wanted_items(skip=()):
    items = {(row.kind, row.name) for row in readiness.ROWS if row.kind != readiness.SYMBOL}
    for group in readiness.GROUPS:
        for option in group.options:
            items |= {(kind, name) for kind, name in option if kind in (readiness.TYPE, readiness.FIELD)}
    return sorted(items - set(skip))


def btf_blob(skip=()):
    """A BTF with every struct, enum and field the table names, except those in ``skip``."""
    builder = BtfBuilder()
    int_id = builder.int_type("int", 4)
    trees: dict = {}
    enums = []
    for kind, name in wanted_items(skip):
        if kind == readiness.TYPE and name.startswith("enum "):
            enums.append(name[5:])
        elif kind == readiness.TYPE:
            trees.setdefault(name, {})
        elif kind == readiness.FIELD:
            struct_name, path = name.split(".", 1)
            node = trees.setdefault(struct_name, {})
            for part in path.split("."):
                node = node.setdefault(part, {})

    def emit(name, node):
        members = []
        for offset, (member, child) in enumerate(node.items()):
            members.append((member, emit("", child) if child else int_id, offset * 8))
        return builder.struct_type(name, 8 * max(1, len(members)), members)

    for struct_name, node in trees.items():
        emit(struct_name, node or {"unused": {}})
    for name in enums:
        builder.enum(name, [("FIRST", 0)])
    return builder.blob()


def full_inputs(skip_symbols=(), skip_items=(), twice=()):
    return kallsyms_text(capture_names(skip_symbols), twice), btf_blob(skip_items)


def clean_reference(skip=(), sections=None):
    names = {row.name for row in readiness.CLEAN_ROWS}
    for group in readiness.GROUPS:
        for option in group.options:
            names |= {name for kind, name in option if kind == readiness.CLEAN}
    symbols = {name: 0xFFFFFFC008000000 + 4 * index for index, name in enumerate(sorted(names - set(skip)))}
    return cleanref.CleanKernel(kind="vmlinux", text_va=0xFFFFFFC008000000, end_va=0xFFFFFFC009000000,
                                symbols=symbols, sections=sections or {})


def write(tmp_path, name, data):
    path = tmp_path / name
    if isinstance(data, str):
        path.write_text(data, encoding="ascii", newline="\n")
    else:
        path.write_bytes(data)
    return path


def names_of(items):
    return [item["name"] for item in items]


# ---- the report ----

def test_everything_present_gives_no_missing_item_in_any_check():
    text, btf = full_inputs()
    document = readiness.assess(text, btf)
    assert document["format"] == readiness.FORMAT
    assert document["checks"]
    for name, section in document["checks"].items():
        assert section["missing_required"] == [], name
        assert section["missing_optional"] == [], name
        assert section["present"], name
    assert document["clean_reference"]["given"] is False


def test_a_missing_required_symbol_is_named_with_its_consequence():
    text, btf = full_inputs(skip_symbols=("sys_call_table",))
    document = readiness.assess(text, btf)
    section = document["checks"]["syscall_table"]
    assert names_of(section["missing_required"]) == ["sys_call_table"]
    item = section["missing_required"][0]
    assert item["kind"] == "symbol"
    assert "syscall table unknown" in item["consequence"]
    assert item["state"] == "not in the capture's kallsyms"
    assert section["missing_optional"] == []
    assert document["checks"]["selinux"]["missing_required"] == []


def test_a_missing_optional_field_is_listed_apart_from_the_required_ones():
    text, btf = full_inputs(skip_items=(("field", "kprobe.symbol_name"),))
    document = readiness.assess(text, btf)
    section = document["checks"]["hook_tables.kprobes"]
    assert names_of(section["missing_optional"]) == ["kprobe.symbol_name"]
    assert section["missing_optional"][0]["kind"] == "field"
    assert section["missing_required"] == []


def test_a_missing_type_and_a_missing_required_field_are_reported():
    text, btf = full_inputs(skip_items=(("type", "security_hook_heads"), ("field", "nf_hook_ops.priority")))
    document = readiness.assess(text, btf)
    lsm = document["checks"]["hook_tables.lsm"]["missing_required"]
    assert ("type", "security_hook_heads") in {(i["kind"], i["name"]) for i in lsm}
    assert "nf_hook_ops.priority" in names_of(document["checks"]["hook_tables.netfilter"]["missing_required"])


def test_a_name_listed_twice_does_not_serve_a_check_that_needs_a_unique_name():
    unique = [row.name for row in readiness.ROWS if row.kind == readiness.SYMBOL and row.unique]
    assert unique, "the table marks no symbol as needing a unique name"
    name = unique[0]
    text, btf = full_inputs(twice=(name,))
    document = readiness.assess(text, btf)
    found = [item for section in document["checks"].values()
             for item in section["missing_required"] + section["missing_optional"] if item["name"] == name]
    assert found
    assert all(item["state"] == "listed more than once in the capture's kallsyms" for item in found)


def test_a_group_of_alternatives_is_met_by_any_one_option():
    group = next(g for g in readiness.GROUPS if g.scope == "capture" and len(g.options) > 1)
    first, second = group.options[0], group.options[1]
    drop = [name for kind, name in first if kind == readiness.SYMBOL and (kind, name) not in second]
    drop_items = [(kind, name) for kind, name in first if kind != readiness.SYMBOL and (kind, name) not in second]
    text, btf = full_inputs(skip_symbols=drop, skip_items=drop_items)
    section = readiness.assess(text, btf)["checks"][group.check]
    assert group.label not in names_of(section["missing_required"])
    drop_all = [name for option in group.options for kind, name in option if kind == readiness.SYMBOL]
    drop_all_items = [(kind, name) for option in group.options for kind, name in option
                      if kind in (readiness.TYPE, readiness.FIELD)]
    text, btf = full_inputs(skip_symbols=drop_all, skip_items=drop_all_items)
    section = readiness.assess(text, btf)["checks"][group.check]
    assert group.label in names_of(section["missing_required"])


def test_a_missing_clean_reference_linker_symbol_is_named_with_its_consequence():
    text, btf = full_inputs()
    clean = clean_reference(skip=("__alt_instructions_end",))
    document = readiness.assess(text, btf, clean=clean)
    block = document["clean_reference"]
    assert block["given"] is True
    section = block["checks"]["kernel_text.alternatives"]
    assert names_of(section["missing_required"]) == ["__alt_instructions_end"]
    assert "alternatives: record unavailable" in section["missing_required"][0]["consequence"]
    assert block["checks"]["kernel_text.jump_labels"]["missing_required"] == []


def test_a_complete_clean_reference_has_nothing_missing():
    text, btf = full_inputs()
    document = readiness.assess(text, btf, clean=clean_reference())
    for name, section in document["clean_reference"]["checks"].items():
        assert section["missing_required"] == [], name
        assert section["missing_optional"] == [], name


def test_a_notes_section_serves_when_the_notes_symbols_are_missing():
    text, btf = full_inputs()
    clean = clean_reference(skip=("__start_notes", "__stop_notes"), sections={".notes": (1, 2)})
    section = readiness.assess(text, btf, clean=clean)["clean_reference"]["checks"]["clean_kernel.build_check"]
    assert not any("notes" in name for name in names_of(section["missing_required"] + section["missing_optional"]))


def test_unreadable_inputs_are_refused_with_a_reason():
    text, btf = full_inputs()
    with pytest.raises(readiness.ReadinessError):
        readiness.assess("", btf)
    with pytest.raises(readiness.ReadinessError):
        readiness.assess(text, b"not btf")


# ---- the command ----

def test_the_command_writes_the_json_the_text_and_the_log(tmp_path):
    text, btf = full_inputs(skip_symbols=("selinux_state",))
    k = write(tmp_path, "kallsyms", text)
    b = write(tmp_path, "btf_symb", btf)
    out = tmp_path / "out"
    assert cli.main(["kernel-readiness", "--kallsyms", str(k), "--btf", str(b), "--out", str(out)]) == 0
    document = json.loads((out / "kernel-readiness.json").read_text(encoding="utf-8"))
    assert document["format"] == readiness.FORMAT
    assert "selinux_state" in names_of(document["checks"]["selinux"]["missing_required"])
    assert [row["role"] for row in document["inputs"]] == ["kallsyms", "btf"]
    assert all(len(row["sha256"]) == 64 for row in document["inputs"])
    report = (out / "readiness.txt").read_text(encoding="ascii")
    assert "selinux" in report and "missing, required" in report and "selinux_state" in report
    log = (out / "case_log.jsonl").read_text(encoding="utf-8")
    assert "kernel-readiness-inputs" in log and document["inputs"][0]["sha256"] in log
    assert str(tmp_path) not in log


def test_the_command_reads_a_clean_kernel_and_lists_what_it_lacks(tmp_path):
    text, btf = full_inputs()
    k = write(tmp_path, "kallsyms", text)
    b = write(tmp_path, "btf_symb", btf)
    vm = write(tmp_path, "vmlinux", fx.vmlinux())
    out = tmp_path / "out"
    assert cli.main(["kernel-readiness", "--kallsyms", str(k), "--btf", str(b), "--clean-kernel", str(vm),
                     "--out", str(out)]) == 0
    document = json.loads((out / "kernel-readiness.json").read_text(encoding="utf-8"))
    block = document["clean_reference"]
    assert block["given"] is True
    assert any(row["role"].startswith("clean") for row in document["inputs"])
    assert "__hyp_reloc_begin" in names_of(block["checks"]["kernel_text.hyp_relocations"]["missing_optional"])
    assert block["checks"]["kernel_text.relocation"]["missing_required"] == []
    assert "__alt_instructions" in block["checks"]["kernel_text.alternatives"]["present"]


def test_the_command_refuses_an_output_folder_that_holds_files(tmp_path):
    text, btf = full_inputs()
    k = write(tmp_path, "kallsyms", text)
    b = write(tmp_path, "btf_symb", btf)
    out = tmp_path / "out"
    out.mkdir()
    (out / "earlier.txt").write_text("keep", encoding="ascii")
    assert cli.main(["kernel-readiness", "--kallsyms", str(k), "--btf", str(b), "--out", str(out)]) == 2
    assert sorted(p.name for p in out.iterdir()) == ["earlier.txt"]
    with pytest.raises(SystemExit):
        cli.main(["kernel-readiness", "--kallsyms", str(k), "--btf", str(b), "--out", str(out), "--overwrite"])


def test_the_command_refuses_a_system_map_without_a_clean_kernel(tmp_path):
    text, btf = full_inputs()
    k = write(tmp_path, "kallsyms", text)
    b = write(tmp_path, "btf_symb", btf)
    sm = write(tmp_path, "System.map", "ffffffc008000000 T _text\n")
    out = tmp_path / "out"
    assert cli.main(["kernel-readiness", "--kallsyms", str(k), "--btf", str(b), "--clean-system-map", str(sm),
                     "--out", str(out)]) == 2
    assert not out.exists()


# ---- the table covers every lookup the modules make ----

def module_trees():
    return {name: ast.parse((KERNEL_DIR / f"{name}.py").read_text(encoding="utf-8")) for name in SCANNED}


def constants(trees):
    """Module-level names assigned a value, by name (a name used in two modules keeps the first)."""
    found = {}
    for tree in trees.values():
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                found.setdefault(node.targets[0].id, node.value)
    return found


def strings(node):
    """Every string literal inside a literal tuple or list (nested), in order."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [s for element in node.elts for s in strings(element)]
    return []


def column(node, consts, positions):
    """Strings at ``positions`` of each element of a tuple of tuples, or all strings of a flat tuple."""
    if isinstance(node, ast.Name):
        node = consts.get(node.id)
    elif isinstance(node, ast.Attribute):
        node = consts.get(node.attr)
    if not isinstance(node, (ast.Tuple, ast.List)):
        return []
    found = []
    for element in node.elts:
        if isinstance(element, (ast.Tuple, ast.List)) and positions:
            found += [s for i, item in enumerate(element.elts) if i in positions for s in strings(item)]
        else:
            found += strings(element)
    return found


def is_symbol_dict(node):
    text = ast.unparse(node)
    return text.endswith("symbols") or text in ("capture", "names")


def lookup_arguments(node):
    """The argument nodes that name a kernel symbol in a lookup the modules use."""
    found = []
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        method, receiver = node.func.attr, node.func.value
        if method == "get" and is_symbol_dict(receiver) and node.args:
            found.append(node.args[0])
        elif method in ("unique", "address", "read_named", "symbol", "u64_symbol") and node.args:
            found.append(node.args[0])
        elif method == "span" and len(node.args) == 2:
            found += list(node.args)
    elif isinstance(node, ast.Subscript) and is_symbol_dict(node.value):
        found.append(node.slice)
    elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)):
        if is_symbol_dict(node.comparators[0]):
            found.append(node.left)
    return found


def loops(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.For, ast.comprehension)):
            yield node.target, node.iter


def loop_values(tree, variables, consts):
    """The strings the given loop variables take in a ``for`` or comprehension over a literal or named constant."""
    values = []
    for target, iterable in loops(tree):
        if isinstance(target, ast.Name) and target.id in variables:
            values += column(iterable, consts, ())
        elif isinstance(target, ast.Tuple):
            positions = {i for i, e in enumerate(target.elts) if isinstance(e, ast.Name) and e.id in variables}
            if positions:
                values += column(iterable, consts, positions)
    return values


def symbol_literals(tree, consts):
    """Every symbol name passed to a lookup as a literal.

    A name looked up through a variable counts too when, in the same function, the variable is a loop variable
    over literal strings or a named constant, or when it is a parameter and a call in the same module passes a
    literal for it.
    """
    literal = set()
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        variables = set()
        for node in ast.walk(function):
            for argument in lookup_arguments(node):
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                    literal.add(argument.value)
                elif isinstance(argument, ast.Name):
                    variables.add(argument.id)
        literal |= set(loop_values(function, variables, consts))
        parameters = [a.arg for a in function.args.args]
        for variable in variables & set(parameters):
            index = parameters.index(variable)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and len(node.args) > index:
                    called = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
                    argument = node.args[index]
                    if called == function.name and isinstance(argument, ast.Constant) \
                            and isinstance(argument.value, str):
                        literal.add(argument.value)
    return literal


def table_symbols():
    names = {row.name for row in readiness.ROWS if row.kind == readiness.SYMBOL}
    names |= {row.name for row in readiness.CLEAN_ROWS}
    for group in readiness.GROUPS:
        for option in group.options:
            names |= {name for kind, name in option if kind in (readiness.SYMBOL, readiness.CLEAN)}
    return names


def test_every_symbol_a_module_looks_up_is_in_the_table():
    trees = module_trees()
    consts = constants(trees)
    in_table = table_symbols()
    missing = {}
    for name, tree in trees.items():
        for symbol in sorted(symbol_literals(tree, consts)):
            if symbol not in in_table:
                missing.setdefault(name, []).append(symbol)
    assert missing == {}


def test_the_scan_finds_the_lookups_it_is_meant_to_find():
    """A guard on the scanner itself: it must see names that are known to be looked up."""
    trees = module_trees()
    consts = constants(trees)
    found = set().union(*(symbol_literals(tree, consts) for tree in trees.values()))
    for known in ("sys_call_table", "selinux_state", "init_pid_ns", "this_cpu_vector", "security_hook_heads",
                  "kprobe_table", "__alt_instructions", "__start___jump_table", "dynamic_scs_enabled",
                  "ftrace_pages_start", "system_bhb_mitigations", "tag_lsb", "__hyp_reloc_begin", "modules",
                  "vmap_area_list", "__stop_notes", "__relr_start", "__per_cpu_offset", "proc_root_operations",
                  "__kprobes_text_start", "__entry_tramp_text_start", "max_bhb_k", "register_kprobe"):
        assert known in found, known


def test_every_callback_and_table_constant_the_scan_cannot_see_is_in_the_table():
    in_table = table_symbols()
    expected = set(altcallbacks.MODELLED)
    expected |= {symbol for _field, symbol, _type, _functions in hooktables.PROC_TABLES}
    expected |= {function for _f, _s, _t, functions in hooktables.PROC_TABLES for function in functions.values()}
    expected |= {name for pair in kprobesites.BLACKLIST for name in pair}
    expected |= {name for _n, low, high, _e, _s in cleanref.RECORD_TABLES for name in (low, high)}
    expected |= set(cleanref.REQUIRED_SYMBOLS)
    assert sorted(expected - in_table) == []


def table_fields_and_types():
    fields = {tuple(row.name.split(".", 1)) for row in readiness.ROWS if row.kind == readiness.FIELD}
    types = {row.name for row in readiness.ROWS if row.kind == readiness.TYPE}
    for group in readiness.GROUPS:
        for option in group.options:
            for kind, name in option:
                if kind == readiness.FIELD:
                    fields.add(tuple(name.split(".", 1)))
                elif kind == readiness.TYPE:
                    types.add(name)
    return fields, types | {struct_name for struct_name, _path in fields}


def test_every_btf_struct_and_field_a_module_reads_by_literal_is_in_the_table():
    trees = module_trees()
    consts = constants(trees)
    fields, types = table_fields_and_types()
    seen_fields, seen_types = set(), set()
    for tree in trees.values():
        for function in ast.walk(tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(function):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in (
                        "offset", "has_field", "has_type", "struct", "size", "size_of"):
                    args = node.args
                    if node.func.attr in ("offset", "has_field") and len(args) == 2 \
                            and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str):
                        if isinstance(args[1], ast.Constant):
                            seen_fields.add((args[0].value, args[1].value))
                        elif isinstance(args[1], ast.Name):
                            seen_fields |= {(args[0].value, path)
                                            for path in loop_values(function, {args[1].id}, consts)}
                    elif node.func.attr in ("has_type", "struct", "size_of") and len(args) == 1 \
                            and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str):
                        seen_types.add(args[0].value)
                if isinstance(node, ast.Dict):
                    for value in node.values:
                        if not (isinstance(value, ast.Tuple) and len(value.elts) == 2):
                            continue
                        struct_part, field_part = value.elts
                        if not (isinstance(struct_part, ast.Constant) and isinstance(struct_part.value, str)):
                            continue
                        if isinstance(field_part, ast.Constant) and isinstance(field_part.value, str):
                            seen_fields.add((struct_part.value, field_part.value))
                        elif isinstance(field_part, ast.Name):
                            seen_fields |= {(struct_part.value, path)
                                            for path in loop_values(function, {field_part.id}, consts)}
    seen_fields |= set(kprobesites.FIELDS) | {("kprobe", path) for _key, path in kprobesites.AINSN_FIELDS}
    assert sorted(f"{s}.{p}" for s, p in seen_fields if (s, p) not in fields) == []
    assert sorted(t for t in seen_types if t not in types) == []
