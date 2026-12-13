"""Kernel integrity indicator: is SELinux in enforcing mode?

A kernel that has SELinux built in but never loaded a policy (Ubuntu uses
AppArmor) has ``selinux_state.initialized`` false and ``enforcing`` 0. That is
not a switched-off SELinux, so when the BTF has ``initialized`` and it reads 0
the result is "not in use (SELinux not initialised)", not an indicator. When
the BTF lacks the field, the result keeps the old reading and says the
initialised state is unknown. The field is ``bool initialized`` in
``struct selinux_state`` in security/selinux/include/security.h:
https://raw.githubusercontent.com/torvalds/linux/v5.15/security/selinux/include/security.h
(line 98, with ``policy`` at 105) and
https://raw.githubusercontent.com/torvalds/linux/v6.1/security/selinux/include/security.h
(line 100, with ``policy`` at 107).

In Linux v6.1 and v5.15 the global is ``selinux_state`` (``struct selinux_state``
in ``security/selinux/include/security.h``). Its ``bool enforcing`` member
exists only with CONFIG_SECURITY_SELINUX_DEVELOP; without that option the
kernel has no enforcing switch and the BTF has no such field. Such a kernel is
always enforcing unless SELinux was disabled, so ``selinux_state.disabled`` is
read as well where the BTF has that field. There is no separate
``selinux_enforcing`` global in either release. The byte is read from the
kernel image's physical copy. A missing symbol or unreadable memory gives
"unknown" with the reason, never a guess.

``check_permissive_domains`` lists the types the loaded policy marks
permissive (``policydb.permissive_map``); the sources it rests on are quoted
above it.

This is an indicator to investigate, not proof of compromise.
"""

from __future__ import annotations

from .syscalls import FOUND as FOUND_INDICATOR
from .syscalls import NONE_FOUND as NONE_FOUND_TEXT
from .syscalls import NOT_PROOF, OWN_KERNEL

ENFORCING = "enforcing"
NOT_ENFORCING = "not enforcing (indicator)"
ALWAYS = "no enforcing switch in this build (always enforcing unless SELinux was disabled)"
DISABLED = "disabled (indicator)"
NOT_IN_USE = "not in use (SELinux not initialised)"
INIT_UNKNOWN = "initialised state unknown: the BTF has no selinux_state.initialized"
UNKNOWN = "unknown"


def _unknown(reason: str) -> dict:
    return {"status": UNKNOWN, "result": f"unknown ({reason})", "reason": reason,
            "sentences": [NOT_PROOF, OWN_KERNEL]}


def check_selinux_enforcing(profile) -> dict:
    """Read ``selinux_state.enforcing`` from the kernel image copy."""
    address = profile.symbols.get("selinux_state")
    if address is None:
        return _unknown("symbol selinux_state is not in the recovered kallsyms")
    if not profile.has_type("selinux_state"):
        return _unknown("the BTF has no struct selinux_state")
    initialised_known = profile.has_field("selinux_state", "initialized")
    if initialised_known:
        try:
            init = profile.memory.read(profile.image_pa(address + profile.offset("selinux_state", "initialized")), 1)
        except (ValueError, KeyError) as error:
            return _unknown(f"the initialized byte could not be read: {error}")
        if init[0] == 0:
            return {"status": "not in use", "result": NOT_IN_USE, "reason": "",
                    "sentences": [NOT_PROOF, OWN_KERNEL]}
    if profile.has_field("selinux_state", "disabled"):
        try:
            flag = profile.memory.read(profile.image_pa(address + profile.offset("selinux_state", "disabled")), 1)
        except (ValueError, KeyError) as error:
            return _unknown(f"the disabled byte could not be read: {error}")
        if flag[0] == 1:
            return {"status": "disabled", "result": DISABLED, "reason": "", "sentences": [NOT_PROOF, OWN_KERNEL]}
    if not profile.has_field("selinux_state", "enforcing"):
        return {"status": "no enforcing switch", "result": ALWAYS, "reason": "",
                "sentences": [NOT_PROOF, OWN_KERNEL]}
    try:
        offset = profile.offset("selinux_state", "enforcing")
        data = profile.memory.read(profile.image_pa(address + offset), 1)
    except (ValueError, KeyError) as error:
        return _unknown(f"the enforcing byte could not be read: {error}")
    if data[0] == 1:
        status, result = "enforcing", ENFORCING
    elif data[0] == 0:
        status, result = "not enforcing", NOT_ENFORCING
        if not initialised_known:
            result = f"{NOT_ENFORCING[:-1]}; {INIT_UNKNOWN})"
    else:
        return _unknown(f"the enforcing byte holds {data[0]}, which is neither 0 nor 1")
    return {"status": status, "result": result, "reason": "", "sentences": [NOT_PROOF, OWN_KERNEL]}


# --- Permissive domains (malware step 10b) -------------------------------------
#
# Layout read from the Linux sources, the same at v6.1 and v5.15 (line numbers
# are v6.1, with v5.15 in brackets):
#
# https://raw.githubusercontent.com/torvalds/linux/v6.1/security/selinux/include/security.h
#   107 (105): struct selinux_policy __rcu *policy;    (in struct selinux_state)
# https://raw.githubusercontent.com/torvalds/linux/v6.1/security/selinux/ss/services.h
#   25 (25): struct selinux_policy {
#   26 (26):         struct sidtab *sidtab;
#   27 (27):         struct policydb policydb;          (embedded, not a pointer)
# https://raw.githubusercontent.com/torvalds/linux/v6.1/security/selinux/ss/policydb.h
#   219 (219): #define SYM_TYPES   3
#   224 (224): #define SYM_NUM     8
#   243 (243): struct symtab symtab[SYM_NUM];          (symtab.nprim is the type count)
#   254 (254): char **sym_val_to_name[SYM_NUM];
#   304 (304): struct ebitmap permissive_map;
# https://raw.githubusercontent.com/torvalds/linux/v6.1/security/selinux/ss/ebitmap.h
#   26 (26): #define EBITMAP_UNIT_NUMS ((EBITMAP_NODE_SIZE-sizeof(void *)-sizeof(u32))
#                                        / sizeof(unsigned long))
#   28 (28): #define EBITMAP_UNIT_SIZE BITS_PER_LONG
#   29 (29): #define EBITMAP_SIZE (EBITMAP_UNIT_NUMS * EBITMAP_UNIT_SIZE)
#   34-37 (34-37): struct ebitmap_node { struct ebitmap_node *next;
#                  unsigned long maps[EBITMAP_UNIT_NUMS]; u32 startbit; };
#   40-42 (40-42): struct ebitmap { struct ebitmap_node *node; u32 highbit; };
#
# Bit n of permissive_map is type value n itself, not n + 1:
# https://raw.githubusercontent.com/torvalds/linux/v6.1/security/selinux/ss/services.c
#   1141 (1143): if (ebitmap_get_bit(&policydb->permissive_map, scontext->type))
# and type value v is named at index v - 1:
# https://raw.githubusercontent.com/torvalds/linux/v6.1/security/selinux/ss/policydb.c
#   609 (614): p->sym_val_to_name[SYM_TYPES][typdatum->value - 1] = key;
#
# Domains that rooting tools make permissive on purpose:
# Magisk, https://github.com/topjohnwu/Magisk/blob/a212cd92/native/src/sepolicy/rules.rs
#   "permissive([proc]);" where SEPOL_PROC_DOMAIN is "magisk"
#   (https://github.com/topjohnwu/Magisk/blob/a212cd92/native/src/include/consts.rs)
# KernelSU, https://github.com/tiann/KernelSU/blob/6e2a78db/kernel/selinux/rules.c
#   "ksu_permissive(db, KERNEL_SU_DOMAIN);" where KERNEL_SU_DOMAIN is "ksu"
#   (https://github.com/tiann/KernelSU/blob/6e2a78db/kernel/selinux/selinux.h)
# AOSP userdebug and eng builds, "permissive su;" in
#   https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/su.te

SYM_TYPES = 3
ROOT_TOOL_DOMAINS = ("magisk", "ksu", "su")
ROOT_TOOL = "root tool (by name only; not verified)"
ROOT_TOOL_FOUND = "found: root tool domain (by name only; not verified)"
MAX_TYPES = 65535
PERMISSIVE = "permissive domain (indicator)"
NO_NAME = "permissive type with no readable name (not classified)"
MAX_EBITMAP_NODES = 4096
MAX_NAME = 256
PAGE = 0x1000


def _unknown_domains(reason: str) -> dict:
    result = _unknown(reason)
    result.update({"summary": result["result"], "domains": [], "indicators": [], "notes": [], "counts": {}})
    return result


def _cstring(ctx, va: int) -> str | None:
    """A NUL-terminated ASCII name, read in steps that never cross a page; None if unreadable or not a name."""
    if not va:
        return None
    out = b""
    while True:
        if len(out) >= MAX_NAME:
            return None
        step = min(64, PAGE - (va & (PAGE - 1)))
        data = ctx.read_kva(va, step)
        if data is None:
            return None
        end = data.find(b"\0")
        if end != -1:
            out += data[:end]
            break
        out += data
        va += step
    if not out or any(c < 0x21 or c > 0x7E for c in out):
        return None
    return out.decode("ascii")


def _u32(ctx, va: int) -> int | None:
    data = ctx.read_kva(va, 4)
    return None if data is None else int.from_bytes(data, "little")


def _ebitmap_bits(ctx, first: int, o: dict) -> tuple[list[int], str]:
    """Set bits of an ebitmap from its first node: (bits, problem); problem is "" when the walk ended cleanly."""
    units = (o["startbit"] - o["maps"]) // 8
    if units < 1 or units > 16:
        return [], f"the BTF gives {units} words per ebitmap node, which is not a layout this check knows"
    bits: list[int] = []
    visited: set[int] = set()
    node = first
    last_start = -1
    while node:
        if node in visited:
            return bits, "the ebitmap node list has a cycle"
        if len(visited) >= MAX_EBITMAP_NODES:
            return bits, f"the ebitmap node list reached the limit of {MAX_EBITMAP_NODES} nodes"
        visited.add(node)
        raw = ctx.read_kva(node + o["maps"], units * 8)
        start = _u32(ctx, node + o["startbit"])
        following = ctx.u64(node + o["next"])
        if raw is None or start is None or following is None:
            return bits, f"the ebitmap node at {node:#x} could not be read"
        if start <= last_start or start % (units * 64):
            return bits, f"the ebitmap node at {node:#x} has start bit {start}, out of order or misaligned"
        last_start = start
        for word in range(units):
            value = int.from_bytes(raw[word * 8:word * 8 + 8], "little")
            for bit in range(64):
                if value >> bit & 1:
                    bits.append(start + word * 64 + bit)
        node = following
    return bits, ""


def _label(domain: dict) -> str:
    return domain["name"] if domain["name"] is not None else f"type {domain['value']}"


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def check_permissive_domains(profile, ctx) -> dict:
    """List the SELinux types that the loaded policy marks permissive."""
    address = profile.symbols.get("selinux_state")
    if address is None:
        return _unknown_domains("symbol selinux_state is not in the recovered kallsyms")
    wanted = {"policy": ("selinux_state", "policy"),
              "map": ("selinux_policy", "policydb.permissive_map.node"),
              "names": ("selinux_policy", "policydb.sym_val_to_name"),
              "next": ("ebitmap_node", "next"), "maps": ("ebitmap_node", "maps"),
              "startbit": ("ebitmap_node", "startbit")}
    o = {}
    for key, (struct_name, field_path) in wanted.items():
        if not profile.has_field(struct_name, field_path):
            return _unknown_domains(f"the BTF has no {struct_name}.{field_path}")
        o[key] = profile.offset(struct_name, field_path)
    nprim_at = None
    if profile.has_field("selinux_policy", "policydb.symtab") and profile.has_field("symtab", "nprim"):
        nprim_at = (profile.offset("selinux_policy", "policydb.symtab") + SYM_TYPES * profile.size("symtab")
                    + profile.offset("symtab", "nprim"))

    if profile.has_field("selinux_state", "initialized"):
        init = ctx.read_kva(address + profile.offset("selinux_state", "initialized"), 1)
        if init is not None and init[0] == 0:
            text = "no permissive domains to list (SELinux not initialised)"
            return {"status": "not in use", "result": text, "summary": text, "reason": "", "domains": [],
                    "indicators": [], "notes": [], "counts": {}, "sentences": [NOT_PROOF, OWN_KERNEL]}
    policy = ctx.u64(address + o["policy"])
    if policy is None:
        return _unknown_domains("selinux_state.policy could not be read")
    if not policy:
        return _unknown_domains("selinux_state.policy is null")
    first = ctx.u64(policy + o["map"])
    names = ctx.u64(policy + o["names"] + SYM_TYPES * 8)
    if first is None or names is None:
        return _unknown_domains(f"the policy that selinux_state.policy points to ({policy:#x}) could not be read")
    # A pointer to readable memory that is not a loaded policy (a zeroed page, wrong offsets) would read as an
    # empty permissive map, so the type count and the names array must look like a real policy first.
    if nprim_at is None:
        return _unknown_domains("the BTF has no selinux_policy.policydb.symtab or symtab.nprim, so the policy "
                                "could not be checked")
    nprim = _u32(ctx, policy + nprim_at)
    if nprim is None:
        return _unknown_domains(f"the type count (symtab.nprim) of the policy at {policy:#x} could not be read")
    if not 1 <= nprim <= MAX_TYPES:
        return _unknown_domains(f"the policy at {policy:#x} gives a type count (symtab.nprim) of {nprim}, outside "
                                f"1 to {MAX_TYPES}, so it does not look like a loaded policy")
    if not names:
        return _unknown_domains(f"the policy at {policy:#x} has a null type name array (sym_val_to_name), "
                                "so it does not look like a loaded policy")
    bits, problem = _ebitmap_bits(ctx, first, o)
    if problem:
        return _unknown_domains(problem)

    domains = []
    for value in bits:
        name = None
        if 1 <= value <= nprim:
            pointer = ctx.u64(names + (value - 1) * 8)
            name = _cstring(ctx, pointer) if pointer else None
        if name is None:
            kind, indicator = NO_NAME, None
        elif name in ROOT_TOOL_DOMAINS:
            kind, indicator = ROOT_TOOL, False
        else:
            kind, indicator = PERMISSIVE, True
        domains.append({"value": value, "name": name, "kind": kind, "indicator": indicator})

    indicators = [d for d in domains if d["indicator"]]
    tools = [d for d in domains if d["indicator"] is False]
    unnamed = [d for d in domains if d["indicator"] is None]
    parts = []
    if indicators:
        parts.append(f"{_plural(len(indicators), 'permissive domain')} ({', '.join(map(_label, indicators))})")
    if unnamed:
        parts.append(f"{_plural(len(unnamed), 'permissive type')} with no readable name "
                     f"({', '.join(map(_label, unnamed))})")
    if tools:
        parts.append(f"{ROOT_TOOL}: {', '.join(map(_label, tools))}")
    detail = "; ".join(parts) if parts else "no permissive domains"
    reason = ""
    if indicators:
        status = FOUND_INDICATOR
        text = f"{status}: {detail}"
    elif unnamed:
        status = UNKNOWN
        reason = "a permissive type has no readable name, so it could not be classified"
        text = f"unknown ({reason}): {detail}"
    elif tools:
        # The classing rests on the domain name alone, which anyone can choose, so it is never "none found".
        status = ROOT_TOOL_FOUND
        text = f"{status}: {detail}"
    else:
        status = NONE_FOUND_TEXT
        text = f"{status}: {detail}"
    notes = []
    return {"status": status, "result": text, "summary": text, "reason": reason, "domains": domains,
            "indicators": indicators, "notes": notes,
            "counts": {"permissive": len(domains), "indicators": len(indicators), "root_tool": len(tools),
                       "no_name": len(unnamed), "policy_types": nprim},
            "sentences": [NOT_PROOF, OWN_KERNEL]}
