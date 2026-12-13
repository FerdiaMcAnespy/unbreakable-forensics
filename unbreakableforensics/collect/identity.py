"""The phone's identity, read before a capture (from 0.26.0).

Read-only commands, run just before the collector is staged:

- ``getprop``, from which only the keys in ``IDENTITY_PROPS`` are kept (model,
  build number, Android version, security patch, baseband, bootloader, boot
  state, serial number, SIM state and operator);
- ``uname -a`` for the kernel;
- as root, a query of Android's own SIM table
  (``content query --uri content://telephony/siminfo``) for each SIM's ICCID,
  phone number, IMSI and carrier. Android keeps the phone number only when the
  SIM or the carrier provides it, so it is often empty. The ``imsi`` column
  exists from Android 11; on older versions the query is repeated without it.
  The table keeps every SIM the phone has seen, so a row with slot -1 is a SIM
  that was used before and is not in the phone now.

These are what the system reported at the time, not values recovered from the
image. Each command starts a process on the phone and so changes memory a
little, which is recorded as a step like the clock read.
"""

from __future__ import annotations

import re

from .adb import AdbError

IDENTITY_PROPS = (
    ("Manufacturer", "ro.product.manufacturer"),
    ("Brand", "ro.product.brand"),
    ("Model", "ro.product.model"),
    ("Device code name", "ro.product.device"),
    ("Build number", "ro.build.display.id"),
    ("Build ID", "ro.build.id"),
    ("Build fingerprint", "ro.build.fingerprint"),
    ("Build type", "ro.build.type"),
    ("Android version", "ro.build.version.release"),
    ("SDK level", "ro.build.version.sdk"),
    ("Security patch", "ro.build.version.security_patch"),
    ("Baseband", "gsm.version.baseband"),
    ("Bootloader", "ro.bootloader"),
    ("Verified boot state", "ro.boot.verifiedbootstate"),
    ("Bootloader locked", "ro.boot.flash.locked"),
    ("Serial number", "ro.serialno"),
    ("CPU types", "ro.product.cpu.abilist"),
    ("Time zone", "persist.sys.timezone"),
    ("SIM state", "gsm.sim.state"),
    ("SIM operator", "gsm.sim.operator.alpha"),
    ("Network operator", "gsm.operator.alpha"),
    ("Emulator", "ro.kernel.qemu"),
)
SIM_COLUMNS = ("sim_id", "icc_id", "number", "imsi", "display_name", "carrier_name", "mcc_string", "mnc_string")
SIM_URI = "content://telephony/siminfo"
SIM_LABELS = {"sim_id": "Slot", "icc_id": "ICCID", "number": "Phone number", "imsi": "IMSI",
              "display_name": "Name on the phone", "carrier_name": "Carrier",
              "mcc_string": "MCC", "mnc_string": "MNC"}

_PAIR = re.compile(r"(\w+)=(.*?)(?=, \w+=|$)")


def sim_command(columns=SIM_COLUMNS) -> str:
    return f"content query --uri {SIM_URI} --projection {':'.join(columns)}"


def parse_siminfo(text: str) -> list[dict]:
    """Rows of ``content query`` output (``Row: 0 icc_id=..., number=...``); NULL and blanks become None."""
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("Row:"):
            continue
        body = line.split(" ", 2)[2] if line.count(" ") >= 2 else ""
        row = {}
        for key, value in _PAIR.findall(body):
            value = value.strip()
            row[key] = None if value in ("", "NULL") else value
        if row:
            rows.append(row)
    return rows


def read_identity(adb, root: bool = True) -> dict:
    """The properties, the kernel and (as root) the SIM table, with what could not be read said in ``notes``."""
    notes = []
    try:
        props = adb.getprop()
    except AdbError as error:
        props = {}
        notes.append(f"getprop could not be read: {error}")
    identity = {"properties": {label: props.get(key) or None for label, key in IDENTITY_PROPS},
                "kernel": adb.shell("uname -a", check=False).text.strip() or None,
                "sims": [], "notes": notes}
    if not root:
        notes.append("not rooted, so the SIM table (ICCID, phone number, IMSI) was not read")
        return identity
    sims, error_text = [], ""
    for columns in (SIM_COLUMNS, tuple(c for c in SIM_COLUMNS if c != "imsi")):
        try:
            result = adb.shell(sim_command(columns), root=True, check=False)
        except AdbError as error:
            error_text = str(error)
            break
        sims = parse_siminfo(result.text)
        if sims:
            if "imsi" not in columns:
                notes.append("this Android version has no IMSI column in its SIM table")
            break
        error_text = (result.text or "").strip()[:200]
    if not sims:
        notes.append("the SIM table gave no rows" + (f" ({error_text})" if error_text else "")
                     + "; there may be no SIM, or this Android version may not allow the query")
    elif not any(s.get("number") for s in sims):
        notes.append("Android holds no phone number for the SIM; many SIMs and carriers do not provide it")
    identity["sims"] = sims
    return identity
