"""The phone's clock at the capture, for turning times into one scale.

Two things are worked out here, from records already saved with the run:

- when the phone booted, so that a time counted from boot (a Location's
  ``et=+``, a process start) can be shown as a date. With the clock read
  saved in ``acquisition.json`` (0.23.0 and later captures) this is the
  phone's UTC time minus its time since boot, to within a second or so.
  Without it, the newest process start in the RAM map gives only a bound:
  the phone booted at or before the capture start minus that start;
- the phone's UTC offset at the capture, so that a time written with no zone
  (an EXIF date, a camera file name) can be read as UTC on the assumption
  that it was written in the same offset. Summer time may differ from the
  offset at the capture, so such conversions are labelled as assumed.

Nothing here reads the image.
"""

from __future__ import annotations

import datetime
import re

UTC = datetime.timezone.utc
OFFSET = re.compile(r"^([+-])(\d{2}):?(\d{2})$")
ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")

BASIS_CLOCK = "from the phone's clock and time since boot, read just before the capture"
BASIS_BOUND = "at or before: counted back from the newest process start in the RAM map, a lower bound on the time since boot"


def parse_offset(text: str | None) -> datetime.timedelta | None:
    match = OFFSET.match((text or "").strip())
    if match is None:
        return None
    sign = -1 if match.group(1) == "-" else 1
    return sign * datetime.timedelta(hours=int(match.group(2)), minutes=int(match.group(3)))


def parse_time(text: str | None, assume: datetime.timedelta | None = None) -> datetime.datetime | None:
    """An ISO time as UTC. A time with no zone uses ``assume`` as its offset, or is None without it."""
    match = ISO.match((text or "").strip())
    if match is None:
        return None
    y, mo, d, h, mi, s = (int(match.group(i)) for i in range(1, 7))
    frac = float(match.group(7)) if match.group(7) else 0.0
    zone = match.group(8)
    if zone in (None, ""):
        if assume is None:
            return None
        offset = assume
    elif zone == "Z":
        offset = datetime.timedelta(0)
    else:
        offset = parse_offset(zone)
    try:
        when = datetime.datetime(y, mo, d, h, mi, s, tzinfo=datetime.timezone(offset))
    except ValueError:
        return None
    return (when + datetime.timedelta(seconds=frac)).astimezone(UTC)


def utc_text(when: datetime.datetime | None) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC") if when else ""


def boot_info(clock: dict | None, capture_started: str | None, newest_process_start: float | None = None) -> dict:
    """{"boot": datetime or None, "exact": bool, "basis": str, "offset": timedelta or None, "offset_text": str}."""
    clock = clock or {}
    offset = parse_offset(clock.get("utc_offset"))
    out = {"boot": None, "exact": False, "basis": "", "offset": offset, "offset_text": clock.get("utc_offset") or "",
           "clock_source": ""}
    uptime = clock.get("uptime_seconds")
    reference, source = None, ""
    if clock.get("device_utc"):
        reference, source = parse_time(clock["device_utc"]), "the phone's clock"
    if reference is None and clock.get("host_utc"):
        reference, source = parse_time(clock["host_utc"]), "this PC's clock"
    if isinstance(uptime, (int, float)) and reference is not None:
        out.update(boot=reference - datetime.timedelta(seconds=float(uptime)), exact=True, basis=BASIS_CLOCK,
                   clock_source=source)
        return out
    start = parse_time(capture_started)
    if start is not None and newest_process_start is not None:
        out.update(boot=start - datetime.timedelta(seconds=float(newest_process_start)), exact=False, basis=BASIS_BOUND,
                   clock_source="this PC's clock")
    return out


def since_boot_to_utc(seconds, boot: dict) -> datetime.datetime | None:
    try:
        value = float(seconds)
    except (TypeError, ValueError):
        return None
    if boot.get("boot") is None or value < 0:
        return None
    return boot["boot"] + datetime.timedelta(seconds=value)
