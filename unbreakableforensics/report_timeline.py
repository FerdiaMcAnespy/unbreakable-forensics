"""The timeline report: every time found in this run's candidates, in order.

It is a separate page beside the run report (``timeline.html``), built from
the same saved outputs; it reads nothing new from the image. On it:

- SMS candidates: the service centre's time stamp (TP-SCTS), with the UTC
  offset the PDU encodes;
- camera and image candidates: an EXIF date and time, which holds no time
  zone, and a camera file name of the form ``IMG_20261108_120101`` (also
  ``PXL_``, ``VID_``, ``PANO_``, ``Screenshot_``), which is the phone's local
  time with no zone;
- location candidates that carry a time: the record's own time, or the time
  since boot it holds, turned into a date with the boot time;
- process starts from the RAM map (time since boot, turned into a date with
  the boot time), without kernel threads;
- when the phone booted, and this tool's record of when the capture started.

Every row is placed on one UTC scale. A time with its own zone is converted
exactly. A time with no zone is read in the phone's UTC offset at the capture
when the capture saved it (0.23.0 and later), labelled as assumed because
summer time may differ; without that it is placed as if it were UTC and
labelled so. Times counted from boot are exact to about a second when the
capture saved the phone's clock, and otherwise upper bounds ("at or before").
A time beside a candidate is the time in the record, not proof of when anyone
did anything.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import html
import re
from collections import Counter

from .report_clock import parse_time, since_boot_to_utc, utc_text

esc = html.escape

NO_ZONE = "no time zone (as written; usually the phone's local time)"

CAMERA_NAME = re.compile(r"(?:IMG|VID|PXL|PANO|Screenshot)_(\d{4})(\d{2})(\d{2})[_-](\d{2})(\d{2})(\d{2})")
EXIF = re.compile(r"(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2}):(\d{2})")
ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(Z|[+-]\d{2}:?\d{2})?")

UNTIMED = ("Wi-Fi", "keyboard and login", "location without a time", "search", "app database", "messaging", "email")
REFERENCE_SOURCES = ("this tool", "phone boot")

COLOURS = {"SMS": "#1f6f8b", "camera": "#a8681d", "location": "#2e7d32", "process start": "#7b3fa0",
           "phone boot": "#b03a2e", "this tool": "#3b2716"}

EXACT = "exact (the record's own zone)"
ASSUMED = "assumed: read in the phone's UTC offset at the capture, {offset}; summer time may differ"
AS_IF_UTC = "zone unknown: placed as if UTC, so it may be hours out"
FROM_BOOT = "from time since boot and the phone's clock at the capture"
BOUND = "at or before: from time since boot and a lower-bound boot time"

SHORT_BASIS = (("exact", "exact"), ("assumed", "assumed offset"), ("zone unknown", "zone unknown"),
               ("from time since boot", "from boot"), ("at or before", "at or before"))


def short_basis(basis: str) -> str:
    return next((short for start, short in SHORT_BASIS if basis.startswith(start)), basis)


LIMITATIONS = [
    "Location candidates assessed as unlikely, for example with a recorded time after the capture started, are "
    "left off the timeline, as they are left off the positions map; they stay in the run report's location table.",
    "Only candidates that carry a time are on the timeline. Wi-Fi, keyboard, search, app database, messaging and "
    "email candidates in these layouts hold no time, and most location candidates hold none; see the run report.",
    "Every row is placed on one UTC scale. A time with its own zone (an SMS time stamp, a capture start) is "
    "converted exactly. A time with no zone (an EXIF date, a camera file name) is read in the phone's UTC offset "
    "at the capture when the capture saved it, which is wrong by an hour for times written in the other half of "
    "the year where summer time applies; without that record it is placed as if it were UTC. Each row says which.",
    "Times counted from boot (process starts, a Location record's et=+) depend on the boot time. With the phone's "
    "clock saved at the capture it is good to about a second, on the phone's own clock, which can itself be wrong. "
    "Without it the boot time is only bounded by the newest process start, so those rows are upper bounds.",
    "An SMS time stamp is the service centre's, not the time the phone received or displayed the message.",
    "An EXIF date is the form cameras write; in memory it can also come from any other record in that form, "
    "and a camera file name's date is the name given when the file was made, which can be copied or changed.",
    "A process start is when that process began, not when anyone used the app; Android starts apps for "
    "notifications, updates and background jobs.",
    "A time beside a candidate is the time in the record, not proof of when anyone did anything. The same "
    "record usually appears many times; the count is occurrences, not events.",
]

SCRIPT = """
(function(){
var q=document.getElementById('tq');if(q===null)return;var n=document.getElementById('tshown');
var rows=document.querySelectorAll('tr.ev'),days=document.querySelectorAll('tr.day'),boxes=document.querySelectorAll('input.tsrc');
function run(){var s=q.value.toLowerCase(),shown=0,want={};for(var b=0;b<boxes.length;b++)want[boxes[b].value]=boxes[b].checked;
for(var i=0;i<rows.length;i++){var ok=(s===''||rows[i].textContent.toLowerCase().indexOf(s)>=0)&&want[rows[i].getAttribute('data-src')]!==false;
rows[i].hidden=(ok===false);if(ok)shown++;}
for(var d=0;d<days.length;d++){var k=days[d].getAttribute('data-day'),any=false;
for(var j=0;j<rows.length;j++){if(rows[j].getAttribute('data-day')===k&&rows[j].hidden===false){any=true;break;}}days[d].hidden=(any===false);}
n.textContent=shown+' of '+rows.length+' times shown';}
q.addEventListener('input',run);for(var c=0;c<boxes.length;c++)boxes[c].addEventListener('change',run);run();})();
"""


def _naive(match) -> str:
    y, mo, d, h, mi, s = (match.group(i) for i in range(1, 7))
    return f"{y}-{mo}-{d} {h}:{mi}:{s}"


def _zone_of(text: str) -> str:
    if text in ("", None):
        return NO_ZONE
    if text == "Z":
        return "UTC"
    return "UTC" + (text if ":" in text else text[:3] + ":" + text[3:])


def _offset_text(delta) -> str:
    minutes = int(delta.total_seconds() // 60)
    sign = "-" if minutes < 0 else "+"
    return f"UTC{sign}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"


def relative(when, capture) -> str:
    if when is None or capture is None:
        return ""
    from .explain import duration
    gap = (when - capture).total_seconds()
    if abs(gap) < 1:
        return "at the capture"
    return duration(abs(gap)) + (" before" if gap < 0 else " after")


def events(sms_rows: list[dict], camera_rows: list[dict], capture_started: str | None = None,
           location_rows: list[dict] | None = None, processes: list[dict] | None = None,
           boot: dict | None = None) -> list[dict]:
    """The timed records as rows, identical ones folded together, sorted on one UTC scale."""
    boot = boot or {}
    offset = boot.get("offset")
    found: Counter = Counter()
    first: dict = {}
    info: dict = {}

    def add(utc, basis, shown, zone, source, section, what, value, address):
        key = (utc, shown, zone, source, section, what, value)
        found[key] += 1
        first.setdefault(key, address)
        info.setdefault(key, basis)

    def no_zone(match):
        text = _naive(match)
        if offset is not None:
            return parse_time(text, offset), ASSUMED.format(offset=_offset_text(offset))
        return parse_time(text, datetime.timedelta(0)), AS_IF_UTC

    for row in sms_rows:
        match = ISO.match(row.get("timestamp") or "")
        if match is None:
            continue
        zone = match.group(7) or ""
        utc, basis = (parse_time(match.group(0)), EXACT) if zone else no_zone(match)
        add(utc, basis, _naive(match), _zone_of(zone), "SMS", "Recovered SMS candidates",
            "SMS-DELIVER service-centre time stamp", row.get("text") or "", row.get("address_hex") or "")
    for row in camera_rows:
        value = row.get("value") or ""
        if row.get("kind") == "exif-datetime":
            match = EXIF.search(value)
            what = "EXIF date and time"
        else:
            match = CAMERA_NAME.search(value.rsplit("/", 1)[-1])
            what = "date in a camera file name"
        if match is None:
            continue
        utc, basis = no_zone(match)
        if utc is None:
            continue
        add(utc, basis, _naive(match), NO_ZONE, "camera", "Camera and image candidates", what, value,
            row.get("address_hex") or "")
    for row in location_rows or []:
        if row.get("_verdict") == "unlikely":   # for example a time after the capture: left out, as on the map
            continue
        place = f"{row.get('latitude') or ''}, {row.get('longitude') or ''}"
        recorded = parse_time(row.get("time_utc")) if row.get("time_utc") else None
        if recorded is not None:
            add(recorded, EXACT, utc_text(recorded).replace(" UTC", ""), "UTC", "location", "Location candidates",
                "time in a location record", place, row.get("address_hex") or "")
        since = since_boot_to_utc(row.get("since_boot_seconds"), boot) if row.get("since_boot_seconds") else None
        if since is not None:
            add(since, FROM_BOOT if boot.get("exact") else BOUND, f"+{float(row['since_boot_seconds']):,.0f} s since boot",
                "counted from boot", "location", "Location candidates", "position recorded (time since boot)", place,
                row.get("address_hex") or "")
    for proc in processes or []:
        if str(proc.get("kernel_thread") or "").lower() in ("true", "1", "yes"):
            continue
        when = since_boot_to_utc(proc.get("start_seconds"), boot)
        if when is None:
            continue
        add(when, FROM_BOOT if boot.get("exact") else BOUND, f"+{float(proc['start_seconds']):,.0f} s since boot",
            "counted from boot", "process start", "What the memory shows",
            "process started", f"{proc.get('name') or ''} (pid {proc.get('pid') or ''})", "")
    if boot.get("boot") is not None:
        add(boot["boot"], FROM_BOOT if boot.get("exact") else BOUND, utc_text(boot["boot"]).replace(" UTC", ""),
            "UTC", "phone boot", "Provenance: where these results came from",
            "phone booted" if boot.get("exact") else "phone booted at or before this time", "", "")
    if capture_started:
        match = ISO.match(capture_started)
        if match is not None:
            utc = parse_time(match.group(0) if match.group(7) else match.group(0) + "Z")
            add(utc, EXACT, _naive(match), _zone_of(match.group(7) or "Z"), "this tool",
                "Provenance: where these results came from", "capture started (this tool's record, for reference)",
                "", "")
    rows = [{"utc": k[0], "basis": info[k], "sort": k[0].strftime("%Y-%m-%d %H:%M:%S") if k[0] else "",
             "shown": k[1], "zone": k[2], "source": k[3], "section": k[4], "what": k[5],
             "value": k[6], "count": n, "first": first[k]} for k, n in found.items() if k[0] is not None]
    rows.sort(key=lambda r: (r["utc"], r["source"], r["value"]))
    return rows


def _days(rows: list[dict]) -> str:
    """A small offline bar chart of times per day (occurrences folded per row)."""
    days = Counter(r["sort"][:10] for r in rows if r["source"] not in REFERENCE_SOURCES)
    if not days:
        return ""
    top = max(days.values())
    bars = "".join(f"<tr><td class='ts'>{esc(day)}</td><td><span class='bar' style='width:{max(2, round(160 * n / top))}px'>"
                   f"</span> {n:,}</td></tr>" for day, n in sorted(days.items()))
    return ("<details class='panel' open><summary><h2>Times per day</h2><span class='hint'>distinct times, by the "
            "UTC date</span></summary><div class='body'><table class='days'><tbody>" + bars
            + "</tbody></table></div></details>")


def render(prov: dict, rows: list[dict], report_name: str, sources: dict) -> str:
    """The timeline page. ``sources`` maps a source name to its state, for the 'what is on it' table."""
    from .runreport import MAZE, STYLE, _favicon, _guardian, anchor

    title = "Timeline"
    script_hash = base64.b64encode(hashlib.sha256(SCRIPT.encode("utf-8")).digest()).decode("ascii")
    csp = (f"default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'; "
           "form-action 'none'; base-uri 'none'")
    rail = "".join(f"tr.ev[data-src='{k}'] td.rail i{{background:{v}}}" for k, v in COLOURS.items())
    out = ["<\x21DOCTYPE html><html lang='en-GB'><head><meta charset='utf-8'>",
           f"<meta http-equiv='Content-Security-Policy' content=\"{csp}\">",
           "<meta name='referrer' content='no-referrer'>",
           f"<title>{esc(title)}: {esc(prov['case'])} {esc(prov['run_id'])}</title>", _favicon(),
           f"<style>{STYLE.replace('MAZE', MAZE)}.bar{{display:inline-block;height:10px;background:#8a5a2b;"
           f"vertical-align:middle}}table.days td{{padding:2px 8px;border:0}}header a{{color:#f6ead2}}"
           f"td.first{{white-space:nowrap;font-family:Consolas,monospace;font-size:12px}}"
           f"table.tl td.rail{{position:relative;width:22px;padding:0;border-bottom:0}}"
           f"table.tl td.rail:before{{content:'';position:absolute;left:10px;top:0;bottom:0;width:2px;background:#d6c4a3}}"
           f"table.tl td.rail i{{position:absolute;left:5px;top:10px;width:12px;height:12px;border-radius:50%;"
           f"border:2px solid #fffdf8;box-shadow:0 0 0 1px #b9a17a}}{rail}"
           f"tr.day td{{background:#efe4d0;font-weight:700;color:#4a2f1a;padding:6px 8px}}"
           f"tr.ev[data-src='this tool'] td,tr.ev[data-src='phone boot'] td{{background:#f7f1e6;font-weight:600}}"
           f"td.rel,td.sure,td.ts{{white-space:nowrap}}td.sure{{cursor:help}}td.utc{{white-space:nowrap;font-family:Consolas,monospace;font-size:13px}}"
           f".srcs label{{margin-right:10px;white-space:nowrap}}.srcs i{{display:inline-block;width:10px;height:10px;"
           f"border-radius:50%;margin:0 4px 0 2px;vertical-align:-1px}}</style></head><body>",
           f"<header>{_guardian()}<div><h1>Unbreakable Forensics: {esc(title)}</h1><p>Case "
           f"{esc(prov['case']) or 'not recorded'}, run {esc(prov['run_id'])}. Every time found in this run, on one "
           f"UTC scale. Built from the saved outputs; the image was not read again. "
           f"<a href='{esc(report_name, quote=True)}'>Back to the run report</a>.</p></div></header><main>"]
    timed = sum(1 for r in rows if r["source"] not in REFERENCE_SOURCES)
    capture = next((r["utc"] for r in rows if r["source"] == "this tool"), None)
    out.append("<div class='banner'><b>What a time means.</b> Each row is a time held in a record, placed on one "
               "UTC scale. The 'how sure' column says whether the conversion is exact, assumes the phone's UTC offset, "
               "or is counted from boot. It is not proof of when anyone did anything.</div>")
    states = "".join(f"<tr><td>{esc(name)}</td><td>{esc(state)}</td></tr>" for name, state in sources.items())
    out.append("<details class='panel' open><summary><h2>What is on this timeline</h2></summary><div class='body'>"
               f"<p>{timed:,} distinct times from the run, and the boot and capture times for reference.</p>"
               "<table class='vt'><thead><tr><th>Source</th><th>State in this run</th></tr></thead><tbody>"
               + states + "</tbody></table><p class='small'>Not on the timeline, because their layouts hold no "
               "time: " + ", ".join(UNTIMED) + ".</p></div></details>")
    out.append(_days(rows))
    present = [k for k in COLOURS if any(r["source"] == k for r in rows)]
    boxes = "".join(f"<label><input type='checkbox' class='tsrc' value='{esc(k, quote=True)}' checked>"
                    f"<i style='background:{COLOURS[k]}'></i>{esc(k)}</label>" for k in present)
    body = ["<div class='controls'><input type='search' id='tq' placeholder='Search the timeline' "
            "aria-label='Search the timeline'><span id='tshown' class='small'></span></div>",
            f"<p class='srcs small'>Show: {boxes}</p>" if boxes else "",
            "<p class='small'>How sure: <b>exact</b>, the record's own zone; <b>assumed offset</b>, a time with no "
            "zone read in the phone's UTC offset at the capture (summer time may differ); <b>zone unknown</b>, placed "
            "as if UTC; <b>from boot</b>, counted from boot with the phone's clock at the capture; <b>at or "
            "before</b>, counted from a lower-bound boot time. Point at a label for the full wording.</p>"]
    if rows:
        body.append("<div class='scroll'><table class='vt tl'><thead><tr><th></th><th>Time (UTC)</th>"
                    "<th>From the capture</th><th>As written</th><th>How sure</th><th>Source</th><th>What</th>"
                    "<th>Value</th><th>Occurrences</th><th>First at</th></tr></thead><tbody>")
        day = None
        for r in rows:
            this_day = r["utc"].strftime("%Y-%m-%d")
            if this_day != day:
                day = this_day
                body.append(f"<tr class='day' data-day='{this_day}'><td colspan='10'>"
                            f"{esc(r['utc'].strftime('%A %d %B %Y'))} (UTC)</td></tr>")
            link = f"{report_name}#{anchor(r['section'])}"
            value = esc(r["value"])
            zone = "no zone" if r["zone"] == NO_ZONE else r["zone"]
            written = esc(r["shown"]) + (f" <span class='small'>{esc(zone)}</span>" if zone else "")
            body.append(f"<tr class='ev' data-src='{esc(r['source'], quote=True)}' data-day='{this_day}'>"
                        f"<td class='rail'><i></i></td><td class='utc'>{esc(r['utc'].strftime('%H:%M:%S'))}</td>"
                        f"<td class='small rel'>{esc(relative(r['utc'], capture))}</td><td class='ts'>{written}</td>"
                        f"<td class='small sure' title='{esc(r['basis'], quote=True)}'>{esc(short_basis(r['basis']))}</td>"
                        f"<td><a href='{esc(link, quote=True)}'>{esc(r['source'])}</a></td><td>{esc(r['what'])}</td>"
                        f"<td class='v'>{value}</td><td>{r['count']:,}</td><td class='first'>{esc(r['first'])}</td></tr>")
        body.append("</tbody></table></div>")
    else:
        body.append("<p>No record in this run carries a time.</p>")
    out.append("<details class='panel' open id='s-timeline'><summary><h2>Timeline</h2><span class='hint'>oldest "
               "first, grouped by UTC day; select a source to go to its section in the run report</span></summary>"
               "<div class='body'>" + "".join(body) + "</div></details>")
    out.append("<details class='panel lim' open><summary><h2>Timeline limitations</h2></summary><div class='body'><ul>"
               + "".join(f"<li>{esc(t)}</li>" for t in LIMITATIONS) + "</ul></div></details>")
    out.append("</main><footer>The minotaur guards the labyrinth; this page only reports what the run already found in it."
               f"</footer><script>{SCRIPT}</script></body></html>")
    return "".join(out)
