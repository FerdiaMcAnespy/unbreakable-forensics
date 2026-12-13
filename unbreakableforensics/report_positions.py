"""Every position the run found, on one map and in one list.

The location finder reports occurrences in many layouts. This module folds
them into distinct positions (rounded to five decimal places, about a metre),
numbers them oldest first where a time is known, and draws them all on one
offline map in Web Mercator, the projection street maps use, so the plot can
be compared with Google Maps or OpenStreetMap directly.

The report also gets, for each position, links that open it on Google Maps
or OpenStreetMap, an opt-in street map of the selected position, and two
files that hold every position (``locations.kml`` and ``locations.geojson``)
for Google Earth, Google My Maps or any GIS tool. None of these load or send
anything until the examiner selects them. The report is the one full report
and stays on the examiner's PC.

Positions whose every occurrence the explanation analysis assessed as
unlikely (for example a recorded time after the capture) are left off the
map, the list and the files, and counted; they stay in the location table.

A time beside a position is the time in its record (``time_utc``) or the
time since boot it carries, turned into a date with the phone's boot time
from ``report_clock``. Neither proves the phone was at the place.
"""

from __future__ import annotations

import datetime
import html
import json
import math

from .report_clock import since_boot_to_utc, utc_text

esc = html.escape

COLOURS = {
    "nmea-fix": "#b03a2e", "location-record": "#1f6f8b", "location-object": "#7b3fa0", "e7-pair": "#2e7d32",
    "labelled-pair": "#a8681d", "json-pair": "#5d6d7e", "map-link": "#c2185b",
}
SHORT = {
    "nmea-fix": "GPS fix", "location-record": "Android Location record", "location-object": "Location object",
    "e7-pair": "location history (E7)", "labelled-pair": "labelled pair", "json-pair": "JSON pair",
    "map-link": "map link",
}
W, H, PAD = 640, 400, 34
MAX_LABELLED = 99
MAX_TIME_LABELS = 20   # above this the times on the map would cover each other; the list beside it keeps them


def google_url(lat: float, lon: float) -> str:
    return f"https://www.google.com/maps/search/?api=1&query={lat:.6f}%2C{lon:.6f}"


def osm_url(lat: float, lon: float) -> str:
    return f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=17/{lat:.6f}/{lon:.6f}"


def google_embed(lat: float, lon: float) -> str:
    return f"https://maps.google.com/maps?q={lat:.6f},{lon:.6f}&z=16&output=embed"


def osm_embed(lat: float, lon: float) -> str:
    d = 0.004
    return (f"https://www.openstreetmap.org/export/embed.html?bbox={lon - d:.5f}%2C{lat - d:.5f}%2C{lon + d:.5f}"
            f"%2C{lat + d:.5f}&layer=mapnik&marker={lat:.6f}%2C{lon:.6f}")


def _float(text):
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def _coords(row: dict):
    lat, lon = _float(row.get("latitude")), _float(row.get("longitude"))
    if lat is None or lon is None or not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return lat, lon


def left_out(rows: list) -> int:
    """How many distinct positions have only occurrences assessed as unlikely (left off the map and files)."""
    kept, unlikely = set(), set()
    for row in rows:
        found = _coords(row)
        if found is None:
            continue
        key = (round(found[0], 5), round(found[1], 5))
        (unlikely if row.get("_verdict") == "unlikely" else kept).add(key)
    return len(unlikely - kept)


def collect(rows: list, boot: dict | None = None) -> list[dict]:
    """Distinct positions, numbered: those with a known time oldest first, then the rest by occurrences.

    Occurrences assessed as unlikely are left out, so a position made only of them is not shown."""
    boot = boot or {}
    groups: dict = {}
    for row in rows:
        found = _coords(row)
        if found is None or row.get("_verdict") == "unlikely":
            continue
        lat, lon = found
        key = (round(lat, 5), round(lon, 5))
        g = groups.setdefault(key, {"lat": key[0], "lon": key[1], "rows": [], "kinds": [], "times": [], "boot": []})
        g["rows"].append(row)
        kind = row.get("kind") or ""
        if kind not in g["kinds"]:
            g["kinds"].append(kind)
        recorded = _record_time(row.get("time_utc"))
        if recorded is not None:
            g["times"].append((recorded, "record"))
        seconds = _float(row.get("since_boot_seconds"))
        if seconds is not None:
            g["boot"].append(seconds)
            when = since_boot_to_utc(seconds, boot)
            if when is not None:
                g["times"].append((when, "boot" if boot.get("exact") else "bound"))
    out = list(groups.values())
    for g in out:
        g["times"].sort(key=lambda t: t[0])
        g["first"] = g["times"][0][0] if g["times"] else None
    out.sort(key=lambda g: (g["first"] is None, g["first"] or datetime.datetime.min.replace(tzinfo=datetime.timezone.utc),
                            -len(g["rows"]), g["lat"], g["lon"]))
    for n, g in enumerate(out, 1):
        g["n"] = n
    return out


def _record_time(text):
    from .report_clock import parse_time
    return parse_time(text) if text else None


def _world(lat: float, lon: float, zoom: int) -> tuple[float, float]:
    scale = 256 * 2 ** zoom
    lat = max(min(lat, 85.0511), -85.0511)
    s = math.sin(math.radians(lat))
    return (lon + 180) / 360 * scale, (0.5 - math.log((1 + s) / (1 - s)) / (4 * math.pi)) * scale


def projection(positions: list[dict]):
    """(zoom, xy function): the largest zoom (at most 17) at which every position fits the plot."""
    lats, lons = [p["lat"] for p in positions], [p["lon"] for p in positions]
    zoom = 17
    while zoom > 0:
        x0, y0 = _world(max(lats), min(lons), zoom)
        x1, y1 = _world(min(lats), max(lons), zoom)
        if x1 - x0 <= W - 2 * PAD and y1 - y0 <= H - 2 * PAD:
            break
        zoom -= 1
    x0, y0 = _world(max(lats), min(lons), zoom)
    x1, y1 = _world(min(lats), max(lons), zoom)
    cx, cy = (x0 + x1) / 2, (y0 + y1) / 2

    def xy(lat, lon):
        x, y = _world(lat, lon, zoom)
        return W / 2 + x - cx, H / 2 + y - cy
    return zoom, xy


def svg_map(positions: list[dict]) -> str:
    zoom, xy = projection(positions)
    mid = sum(p["lat"] for p in positions) / len(positions)
    metres_per_px = 156543.03392 * math.cos(math.radians(mid)) / 2 ** zoom
    step = next((m for m in (10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000, 200000,
                             500000, 1000000, 2000000) if m / metres_per_px >= 60), 5000000)
    bar = step / metres_per_px
    label = f"{step // 1000:,} km" if step >= 1000 else f"{step} m"
    grid = "".join(f"<line x1='{x}' y1='0' x2='{x}' y2='{H}' stroke='#efe4d0'/>" for x in range(40, W, 80))
    grid += "".join(f"<line x1='0' y1='{y}' x2='{W}' y2='{y}' stroke='#efe4d0'/>" for y in range(40, H, 80))
    timed = [p for p in positions if p["first"] is not None]
    seq = " ".join(f"{xy(p['lat'], p['lon'])[0]:.1f},{xy(p['lat'], p['lon'])[1]:.1f}" for p in timed)
    path = (f"<polyline class='seq' points='{seq}' fill='none' stroke='#3b2716' stroke-width='1.4' "
            "stroke-dasharray='4 3' opacity='0.7'/>" if len(timed) > 1 else "")
    dots = []
    labels = []
    placed: list = []    # label boxes already drawn, so the next one moves until it is clear
    for p in positions:   # the dots are obstacles for the labels too
        px, py = xy(p["lat"], p["lon"])
        placed.append((px - 10, py - 10, px + 10, py + 10))
    labelled = len(positions) <= MAX_LABELLED
    timed_labels = len(positions) <= MAX_TIME_LABELS
    for p in reversed(positions):
        x, y = xy(p["lat"], p["lon"])
        colour = COLOURS.get(p["kinds"][0], "#5d6d7e")
        when = utc_text(p["first"]) if p["first"] else "no time recorded"
        tip = (f"{p['n']}: {p['lat']:.5f}, {p['lon']:.5f}; {len(p['rows'])} occurrence"
               f"{'s' if len(p['rows']) != 1 else ''}; {', '.join(SHORT.get(k, k) for k in p['kinds'])}; {when}")
        r = 9 if labelled else 5
        dots.append(f"<g class='pdot' data-n='{p['n']}' tabindex='0' role='button' aria-label='{esc(tip, quote=True)}'>"
                    f"<circle cx='{x:.1f}' cy='{y:.1f}' r='{r}' fill='{colour}' stroke='#fffdf8' stroke-width='1.5'>"
                    f"<title>{esc(tip)}</title></circle>"
                    + (f"<text x='{x:.1f}' y='{y + 3.6:.1f}' font-size='10' fill='#fffdf8' text-anchor='middle' "
                       f"font-weight='700' pointer-events='none'>{p['n']}</text>" if labelled else "") + "</g>")
        if timed_labels:
            labels.append(_place_label(placed, x, y, short_time(p["first"], False)))
    kinds = []
    for p in positions:
        for k in p["kinds"]:
            if k not in kinds:
                kinds.append(k)
    legend = "".join(f"<span class='lg2'><i style='background:{COLOURS.get(k, '#5d6d7e')}'></i>{esc(SHORT.get(k, k))}</span>"
                     for k in kinds)
    svg = (f"<svg class='allmap' viewBox='0 0 {W} {H}' width='{W}' height='{H}' role='img' "
           f"aria-label='Map of every position candidate'>"
           f"<rect width='{W}' height='{H}' fill='#fffdf8' stroke='#d6c4a3'/>{grid}{path}<g class='ptimes'>{''.join(labels)}</g>{''.join(dots)}"
           f"<text x='{W - 10}' y='18' font-size='11' fill='#5c4a36' text-anchor='end'>N up, Web Mercator, zoom {zoom}</text>"
           f"<line x1='14' y1='{H - 16}' x2='{14 + bar:.1f}' y2='{H - 16}' stroke='#3b2716' stroke-width='3'/>"
           f"<text x='{20 + bar:.1f}' y='{H - 12}' font-size='11' fill='#3b2716'>{label}</text></svg>")
    return svg, legend, len(timed) > 1, timed_labels


def short_time(when, zone: bool = True) -> str:
    """A time for beside a dot: 07 Nov 2026 18:05 UTC (without UTC on the map, whose caption says so)."""
    if when is None:
        return "no time"
    return when.strftime("%d %b %Y %H:%M") + (" UTC" if zone else "")


LABEL_H = 13
LABEL_CHAR = 6.3   # rough width of a character at font size 11


def _overlaps(box, boxes) -> bool:
    return any(box[0] < b[2] and b[0] < box[2] and box[1] < b[3] and b[1] < box[3] for b in boxes)


def _place_label(placed: list, x: float, y: float, text: str) -> str:
    """A time label beside its dot, moved down or up (with a thin leader line) until it covers no other label
    or dot; on the dot's left near the right edge."""
    width = len(text) * LABEL_CHAR
    left = x > W - width - 24
    tx = x - 13 - width if left else x + 13
    for dy in (0, 14, -14, 28, -28, 42, -42, 56, -56, 70, -70):
        box = (tx - 2, y + dy - 9, tx + width + 2, y + dy + LABEL_H - 9)
        if box[1] >= 0 and box[3] <= H and not _overlaps(box, placed):
            break
    placed.append(box)
    ty = y + dy + 4
    leader = (f"<line x1='{x:.1f}' y1='{y:.1f}' x2='{(tx + width if left else tx) :.1f}' y2='{ty - 4:.1f}' "
              "stroke='#8a7458' stroke-width='0.8'/>" if dy else "")
    return (f"{leader}<text class='ptime' x='{tx:.1f}' y='{ty:.1f}' font-size='11' fill='#3b2716' stroke='#fffdf8' "
            f"stroke-width='3' paint-order='stroke' pointer-events='none'>{esc(text)}</text>")


def when_list(positions: list[dict]) -> str:
    """The list beside the map: each position's number, when and where, oldest first."""
    items = []
    for p in positions:
        colour = COLOURS.get(p["kinds"][0], "#5d6d7e")
        how = {"record": "", "boot": " (from time since boot)", "bound": " (at or before)"}
        when = (esc(short_time(p["first"])) + f"<span class='small'>{how[p['times'][0][1]]}</span>"
                if p["first"] is not None else "<span class='small'>no time recorded</span>")
        items.append(f"<li><button type='button' class='psel pnum' data-n='{p['n']}' style='background:{colour}'>"
                     f"{p['n']}</button><span class='pw'>{when}<br><span class='v small'>{p['lat']:.5f}, "
                     f"{p['lon']:.5f}</span> <span class='small'>{esc(', '.join(SHORT.get(k, k) for k in p['kinds']))}"
                     "</span></span></li>")
    return ("<div class='pwhen'><p><b>When and where</b></p><ol class='plistw'>" + "".join(items) + "</ol></div>")


def _time_cell(p: dict) -> str:
    if not p["times"]:
        return "<span class='small'>none in the record</span>"
    first, last = p["times"][0], p["times"][-1]
    how = {"record": "", "boot": " <span class='small'>(from time since boot)</span>",
           "bound": " <span class='small'>(at or before; from time since boot and a lower-bound boot time)</span>"}
    text = esc(utc_text(first[0])) + how[first[1]]
    if len(p["times"]) > 1 and last[0] != first[0]:
        text += f"<br>to {esc(utc_text(last[0]))}{how[last[1]]}"
    return text


def _since_boot_cell(p: dict) -> str:
    if not p["boot"]:
        return ""
    from .explain import duration
    low, high = min(p["boot"]), max(p["boot"])
    return esc(duration(low)) + (f" to {esc(duration(high))}" if high != low else "")


def section(rows: list, boot: dict | None, files: dict | None = None) -> str:
    from .report_explain import verdict_cell
    positions = collect(rows, boot)
    dropped = left_out(rows)
    note = (f"<p class='small'>{dropped:,} more position{'s' if dropped != 1 else ''} whose every occurrence was "
            "assessed as unlikely (for example, a recorded time after the capture started) "
            f"{'are' if dropped != 1 else 'is'} left off the map, the list and the files; "
            "they are in the location table below.</p>" if dropped else "")
    if not positions:
        return ("<h3 id='positions'>Every position recorded</h3><p>No position was left once the unlikely ones were "
                "set aside.</p>" + note) if dropped else ""
    timed = sum(1 for p in positions if p["first"] is not None)
    head = (f"<h3 id='positions'>Every position recorded</h3><p>{len(positions):,} distinct position"
            f"{'s' if len(positions) != 1 else ''} (rounded to about a metre) from {len(rows):,} occurrence"
            f"{'s' if len(rows) != 1 else ''}; {timed:,} carr{'ies' if timed == 1 else 'y'} a time. They are numbered "
            "oldest first where a time is known, then by how often they occur.</p>" + note)
    svg, legend, has_seq, has_times = svg_map(positions)
    boot = boot or {}
    if boot.get("boot") is not None:
        boot_line = (f"Times since boot are turned into dates with the boot time {esc(utc_text(boot['boot']))} "
                     f"({esc(boot['basis'])}).")
    else:
        boot_line = ("This capture has no record of the phone's clock, so times since boot are shown as durations "
                     "only. Captures made with 0.23.0 or later save it.")
    body = [head, "<div class='pmaps'><figure class='pmap'>", svg,
            f"<div class='legend2'>{legend}</div>",
            ("<label class='small pchk'><input type='checkbox' id='pseq'> join the timed positions in time order "
             "(the order of the records, not a route)</label>" if has_seq else ""),
            ("<label class='small pchk'><input type='checkbox' id='ptimes' checked> show each time (UTC) beside its "
             "dot</label>" if has_times else ""),
            "<figcaption class='small'>Every position on one map, drawn in the projection street maps use, "
            "so it lines up with Google Maps or OpenStreetMap. Select a dot or a number to pick that position. "
            "Nothing is loaded from outside.</figcaption></figure>",
            "<div class='pside'>", when_list(positions),
            "<div class='pview' id='pview'><p><b>Street map of position <span id='psel'>1</span></b></p>"
            "<p><button type='button' class='pv' data-p='google'>Show on Google Maps here</button> "
            "<button type='button' class='pv' data-p='osm'>Show on OpenStreetMap here</button></p>"
            "<p class='small'>Selecting a button loads a map of the selected position from that service, which "
            "sends the position to it. Nothing is loaded until you select one.</p><div id='pframe'></div></div></div></div>"]
    files = files or {}
    if files:
        links = " | ".join(f"<a href='{esc(href, quote=True)}'{'' if name.endswith('.html') else ' download'}>{esc(name)}</a>" for name, href in files.items())
        body.append("<p class='small'>All positions as files: " + links + ". Open the KML in Google Earth, or import "
                    "it into Google My Maps, to see every position on Google's map at once. These files hold the "
                    "positions, so keep them with the case data.</p>")
    body.append(f"<p class='small'>{boot_line}</p>")
    body.append("<div class='scroll'><table class='vt plist'><thead><tr><th>No.</th><th>Position (latitude, longitude)"
                "</th><th>Recorded by</th><th>Assessment</th><th>Occurrences</th><th>Time recorded (UTC)</th><th>Time since boot</th>"
                "<th>Open in</th></tr></thead><tbody>")
    for p in positions:
        lat, lon = p["lat"], p["lon"]
        kinds = "".join(f"<span class='kd' style='border-color:{COLOURS.get(k, '#5d6d7e')}'>{esc(SHORT.get(k, k))}</span>"
                        for k in p["kinds"])
        body.append(
            f"<tr class='fv pos' data-n='{p['n']}' data-g='{esc(google_embed(lat, lon), quote=True)}' "
            f"data-o='{esc(osm_embed(lat, lon), quote=True)}'>"
            f"<td><button type='button' class='psel' data-n='{p['n']}'>{p['n']}</button></td>"
            f"<td class='v'>{lat:.5f}, {lon:.5f}</td><td>{kinds}</td><td>{verdict_cell(p['rows'])}</td><td>{len(p['rows']):,}</td>"
            f"<td>{_time_cell(p)}</td><td class='small'>{_since_boot_cell(p)}</td>"
            f"<td class='small'><a class='out' href='{esc(google_url(lat, lon), quote=True)}' target='_blank' "
            f"rel='noopener noreferrer'>Google Maps</a> | <a class='out' href='{esc(osm_url(lat, lon), quote=True)}' "
            "target='_blank' rel='noopener noreferrer'>OpenStreetMap</a></td></tr>")
    body.append("</tbody></table></div>")
    return "".join(body)


def kml(positions: list[dict], case: str = "") -> str:
    marks = []
    for p in positions:
        when = utc_text(p["first"]) if p["first"] else "no time recorded"
        stamp = (f"<TimeStamp><when>{p['first'].strftime('%Y-%m-%dT%H:%M:%SZ')}</when></TimeStamp>"
                 if p["first"] else "")
        desc = (f"{len(p['rows'])} occurrences; {', '.join(SHORT.get(k, k) for k in p['kinds'])}; {when}. "
                "A candidate from a memory image, not proof the phone was here.")
        marks.append(f"<Placemark><name>{p['n']}</name><description>{esc(desc)}</description>{stamp}"
                     f"<Point><coordinates>{p['lon']:.6f},{p['lat']:.6f},0</coordinates></Point></Placemark>")
    return ("<?xml version='1.0' encoding='UTF-8'?>\n<kml xmlns='http://www.opengis.net/kml/2.2'><Document>"
            f"<name>Position candidates {esc(case)}</name>" + "".join(marks) + "</Document></kml>\n")


def geojson(positions: list[dict]) -> str:
    features = [{"type": "Feature", "geometry": {"type": "Point", "coordinates": [round(p["lon"], 6), round(p["lat"], 6)]},
                 "properties": {"number": p["n"], "occurrences": len(p["rows"]), "recorded_by": p["kinds"],
                                "first_time_utc": p["first"].strftime("%Y-%m-%dT%H:%M:%SZ") if p["first"] else None,
                                "since_boot_seconds": sorted(set(p["boot"])),
                                "note": "candidate from a memory image, not proof the phone was here"}}
                for p in positions]
    return json.dumps({"type": "FeatureCollection", "features": features}, indent=1) + "\n"


SCRIPT = """
(function(){
var view=document.getElementById('pview');if(view===null)return;var cur=1;
function rowOf(n){return document.querySelector('tr.pos[data-n=\\"'+n+'\\"]');}
function pick(n,scroll){cur=n;document.getElementById('psel').textContent=n;
var ds=document.querySelectorAll('g.pdot');for(var i=0;i<ds.length;i++)ds[i].classList.toggle('on',ds[i].getAttribute('data-n')===String(n));
var rs=document.querySelectorAll('tr.pos');for(var j=0;j<rs.length;j++)rs[j].classList.toggle('on',rs[j].getAttribute('data-n')===String(n));
var ls=document.querySelectorAll('ol.plistw li');for(var q=0;q<ls.length;q++)ls[q].classList.toggle('on',ls[q].querySelector('button').getAttribute('data-n')===String(n));
var fr=document.getElementById('pframe');if(fr.getAttribute('data-p'))load(fr.getAttribute('data-p'));
if(scroll){var r=rowOf(n);if(r)r.scrollIntoView({block:'nearest'});}}
function load(p){var r=rowOf(cur);if(r===null)return;var fr=document.getElementById('pframe');fr.setAttribute('data-p',p);
var f=document.createElement('iframe');f.src=r.getAttribute(p==='google'?'data-g':'data-o');f.width='420';f.height='320';
f.setAttribute('referrerpolicy','no-referrer');f.setAttribute('sandbox','allow-scripts allow-same-origin allow-popups');
f.setAttribute('title',p==='google'?'Google Maps':'OpenStreetMap');fr.innerHTML='';fr.appendChild(f);
var c=document.createElement('p');c.className='small';
c.textContent=p==='google'?'Map from Google Maps.':'Map pictures and data from OpenStreetMap contributors.';fr.appendChild(c);}
var bs=document.querySelectorAll('button.pv');for(var i=0;i<bs.length;i++)bs[i].addEventListener('click',function(e){load(e.currentTarget.getAttribute('data-p'));});
var ss=document.querySelectorAll('button.psel');for(var k=0;k<ss.length;k++)ss[k].addEventListener('click',function(e){pick(parseInt(e.currentTarget.getAttribute('data-n'),10),false);});
var ds=document.querySelectorAll('g.pdot');for(var m=0;m<ds.length;m++){ds[m].addEventListener('click',function(e){pick(parseInt(e.currentTarget.getAttribute('data-n'),10),true);});
ds[m].addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();pick(parseInt(e.currentTarget.getAttribute('data-n'),10),true);}});}
var pt=document.getElementById('ptimes'),tg=document.querySelector('g.ptimes');
if(pt&&tg){pt.addEventListener('change',function(){tg.style.display=pt.checked?'':'none';});}
var sq=document.getElementById('pseq'),pl=document.querySelector('polyline.seq');
if(sq&&pl){pl.style.display='none';sq.addEventListener('change',function(){pl.style.display=sq.checked?'':'none';});}
pick(1,false);})();
"""

STYLE = """
.pmaps figure.pmap{margin:0;flex:0 1 660px}.allmap{max-width:100%;height:auto}g.pdot{cursor:pointer}g.pdot:hover circle,g.pdot.on circle{stroke:#15171a;stroke-width:3}
.legend2{display:flex;flex-wrap:wrap;gap:4px 12px;margin:4px 0}.lg2{font-size:12px;white-space:nowrap}
.lg2 i{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:4px;vertical-align:-1px}
.kd{display:inline-block;border-left:4px solid;padding:0 5px;margin:1px 3px 1px 0;font-size:12px;background:#f7f1e6}
tr.pos.on td{background:#fbefcf}button.psel{min-width:30px;font-weight:700;cursor:pointer}
.pside{flex:1 1 300px;max-width:460px}.pwhen ol{list-style:none;margin:0;padding:0;max-height:300px;overflow:auto;border:1px solid #e6d8bf;background:#fffdf8}
.pwhen li{display:flex;gap:8px;align-items:flex-start;padding:5px 8px;border-bottom:1px solid #efe4d0}.pwhen li.on{background:#fbefcf}
button.pnum{color:#fffdf8;border:0;border-radius:50%;min-width:24px;height:24px;padding:0 4px;font-size:12px}.pw{line-height:1.35}
label.pchk{display:block}.pview{max-width:440px}.pview iframe{border:1px solid #d6c4a3}
"""
