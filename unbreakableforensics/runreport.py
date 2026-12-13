"""The run report: one HTML page per processing run, built from what the steps already wrote.

It reads the run's own record (``gui-processing.json`` or ``gui-run.json``),
the step folders and the SMS step's ``sms_candidates.csv`` and
``sms_candidates.json``. It never opens the image and never scans again, and
it never changes a file it reads: everything it writes goes into a new
``report-<date>-<time>`` folder (or the folder given), written to a temporary
name and then renamed.

One run report is written: ``run-report.html``, which shows everything
recovered in full, including decoded SMS text, originating addresses,
service-centre numbers, PDUs, identifiers, passwords and clipboard text. There
is no redacted copy (decided 1 December 2026): a full report stays on the
examiner's PC, and only reports made from synthetic images are shown to anyone
else. ``report.json`` records what was read, with the SHA-256 of each source
file.

Every value read from a file is escaped; control and direction-changing
characters are shown as ``\\xNN`` or ``\\uNNNN``. Nothing recovered becomes a
link. The page loads nothing from outside itself: a Content-Security-Policy
allows only its own inline style and the one inline script, by hash.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import html
import json
import os
import re
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from . import PROTOTYPE_BANNER, build_commit, tool_id
from .caselog import CaseLog
from .integrity import write_sha256sums
from .report import FORMULA_PREFIXES
from .report_extra import extra_section, read_extra
from .report_keyboard import STATE_NOT_SELECTED as KB_NOT_SELECTED
from .report_keyboard import read_keyboard
from .report_keyboard import section as keyboard_section
from .report_location import LOCATION
from .report_appdb import APPDB
from .report_messaging import MESSAGING
from .report_bluetooth import BLUETOOTH
from .report_cell import CELL
from .report_java import JAVA, MESSAGES
from . import report_java
from .report_email import EMAIL
from .report_camera import CAMERA
from . import explain, hostguard, report_clock, report_explain, report_known, report_identity, report_indicators, report_owners, report_pictures, report_plain, report_positions, report_rammap, report_sms_threads, report_links
from .report_search import SEARCH
from .report_wifi import OWNER_NOTE, PageOwners, read_owners, read_wifi
from .report_wifi import STATE_NOT_SELECTED as WIFI_NOT_SELECTED
from .report_wifi import WIFI_LIMITATION
from .report_wifi import section as wifi_section
from . import jsonfile

RECORD_NAMES = ("gui-processing.json", "gui-run.json")
CAPTURE_DIR = "01-capture"
CANDIDATE_LIMITATION = ("An SMS candidate is a byte sequence that passes the tool's structural checks. A candidate "
                        "alone is not proof that the phone received the message. Multiple occurrences may represent "
                        "copies of the same message data.")
GOOD = ("completed", "completed with warnings")
# There is one full report (decided 1 December 2026); this note replaces the redacted copy as the safeguard.
FULL_REPORT_NOTE = ("This report shows everything recovered from the memory image in full: messages, numbers, "
                    "identifiers, Wi-Fi names, locations, searches, email, clipboard, typed text and passwords. "
                    "Keep it on this PC. Only reports made from synthetic (test) images are shown to anyone else.")

# SMS states. "zero" is only ever said when the step completed and its outputs were read.
SMS_NOT_SELECTED = "not selected"
SMS_ZERO = "completed, zero candidates"
SMS_FOUND = "completed, candidates found"
SMS_FAILED = "failed"
SMS_INCOMPLETE = "cancelled or incomplete"
SMS_UNREADABLE = "output missing or unreadable"

FIELD_LABELS = {
    "text": "Decoded text",
    "timestamp": "Decoded SMS time stamp (TP-SCTS, with the time zone the PDU encodes)",
    "sender": "Originating address (TP-OA, the sender as the PDU states it)",
    "sender_type": "Originating address type",
    "smsc": "Service-centre number (inferred; never the sender or recipient)",
    "smsc_basis": "Service-centre basis",
    "alphabet": "Encoding (alphabet)",
    "form": "Form (binary bytes or hexadecimal text)",
    "address_hex": "Physical address",
    "address": "Physical address (decimal)",
    "file_offset": "File offset in memory.lime",
    "range_index": "LiME range",
    "concat_ref": "Multipart reference",
    "concat_total": "Multipart total parts",
    "concat_part": "Multipart part number",
    "pdu_hex": "PDU (hexadecimal, as found)",
}

_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")


def visible(value) -> str:
    """Any value as printable text: control and direction characters become escapes, newlines \\n."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")

    def sub(match):
        code = ord(match.group(0))
        return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"

    return _UNSAFE.sub(sub, text)


def esc(value) -> str:
    return html.escape(visible(value), quote=True)


def strip_formula_guard(value: str) -> str:
    """The CSV writer puts ' before a value that starts like a spreadsheet formula; take it off for comparison."""
    if len(value) > 1 and value[0] == "'" and value[1:].startswith(FORMULA_PREFIXES):
        return value[1:]
    return value


def tpdu_hex(row: dict) -> str:
    """The message part (TPDU) of a candidate's PDU, without any service-centre prefix.

    ``pdu_hex`` starts at the service-centre length octet when a service
    centre was inferred (``smsc_basis`` not empty) and at the TPDU otherwise.
    """
    pdu = strip_formula_guard(row.get("pdu_hex") or "").strip().lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2})+", pdu):
        return ""
    if (row.get("smsc_basis") or "").strip():
        length = int(pdu[:2], 16)
        cut = 2 + 2 * length
        return pdu[cut:] if cut < len(pdu) else ""
    return pdu


def group_key(row: dict) -> tuple:
    """Rows are the same message data only when their TPDU bytes are identical.

    The TPDU holds the sender, the time stamp, the coding, any multipart
    header and the text, so equal text with any other difference is never
    merged. When a TPDU could not be read, the row is kept on its own.
    """
    tpdu = tpdu_hex(row)
    if not tpdu:
        return ("row", row.get("_n"))
    return ("tpdu", tpdu)


@dataclass
class Group:
    key: tuple
    rows: list = field(default_factory=list)

    @property
    def first(self) -> dict:
        return self.rows[0]


def group_rows(rows: list[dict]) -> list[Group]:
    groups: dict[tuple, Group] = {}
    for row in rows:
        key = group_key(row)
        groups.setdefault(key, Group(key)).rows.append(row)
    return list(groups.values())


def multipart_sets(groups: list[Group]) -> list[dict]:
    """Multipart messages by (sender, sender type, reference, total parts): complete, incomplete or ambiguous."""
    sets: dict[tuple, dict] = {}
    for index, group in enumerate(groups):
        row = group.first
        total = (row.get("concat_total") or "").strip()
        if not total:
            continue
        key = (row.get("sender") or "", row.get("sender_type") or "", (row.get("concat_ref") or "").strip(), total)
        entry = sets.setdefault(key, {"sender": key[0], "ref": key[2], "total": total, "parts": {}})
        entry["parts"].setdefault((row.get("concat_part") or "").strip(), []).append(index)
    out = []
    for entry in sets.values():
        try:
            total = int(entry["total"])
        except ValueError:
            total = 0
        parts = entry["parts"]
        if any(len(found) > 1 for found in parts.values()):
            status = "ambiguous (one part number has different message data)"
        elif total and all(str(n) in parts for n in range(1, total + 1)):
            status = "complete (every part number present once)"
        else:
            missing = [str(n) for n in range(1, total + 1) if str(n) not in parts]
            status = "incomplete (missing part " + ", ".join(missing) + ")" if missing else "incomplete"
        entry["status"] = status
        out.append(entry)
    return out


def normalise(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def compare(known: str, text: str) -> str:
    """How a candidate's text relates to the examiner's known message. The kinds are never merged."""
    text = strip_formula_guard(text)
    if not known:
        return ""
    if text == known:
        return "exact match"
    if known in text:
        return "exact text inside a longer candidate"
    if text and text in known:
        return "candidate is an exact part of the known message"
    nk, nt = normalise(known), normalise(text)
    if nk and nk == nt:
        return "normalised match (case, spacing or character form differs)"
    if nk and (nk in nt or (nt and nt in nk)):
        return "normalised partial match"
    return ""


# --- reading the run ----------------------------------------------------------

def _read_json(path: Path):
    try:
        return jsonfile.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None


def _sha256(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None


def _local(run_dir: Path, out: str | None) -> Path | None:
    """A step's folder inside this run folder, whatever machine wrote the record (Windows paths included)."""
    if not out:
        return None
    name = PureWindowsPath(out).name if "\\" in out else Path(out).name
    return run_dir / name


FOLDER_RECORD = "folder contents"   # the record name when the run folder has no processing record (from 1.0.3)
FOLDER_ROUTE = "command line (no processing record; steps read from the folder's own files)"
# The summary file each step writes in its own folder, and the step key the report reads it under.
STEP_FILES = (("sms_candidates.json", "sms"), ("wifi_candidates.json", "wifi"),
              ("keyboard_candidates.json", "keyboard"), ("location_candidates.json", "location"),
              ("search_candidates.json", "search"), ("camera_candidates.json", "camera"),
              ("appdb_candidates.json", "appdb"), ("messaging_candidates.json", "messaging"),
              ("email_candidates.json", "email"), ("bluetooth_candidates.json", "bluetooth"),
              ("cell_candidates.json", "cell"), ("ram-map.json", "ram-map"), ("survey.json", "survey"))
STEP_TITLES = {"sms": "SMS-DELIVER candidates", "wifi": "Wi-Fi candidates", "keyboard": "Keyboard candidates",
               "location": "Location candidates", "search": "Search candidates", "camera": "Camera candidates",
               "appdb": "App database rows", "messaging": "Messaging app markers", "email": "Email candidates",
               "bluetooth": "Bluetooth candidates", "cell": "Cell-tower candidates", "ram-map": "RAM map",
               "survey": "Whole-image survey"}
FOLDER_STATUS = "outputs present (exit status not recorded)"


def folder_record(run_dir: Path) -> dict | None:
    """A processing record worked out from the folders the command-line steps wrote, or None when none is there.

    Only the run folder itself and its direct subfolders are looked at. A step whose summary file is in more
    than one folder is ambiguous and stops the report, because it cannot tell which run to show."""
    names = dict(STEP_FILES)
    found: dict[str, list[Path]] = {}
    try:
        children = list(run_dir.iterdir())
    except OSError as error:
        raise ValueError(f"{run_dir} could not be listed ({error.__class__.__name__}); check that the folder "
                         "can be read") from None
    folders = [run_dir] + sorted(p for p in children if _readable_dir(p))
    for folder in folders:
        for name, key in names.items():
            try:
                present = (folder / name).is_file()
            except OSError:   # a folder the user cannot read (for example System Volume Information)
                present = False
            if present:
                found.setdefault(key, []).append(folder)
    if not found:
        return None
    twice = {key: where for key, where in found.items() if len(where) > 1}
    if twice:
        detail = "; ".join(f"{key} in " + ", ".join(p.name or "." for p in where) for key, where in sorted(twice.items()))
        raise ValueError(f"{run_dir} has no processing record and the same step's files in more than one "
                         f"folder ({detail}); make the report from a folder that holds one run")
    steps, tool, case = [], "", ""
    for name, key in STEP_FILES:
        if key not in found:
            continue
        folder = found[key][0]
        summary = _read_json(folder / name)
        summary = summary if isinstance(summary, dict) else {}
        tool = tool or str(summary.get("tool") or "")
        case = case or str(summary.get("case") or "")
        steps.append({"key": key, "title": STEP_TITLES.get(key, key), "kind": "command", "status": "completed",
                      "detail": f"read from {name}; the step's own exit status was not recorded",
                      "out": "." if folder == run_dir else folder.name})
    return {"route": FOLDER_ROUTE, "tool": tool, "case": case, "steps": steps}


def _readable_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def find_record(run_dir: Path) -> tuple[str, dict] | None:
    for name in RECORD_NAMES:
        data = _read_json(run_dir / name)
        if isinstance(data, dict):
            return name, data
        if (run_dir / name).exists():
            # A record that is there but cannot be read is never replaced by a guess from the folder.
            raise ValueError(f"{run_dir / name} is there but could not be read as a processing record")
    record = folder_record(run_dir) if run_dir.is_dir() else None
    return (FOLDER_RECORD, record) if record else None


def read_sms(run_dir: Path, record: dict) -> dict:
    steps = {s.get("key"): s for s in record.get("steps") or []}
    step = steps.get("sms")
    result = {"state": SMS_NOT_SELECTED, "rows": [], "folder": None, "summary": None, "note": "",
              "csv_sha256": None, "step_status": None}
    if step is None:
        return result
    status = step.get("status") or ""
    result["step_status"] = status
    folder = _local(run_dir, step.get("out"))
    result["folder"] = folder
    if status == "failed":
        result.update(state=SMS_FAILED, note=step.get("detail") or "")
        return result
    if status not in GOOD:
        result.update(state=SMS_INCOMPLETE, note=f"step status: {status}. {step.get('detail') or ''}".strip())
        return result
    csv_path = folder / "sms_candidates.csv" if folder else None
    summary = _read_json(folder / "sms_candidates.json") if folder else None
    if csv_path is None or not csv_path.is_file() or not isinstance(summary, dict):
        result.update(state=SMS_UNREADABLE, note="sms_candidates.csv or sms_candidates.json is missing or unreadable")
        return result
    try:
        with open(csv_path, newline="", encoding="utf-8") as handle:
            rows = []
            for number, row in enumerate(csv.DictReader(handle), 1):
                row = {k: (v or "") for k, v in row.items() if k is not None}
                row["_n"] = number
                rows.append(row)
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        result.update(state=SMS_UNREADABLE, note=f"sms_candidates.csv could not be read ({error})")
        return result
    result.update(rows=rows, summary=summary, csv_sha256=_sha256(csv_path),
                  state=SMS_FOUND if rows else SMS_ZERO)
    stated = summary.get("candidates")
    if isinstance(stated, int) and stated != len(rows):
        result["note"] = (f"sms_candidates.json says {stated:,} candidates but sms_candidates.csv has "
                          f"{len(rows):,} rows; the table shows the CSV")
    return result


def provenance(run_dir: Path, record_name: str, record: dict, sms: dict) -> dict:
    steps = record.get("steps") or []
    route = record.get("route") or ""
    case_dir = run_dir.parent if record_name == "gui-processing.json" else run_dir
    acquisition = _read_json(case_dir / CAPTURE_DIR / "acquisition.json") or {}
    capture_record = _read_json(case_dir / "gui-run.json") if record_name == "gui-processing.json" else record
    image_info = (sms.get("summary") or {}).get("image") or {}
    acq_image = acquisition.get("image") or {}
    image = record.get("image") or image_info.get("path") or ""
    verify = [s for s in steps if s.get("kind") == "verify"]
    integrity = (sms.get("summary") or {}).get("integrity") or {}
    return {
        "case": record.get("case") or "",
        "route": route,
        "run_id": run_dir.name,
        "image_name": PureWindowsPath(image).name if "\\" in str(image) else Path(str(image)).name,
        "image_bytes": image_info.get("file_size") or acq_image.get("bytes"),
        "ranges": image_info.get("range_count"),
        "acquisition_sha256": acq_image.get("sha256") or (record.get("device") or {}).get("capture_sha256"),
        # the capture's own record names its tool and commit from an earlier session; older ones only the window's record
        "acquisition_tool": ((f"{acquisition['tool']}" + (f", commit {acquisition['commit']}"
                                                          if acquisition.get("commit") else "")
                              if acquisition.get("tool") else (capture_record or {}).get("tool"))
                             if acquisition else None),
        # the examiner's own identifiers, given at the capture (acquire lemon --case, --examiner, --exhibit)
        "capture_case": acquisition.get("case") or None, "capture_examiner": acquisition.get("examiner") or None,
        "capture_exhibit": acquisition.get("exhibit") or None,
        "acquisition_started": acquisition.get("started_utc"),
        "measuring": acquisition.get("measuring") if isinstance(acquisition.get("measuring"), dict) else None,
        "clock": acquisition.get("clock") if isinstance(acquisition.get("clock"), dict) else None,
        "identity": acquisition.get("identity") if isinstance(acquisition.get("identity"), dict) else None,
        "verification": [f"{s.get('title')}: {s.get('status')}. {s.get('detail') or ''}".strip() for s in verify],
        "sms_hash_before_after": (integrity.get("before") or {}).get("sha256"),
        "sms_hash_unchanged": integrity.get("unchanged"),
        "processing_tool": record.get("tool") or "",
        "processing_started": record.get("started_utc"),
        "processing_finished": record.get("finished_utc"),
        "processing_state": record.get("state"),
        "steps": [(s.get("key"), s.get("title"), FOLDER_STATUS if route == FOLDER_ROUTE else s.get("status"),
                   s.get("detail") or "") for s in steps
                  if s.get("key") != "report"],
        "choices": record.get("choices") or {},
        "disclosures": record.get("disclosed_before_start") or [],
        "sms_source": "sms_candidates.csv in " + sms["folder"].name if sms.get("folder") else None,
        "sms_tool": (sms.get("summary") or {}).get("tool"),
        "sms_generated": (sms.get("summary") or {}).get("generated_utc"),
        "sms_csv_sha256": sms.get("csv_sha256"),
        "report_tool": tool_id() + (f", commit {build_commit()}" if build_commit() else ""),
        "report_generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


# --- writing the HTML ---------------------------------------------------------

OSM_ORIGIN = "https://www.openstreetmap.org"   # outside addresses the full report may load, only on request
GOOGLE_MAPS_ORIGINS = "https://maps.google.com https://www.google.com"

SCRIPT = """
(function(){
if(document.getElementById('q')===null)return;
var q=document.getElementById('q'),f=document.getElementById('form'),m=document.getElementById('mp'),
c=document.getElementById('case'),k=document.getElementById('known'),n=document.getElementById('shown');
var groups=document.querySelectorAll('tbody.g');
function run(){var s=q.value,cs=c.checked,shown=0,occ=0;if(cs===false)s=s.toLowerCase();
for(var i=0;i<groups.length;i++){var g=groups[i],t=g.textContent;if(cs===false)t=t.toLowerCase();
var ok=(s===''||t.indexOf(s)>=0)&&(f.value===''||g.getAttribute('data-forms').indexOf(f.value)>=0)
&&(m.checked===false||g.getAttribute('data-mp')==='1')&&(k===null||k.checked===false||g.getAttribute('data-known')==='1');
g.hidden=(ok===false);if(ok){shown++;occ+=parseInt(g.getAttribute('data-occ'),10);}}
n.textContent=shown+' groups ('+occ+' occurrences) shown';}
function all(v){var d=document.querySelectorAll('tbody.g details.occ');for(var i=0;i<d.length;i++)d[i].open=v;}
document.getElementById('openall').addEventListener('click',function(){all(true);});
document.getElementById('closeall').addEventListener('click',function(){all(false);});
[q,f,m,c,k].forEach(function(e){if(e){e.addEventListener('input',run);e.addEventListener('change',run);}});run();})();
(function(){
var q=document.getElementById('wq');if(q===null)return;var n=document.getElementById('wshown');
var groups=document.querySelectorAll('tbody.w');
function run(){var s=q.value.toLowerCase(),shown=0;for(var i=0;i<groups.length;i++){
var ok=(s===''||groups[i].textContent.toLowerCase().indexOf(s)>=0);groups[i].hidden=(ok===false);if(ok)shown++;}
n.textContent=shown+' of '+groups.length+' networks shown';}
q.addEventListener('input',run);run();})();
(function(){
var q=document.getElementById('gq');if(q===null)return;var n=document.getElementById('gshown');
var panels=document.querySelectorAll('details.panel');
function run(){var s=q.value.toLowerCase(),hit=0;
for(var i=0;i<panels.length;i++){var p=panels[i],rows=p.querySelectorAll('tr.fv'),any=false;
for(var j=0;j<rows.length;j++){var ok=(s===''||rows[j].textContent.toLowerCase().indexOf(s)>=0);
rows[j].hidden=(ok===false);if(ok&&s!==''){any=true;hit++;}}
var inText=(s!==''&&p.textContent.toLowerCase().indexOf(s)>=0);
if(s===''){p.hidden=false;}else{p.hidden=(inText===false);if(inText)p.open=true;}}
n.textContent=(s==='')?'':(hit+' matching values; sections without a match are hidden');}
q.addEventListener('input',run);})();
(function(){
var v=document.getElementById('gv');if(v===null)return;var n=document.getElementById('vshown');
function run(){var want=v.value;document.body.setAttribute('data-show',want);
var items=document.querySelectorAll('[data-v]'),shown=0;
for(var i=0;i<items.length;i++){if(want===''||(' '+items[i].getAttribute('data-v')+' ').indexOf(' '+want+' ')>=0)shown++;}
n.textContent=(want==='')?'':(shown+' rows or groups with '+(want==='uncertain'?'an ':'a ')+want+' candidate shown');
if(want!==''){var ps=document.querySelectorAll('details.panel');for(var j=0;j<ps.length;j++){
if(ps[j].querySelector('[data-v~=\"'+want+'\"]')!==null)ps[j].open=true;}}}
v.addEventListener('change',run);run();})();
(function(){
var bs=document.querySelectorAll('button.rvb');
for(var i=0;i<bs.length;i++){bs[i].addEventListener('click',function(e){var k=e.currentTarget.getAttribute('data-view');
var box=e.currentTarget.closest('.rammap');var gs=box.querySelectorAll('[data-view]');
for(var j=0;j<gs.length;j++){var el=gs[j];if(el.tagName==='BUTTON'){el.setAttribute('aria-pressed',el.getAttribute('data-view')===k?'true':'false');}
else{el.hidden=(el.getAttribute('data-view')!==k);}}});}})();
(function(){
var bs=document.querySelectorAll('button.osmb');
for(var i=0;i<bs.length;i++){bs[i].addEventListener('click',function(e){var box=e.currentTarget.parentNode;
var f=document.createElement('iframe');f.src=box.getAttribute('data-src');f.width='420';f.height='300';
f.setAttribute('referrerpolicy','no-referrer');f.setAttribute('title','Street map from OpenStreetMap');
f.setAttribute('sandbox','allow-scripts allow-same-origin');box.innerHTML='';box.appendChild(f);
var p=document.createElement('p');p.className='small';p.textContent='Map pictures and data from OpenStreetMap contributors.';box.appendChild(p);});}})();
""" + report_positions.SCRIPT

STYLE = """
body[data-show=believable] [data-v]:not([data-v~=believable]),body[data-show=uncertain] [data-v]:not([data-v~=uncertain]),
body[data-show=unlikely] [data-v]:not([data-v~=unlikely]){display:none}
.readfirst{background:#fbefcf;border:2px solid #b07a1a;border-radius:4px;padding:10px 16px;margin:0 0 14px;color:#3b2a10}
.readfirst h2{margin:0 0 6px;font-size:18px}.readfirst ul{margin:0;padding-left:20px}.readfirst li{margin:3px 0}
.gsearch{position:sticky;top:0;z-index:5;background:#efe8dc;padding:8px 0;margin-bottom:6px;border-bottom:1px solid #d6c4a3}
.gsearch select{padding:5px;border:1px solid #b9a17a;border-radius:3px;background:#fffdf8}
.vd{display:inline-block;padding:0 6px;border-radius:3px;font-size:12px;font-weight:600;white-space:nowrap;margin:1px 2px 1px 0}
.vd.believable{background:#dcefd2;color:#24561f;border:1px solid #9cc68c}.vd.uncertain{background:#fbefcf;color:#6b4d00;border:1px solid #e0c470}
.vd.unlikely{background:#f1e3df;color:#7d2a1e;border:1px solid #d7aca2}
.overview{display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start;margin:0 0 6px}.overview>div{flex:1 1 520px}
.cards.facts{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
figure.mini{margin:0;padding:8px;background:#1e2226;border-radius:4px;color:#efe7d8;width:214px}
figure.mini figcaption{font-size:12px;margin:0 0 4px}.rammap .small{color:#bdb4a4;font-size:11px;line-height:1.35;margin:4px 0 0}
.rvbar{display:flex;gap:3px;margin:0 0 4px}.rvbar button{font-size:11px;padding:2px 5px;border:1px solid #5d6670;background:#262b30;color:#efe7d8;border-radius:3px;cursor:pointer}
.rvbar button[aria-pressed=true]{background:#c39457;color:#15171a;border-color:#c39457}
.rvl{display:flex;flex-wrap:wrap;gap:2px 8px;margin-top:4px}.lg{font-size:10.5px;color:#efe7d8;white-space:nowrap}
.lg i{display:inline-block;width:9px;height:9px;margin-right:3px;vertical-align:-1px}
.rammap .rvl[hidden],.rammap g[hidden]{display:none}
.rammap svg rect:hover{stroke:#efe7d8;stroke-width:1}
.pmaps{display:flex;flex-wrap:wrap;gap:14px;align-items:flex-start}.osm{max-width:430px}.osm iframe{border:1px solid #d6c4a3}
p.masked{background:#f7f1e6;border-left:3px solid #b8862b;padding:4px 8px}
details.panel.lim h3{font-size:14px;margin:10px 0 2px;color:#4a2f1a}
ol.found li{margin:.6em 0;line-height:1.45}ol.found .small{margin-top:.2em}
*{box-sizing:border-box}
td.ok{color:#2f6b2f}td.warn{color:#8a5a00}td.no{color:#8a2b1e}
.pics{display:flex;flex-wrap:wrap;gap:12px}figure.pic{margin:0;width:200px;background:#fffdf8;border:1px solid #d9cbb3;
padding:6px;font-size:12px;overflow-wrap:anywhere}figure.pic img{max-width:100%;max-height:160px;display:block;margin:0 auto 4px;background:repeating-conic-gradient(#e4dccd 0 25%,#9c8f7c 0 50%) 0 0/16px 16px}
body{font:14px/1.5 system-ui,Segoe UI,Arial,sans-serif;margin:0;color:#2a2118;background:#efe8dc;
background-image:MAZE;background-size:96px 96px}
header{background:linear-gradient(90deg,#2b1d12,#4a2f1a 60%,#6b4423);color:#f6ead2;padding:14px 28px;
display:flex;align-items:center;gap:18px;border-bottom:4px solid #b8862b}
header img{width:56px;height:56px}header h1{margin:0;font-size:21px;letter-spacing:.2px}
header p{margin:2px 0 0;color:#e3cfa5;font-size:13px}main{padding:16px 28px;max-width:1500px;margin:0 auto}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:0 0 12px}
.card{background:#fffdf8;border:1px solid #d6c4a3;border-top:3px solid #8a5a2b;border-radius:4px;padding:8px 12px}
.card .k{font-size:12px;color:#6b5a45;text-transform:uppercase;letter-spacing:.4px}.card .n{font-size:18px;font-weight:700;color:#3b2716}
.banner{margin:0 0 10px;padding:9px 14px;border-radius:4px;border:1px solid #d6c4a3;border-left:4px solid #b8862b;background:#f7f1e6}
.banner.notice{background:#fff3df;border-left-color:#b03a2e}
details.panel{background:#fffdf8;border:1px solid #d6c4a3;border-left:4px solid #8a5a2b;border-radius:4px;margin:0 0 12px}
details.panel>summary{list-style:none;cursor:pointer;padding:10px 16px;display:flex;align-items:baseline;gap:10px}
details.panel>summary::-webkit-details-marker{display:none}
details.panel>summary::before{content:'\\25B8';color:#8a5a2b;font-size:14px;transition:transform .15s}
details.panel[open]>summary::before{transform:rotate(90deg)}
details.panel>summary:hover{background:#f6eedf}details.panel .body{padding:0 16px 14px}
details.panel.lim{background:#f7f1e6;border-left-color:#b8862b}
h2{font-size:16px;margin:0;color:#4a2f1a}.hint{font-size:12px;color:#8a7558}
ol.how{margin:4px 0 0;padding-left:20px}ol.how li{margin:0 0 4px}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #eadfcb;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f1e6d0;font-weight:600;color:#3b2716;font-size:13px}
table.cand>thead th{position:sticky;top:0;z-index:1;cursor:help}
.scroll{max-height:75vh;overflow:auto;border:1px solid #eadfcb;border-radius:3px}
table.cand tbody.g:nth-of-type(even)>tr{background:#fbf6ec}table.cand tbody.g>tr.match{background:#e3f0d6}
tr.occrow td{border-bottom:2px solid #e0d2b8;padding-top:0}
td.v{font-family:Consolas,monospace;word-break:break-word;min-width:220px}
td.ts{white-space:nowrap}.card .n{overflow-wrap:anywhere}
.state{font-weight:700}.small{color:#5c4a36;font-size:12.5px}.hex{font-family:Consolas,monospace;word-break:break-all;font-size:12px}
.controls{display:flex;flex-wrap:wrap;gap:10px 14px;align-items:center;margin:0 0 10px}
.controls input[type=search]{width:320px;padding:6px 8px;border:1px solid #b9a17a;border-radius:3px}
.controls button{padding:5px 10px;border:1px solid #8a5a2b;background:#f6eedf;color:#3b2716;border-radius:3px;cursor:pointer}
.controls button:hover{background:#ecdcc0}
.gsearch input[type=search]{width:420px}
table.vt td.v{font-family:Consolas,monospace;word-break:break-word}ul.places{margin:4px 0 0;padding-left:18px;font-size:12.5px}
table.glance td{font-size:13px}
details summary{cursor:pointer;color:#7a4a1c}dl{margin:0;display:grid;grid-template-columns:max-content 1fr;gap:4px 16px}
dt{font-weight:600}dd{margin:0;word-break:break-word}.red{color:#7a5200;font-style:normal}a{color:#7a4a1c}
table.wifi table th,table.wifi table td{font-size:12px;padding:4px 6px}table.wifi td.v{min-width:0}td.mac{white-space:nowrap;font-family:Consolas,monospace}
footer{padding:4px 28px 22px;color:#6b5a45;font-size:12px;text-align:center}
""" + report_positions.STYLE


_MAZE_SVG = ("<svg xmlns='http://www.w3.org/2000/svg' width='96' height='96' fill='none' stroke='%23d9ccb4' "
             "stroke-width='2'><path d='M0 8h40v24H16v24h48V8h24v32H72v24H40v24M88 56v32H56M8 40v48h16'/></svg>")
MAZE = "url(\"data:image/svg+xml," + _MAZE_SVG + "\")"


def _asset(name: str) -> str:
    try:
        from importlib.resources import files

        data = (files("unbreakableforensics.gui") / "assets" / name).read_bytes()
    except (OSError, ModuleNotFoundError):
        return ""
    return "data:image/png;base64," + base64.b64encode(data).decode("ascii")


def _favicon() -> str:
    try:
        from importlib.resources import files

        data = (files("unbreakableforensics.gui") / "assets" / "icon-32.png").read_bytes()
    except (OSError, ModuleNotFoundError):
        return ""
    return f"<link rel='icon' type='image/png' href='data:image/png;base64,{base64.b64encode(data).decode('ascii')}'>"


HOW_TO_READ = (
    "<ol class='how'>"
    "<li><b>Each row is one group:</b> one piece of SMS message data, found once or several times in memory. "
    "Rows are grouped only when their message bytes are identical.</li>"
    "<li><b>Occurrences</b> is how many copies of those bytes the search found. Phones keep several copies of the "
    "same data in memory, so a high number does not mean the message arrived more than once.</li>"
    "<li><b>Decoded SMS time stamp</b> is the service centre's time stamp written inside the message, with its time "
    "zone. It is not the time the phone received or displayed the message.</li>"
    "<li><b>Originating address</b> is the sender as the message states it. The <b>service-centre number</b> is the "
    "network relay, worked out by the tool, and is never the sender or the recipient.</li>"
    "<li><b>Form</b>: binary means the raw message bytes; hex-text means the same bytes written out as "
    "hexadecimal characters.</li>"
    "<li>Select <b>All N occurrences</b> under a row to see where each copy is: the physical address, the file "
    "offset in hexadecimal and decimal (to find it in memory.lime with a hex editor) and the LiME range. Beside "
    "each offset is a command to copy: <code>ufviewer viewer.sqlite memory.lime --at OFFSET --len N</code> opens "
    "the evidence viewer at those bytes, highlighted, with the process, memory region and file to look at next. "
    "Put the run's own bundle and image paths in place of viewer.sqlite and memory.lime.</li>"
    "<li>Use the search box and filters above the table. The table is folded away at first; select its title to "
    "open it.</li>"
    "</ol>")

COLUMNS = [
    ("Group", "G1, G2 ... in the order first found in the image"),
    ("Assessment", "believable, uncertain or unlikely, by fixed rules; hover for the reasons"),
    ("Decoded text", "the message text as decoded from the bytes; control characters are shown as escapes"),
    ("Decoded SMS time stamp (TP-SCTS)", "the service centre's time stamp inside the message, not the arrival time"),
    ("Originating address (TP-OA)", "the sender as the message states it"),
    ("Service-centre number (inferred)", "the network relay; never the sender or the recipient"),
    ("Encoding", "gsm7 is the standard 7-bit alphabet; ucs2 is used for other scripts and emoji"),
    ("Multipart", "whether the message is one part of a longer message"),
    ("Occurrences", "copies of these exact bytes in the image, and in which forms"),
    ("Known message", "how this row relates to the examiner's known message, if one was entered"),
]


def anchor(title: str) -> str:
    """The panel's id, from its title: lower case letters and digits joined by hyphens."""
    return "s-" + "-".join("".join(ch if ch.isalnum() else " " for ch in title.lower()).split())


def _panel(title: str, body: str, open_: bool = True, hint: str = "", cls: str = "") -> str:
    extra = f" <span class='hint'>{esc(hint)}</span>" if hint else ""
    return (f"<details class='panel {cls}' id='{anchor(title)}'{' open' if open_ else ''}><summary><h2>{esc(title)}</h2>{extra}"
            f"</summary><div class='body'>{body}</div></details>")


def _cell_failed_checks(cell: dict) -> str:
    """Records that looked like a cell record but failed a check, from the cell step's summary: listed apart,
    never among the cell identities. Nothing is written when the step found none."""
    listed = (cell.get("summary") or {}).get("failed_checks")
    rows = [row for row in listed if isinstance(row, dict)] if isinstance(listed, list) else []
    if not rows:
        return ""
    body = ["<p>Each of these has the layout of a cell identity record but holds a country or network code that Android "
            "does not write. They are not counted or shown as cell identities, and the code is not treated as unknown. "
            "The full list is in cell_failed_checks.csv.</p>",
            "<table class='vt'><thead><tr><th>Physical address</th><th>Form</th><th>Layout</th><th>Reason</th>"
            "<th>Raw text</th></tr></thead><tbody>"]
    for row in rows:
        body.append(f"<tr><td>{_value(row, 'address_hex')}</td><td>{_value(row, 'form')}</td><td>{_value(row, 'kind')}</td>"
                    f"<td>{_value(row, 'reason')}</td><td class='v'>{_value(row, 'matched')}</td></tr>")
    body.append("</tbody></table>")
    return _panel("Looked like a cell record but failed a check", "".join(body), open_=False, hint=f"{len(rows):,}")


def _guardian() -> str:
    uri = _asset("guardian-64.png")
    return f"<img src='{uri}' alt='Minotaur guardian'>" if uri else ""


def _value(row: dict, name: str) -> str:
    return esc(row.get(name))


def measuring_rows(measuring: dict | None) -> list[tuple]:
    """Provenance rows for the measuring layer; none for a capture made without it."""
    if not measuring:
        return []
    second = measuring.get("second_pass")
    if isinstance(second, dict):
        second = (f"{second.get('changed', 0):,} of {second.get('sampled_in_both', 0):,} sampled pages changed "
                  f"between the two reads: {second.get('meaning') or 'an upper bound, not the smear itself'}")
    counters = measuring.get("footprint_counters") or {}
    before, after = counters.get("before") or {}, counters.get("after") or {}
    free = (f"MemFree {before.get('MemFree'):,} kB before, {after.get('MemFree'):,} kB after ({counters.get('note')})"
            if isinstance(before.get("MemFree"), int) and isinstance(after.get("MemFree"), int) else "not measured")
    return [("Acquisition log", f"{measuring.get('log')}: {measuring.get('chunks')} chunks, each with its own SHA-256"),
            ("Acquisition log head (SHA-256)", measuring.get("head_sha256")),
            ("Acquisition log keyed hash", measuring.get("keyed_hash")),
            ("Acquisition log public-key signature", measuring.get("public_key_signature")),
            ("Second pass (an upper bound on smear)", second),
            ("Footprint, from the phone's counters", free),
            ("Footprint, from the image", measuring.get("footprint_from_image"))]


def _kv(pairs) -> str:
    return "<dl>" + "".join(f"<dt>{esc(k)}</dt><dd>{esc(v) if v not in (None, '') else 'not recorded'}</dd>"
                            for k, v in pairs) + "</dl>"


def _group_html(index: int, group: Group, known: str, mp_status: dict,
                owners=None) -> tuple[str, bool]:
    row = group.first
    forms = sorted({r.get("form") or "" for r in group.rows})
    match = compare(known, row.get("text") or "") if known else ""
    multipart = ""
    if (row.get("concat_total") or "").strip():
        multipart = (f"part {esc(row.get('concat_part'))} of {esc(row.get('concat_total'))}, "
                     f"reference {esc(row.get('concat_ref'))}; {esc(mp_status.get(index, ''))}")
    smscs = sorted({(r.get("smsc") or "", r.get("smsc_basis") or "") for r in group.rows})
    smsc_text = "; ".join(f"{_value({'smsc': s}, 'smsc') or 'none recognised'}"
                          f"{' (' + esc(b) + ')' if b else ''}" for s, b in smscs)
    occ_rows = []
    for r in group.rows:
        occ_rows.append(
            "<tr>" + f"<td class='v'>{esc(r.get('address_hex'))}</td><td>{esc(r.get('address'))}</td>"
            f"<td>{report_explain.viewer_at(r)}</td><td>{esc(r.get('range_index'))}</td><td>{esc(r.get('form'))}</td>"
            f"<td>{_value(r, 'smsc') or 'none recognised'}</td><td>{esc(r.get('smsc_basis'))}</td>"
            f"<td>{esc(r.get('_n'))}</td>"
            + (f"<td>{esc(owners.describe(r.get('address')))}</td>" if owners else "")
            + f"<td><details><summary>PDU</summary><div class='hex'>{_value(r, 'pdu_hex')}</div></details></td>"
            "</tr>")
    text_cell = _value(row, "text")
    guard = ""
    if strip_formula_guard(row.get("text") or "") != (row.get("text") or ""):
        guard = "<div class='small'>The leading ' was added by the tool's CSV writer to stop spreadsheet formulas.</div>"
    body = (
        f"<tbody class='g' data-forms='{esc(' '.join(forms))}' data-mp='{1 if multipart else 0}' "
        f"data-occ='{len(group.rows)}' data-known='{1 if match else 0}'{report_explain.verdict_attr(group.rows)}>"
        f"<tr class='{'match' if match else ''}'><td>G{index + 1}</td><td>{report_explain.verdict_cell(group.rows)}</td><td class='v'>{text_cell}{guard}</td>"
        f"<td class='ts'>{esc(row.get('timestamp'))}</td><td>{_value(row, 'sender')}"
        f"<div class='small'>{esc(row.get('sender_type'))}</div></td><td>{smsc_text}</td>"
        f"<td>{esc(row.get('alphabet'))}</td><td>{multipart or 'single part'}</td>"
        f"<td>{len(group.rows):,}<div class='small'>{esc(', '.join(forms))}</div></td>"
        f"<td>{esc(match) if match else ''}</td></tr>"
        f"<tr class='occrow'><td></td><td colspan='9'><details class='occ'><summary>All {len(group.rows):,} occurrence"
        f"{'s' if len(group.rows) != 1 else ''} of this message data</summary><table><thead><tr>"
        f"<th>{FIELD_LABELS['address_hex']}</th><th>{FIELD_LABELS['address']}</th><th>{FIELD_LABELS['file_offset']}</th>"
        f"<th>{FIELD_LABELS['range_index']}</th><th>Form</th><th>Service-centre number (inferred)</th>"
        f"<th>{FIELD_LABELS['smsc_basis']}</th><th>CSV row</th>"
        + (f"<th title='{OWNER_NOTE}'>Page owner (not validated)</th>" if owners else "")
        + f"<th>{FIELD_LABELS['pdu_hex']}</th></tr></thead>"
        f"<tbody>{''.join(occ_rows)}</tbody></table></details></td></tr></tbody>")
    return body, bool(match)


GLANCE = [
    # key, section title (the panel it links to), value fields, kinds to list first and their label
    ("keyboard", "Keyboard and login candidates", "value", None),
    ("location", "Location candidates", ("latitude", "longitude"), None),
    ("search", "Search candidates", "value", ("google-search", "youtube-search")),
    ("camera", "Camera and image candidates", "value", None),
    ("appdb", "App database rows", "value", None),
    ("messaging", MESSAGING.title, "value", None),
    ("email", EMAIL.title, "value", None),
    ("bluetooth", BLUETOOTH.title, "value", None),
    ("cell", CELL.title, "value", None),
]


def _glance(sms, groups, wifi, wifi_names, keyboard, location, search, camera, appdb, messaging, email, links,
            bluetooth=None, cell=None) -> str:
    """The one-page summary: every section's state and counts, its top values, and its files."""
    from .report_extra import highlights, value_groups

    bluetooth = bluetooth or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    cell = cell or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}

    def files(key):
        bits = [f"<a href='{html.escape(href, quote=True)}'>{esc(label)}</a>" for label, href in (links.get(key) or {}).items()]
        return " | ".join(bits)

    def line(title, state, occ, distinct, tops, key):
        top = ", ".join(esc(t) for t in tops) if tops else ""
        return (f"<tr class='fv'><td><a href='#{anchor(title)}'>{esc(title)}</a></td><td>{esc(state)}</td>"
                f"<td>{occ}</td><td>{distinct}</td><td class='v'>{top}</td><td>{files(key)}</td></tr>")

    rows = [line("Recovered SMS candidates", sms["state"], f"{len(sms['rows']):,}", f"{len(groups):,} groups",
                 list(dict.fromkeys(r.get("text") for r in sms["rows"] if r.get("text")))[:3], "sms")]
    if wifi["state"] != WIFI_NOT_SELECTED:
        rows.append(line("Wi-Fi network candidates", wifi["state"], f"{len(wifi.get('rows') or []):,}",
                         f"{wifi_names:,} names", highlights(wifi.get("rows") or [], "ssid"), "wifi"))
    data = {"keyboard": keyboard, "location": location, "search": search, "camera": camera, "appdb": appdb,
            "messaging": messaging, "email": email, "bluetooth": bluetooth, "cell": cell}
    searched = []
    for key, title, fields, first in GLANCE:
        item = data[key]
        if item["state"] == KB_NOT_SELECTED:
            continue
        found = item.get("rows") or []
        if first:
            picked = [r for r in found if r.get("kind") in first]
            searched = [v for v, _ in value_groups(picked, fields)]
        rows.append(line(title, item["state"], f"{len(found):,}", f"{len(value_groups(found, fields)):,}",
                         highlights(found, fields), key))
    body = ["<p>Every section of this report in one table: its state, how many occurrences and distinct values it "
            "found, its most common values and the files it came from. Select a section name to go to it. "
            "Every value is a candidate, not proof.</p>",
            "<table class='vt glance'><thead><tr><th>Section</th><th>State</th><th>Occurrences</th><th>Distinct</th>"
            "<th>Most common values</th><th>Files</th></tr></thead><tbody>", "".join(rows), "</tbody></table>"]
    if search["state"] != KB_NOT_SELECTED:
        if searched:
            body.append("<p><b>What was searched</b> (Google and YouTube search text, most occurrences first): "
                        + "; ".join(f"<code>{esc(v)}</code>" for v in searched[:30])
                        + (f"; and {len(searched) - 30:,} more in the search section" if len(searched) > 30 else "")
                        + ". Search text in RAM shows a search was typed or suggested, not who made it or when.</p>")
        else:
            body.append("<p><b>What was searched</b>: no Google or YouTube search text was found.</p>")
    return _panel("At a glance", "".join(body), open_=True, hint="the one-page summary")


def read_first_html(warnings) -> str:
    """The "Read this first" box from the RAM map's run status (run_status.py); "" when the run has no RAM map
    or its RAM map predates the record."""
    if warnings is None:
        return ""
    from .run_status import CLEAR

    items = "".join(f"<li>{esc(str(w))}</li>" for w in warnings) or f"<li>{esc(CLEAR)}</li>"
    return f"<section class='readfirst' id='read-this-first'><h2>Read this first</h2><ul>{items}</ul></section>"


def render(prov: dict, sms: dict, known: str = "", annotations: list | None = None,
           links: dict | None = None, wifi: dict | None = None, owners: PageOwners | None = None,
           wifi_links: dict | None = None, keyboard: dict | None = None, keyboard_links: dict | None = None,
           location: dict | None = None, location_links: dict | None = None,
           search: dict | None = None, search_links: dict | None = None,
           camera: dict | None = None, camera_links: dict | None = None,
           appdb: dict | None = None, appdb_links: dict | None = None,
           messaging: dict | None = None, messaging_links: dict | None = None,
           email: dict | None = None, email_links: dict | None = None, pictures: dict | None = None,
           out_dir: Path | None = None, known_values: list | None = None, analysis: dict | None = None,
           ram_squares: dict | None = None,
           bluetooth: dict | None = None, bluetooth_links: dict | None = None,
           cell: dict | None = None, cell_links: dict | None = None,
           indicators: dict | None = None, java: dict | None = None, java_links: dict | None = None) -> str:
    links = links or {}
    wifi = wifi or {"state": WIFI_NOT_SELECTED, "rows": [], "note": ""}
    keyboard = keyboard or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    location = location or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    search = search or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    camera = camera or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    appdb = appdb or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    messaging = messaging or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    email = email or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    bluetooth = bluetooth or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    cell = cell or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    java = java or {"state": KB_NOT_SELECTED, "rows": [], "note": ""}
    pictures = pictures or {"state": KB_NOT_SELECTED, "pictures": [], "note": ""}
    owners = owners or PageOwners([])
    rows = sms["rows"]
    groups = group_rows(rows)
    sets = multipart_sets(groups)
    mp_status = {}
    for entry in sets:
        for found in entry["parts"].values():
            for index in found:
                mp_status[index] = entry["status"]
    group_html, matched = [], 0
    for index, group in enumerate(groups):
        body, hit = _group_html(index, group, known, mp_status, owners)
        group_html.append(body)
        matched += hit
    by_form: dict[str, int] = {}
    for row in rows:
        by_form[row.get("form") or ""] = by_form.get(row.get("form") or "", 0) + 1
    title = "Run report"
    script_hash = base64.b64encode(hashlib.sha256(SCRIPT.encode("utf-8")).digest()).decode("ascii")
    csp = (f"default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'; "
           + f"frame-src {OSM_ORIGIN} {GOOGLE_MAPS_ORIGINS}; form-action 'none'; base-uri 'none'")
    out = ["<\x21DOCTYPE html><html lang='en-GB'><head><meta charset='utf-8'>",
           f"<meta http-equiv='Content-Security-Policy' content=\"{csp}\">",
           "<meta name='referrer' content='no-referrer'>",
           f"<title>{esc(title)}: {esc(prov['case'])} {esc(prov['run_id'])}</title>", _favicon(),
           f"<style>{STYLE.replace('MAZE', MAZE)}</style></head><body>",
           f"<header>{_guardian()}<div><h1>Unbreakable Forensics: {esc(title)}</h1><p>Case {esc(prov['case']) or 'not recorded'}, "
           f"run {esc(prov['run_id'])}. Built from this run's saved outputs; the image was not read again.</p>"
           f"<p class='prototype'><strong>{esc(PROTOTYPE_BANNER)}</strong></p></div></header><main>",
           read_first_html(prov.get("read_first"))]
    known_groups = f"{matched:,}" if known else "none entered"
    cards = [("SMS step", sms["state"]), ("Occurrences", f"{len(rows):,}"), ("Message groups", f"{len(groups):,}"),
             ("Groups matching the known message", known_groups), ("Multipart sets", f"{len(sets):,}")]
    wifi_html, wifi_names = wifi_section(wifi, owners, _panel, wifi_links)
    if wifi["state"] != WIFI_NOT_SELECTED:
        cards.append(("Wi-Fi network names", f"{wifi_names:,}"))
    if keyboard["state"] != KB_NOT_SELECTED:
        kb_rows = keyboard.get("rows") or []
        cards.append(("Keyboard and login candidates", f"{len(kb_rows):,}"))
    if location["state"] != KB_NOT_SELECTED:
        cards.append(("Location candidates", f"{len(location.get('rows') or []):,}"))
    if search["state"] != KB_NOT_SELECTED:
        cards.append(("Search candidates", f"{len(search.get('rows') or []):,}"))
    if camera["state"] != KB_NOT_SELECTED:
        cards.append(("Camera and image candidates", f"{len(camera.get('rows') or []):,}"))
    if pictures["state"] != KB_NOT_SELECTED:
        cards.append(("Complete pictures carved", f"{len(pictures.get('pictures') or []):,}"))
    if appdb["state"] != KB_NOT_SELECTED:
        cards.append(("App database rows", f"{len(appdb.get('rows') or []):,}"))
    if messaging["state"] != KB_NOT_SELECTED:
        cards.append(("Messaging app markers", f"{len(messaging.get('rows') or []):,}"))
    if email["state"] != KB_NOT_SELECTED:
        cards.append(("Email candidates", f"{len(email.get('rows') or []):,}"))
    if bluetooth["state"] != KB_NOT_SELECTED:
        cards.append(("Bluetooth candidates", f"{len(bluetooth.get('rows') or []):,}"))
    if cell["state"] != KB_NOT_SELECTED:
        cards.append(("Cell-tower candidates", f"{len(cell.get('rows') or []):,}"))
    out.append("<div class='controls gsearch'><input type='search' id='gq' placeholder='Search the whole report' "
               "aria-label='Search the whole report'>"
               "<label title='show only candidates with this assessment, in every table'>Show <select id='gv'>"
               "<option value=''>every candidate</option><option value='believable'>believable only</option>"
               "<option value='uncertain'>uncertain only</option><option value='unlikely'>unlikely only</option>"
               "</select></label><span id='gshown' class='small'></span><span id='vshown' class='small'></span>"
               "<a href='timeline.html'>Timeline of every time found</a>"
               "<a href='#s-limitations'>Limitations</a>"
               "<a href='report.html'>Run summary</a><a href='explained.html'>Worked out (data)</a>"
               "</div>")
    has_kernel = bool(owners) and any(c["kernel"] for c in (ram_squares or {}).get("cells") or [])
    out.append(guard_panel(prov.get("host_guard")))
    out.append(report_identity.panel_html(prov.get("identity"), prov.get("identity_found") or [], _panel, anchor))
    out.append(report_explain.findings_panel(analysis, _panel,
                                             report_rammap.panel_html(ram_squares, has_kernel)))
    out.append(_glance(sms, groups, wifi, wifi_names, keyboard, location, search, camera, appdb, messaging, email,
                       {"sms": links, "wifi": wifi_links, "keyboard": keyboard_links, "location": location_links,
                        "search": search_links, "camera": camera_links, "appdb": appdb_links,
                        "messaging": messaging_links, "email": email_links,
                        "bluetooth": bluetooth_links, "cell": cell_links},
                       bluetooth=bluetooth, cell=cell))
    out.append(report_known.panel_html(known_values or [], _panel, anchor))
    out.append(report_explain.assessment_panel(analysis, _panel))
    out.append("<div class='cards'>" + "".join(f"<div class='card'><div class='k'>{esc(k)}</div>"
                                                f"<div class='n'>{esc(v)}</div></div>" for k, v in cards) + "</div>")
    out.append(f"<p class='banner notice'><b>Full report: keep it on this PC.</b> {esc(FULL_REPORT_NOTE)}</p>")
    out.append("<p class='banner lim'><b>What a candidate means.</b> A candidate is something that passes the tool's "
               "checks, not proof. Every limitation is listed at the <a href='#s-limitations'>end of the report</a>.</p>")

    # Recovered SMS candidates
    body = [f"<p>SMS step: <span class='state'>{esc(sms['state'])}</span></p>"]
    if sms.get("note"):
        body.append(f"<p class='small'>{esc(sms['note'])}</p>")
    if sms["state"] in (SMS_FOUND, SMS_ZERO):
        body.append(f"<p>{len(rows):,} candidate occurrences in {len(groups):,} groups of identical message data "
                    f"(by form: {esc(', '.join(f'{k} {v:,}' for k, v in sorted(by_form.items())) or 'none')}). "
                    "A group is formed only when the message part (TPDU) bytes are identical; equal text alone never "
                    "merges two rows.</p>")
        if sets:
            body.append(f"<p>Multipart messages: {len(sets):,} set{'s' if len(sets) != 1 else ''} "
                        f"({sum(s['status'].startswith('complete') for s in sets):,} complete). "
                        "Each part stays its own group.</p>")
        link_bits = [f"<a href='{html.escape(href, quote=True)}'>{esc(label)}</a>" for label, href in links.items()]
        if link_bits:
            body.append("<p>Source files: " + " | ".join(link_bits) + "</p>")
    sms_body = body

    sms_at = len(out)
    if known:
        out.append(_panel("Known-message comparison (examiner input)",
                          f"<p>Known message entered for this report: <span class='v'>{esc(known)}</span></p>"
                          f"<p>{matched:,} of {len(groups):,} groups relate to it; the kind of match is shown in each "
                          "row. A match shows that the text is present in the image as message data. It is not "
                          "verified receipt, it says nothing about when the message arrived, and it applies to this "
                          "report only.</p>", open_=True))
    for note in annotations or []:
        text = note.get("text")
        out.append(_panel("Examiner annotation", _kv([("Examiner", note.get("examiner")),
                                                      ("Recorded (UTC)", note.get("recorded_utc")), ("Text", text)])
                          + "<p class='small'>Entered by the examiner, stored in annotations.json in this report's "
                          "folder. It is not a result of the tool.</p>", open_=True))

    if rows:
        known_box = "<label><input type='checkbox' id='known'> relates to known message</label>" if known else ""
        heads = "".join(f"<th title='{esc(tip)}'>{esc(name)}</th>" for name, tip in COLUMNS)
        table = ("<div class='controls'>"
                 "<input type='search' id='q' placeholder='Search every field shown' aria-label='Search'>"
                 "<label><input type='checkbox' id='case'> match case</label>"
                 "<label>Form <select id='form'><option value=''>all</option><option>binary</option>"
                 "<option>hex-text</option><option>hex-text-utf16le</option></select></label>"
                 f"<label><input type='checkbox' id='mp'> multipart only</label>{known_box}"
                 "<button type='button' id='openall'>Show all occurrences</button>"
                 "<button type='button' id='closeall'>Hide all occurrences</button>"
                 "<span id='shown' class='small'></span></div>"
                 f"<div class='scroll'><table class='cand'><thead><tr>{heads}</tr></thead>"
                 + "".join(group_html) + "</table></div>")
        sms_body.append(f"<h3>All candidates: {len(groups):,} groups, {len(rows):,} occurrences</h3>" + table)
    out.insert(sms_at, _panel("Recovered SMS candidates", "".join(sms_body), open_=True,
                              hint=(f"{len(groups):,} groups, {len(rows):,} occurrences; " if rows else "")
                              + "candidates, not proof"))

    out.extend(wifi_html)

    kb_html, kb_values = keyboard_section(keyboard, owners, _panel, keyboard_links)
    out.extend(kb_html)

    loc_lead = (report_positions.section(location["rows"], location.get("boot"), location.get("position_files"))
                if location.get("rows") and location["state"].startswith("completed") else "")
    loc_html, _loc_count = extra_section(location, LOCATION, _panel, location_links, owners, loc_lead)
    out.extend(loc_html)

    search_html, _search_count = extra_section(search, SEARCH, _panel, search_links, owners)
    out.extend(search_html)

    cam_html, _cam_count = extra_section(camera, CAMERA, _panel, camera_links, owners)
    out.extend(cam_html)
    out.extend(report_pictures.section(pictures, _panel, Path(out_dir or "."), owners))

    out.extend(report_sms_threads.section(appdb.get("rows") or [], _panel))
    out.extend(report_links.section({"SMS": sms.get("rows") or [], "Keyboard": keyboard.get("rows") or [],
                                     "Location": location.get("rows") or [], "Search": search.get("rows") or [],
                                     "Camera": camera.get("rows") or [], "App database": appdb.get("rows") or [],
                                     "Messaging": messaging.get("rows") or [], "Email": email.get("rows") or []},
                                    _panel))
    appdb_html, _appdb_count = extra_section(appdb, APPDB, _panel, appdb_links, owners)
    out.extend(appdb_html)

    msg_html, _msg_count = extra_section(messaging, MESSAGING, _panel, messaging_links, owners)
    out.extend(msg_html)

    email_html, _email_count = extra_section(email, EMAIL, _panel, email_links, owners)
    out.extend(email_html)

    bt_html, _bt_count = extra_section(bluetooth, BLUETOOTH, _panel, bluetooth_links, owners)
    out.extend(bt_html)

    cell_html, _cell_count = extra_section(cell, CELL, _panel, cell_links, owners)
    out.extend(cell_html)
    out.append(_cell_failed_checks(cell))

    java_objects, java_messages = report_java.split(java)
    java_html, _java_count = extra_section(java_objects, JAVA, _panel, java_links, owners)
    out.extend(java_html)
    messages_html, _messages_count = extra_section(java_messages, MESSAGES, _panel, java_links, owners)
    out.extend(messages_html)

    out.append(report_rammap.owner_panel(owners, {
        "sms": rows, "wifi": wifi.get("rows"), "keyboard": keyboard.get("rows"), "location": location.get("rows"),
        "search": search.get("rows"), "camera": camera.get("rows"), "appdb": appdb.get("rows"),
        "messaging": messaging.get("rows"), "email": email.get("rows"), "bluetooth": bluetooth.get("rows"),
        "cell": cell.get("rows")}, _panel))
    out.append(report_owners.summary_panel(
        [("SMS", rows), ("Wi-Fi", wifi.get("rows") or []), ("Keyboard and login", keyboard.get("rows") or []),
         ("Location", location.get("rows") or []), ("Search", search.get("rows") or []),
         ("Camera", camera.get("rows") or []), ("Pictures", [p["item"] for p in pictures.get("pictures") or []]),
         ("App database", appdb.get("rows") or []), ("Messaging", messaging.get("rows") or []),
         ("Email", email.get("rows") or []), ("Bluetooth", bluetooth.get("rows") or []),
         ("Cell towers", cell.get("rows") or [])], owners, _panel))
    out.append(report_explain.apps_panel(analysis, _panel))
    out.append(report_explain.process_panel(analysis, _panel))
    out.append(report_indicators.panel(indicators, _panel))
    out.append(report_explain.kernel_panel(analysis, _panel))
    out.append(_panel("How to read this report", HOW_TO_READ, open_=False, hint="what a candidate means, and what is not shown"))

    # Provenance
    steps = "".join(f"<tr><td>{esc(k)}</td><td>{esc(t)}</td><td>{esc(s)}</td><td>{esc(d)}</td></tr>"
                    for k, t, s, d in prov["steps"])
    out.append(_panel("Provenance: where these results came from", _kv([
        ("Case", prov["case"]), ("Run", prov["run_id"]), ("Route", prov["route"]), ("Image", prov["image_name"]),
        ("Capture kind", "{kind} ({basis})".format(**prov["host_guard"]) if prov.get("host_guard") else None),
        ("Image size (bytes)", f"{prov['image_bytes']:,}" if isinstance(prov["image_bytes"], int) else None),
        ("LiME ranges", prov["ranges"]), ("Acquisition SHA-256", prov["acquisition_sha256"]),
        ("Acquisition recorded by", prov["acquisition_tool"]), ("Acquisition started (UTC)", prov["acquisition_started"]),
        ("Case reference given at the capture", prov.get("capture_case")),
        ("Examiner (as given at the capture)", prov.get("capture_examiner")),
        ("Exhibit reference (as given at the capture)", prov.get("capture_exhibit")),
        *measuring_rows(prov.get("measuring")),
        ("Check of the capture", "; ".join(prov["verification"]) or None),
        ("SHA-256 when the SMS step read the image", prov["sms_hash_before_after"]),
        ("Image unchanged by the SMS step", prov["sms_hash_unchanged"]),
        ("Processing version", prov["processing_tool"]), ("Processing started (UTC)", prov["processing_started"]),
        ("Processing finished (UTC)", prov["processing_finished"]), ("Processing state", prov["processing_state"]),
        ("Choices", ", ".join(f"{k}={v}" for k, v in prov["choices"].items())),
        ("Disclosed before start", " | ".join(prov["disclosures"])),
        ("SMS source artefact", prov["sms_source"]), ("SMS step version", prov["sms_tool"]),
        ("SMS output written (UTC)", prov["sms_generated"]), ("sms_candidates.csv SHA-256", prov["sms_csv_sha256"]),
        ("Wi-Fi step", wifi["state"]),
        ("Wi-Fi source artefact", "wifi_candidates.csv in " + wifi["folder"].name if wifi.get("folder") else None),
        ("wifi_candidates.csv SHA-256", wifi.get("csv_sha256")),
        ("Image unchanged by the Wi-Fi step", ((wifi.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Keyboard step", keyboard["state"]),
        ("Keyboard source artefact", "keyboard_candidates.csv in " + keyboard["folder"].name if keyboard.get("folder") else None),
        ("keyboard_candidates.csv SHA-256", keyboard.get("csv_sha256")),
        ("Image unchanged by the keyboard step", ((keyboard.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Location step", location["state"]),
        ("Location source artefact", "location_candidates.csv in " + location["folder"].name if location.get("folder") else None),
        ("location_candidates.csv SHA-256", location.get("csv_sha256")),
        ("Image unchanged by the location step", ((location.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Search step", search["state"]),
        ("Search source artefact", "search_candidates.csv in " + search["folder"].name if search.get("folder") else None),
        ("search_candidates.csv SHA-256", search.get("csv_sha256")),
        ("Image unchanged by the search step", ((search.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Camera step", camera["state"]),
        ("Camera source artefact", "camera_candidates.csv in " + camera["folder"].name if camera.get("folder") else None),
        ("camera_candidates.csv SHA-256", camera.get("csv_sha256")),
        ("Image unchanged by the camera step", ((camera.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Pictures step", pictures["state"]),
        ("carve.json SHA-256", pictures.get("json_sha256")),
        ("App database step", appdb["state"]),
        ("App database source artefact", "appdb_candidates.csv in " + appdb["folder"].name if appdb.get("folder") else None),
        ("appdb_candidates.csv SHA-256", appdb.get("csv_sha256")),
        ("Image unchanged by the app database step", ((appdb.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Messaging step", messaging["state"]),
        ("Messaging source artefact", "messaging_candidates.csv in " + messaging["folder"].name if messaging.get("folder") else None),
        ("messaging_candidates.csv SHA-256", messaging.get("csv_sha256")),
        ("Image unchanged by the messaging step", ((messaging.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Email step", email["state"]),
        ("Email source artefact", "email_candidates.csv in " + email["folder"].name if email.get("folder") else None),
        ("email_candidates.csv SHA-256", email.get("csv_sha256")),
        ("Image unchanged by the email step", ((email.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Bluetooth step", bluetooth["state"]),
        ("Bluetooth source artefact", "bluetooth_candidates.csv in " + bluetooth["folder"].name if bluetooth.get("folder") else None),
        ("bluetooth_candidates.csv SHA-256", bluetooth.get("csv_sha256")),
        ("Image unchanged by the Bluetooth step", ((bluetooth.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Cell-tower step", cell["state"]),
        ("Cell-tower source artefact", "cell_candidates.csv in " + cell["folder"].name if cell.get("folder") else None),
        ("cell_candidates.csv SHA-256", cell.get("csv_sha256")),
        ("Image unchanged by the cell-tower step", ((cell.get("summary") or {}).get("integrity") or {}).get("unchanged")),
        ("Page owners", (owners.source + ", " + OWNER_NOTE) if owners else "no RAM map in this run"),
        ("page-runs.csv SHA-256", owners.sha256 if owners else None),
        ("Report version", prov["report_tool"]), ("Report generated (UTC)", prov["report_generated"]),
    ]), open_=False, hint="case, image, hashes and versions"))
    out.append(_panel("Steps in this run", "<table><thead><tr><th>Step</th><th>Title</th><th>Status</th>"
                      f"<th>Detail</th></tr></thead><tbody>{steps}</tbody></table>", open_=False))
    out.append(_limitations(sms, wifi, keyboard, owners, pictures,
                            [(location, LOCATION), (search, SEARCH), (camera, CAMERA), (appdb, APPDB),
                             (messaging, MESSAGING), (email, EMAIL), (bluetooth, BLUETOOTH), (cell, CELL),
                             (java, JAVA), (java, MESSAGES)], analysis))
    out.append("</main><footer>The minotaur guards the labyrinth; this page only reports what the run already "
               "found in it.</footer>")
    out.append(f"<script>{SCRIPT}</script></body></html>")
    return "\n".join(out)


def _limitations(sms, wifi, keyboard, owners, pictures, extras, analysis) -> str:
    """Every limitation of the report in one place, at the end, grouped by the section it applies to."""
    from .keyboard import LIMITATIONS as KEYBOARD_LIMITATIONS

    groups = [("Every candidate", [CANDIDATE_LIMITATION]
               + list((sms.get("summary") or {}).get("limitations") or []))]
    if analysis:
        groups.append(("What the tool worked out, and the assessments",
                       [explain.ASSESSMENT_NOTE,
                        "The findings and assessments come from fixed rules applied to this run's own outputs. "
                        "They have not been validated against an answer key or another tool, and a rule can be wrong "
                        "for an app or Android version it was not written for.",
                        "Apps, start times and open files come from the RAM map, which records the moment of capture; "
                        "start times are counted from boot, and the time the phone had been on is a lower bound.",
                        "Process indicators come from fixed rules over user IDs, credentials, capabilities and parents "
                        "in processes.csv. They are indicators to look into, not proof of compromise, and a rooted "
                        "test phone is expected to trigger some of them."]))
    if wifi["state"] != WIFI_NOT_SELECTED:
        groups.append(("Wi-Fi", [WIFI_LIMITATION] + list((wifi.get("summary") or {}).get("limitations") or [])))
    if keyboard["state"] != KB_NOT_SELECTED:
        groups.append(("Keyboard and login", list(KEYBOARD_LIMITATIONS)
                       + ["A placeholder such as <redacted> or **** is what the phone itself wrote in place of a "
                          "secret; the report says so and lists it apart from real values."]))
    for data, cfg in extras:
        if data["state"] != KB_NOT_SELECTED:
            groups.append((cfg.title.replace(" candidates", "").replace(" rows", ""), list(cfg.limitations)))
    if pictures["state"] != KB_NOT_SELECTED:
        groups.append(("Pictures", list(report_pictures.LIMITATIONS)))
    if owners:
        groups.append(("Page owners and the memory map", [
            "Page owners come from the RAM map (page-runs.csv). They say which process or cache the kernel listed "
            "for a page when the image was taken; this attribution has not been validated against another tool, "
            "and a page can be shared or reused.",
            "The memory map's colours summarise page counts per square; they are not proof of what a person did."]))
    body = "".join(f"<h3>{esc(title)}</h3><ul>" + "".join(f"<li>{esc(t)}</li>" for t in items) + "</ul>"
                   for title, items in groups)
    return _panel("Limitations", body, open_=True, cls="lim", hint="what this report does not show, for every section")


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def default_out(run_dir: Path) -> Path:
    return run_dir / time.strftime("report-%Y%m%d-%H%M%S")


def build(run_dir: Path, out_dir: Path, known: str = "", annotation: dict | None = None,
          known_values: list | tuple = (), emulator: bool = False) -> dict:
    """Write the two pages, report.json and (only when given) annotations.json. Returns report.json's content."""
    run_dir = Path(run_dir)
    found = find_record(run_dir)
    if found is None:
        raise ValueError(f"{run_dir} has no gui-processing.json, gui-run.json or step output files")
    record_name, record = found
    out_dir = Path(out_dir)
    if out_dir.exists() and any(out_dir.iterdir()):
        raise FileExistsError(f"{out_dir} already has files; the report never overwrites")
    out_dir.mkdir(parents=True, exist_ok=True)
    sms = read_sms(run_dir, record)
    wifi = read_wifi(run_dir, record)
    keyboard = read_keyboard(run_dir, record)
    location = read_extra(run_dir, record, LOCATION)
    search = read_extra(run_dir, record, SEARCH)
    camera = read_extra(run_dir, record, CAMERA)
    appdb = read_extra(run_dir, record, APPDB)
    messaging = read_extra(run_dir, record, MESSAGING)
    email = read_extra(run_dir, record, EMAIL)
    bluetooth = read_extra(run_dir, record, BLUETOOTH)
    cell = read_extra(run_dir, record, CELL)
    java = read_extra(run_dir, record, JAVA)
    pictures = report_pictures.read(run_dir, record)
    owners = read_owners(run_dir, record)
    for appdb_row in appdb["rows"] or []:
        appdb_row["_database_file"] = report_owners.database_file(appdb_row, owners)
    prov = provenance(run_dir, record_name, record, sms)
    # An emulator capture's rows that look like data from the PC are left out of everything below.
    held = {"sms": sms, "wifi": wifi, "keyboard": keyboard, "location": location, "search": search,
            "camera": camera, "appdb": appdb, "messaging": messaging, "email": email, "bluetooth": bluetooth,
            "cell": cell, "java": java}
    prov["host_guard"] = guard_sections(run_dir, record_name, record, emulator,
                                        tuple((GUARD_LABELS[key], value) for key, value in held.items()))
    ram_map = explain.read_ram_map(explain.ram_map_folder(run_dir, record))
    prov["read_first"] = (ram_map["summary"].get("run_status") or {}).get("warnings") if ram_map["folder"] else None
    boot = report_clock.boot_info(prov.get("clock"), prov.get("acquisition_started"),
                                  explain.uptime_lower_bound(ram_map["processes"]))
    location["boot"] = boot
    sources = [
            ("SMS", sms["rows"] or [], "Recovered SMS candidates"), ("Wi-Fi", wifi["rows"] or [], "Wi-Fi network candidates"),
            ("Keyboard and login", keyboard["rows"] or [], "Keyboard and login candidates"),
            ("Location", location["rows"] or [], LOCATION.title), ("Search", search["rows"] or [], SEARCH.title),
            ("Camera", camera["rows"] or [], CAMERA.title), ("App database", appdb["rows"] or [], APPDB.title),
            ("Messaging", messaging["rows"] or [], MESSAGING.title), ("Email", email["rows"] or [], EMAIL.title),
            ("Bluetooth", bluetooth["rows"] or [], BLUETOOTH.title), ("Cell towers", cell["rows"] or [], CELL.title)]
    known_results = report_known.check([v for v in known_values if v], sources)
    prov["identity_found"] = report_identity.check(prov.get("identity"), sources)
    analysis = explain.analyse(
        {"sms": sms["rows"] or [], "wifi": wifi["rows"] or [], "keyboard": keyboard["rows"] or [],
         "location": location["rows"] or [], "search": search["rows"] or [], "camera": camera["rows"] or [],
         "appdb": appdb["rows"] or [], "messaging": messaging["rows"] or [], "email": email["rows"] or [],
         "bluetooth": bluetooth["rows"] or [], "cell": cell["rows"] or []},
        owners, ram_map,
        prov.get("acquisition_started") or record.get("started_utc"),
        known_results, "capture" if prov.get("acquisition_started") else "processing", boot,
        explain.survey_not_captured(run_dir, record))
    indicators = report_indicators.read(run_dir)
    if prov["host_guard"]["guarded"]:
        report_indicators.hide_for_emulator(indicators, hostguard.extra_words())
    analysis["process_details"] = report_explain.process_details(ram_map["processes"], prov.get("clock"),
                                                                 prov["host_guard"])
    if location["rows"] and location["state"].startswith("completed"):
        positions = report_positions.collect(location["rows"], boot)   # after analyse: unlikely rows are left out
        _atomic_write(out_dir / "locations.kml", report_positions.kml(positions, record.get("case") or ""))
        _atomic_write(out_dir / "locations.geojson", report_positions.geojson(positions))
        geo = report_positions.geojson(positions)
        _atomic_write(out_dir / "locations.html", report_plain.locations_page(geo))
        location["position_files"] = {"locations.kml": "locations.kml", "locations.geojson": "locations.geojson",
                                      "locations.html": "locations.html"}
    blocks_csv = report_rammap.survey_blocks(run_dir, record)
    ram_squares = report_rammap.build(report_rammap.read_blocks(blocks_csv) if blocks_csv else [], owners,
                                      {"sms": sms["rows"], "wifi": wifi["rows"], "keyboard": keyboard["rows"],
                                       "location": location["rows"], "search": search["rows"],
                                       "camera": camera["rows"], "appdb": appdb["rows"],
                                       "messaging": messaging["rows"], "email": email["rows"],
                                       "bluetooth": bluetooth["rows"], "cell": cell["rows"]})
    wifi_links = {}
    if wifi.get("folder") and wifi["rows"] is not None and wifi["state"].startswith("completed"):
        rel = os.path.relpath(wifi["folder"], out_dir).replace(os.sep, "/")
        wifi_links = {"wifi_candidates.csv": f"{rel}/wifi_candidates.csv", "wifi_candidates.json": f"{rel}/wifi_candidates.json"}
    keyboard_links = {}
    if keyboard.get("folder") and keyboard["rows"] is not None and keyboard["state"].startswith("completed"):
        rel = os.path.relpath(keyboard["folder"], out_dir).replace(os.sep, "/")
        keyboard_links = {"keyboard_candidates.csv": f"{rel}/keyboard_candidates.csv", "keyboard_candidates.json": f"{rel}/keyboard_candidates.json"}
    location_links = {}
    if location.get("folder") and location["rows"] is not None and location["state"].startswith("completed"):
        rel = os.path.relpath(location["folder"], out_dir).replace(os.sep, "/")
        location_links = {"location_candidates.csv": f"{rel}/location_candidates.csv", "location_candidates.json": f"{rel}/location_candidates.json"}
    search_links = {}
    if search.get("folder") and search["rows"] is not None and search["state"].startswith("completed"):
        rel = os.path.relpath(search["folder"], out_dir).replace(os.sep, "/")
        search_links = {"search_candidates.csv": f"{rel}/search_candidates.csv", "search_candidates.json": f"{rel}/search_candidates.json"}
    camera_links = {}
    if camera.get("folder") and camera["rows"] is not None and camera["state"].startswith("completed"):
        rel = os.path.relpath(camera["folder"], out_dir).replace(os.sep, "/")
        camera_links = {"camera_candidates.csv": f"{rel}/camera_candidates.csv", "camera_candidates.json": f"{rel}/camera_candidates.json"}
    appdb_links = {}
    if appdb.get("folder") and appdb["rows"] is not None and appdb["state"].startswith("completed"):
        rel = os.path.relpath(appdb["folder"], out_dir).replace(os.sep, "/")
        appdb_links = {"appdb_candidates.csv": f"{rel}/appdb_candidates.csv", "appdb_candidates.json": f"{rel}/appdb_candidates.json"}
    messaging_links = {}
    if messaging.get("folder") and messaging["rows"] is not None and messaging["state"].startswith("completed"):
        rel = os.path.relpath(messaging["folder"], out_dir).replace(os.sep, "/")
        messaging_links = {"messaging_candidates.csv": f"{rel}/messaging_candidates.csv", "messaging_candidates.json": f"{rel}/messaging_candidates.json"}
    email_links = {}
    if email.get("folder") and email["rows"] is not None and email["state"].startswith("completed"):
        rel = os.path.relpath(email["folder"], out_dir).replace(os.sep, "/")
        email_links = {"email_candidates.csv": f"{rel}/email_candidates.csv", "email_candidates.json": f"{rel}/email_candidates.json"}
    bluetooth_links = {}
    if bluetooth.get("folder") and bluetooth["rows"] is not None and bluetooth["state"].startswith("completed"):
        rel = os.path.relpath(bluetooth["folder"], out_dir).replace(os.sep, "/")
        bluetooth_links = {"bluetooth_candidates.csv": f"{rel}/bluetooth_candidates.csv", "bluetooth_candidates.json": f"{rel}/bluetooth_candidates.json"}
    cell_links = {}
    if cell.get("folder") and cell["rows"] is not None and cell["state"].startswith("completed"):
        rel = os.path.relpath(cell["folder"], out_dir).replace(os.sep, "/")
        cell_links = {"cell_candidates.csv": f"{rel}/cell_candidates.csv", "cell_candidates.json": f"{rel}/cell_candidates.json"}
    java_links = {}
    if java.get("folder") and java["rows"] is not None and java["state"].startswith("completed"):
        rel = os.path.relpath(java["folder"], out_dir).replace(os.sep, "/")
        java_links = {"java_candidates.csv": f"{rel}/java_candidates.csv", "java_candidates.json": f"{rel}/java_candidates.json"}
    links = {}
    if sms.get("folder") and sms["state"] in (SMS_FOUND, SMS_ZERO):
        rel = os.path.relpath(sms["folder"], out_dir).replace(os.sep, "/")
        links = {"sms_candidates.csv": f"{rel}/sms_candidates.csv", "sms_candidates.json": f"{rel}/sms_candidates.json"}
    survey = _local(run_dir, next((s.get("out") for s in record.get("steps") or [] if s.get("key") == "survey"), None))
    if survey and (survey / "report.html").is_file():
        links["survey report.html"] = os.path.relpath(survey / "report.html", out_dir).replace(os.sep, "/")
    annotations = []
    if annotation:
        annotations = [dict(annotation, recorded_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            applies_to=f"this report only ({out_dir.name})")]
        _atomic_write(out_dir / "annotations.json", json.dumps(annotations, indent=2, ensure_ascii=False) + "\n")
    _atomic_write(out_dir / "run-report.html", render(prov, sms, known, annotations, links, wifi, owners, wifi_links, keyboard, keyboard_links, location, location_links, search, search_links, camera, camera_links, appdb, appdb_links, messaging, messaging_links, email, email_links, pictures, out_dir, known_results, analysis, ram_squares, bluetooth=bluetooth, bluetooth_links=bluetooth_links, cell=cell, cell_links=cell_links, indicators=indicators, java=java, java_links=java_links))
    from .report_timeline import REFERENCE_SOURCES as TIMELINE_REFERENCES
    from .report_timeline import events as timeline_events, render as timeline_render
    timeline = timeline_events(sms["rows"] or [], camera["rows"] or [], prov.get("acquisition_started"),
                               location["rows"] or [], ram_map["processes"], boot)
    timeline_sources = {"SMS candidates (service-centre time stamp)": sms["state"],
                        "Camera and image candidates (EXIF dates, camera file names)": camera["state"],
                        "Location candidates that carry a time": location["state"],
                        "Process starts (RAM map, time since boot)": ("recorded" if ram_map["processes"]
                                                                       else "no RAM map in this run"),
                        "Phone boot time": (("from the phone's clock saved at the capture" if boot.get("exact")
                                             else "bounded by the newest process start") if boot.get("boot")
                                            else "not known (no clock record and no RAM map)"),
                        "Capture start (this tool's record)": "recorded" if prov.get("acquisition_started") else "not recorded"}
    _atomic_write(out_dir / "timeline.html", timeline_render(prov, timeline, "run-report.html", timeline_sources))
    groups = group_rows(sms["rows"])
    summary = {"tool": tool_id(), "commit": build_commit(), "generated_utc": prov["report_generated"],
               "run_folder": run_dir.name, "record": record_name, "sms_state": sms["state"],
               "occurrences": len(sms["rows"]), "groups": len(groups), "known_message_given": bool(known),
               "wifi_state": wifi["state"], "wifi_occurrences": len(wifi["rows"]),
               "keyboard_state": keyboard["state"], "keyboard_occurrences": len(keyboard["rows"]),
               "location_state": location["state"], "location_occurrences": len(location["rows"]),
               "search_state": search["state"], "search_occurrences": len(search["rows"]),
               "camera_state": camera["state"], "camera_occurrences": len(camera["rows"]),
               "appdb_state": appdb["state"], "appdb_occurrences": len(appdb["rows"]),
               "messaging_state": messaging["state"], "messaging_occurrences": len(messaging["rows"]),
               "email_state": email["state"], "email_occurrences": len(email["rows"]),
               "bluetooth_state": bluetooth["state"], "bluetooth_occurrences": len(bluetooth["rows"]),
               "cell_state": cell["state"], "cell_occurrences": len(cell["rows"]),
               "java_state": java["state"], "java_occurrences": len(java["rows"]),
               "pictures_state": pictures["state"], "pictures_complete": len(pictures["pictures"]),
               "page_owners": owners.source or None,
               "capture_kind": prov["host_guard"]["kind"], "capture_kind_basis": prov["host_guard"]["basis"],
               "capture_kind_warning": hostguard.unknown_warning(prov["host_guard"]),
               "host_data_hidden": prov["host_guard"]["hidden"] if prov["host_guard"]["guarded"] else None,
               "clipboard_hidden": prov["host_guard"]["clipboard"] if prov["host_guard"]["guarded"] else None,
               "sources": {"record": _sha256(run_dir / record_name), "sms_candidates.csv": sms.get("csv_sha256"),
                           "wifi_candidates.csv": wifi.get("csv_sha256"),
                           "keyboard_candidates.csv": keyboard.get("csv_sha256"),
                           "location_candidates.csv": location.get("csv_sha256"),
                           "search_candidates.csv": search.get("csv_sha256"),
                           "camera_candidates.csv": camera.get("csv_sha256"),
                           "appdb_candidates.csv": appdb.get("csv_sha256"),
                           "messaging_candidates.csv": messaging.get("csv_sha256"),
                           "email_candidates.csv": email.get("csv_sha256"),
                           "bluetooth_candidates.csv": bluetooth.get("csv_sha256"),
                           "cell_candidates.csv": cell.get("csv_sha256"),
                           "java_candidates.csv": java.get("csv_sha256"),
                           "carve.json": pictures.get("json_sha256"),
                           "page-runs.csv": owners.sha256},
               "known_values": [{"number": r["number"], "result": r["result"],
                                 "sections": {label: count for label, _title, count in r["sections"]}}
                                for r in known_results],
               "assessment": {k: v["counts"] for k, v in analysis["assessments"].items() if v["total"]},
               "phone_recorded": bool(prov.get("identity")),
               "phone_model": ((prov.get("identity") or {}).get("properties") or {}).get("Model"),
               "apps_in_memory": sum(1 for a in analysis["apps"].values() if not a.get("not_running")),
               "findings": [f["title"] for f in explain.findings(analysis)],
               "timeline_times": sum(1 for r in timeline if r["source"] not in TIMELINE_REFERENCES),
               "outputs": ["run-report.html", "timeline.html", "explained.json", "explained.html",
                           "report.html"] + (["annotations.json"] if annotations else [])
                           + list(location.get("position_files") or {}),
               "limitation": CANDIDATE_LIMITATION}
    explained = jsonfile.loads(json.dumps(explain.to_json(analysis), default=str))
    _atomic_write(out_dir / "explained.json", json.dumps(explained, indent=2) + "\n")
    _atomic_write(out_dir / "explained.html", report_plain.explained_page(explained))
    _atomic_write(out_dir / "report.json", json.dumps(summary, indent=2) + "\n")
    _atomic_write(out_dir / "report.html", report_plain.summary_page(summary))
    # Last: SHA256SUMS over every file of the report, then one case-log entry that records its hash.
    CaseLog(out_dir).append("report", run_folder=run_dir.name, record=record_name,
                            sha256sums=write_sha256sums(out_dir))
    return summary


# The section names the host-data guard's counts use, the same as the report's known-value sections.
GUARD_LABELS = {"sms": "SMS", "wifi": "Wi-Fi", "keyboard": "Keyboard and login", "location": "Location",
                "search": "Search", "camera": "Camera", "appdb": "App database", "messaging": "Messaging",
                "email": "Email", "bluetooth": "Bluetooth", "cell": "Cell towers", "java": "Java objects"}


def guard_sections(run_dir: Path, record_name: str, record: dict, emulator: bool, sections) -> dict:
    """Decide whether the capture is an emulator's and, if it is, take out of each section's rows (and the cell
    step's failed-check list) the ones that look like data from the PC (hostguard.py). The rows are removed from
    the section dicts in place;
    the CSV files are not changed. Returns the decision with the hidden counts per section label."""
    decided = hostguard.capture_kind(run_dir, record_name, record, emulator)
    hidden, by_pattern, clipboard = {}, {}, {}
    if decided["guarded"]:
        words = hostguard.extra_words()
        for label, section in sections:
            # a section's rows, and the cell step's failed-check list, whose raw text is shown too (review B4)
            summary = section.get("summary") if isinstance(section.get("summary"), dict) else {}
            for holder, key in ((section, "rows"), (summary, "failed_checks")):
                listed = holder.get(key)
                kept, count, found, clips = hostguard.hide_rows(listed if isinstance(listed, list) else [], words)
                if count or clips:
                    holder[key] = kept
                if count:
                    hidden[label] = hidden.get(label, 0) + count
                    for name, n in found.items():
                        by_pattern[name] = by_pattern.get(name, 0) + n
                if clips:
                    clipboard[label] = clipboard.get(label, 0) + clips
    return dict(decided, hidden=hidden, by_pattern=by_pattern, clipboard=clipboard,
                total=sum(hidden.values()) + sum(clipboard.values()))


def guard_panel(guard: dict | None) -> str:
    """The notice at the top of an emulator capture's report, with the hidden counts per section."""
    if not guard or not guard.get("guarded"):
        return ""
    body = [f"<p><strong>{esc(hostguard.NOTICE)}</strong></p>",
            f"<p class='small'>Why this is treated as an emulator capture: {esc(guard.get('basis'))}.</p>"]
    if guard.get("clipboard"):
        body.append("<ul>" + "".join(f"<li>{esc(label)}: {esc(hostguard.clipboard_line(count))}</li>"
                                     for label, count in guard["clipboard"].items()) + "</ul>")
    if guard.get("hidden"):
        body.append("<ul>" + "".join(f"<li>{esc(label)}: {esc(hostguard.hidden_line(count))}</li>"
                                     for label, count in guard["hidden"].items()) + "</ul>")
        body.append("<p class='small'>What the hidden results matched: "
                    + esc(", ".join(f"{name} {count:,}" for name, count in guard.get("by_pattern", {}).items()))
                    + ". The values are not shown.</p>")
    elif not guard.get("clipboard"):
        body.append("<p>No result was clipboard content or looked like PC data, so nothing was hidden.</p>")
    body.append(f"<p class='small'>{esc(hostguard.NOT_FILTERED)}</p>")
    return _panel("Emulator capture: PC data hidden", "".join(body))


def clock_of(run_dir: Path) -> tuple[str | None, dict | None]:
    """The capture (or processing) start and the phone's boot time, as the report's assessments use them.
    (None, None) when the run folder has no record."""
    run_dir = Path(run_dir)
    found = find_record(run_dir)
    if found is None:
        return None, None
    record_name, record = found
    prov = provenance(run_dir, record_name, record, read_sms(run_dir, record))
    ram_map = explain.read_ram_map(explain.ram_map_folder(run_dir, record))
    boot = report_clock.boot_info(prov.get("clock"), prov.get("acquisition_started"),
                                  explain.uptime_lower_bound(ram_map["processes"]))
    return prov.get("acquisition_started") or record.get("started_utc"), boot


def capture_clock(run_dir: Path) -> dict | None:
    """The clock record saved with the capture (acquisition.json), or None when the run has none."""
    run_dir = Path(run_dir)
    found = find_record(run_dir)
    if found is None:
        return None
    record_name, record = found
    case_dir = run_dir.parent if record_name == "gui-processing.json" else run_dir
    acquisition = _read_json(case_dir / CAPTURE_DIR / "acquisition.json") or {}
    clock = acquisition.get("clock") if isinstance(acquisition, dict) else None
    return clock if isinstance(clock, dict) else None


def analyse_run(run_dir: Path, emulator: bool = False) -> dict:
    """The explanation analysis of a run folder on its own, without writing anything (for ``explain``)."""
    run_dir = Path(run_dir)
    found = find_record(run_dir)
    if found is None:
        raise ValueError(f"{run_dir} has no gui-processing.json, gui-run.json or step output files")
    record_name, record = found
    sms = read_sms(run_dir, record)
    sections = {"sms": sms["rows"] or [], "wifi": read_wifi(run_dir, record)["rows"] or [],
                "keyboard": read_keyboard(run_dir, record)["rows"] or []}
    for key, cfg in ((("location", LOCATION), ("search", SEARCH), ("camera", CAMERA), ("appdb", APPDB),
                      ("messaging", MESSAGING), ("email", EMAIL), ("bluetooth", BLUETOOTH), ("cell", CELL))):
        sections[key] = read_extra(run_dir, record, cfg)["rows"] or []
    held = {key: {"rows": rows} for key, rows in sections.items()}
    guard = guard_sections(run_dir, record_name, record, emulator,
                           tuple((GUARD_LABELS.get(key, key), value) for key, value in held.items()))
    sections = {key: value["rows"] for key, value in held.items()}
    owners = read_owners(run_dir, record) if any(sections.values()) else PageOwners([])
    prov = provenance(run_dir, record_name, record, sms)
    ram_map = explain.read_ram_map(explain.ram_map_folder(run_dir, record))
    boot = report_clock.boot_info(prov.get("clock"), prov.get("acquisition_started"),
                                  explain.uptime_lower_bound(ram_map["processes"]))
    analysis = explain.analyse(sections, owners, ram_map,
                               prov.get("acquisition_started") or record.get("started_utc"),
                               None, "capture" if prov.get("acquisition_started") else "processing", boot,
                               explain.survey_not_captured(run_dir, record))
    analysis["host_guard"] = guard
    return analysis


def explain_args(args) -> int:
    """Print the numbered findings of a run folder, with their values."""
    try:
        analysis = analyse_run(Path(args.run_folder), bool(getattr(args, "emulator", False)))
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    items = explain.findings(analysis)
    guard = analysis.get("host_guard") or {}
    if hostguard.unknown_warning(guard):
        print(hostguard.unknown_warning(guard))
    if guard.get("guarded"):
        print(hostguard.NOTICE)
        print(f"Why: {guard['basis']}.")
        for label, count in guard["clipboard"].items():
            print(f"  {label}: {hostguard.clipboard_line(count)}")
        for label, count in guard["hidden"].items():
            print(f"  {label}: {hostguard.hidden_line(count)}")
        print()
    for label, value in explain.facts(analysis):
        print(f"{label}: {value}")
    print()
    for item in items:
        print(f"{item['number']}. {item['title']}")
        print(f"   {visible(item['text'])}")
        print(f"   Based on: {item['basis']}. Strength: {item['strength']}.")
        if item.get("not_shown"):
            print(f"   Does not show: {item['not_shown']}")
        print()
    print(f"{len(items)} findings. {explain.ASSESSMENT_NOTE}")
    return 0


def main_args(args) -> int:
    run_dir = Path(args.run_folder)
    out_dir = Path(args.out) if args.out else default_out(run_dir)
    if bool(args.confirm) != bool(args.examiner):
        print("error: --confirm and --examiner are given together", file=sys.stderr)
        return 2
    annotation = {"examiner": args.examiner, "text": args.confirm} if args.confirm else None
    try:
        summary = build(run_dir, out_dir, args.known_message or "", annotation,
                        [v for raw in (getattr(args, "known_value", None) or []) for v in report_known.split_values(raw)],
                        bool(getattr(args, "emulator", False)))
    except (OSError, ValueError) as error:
        print(f"error: the run report was not written: {error}", file=sys.stderr)
        print("The run's other outputs, including the SMS step's files, are unchanged.", file=sys.stderr)
        return 1
    print(f"Run report: {out_dir / 'run-report.html'}")
    print(FULL_REPORT_NOTE)
    print(f"Capture kind: {summary['capture_kind']} ({summary['capture_kind_basis']})")
    if summary.get("capture_kind_warning"):
        print(summary["capture_kind_warning"])
    if summary["host_data_hidden"] is not None:
        print(hostguard.SHORT_NOTICE)
        for label, count in summary["clipboard_hidden"].items():
            print(f"  {label}: {hostguard.clipboard_line(count)}")
        for label, count in summary["host_data_hidden"].items():
            print(f"  {label}: {hostguard.hidden_line(count)}")
    print(f"SMS step: {summary['sms_state']}; {summary['occurrences']:,} occurrences in {summary['groups']:,} groups")
    print(f"Wi-Fi step: {summary['wifi_state']}; {summary['wifi_occurrences']:,} occurrences")
    print(f"Keyboard step: {summary['keyboard_state']}; {summary['keyboard_occurrences']:,} occurrences")
    print(f"Location step: {summary['location_state']}; {summary['location_occurrences']:,} occurrences")
    print(f"Search step: {summary['search_state']}; {summary['search_occurrences']:,} occurrences")
    print(f"Camera step: {summary['camera_state']}; {summary['camera_occurrences']:,} occurrences")
    print(f"App database step: {summary['appdb_state']}; {summary['appdb_occurrences']:,} occurrences")
    print(f"Messaging step: {summary['messaging_state']}; {summary['messaging_occurrences']:,} occurrences")
    print(f"Email step: {summary['email_state']}; {summary['email_occurrences']:,} occurrences")
    print(f"Bluetooth step: {summary['bluetooth_state']}; {summary['bluetooth_occurrences']:,} occurrences")
    print(f"Cell-tower step: {summary['cell_state']}; {summary['cell_occurrences']:,} occurrences")
    print(f"Pictures step: {summary['pictures_state']}; {summary['pictures_complete']:,} structure-complete pictures")
    if summary["known_values"]:
        found = sum(1 for r in summary["known_values"] if r["result"] != report_known.NOT_FOUND)
        print(f"Known test values: {found:,} of {len(summary['known_values']):,} found in the candidates")
        for r in summary["known_values"]:
            where = ", ".join(f"{label} {count:,}" for label, count in r["sections"].items())
            print(f"  value {r['number']}: {r['result']}" + (f" ({where})" if where else ""))
    print(f"Timeline: {summary['timeline_times']:,} distinct times (timeline.html)")
    return 0
