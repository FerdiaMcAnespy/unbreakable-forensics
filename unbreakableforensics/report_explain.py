"""The run report's explanation panels, from explain.py's analysis.

Three panels: the numbered findings ("What the tool worked out"), the
assessment of every finder's candidates ("How believable the candidates are")
and the apps the RAM map shows ("Apps in memory"). Values, app names, package
names and file names are shown in full: there is one full report, kept on the
examiner's PC.
"""

from __future__ import annotations

import html

from .explain import (ASSESSMENT_NOTE, BELIEVABLE, PAC_REMOVED_CAVEAT, SECTION_TITLES, UNCERTAIN, UNLIKELY,
                      database_meaning, duration, findings, kernel_pac_line, kernel_text_line)

MAX_LISTED = 50       # believable candidates listed per finder
MAX_UNCERTAIN = 20    # uncertain candidates listed per finder
MAX_APPS = 60         # apps listed


def esc(value) -> str:
    """HTML-escaped, with control and direction characters shown as escapes (as the rest of the report)."""
    from .runreport import visible

    return html.escape(visible(value), quote=True)


VIEWER_TIP = ("Copy this command to open the evidence viewer at these bytes, highlighted. viewer.sqlite stands "
              "for the run's viewer bundle and memory.lime for the image; the viewer opens both read-only.")


def viewer_at(row: dict) -> str:
    """A finding's image file offset in hex and decimal, and a command line (not a link) that opens the
    viewer's raw view there with the finding's bytes highlighted (ufviewer --at, --len)."""
    from .gui.hexpanel import target_of  # no Tkinter: the same offset and length the window uses

    target = target_of(row)
    if target is None:
        return "<span class='small'>no image offset recorded</span>"
    offset, length = target["offset"], target["length"]
    return (f"image offset <code>0x{offset:x}</code> ({offset})<br><code class='small' title='{esc(VIEWER_TIP)}'>"
            f"ufviewer viewer.sqlite memory.lime --at 0x{offset:x} --len {length}</code>")


def findings_panel(analysis: dict | None, panel, map_html: str = "") -> str:
    if not analysis:
        return ""
    items = findings(analysis)
    if not items:
        return ""
    body = ["<div class='overview'><div>" + facts_cards(analysis) + "</div>"
            + (f"<figure class='mini'><figcaption><b>Memory map</b></figcaption>{map_html}</figure>" if map_html else "")
            + "</div>",
            "<p>What this run's outputs show when they are put together, in plain words. Each finding says what "
            "it is based on, how strong that basis is and what it does not show. Nothing here was read from the "
            "image again, and nothing is validated against an answer key or another tool.</p><ol class='found'>"]
    for item in items:
        notes = [f"Based on: {esc(item['basis'])}.", f"Strength: {esc(item['strength'])}."]
        if item.get("not_shown"):
            notes.append(f"Does not show: {esc(item['not_shown'])}")
        body.append(f"<li class='fv'><b>{esc(item['title'])}.</b> {esc(item['text'])}"
                    f"<div class='small'>{' '.join(notes)}</div></li>")
    body.append("</ol>")
    return panel("What the tool worked out", "".join(body), open_=True, hint="the findings, explained")


def _app_name(analysis: dict, package: str) -> str:
    app = analysis["apps"].get(package) if package else None
    if not app:
        return ""
    return app["label"] if app["label"] == package else f"{app['label']} ({package})"


def _entry_row(analysis: dict, entry: dict) -> str:
    row = entry["row"]
    value = esc(entry["value"])
    where = esc(entry["place"]["plain"])
    app = _app_name(analysis, entry["package"])
    if app:
        where += f"<br><span class='small'>{esc(app)}</span>"
    signs = "; ".join(("+ " if effect == "for" else "- " if effect == "against" else "o ") + why
                      for effect, why in entry["signs"])
    return (f"<tr class='fv' data-v='{entry['verdict']}'><td class='v'>{value}</td><td><code>{esc(row.get('address_hex') or row.get('address'))}"
            f"</code></td><td>{where}</td><td class='small'>{esc(signs)}</td></tr>")


def assessment_panel(analysis: dict | None, panel) -> str:
    if not analysis:
        return ""
    sections = [(s, d) for s, d in analysis["assessments"].items() if d["total"]]
    if not sections:
        return ""
    body = [f"<p>{esc(ASSESSMENT_NOTE)} The signs are listed for every candidate shown: + for, - against, o "
            "neither.</p>",
            "<table class='vt'><thead><tr><th>Finder</th><th>Candidates</th><th>Believable</th><th>Uncertain</th>"
            "<th>Unlikely</th><th>Main reasons a candidate is unlikely</th></tr></thead><tbody>"]
    for section, data in sections:
        counts = data["counts"]
        reasons = sorted(data["reasons"][UNLIKELY].items(), key=lambda item: -item[1])[:3]
        body.append(f"<tr class='fv'><td>{esc(SECTION_TITLES.get(section, section))}</td><td>{data['total']:,}</td>"
                    f"<td><b>{counts[BELIEVABLE]:,}</b></td><td>{counts[UNCERTAIN]:,}</td><td>{counts[UNLIKELY]:,}</td>"
                    f"<td class='small'>{esc('; '.join(f'{why} ({n:,})' for why, n in reasons))}</td></tr>")
    body.append("</tbody></table>")
    head = ("<table class='vt'><thead><tr><th>Value</th><th>Address</th><th>Where it sits</th><th>Signs</th>"
            "</tr></thead><tbody>")
    for section, data in sections:
        title = SECTION_TITLES.get(section, section)
        if data["believable"]:
            shown = data["believable"][:MAX_LISTED]
            body.append(f"<h3>{esc(title)}: believable candidates ({len(data['believable']):,})</h3>" + head
                        + "".join(_entry_row(analysis, e) for e in shown) + "</tbody></table>")
            if len(data["believable"]) > MAX_LISTED:
                body.append(f"<p class='small'>The first {MAX_LISTED} are listed; all are in explained.json.</p>")
        if data["uncertain"]:
            shown = data["uncertain"][:MAX_UNCERTAIN]
            body.append(f"<details><summary>{esc(title)}: uncertain candidates ({len(data['uncertain']):,}; "
                        f"the first {len(shown):,} shown)</summary>" + head
                        + "".join(_entry_row(analysis, e) for e in shown) + "</tbody></table></details>")
    return panel("How believable the candidates are", "".join(body), open_=True,
                 hint="each candidate sorted by fixed rules, not proof")


def apps_panel(analysis: dict | None, panel) -> str:
    if not analysis or not analysis.get("has_ram_map"):
        return ""
    apps = sorted((a for a in analysis["apps"].values() if not a.get("not_running")),
                  key=lambda a: (-sum(a["findings"].values()), -a["resident_pages"]))
    if not apps:
        return ""
    rows = []
    for app in apps[:MAX_APPS]:
        name = esc(app["label"]) + ("" if app["label"] == app["package"] else
                                    f"<br><span class='small'>{esc(app['package'])}</span>")
        started = ("" if app["first_start"] is None else
                   duration(app["first_start"]) + ("" if app["last_start"] == app["first_start"]
                                                   else f" to {duration(app['last_start'])}"))
        known = sorted({database_meaning(p) for p in app["databases"].values() if database_meaning(p)})
        dbs = esc(", ".join(sorted(app["databases"]))) + (f"<br><span class='small'>{esc('; '.join(known))}</span>"
                                                          if known else "")
        found = "; ".join(f"{SECTION_TITLES.get(s, s)} {n:,}" + (f" ({app['believable'].get(s, 0):,} believable)"
                                                                if app["believable"].get(s) else "")
                          for s, n in sorted(app["findings"].items()))
        rows.append(f"<tr class='fv'><td class='v'>{name}</td><td>{esc(app['category'])}</td>"
                    f"<td>{len(app['processes']):,}</td><td>{esc(started)}</td>"
                    f"<td>{app['resident_pages'] * 4096 / 2 ** 20:,.1f}</td><td class='v'>{dbs}</td>"
                    f"<td>{esc(found)}</td></tr>")
    body = ["<p>Every app with a running process, from the RAM map: its processes, when they started (counted "
            "from boot), the memory they held, the databases they had open and the candidates found in their "
            "memory or files. A running app is not one somebody was using; Android keeps many apps in the "
            "background.</p>",
            "<table class='vt'><thead><tr><th>App</th><th>Kind</th><th>Processes</th><th>Started after boot</th>"
            "<th>Memory (MiB)</th><th>Databases open</th><th>Candidates in its memory or files</th></tr></thead>"
            "<tbody>" + "".join(rows) + "</tbody></table>"]
    if len(apps) > MAX_APPS:
        body.append(f"<p class='small'>The first {MAX_APPS} of {len(apps):,} apps are listed (those holding "
                    "candidates first, then by memory); all are in explained.json.</p>")
    return panel(f"Apps in memory: {len(apps):,}", "".join(body), open_=False,
                 hint="processes, open databases and findings per app")


MAX_PROCESS_HITS = 50    # process indicator rows listed


EXE_HIDDEN = "hidden: it may hold data from the PC the emulator ran on"


def process_details(processes: list[dict], clock: dict | None, guard: dict | None = None) -> dict:
    """Parent chain, started-from file and age for each PID in processes.csv (process_view.py).

    The chain is the RAM map's own when processes.csv has it, otherwise built from ppid. The age uses the
    capture's clock record when there is one, otherwise the newest process start (a lower bound). For an
    emulator capture a started-from path that looks like data from the PC is hidden (hostguard.py)."""
    from . import hostguard, process_view

    built = process_view.chains((row.get("pid"), row.get("ppid")) for row in processes)
    uptime, basis = process_view.uptime_at_capture(clock, [row.get("start_seconds") for row in processes])
    guarded = bool((guard or {}).get("guarded"))
    words = hostguard.extra_words() if guarded else ()
    out = {"basis": basis, "by_pid": {}, "hidden": 0}
    for row, chain in zip(processes, built):
        pid = str(row.get("pid") or "").strip()
        if not pid or pid in out["by_pid"]:
            continue
        exe = row.get("exe_path") or "unknown (not recorded: the RAM map was made before the tool read it)"
        if guarded and hostguard.matches(exe, words):
            exe = EXE_HIDDEN
            out["hidden"] += 1
        age, reason = process_view.age(row.get("start_seconds"), uptime, basis)
        out["by_pid"][pid] = {"parent_chain": row.get("parent_chain") or chain, "exe_path": exe,
                              "age": process_view.age_text(age, reason, basis)}
    return out


def process_panel(analysis: dict | None, panel) -> str:
    """Processes that match a root or credential rule, with their names, parent chains, started-from files
    and ages."""
    from .explain import process_label

    checks = (analysis or {}).get("process_checks")
    if not checks or not analysis.get("has_ram_map"):
        return ""
    hits = checks["rows"]
    details = (analysis or {}).get("process_details") or {"by_pid": {}, "basis": ""}
    rows = []
    for hit in hits[:MAX_PROCESS_HITS]:
        known = details["by_pid"].get(str(hit["pid"]).strip()) or {}
        rows.append(f"<tr class='fv'><td class='v'>{esc(process_label(hit))}</td><td>{esc(hit['pid'])}</td>"
                    f"<td>{esc(hit['rule'])}</td><td>{esc(hit['kind'])}</td><td>{esc(hit['strength'])}</td>"
                    f"<td class='small'>{esc(hit['what'])}</td>"
                    f"<td class='small'>{esc(known.get('parent_chain') or 'unknown (not recorded)')}</td>"
                    f"<td class='small'>{esc(known.get('exe_path') or 'unknown (not recorded)')}</td>"
                    f"<td class='small'>{esc(known.get('age') or 'unknown (not recorded)')}</td></tr>")
    body = ["<p>Processes whose user IDs, credentials, capabilities or parents match a fixed rule, from the RAM "
            "map's processes.csv. Known root tools are labelled, not counted as indicators. Each row is something "
            "to look into, not proof of compromise.</p>",
            "<p class='small'>Parent chain: the parent PIDs, nearest first, up to init (1), kthreadd (2) or the "
            "first task (0). Started from: the file the kernel records the process was started from "
            "(mm-&gt;exe_file). Age at the capture, basis: " + esc(details.get("basis") or "unknown") + ".</p>"]
    if checks.get("columns_missing"):
        body.append("<p class='small'>The RAM map was made before the tool read effective user IDs and "
                    "capabilities, so only the parent rules were checked.</p>")
    if rows:
        body.append("<table class='vt'><thead><tr><th>Process</th><th>PID</th><th>Rule</th><th>Kind</th>"
                    "<th>Strength</th><th>What</th><th>Parent chain</th><th>Started from</th><th>Age</th>"
                    "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>")
    if details.get("hidden"):
        body.append(f"<p class='small'>Started-from paths: {esc(hostguard_line(details['hidden']))}.</p>")
    else:
        body.append("<p>No process matched a rule.</p>")
    if len(hits) > MAX_PROCESS_HITS:
        body.append(f"<p class='small'>The first {MAX_PROCESS_HITS} of {len(hits):,} are listed; all are in "
                    "process-indicators.csv.</p>")
    unchecked = sum(checks["unchecked"].values())
    if unchecked:
        body.append(f"<p class='small'>{unchecked:,} rule checks could not be made because a value was unknown.</p>")
    return panel(f"Process indicators: {len([h for h in hits if h['kind'] == 'indicator']):,}", "".join(body),
                 open_=False, hint="root and credential rules, to look into")


KERNEL_VALUES_NOTE = ("The kernel values shown here (addresses, function and module names, the kernel version "
                      "string, hook targets and check details) are specific to the device and the boot, not "
                      "personal data.")


def hostguard_line(count: int) -> str:
    from .hostguard import hidden_line
    return hidden_line(count)


def kernel_panel(analysis: dict | None, panel) -> str:
    """A short list of the kernel integrity results. The values are specific to the device and the boot, and the
    note says so (KERNEL_VALUES_NOTE)."""
    checks = ((analysis or {}).get("summary") or {}).get("kernel_checks")
    if not isinstance(checks, dict):
        return ""
    syscall = checks.get("syscall_table") or {}
    selinux = checks.get("selinux") or {}
    items = [f"System call table: {esc(syscall.get('summary') or 'unknown (not recorded)')}",
             f"SELinux: {esc(selinux.get('result') or 'unknown (not recorded)')}",
             f"Hidden processes: {esc((checks.get('hidden_processes') or {}).get('summary') or 'unknown (not recorded)')}",
             f"Modules: {esc((checks.get('module_checks') or {}).get('summary') or 'unknown (not recorded)')}",
             "Permissive SELinux domains: "
             f"{esc((checks.get('permissive_domains') or {}).get('summary') or 'unknown (not recorded)')}",
             "Exception vectors: "
             f"{esc((checks.get('exception_vectors') or {}).get('summary') or 'unknown (not recorded)')}",
             "Kernel hook tables: "
             f"{esc((checks.get('hook_tables') or {}).get('summary') or 'unknown (not recorded)')}"]
    code, code_caveat = kernel_text_line(checks)
    items.append(esc(code))
    pac_line = kernel_pac_line(checks)
    if pac_line:
        items.append(esc(pac_line))
    body = ("<ul>" + "".join(f"<li>{item}</li>" for item in items) + "</ul>"
            + (f"<p class='small'>{esc(code_caveat)}</p>" if code_caveat else "")
            + (f"<p class='small'>{esc(PAC_REMOVED_CAVEAT)}</p>" if pac_line else "")
            + f"<p class='small'>{esc(KERNEL_VALUES_NOTE)}</p>"
            + "<p class='small'>This is an indicator to investigate, not proof of compromise. The capture was taken "
            "through the captured system's own kernel; a rootkit could have hidden from it. Details are in "
            "kernel-checks.json and syscall-table.csv.</p>")
    return panel("Kernel integrity checks", body, open_=False, hint="system call table, SELinux, processes, modules, exception vectors, hook tables and kernel code")


ORDER = (BELIEVABLE, UNCERTAIN, UNLIKELY)


def verdicts_of(rows: list) -> dict:
    """How many of these rows got each assessment (rows without one are left out)."""
    counts = {v: 0 for v in ORDER}
    for row in rows or []:
        verdict = row.get("_verdict")
        if verdict in counts:
            counts[verdict] += 1
    return counts


def verdict_attr(rows: list) -> str:
    """A data-v attribute naming every assessment among the rows, for the report's filter."""
    counts = verdicts_of(rows)
    found = [v for v in ORDER if counts[v]]
    return f" data-v='{' '.join(found)}'" if found else ""


def verdict_cell(rows: list) -> str:
    """The assessment of a group of rows in words, with the reasons on hover."""
    counts = verdicts_of(rows)
    if not any(counts.values()):
        return "<span class='small'>not assessed</span>"
    reasons = []
    for row in rows:
        why = row.get("_why")
        if why and why not in reasons:
            reasons.append(why)
        if len(reasons) >= 3:
            break
    tip = esc(" | ".join(reasons))
    if len([v for v in ORDER if counts[v]]) == 1:
        verdict = next(v for v in ORDER if counts[v])
        return f"<span class='vd {verdict}' title='{tip}'>{verdict}</span>"
    return (f"<span title='{tip}'>" + ", ".join(f"<span class='vd {v}'>{counts[v]:,} {v}</span>"
                                                 for v in ORDER if counts[v]) + "</span>")


def facts_cards(analysis: dict | None) -> str:
    if not analysis:
        return ""
    from .explain import facts

    items = facts(analysis)
    if not items:
        return ""
    return ("<div class='cards facts'>" + "".join(f"<div class='card'><div class='k'>{esc(k)}</div>"
                                                   f"<div class='n'>{esc(v)}</div></div>" for k, v in items) + "</div>")
