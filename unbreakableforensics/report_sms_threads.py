"""The run report's "SMS conversations" panel (from 0.28.0).

It reads the ``sms-row`` rows the app database step wrote (rows with the shape
of Android's own SMS table) and lays them out by thread, oldest first, with
each message's direction as Android recorded it: sent, received, draft,
outbox, failed or queued. Copies of the same row (the same thread, date,
direction and text) are shown once, with how many times they were found.

Rows are grouped only by the thread value recorded in each row. As context,
each message also says how many other SMS rows were found on the same page of
memory. That is co-location only; it does not show that the rows are related or
who typed or read them.

Nothing here opens the image. The other party's number and the message text
are shown in full.
"""

from __future__ import annotations

import html
from collections import Counter

FORMULA_PREFIXES = ("=", "+", "-", "@")
DATE_SENT_RECEIVED = "date_sent column (for received SMS, the service centre's time stamp)"
LIMIT = ("Each line is a row of Android's SMS table found in memory. The direction is Android's own type column; "
         "it shows what the phone recorded, not who was holding it. A stale page can show an older state.")


def _plain(value: str) -> str:
    value = value or ""
    if len(value) > 1 and value[0] == "'" and value[1:].startswith(FORMULA_PREFIXES):
        return value[1:]
    return value


def threads(rows: list[dict]) -> list[dict]:
    """The SMS rows grouped by thread and de-duplicated, oldest message first in each."""
    sms = [row for row in rows or [] if row.get("kind") == "sms-row"]
    per_page = Counter(row.get("address_hex") for row in sms)
    seen: dict = {}
    for row in sms:
        key = (row.get("thread"), row.get("date_utc"), row.get("direction"), _plain(row.get("body")))
        if key not in seen:
            seen[key] = {"thread": row.get("thread") or "", "party": _plain(row.get("party")),
                         "date_utc": row.get("date_utc") or "", "date_sent_utc": row.get("date_sent_utc") or "",
                         "direction": row.get("direction") or "", "read": row.get("read") or "",
                         "body": _plain(row.get("body")), "copies": 0, "first_address": row.get("address_hex") or "",
                         "page_neighbours": per_page[row.get("address_hex")] - 1}
        seen[key]["copies"] += 1
    grouped: dict = {}
    for message in seen.values():
        grouped.setdefault(message["thread"], []).append(message)
    result = []
    for thread, messages in grouped.items():
        messages.sort(key=lambda m: m["date_utc"])
        parties = sorted({m["party"] for m in messages if m["party"]})
        result.append({"thread": thread, "parties": parties, "messages": messages})
    result.sort(key=lambda t: t["messages"][0]["date_utc"])
    return result


def section(rows: list[dict], panel) -> list[str]:
    """The panel's HTML, or nothing when there are no SMS table rows."""
    found = threads(rows)
    if not found:
        return []
    esc = html.escape
    count = sum(len(t["messages"]) for t in found)
    parts = [f"<p>{count:,} messages in {len(found):,} threads, from Android's SMS table in memory. {esc(LIMIT)}</p>"]
    for thread in found:
        who = ", ".join(thread["parties"]) or "no number recorded"
        parts.append(f"<h3>Thread {esc(thread['thread'])}: {esc(who)}</h3>")
        parts.append("<table><tr><th>Time (UTC)</th><th>Direction</th><th>Message</th><th>Read</th>"
                     "<th>Found</th><th>Context in memory</th></tr>")
        for m in thread["messages"]:
            body = m["body"] or "(no text)"
            label = DATE_SENT_RECEIVED if m["direction"] == "received" else "date_sent column"
            sent = f"<div class='small'>{esc(label)} {esc(m['date_sent_utc'])}</div>" if m["date_sent_utc"] else ""
            n = m["page_neighbours"]
            near = (f"{n} other SMS row{'s' if n != 1 else ''} on the same page of memory (co-location only)" if n
                    else "the only SMS row on its page")
            parts.append(f"<tr><td>{esc(m['date_utc'])}{sent}</td><td>{esc(m['direction'])}</td><td>{esc(body)}</td>"
                         f"<td>{esc(m['read'])}</td><td>{m['copies']} times, first at {esc(m['first_address'])}</td>"
                         f"<td>{esc(near)}</td></tr>")
        parts.append("</table>")
    return [panel("SMS conversations", "".join(parts), hint="sent and received, from Android's SMS table")]
