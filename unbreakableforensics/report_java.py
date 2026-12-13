"""The run report's Java objects section: only the configuration.

The reading and rendering are shared with the other finders in ``report_extra.py``. The rows come from the
``java-objects`` step (kernel/javaobjects.py), which reads each process through its own page tables.
"""

from __future__ import annotations

from .kernel.appmessages import LABELS as MESSAGE_LABELS
from .kernel.javaobjects import KINDS, LABELS
from .report_extra import ExtraConfig

JAVA = ExtraConfig(
    key="java",
    title="Java objects in app memory",
    csv_name="java_candidates.csv",
    json_name="java_candidates.json",
    limit_line=("A record shows that a Java object or Parcel with this structure was in memory at capture time. "
                "It does not show who copied, typed or read anything, or that a paste, a message or a login "
                "happened."),
    kind_labels={kind: LABELS[kind] for kind in KINDS},
    limitations=[
        "Clipboard: the time is when the clip was set (ClipDescription.mTimeStamp). Copies with the same text and "
        "time in several apps are one clip. The source package is given only when an object holding the clip "
        "also holds it. Otherwise it is unknown.",
        "Notifications: the created time is Notification.creationTime and 'when' is the time the app chose to "
        "show. Neither shows when, or whether, anyone read it. A package is given only from the "
        "StatusBarNotification or the notification's icon in the same Parcel.",
        "Keyboard copies: copies are ordered by length, which is not the order of typing. A shorter copy does "
        "not prove that a character was deleted or that a backspace was pressed: a cursor move or an "
        "autocorrection leaves the same bytes.",
        "Target fields: the password flag is read from the field's inputType. A field is never tied to a copy "
        "or a word by being near it.",
        "Confidence: high when every link was followed by reference (or a Parcel walked to its stated end) in "
        "a process read through its page tables. Medium for a page read in physical order with its address "
        "inferred, or a Parcel walk that stopped early. Low when the clip's text was not reached.",
    ],
    value_field=("value", "detail"),
)


MESSAGES = ExtraConfig(
    key="java",
    title="Messages by app",
    csv_name="java_candidates.csv",
    json_name="java_candidates.json",
    limit_line=("What this was shown to do: one test message found on a phone, one missed, five apps on synthetic "
                "data only (Telegram, Snapchat, Signal, Instagram and Messenger). Rows with no answer key, such as "
                "WhatsApp's, are not scored. "
                "A message record shows that a notification message, a database row or a heap object with this "
                "structure was in an app's memory at capture time. It does not show that a message was sent, "
                "delivered or read. A sender or recipient is given only where the record names it."),
    kind_labels=dict(MESSAGE_LABELS),
    limitations=[
        "Messages by app: the source kind says where each record came from. Notification messages are the "
        "MessagingStyle Bundles of a notification, with the sender as the app named it. Database rows are SQLite "
        "pages read in the app's own address order. Named row types (Telegram messages_v2, AOSP Messaging parts "
        "and messages, Android's SMS table) take their columns from published sources. WhatsApp, Snapchat, "
        "Signal and Instagram rows are shown with their columns not named. Heap objects are objects of one "
        "unnamed class holding strings and a millisecond time, so which string is the body is not known.",
        "Messages by app: Snapchat, Signal and Instagram are decoded from their structure only. No message with "
        "known content has been planted in them and recovered.",
    ],
    value_field=("value", "detail"),
)


def split(data: dict) -> tuple[dict, dict]:
    """The Java objects step's rows as (object records, message records), each with its own state."""
    from .report_keyboard import STATE_ZERO

    def part(rows):
        if data["state"] != "completed, candidates found":
            return dict(data)
        return dict(data, rows=rows, state="completed, candidates found" if rows else STATE_ZERO)
    rows = data.get("rows") or []
    return (part([r for r in rows if not (r.get("kind") or "").startswith("message-")]),
            part([r for r in rows if (r.get("kind") or "").startswith("message-")]))
