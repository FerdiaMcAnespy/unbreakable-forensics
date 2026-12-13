"""The run report's messaging section: only the configuration.

The reading and rendering are shared with the other finders in
``report_extra.py``.
"""

from __future__ import annotations

from .messaging import KINDS, LABEL_FOR_KIND, LIMITATIONS
from .report_extra import ExtraConfig

MESSAGING = ExtraConfig(
    key="messaging",
    title="Messaging app markers",
    csv_name="messaging_candidates.csv",
    json_name="messaging_candidates.json",
    limit_line="A marker shows the app was in memory, not that a message was sent, received or read, or by whom, or when.",
    kind_labels={kind: LABEL_FOR_KIND[kind] for kind in KINDS},
    limitations=list(LIMITATIONS),
    value_field="value",
)
