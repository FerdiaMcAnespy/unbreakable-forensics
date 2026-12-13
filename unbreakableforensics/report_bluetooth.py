"""The run report's Bluetooth section: only the configuration.

The reading and rendering are shared with the other finders in
``report_extra.py``.
"""

from __future__ import annotations

from .bluetooth import KINDS, LABEL_FOR_KIND, LIMITATIONS
from .report_extra import ExtraConfig

BLUETOOTH = ExtraConfig(
    key="bluetooth",
    title="Bluetooth candidates",
    csv_name="bluetooth_candidates.csv",
    json_name="bluetooth_candidates.json",
    limit_line="A Bluetooth device address or name in memory shows the layout was in memory, not when the phone paired or connected.",
    kind_labels={kind: LABEL_FOR_KIND[kind] for kind in KINDS},
    limitations=list(LIMITATIONS),
    value_field="value",
)
