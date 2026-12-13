"""The run report's app database section: only the configuration.

The reading and rendering are shared with the other finders in
``report_extra.py``.
"""

from __future__ import annotations

from .appdb import KINDS, LABEL_FOR_KIND, LIMITATIONS
from .report_extra import ExtraConfig

APPDB = ExtraConfig(
    key="appdb",
    title="App database rows",
    csv_name="appdb_candidates.csv",
    json_name="appdb_candidates.json",
    limit_line="A decoded row is not proof a message was sent, received or read, or by whom, or when.",
    kind_labels={kind: LABEL_FOR_KIND[kind] for kind in KINDS},
    limitations=list(LIMITATIONS),
    value_field="value",
)
