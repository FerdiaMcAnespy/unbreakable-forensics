"""The run report's location section: only the configuration.

The reading and rendering are shared with the other finders in
``report_extra.py``.
"""

from __future__ import annotations

from .location import KINDS, LABEL_FOR_KIND, LIMITATIONS
from .report_extra import ExtraConfig

LOCATION = ExtraConfig(
    key="location",
    title="Location candidates",
    csv_name="location_candidates.csv",
    json_name="location_candidates.json",
    limit_line="A position in a known layout is not proof the phone was there, or of when.",
    kind_labels={kind: LABEL_FOR_KIND[kind] for kind in KINDS},
    limitations=list(LIMITATIONS),
    value_field=("latitude", "longitude"),
    numeric_fields=("latitude", "longitude", "since_boot_seconds"),
)
