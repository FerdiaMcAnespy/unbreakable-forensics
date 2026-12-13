"""The run report's search section: only the configuration.

The reading and rendering are shared with the other finders in
``report_extra.py``.
"""

from __future__ import annotations

from .search import KINDS, LABEL_FOR_KIND, LIMITATIONS
from .report_extra import ExtraConfig

SEARCH = ExtraConfig(
    key="search",
    title="Search candidates",
    csv_name="search_candidates.csv",
    json_name="search_candidates.json",
    limit_line="A search or a video address in a known layout is not proof of who searched, or when.",
    kind_labels={kind: LABEL_FOR_KIND[kind] for kind in KINDS},
    limitations=list(LIMITATIONS),
    value_field="value",
)
