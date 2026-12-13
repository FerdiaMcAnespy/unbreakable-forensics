"""The run report's cell-tower section: only the configuration.

The reading and rendering are shared with the other finders in
``report_extra.py``.
"""

from __future__ import annotations

from .cell import KINDS, LABEL_FOR_KIND, LIMITATIONS
from .report_extra import ExtraConfig

CELL = ExtraConfig(
    key="cell",
    title="Cell-tower candidates",
    csv_name="cell_candidates.csv",
    json_name="cell_candidates.json",
    limit_line="A cell-tower record places the phone within a cell's coverage area at some time, not at a point or a confirmed time.",
    kind_labels={kind: LABEL_FOR_KIND[kind] for kind in KINDS},
    limitations=list(LIMITATIONS),
    value_field="value",
)
