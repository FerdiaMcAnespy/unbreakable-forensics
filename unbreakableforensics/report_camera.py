"""The run report's camera section: only the configuration.

The reading and rendering are shared with the other finders in
``report_extra.py``.
"""

from __future__ import annotations

from .camera import KINDS, LABEL_FOR_KIND, LIMITATIONS
from .report_extra import ExtraConfig

CAMERA = ExtraConfig(
    key="camera",
    title="Camera and image candidates",
    csv_name="camera_candidates.csv",
    json_name="camera_candidates.json",
    limit_line="A file path or a date in a known layout is not proof a photo was taken, viewed or sent, or when.",
    kind_labels={kind: LABEL_FOR_KIND[kind] for kind in KINDS},
    limitations=list(LIMITATIONS),
    value_field="value",
)
