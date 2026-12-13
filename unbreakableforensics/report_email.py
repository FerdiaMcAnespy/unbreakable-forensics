"""The run report's email section: only the configuration.

The reading and rendering are shared with the other finders in
``report_extra.py``.
"""

from __future__ import annotations

from .mail import KINDS, LABEL_FOR_KIND, LIMITATIONS
from .report_extra import ExtraConfig

EMAIL = ExtraConfig(
    key="email",
    title="Email candidates",
    csv_name="email_candidates.csv",
    json_name="email_candidates.json",
    limit_line="An address or header line in memory shows the text was in memory, not that an email was sent, received or read, or by whom, or when.",
    kind_labels={kind: LABEL_FOR_KIND[kind] for kind in KINDS},
    limitations=list(LIMITATIONS),
    value_field="value",
)
