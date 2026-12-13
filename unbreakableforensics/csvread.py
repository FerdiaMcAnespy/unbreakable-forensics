"""Reading back numbers the CSV writers guard.

report.csv_safe puts a quote before a value starting with -, so -0.141234 is stored as '-0.141234.
These helpers give the number back and leave text, which keeps its guard, alone."""

from __future__ import annotations


# Fields the finders write as signed numbers; every other cell is read as text.
NUMERIC_FIELDS = ("latitude", "longitude", "since_boot_seconds", "mcc", "mnc", "tac_lac", "cell_id", "pci_psc")


def unguard_number(value: str) -> str:
    """The CSV writer puts ' before a value starting with -, so -6.26 is stored as '-6.26; give the number back.

    Only a value that is a number once the ' is removed is changed, so text keeps its guard."""
    if len(value) > 1 and value[0] == "'":
        try:
            float(value[1:])
        except ValueError:
            return value
        return value[1:]
    return value


def unguard_cell(value):
    """The cell with the writer's guard removed when it is a number without it; any other cell unchanged."""
    return unguard_number(value) if isinstance(value, str) else value


def unguard_row(row: dict, fields=NUMERIC_FIELDS) -> dict:
    """The row with the guard removed from its numeric fields only."""
    return {key: (unguard_cell(value) if key in fields else value) for key, value in row.items()}
