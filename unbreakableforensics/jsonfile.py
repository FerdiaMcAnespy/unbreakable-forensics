"""JSON read back from a folder: the tool's own run files, job files and side files.

Anyone can change a folder after the tool wrote it. The standard library's reader raises
RecursionError on deeply nested text, which no reader caught before (open item O6 of the
hostile-input review of 11 December 2026). Every reader of such a file goes through
`loads` or `load` here, which turn it into a named refusal. JsonRefused is a ValueError,
so each reader that already treats a bad file as unreadable treats this one the same way,
and the command line prints it as an error instead of a traceback.
"""

from __future__ import annotations

import json

NESTED_TOO_DEEPLY = "JSON nested too deeply to read"


class JsonRefused(ValueError):
    """JSON the standard library cannot read without running out of recursion."""


def loads(text, **kwargs):
    try:
        return json.loads(text, **kwargs)
    except RecursionError:
        raise JsonRefused(NESTED_TOO_DEEPLY) from None


def load(handle, **kwargs):
    return loads(handle.read(), **kwargs)
