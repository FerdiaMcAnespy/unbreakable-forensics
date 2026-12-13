"""unbreakableforensics - parse Android RAM images and write forensic reports.

Research prototype for the project "Unbreakable Forensics: Finding Signs of
Kernel Compromise in Android RAM Images" (Anglia Ruskin University).
It is not validated for casework.
"""

from __future__ import annotations

__version__ = "6.1.2"
TOOL_NAME = "unbreakableforensics"


def tool_id() -> str:
    """Short identifier written into every report and case-log entry."""
    return f"{TOOL_NAME} {__version__}"


DISPLAY_NAME = "Unbreakable Forensics"
PROTOTYPE_BANNER = "Research prototype. Not validated for casework."


def build_commit() -> str | None:
    """The commit this copy was installed from, if the setup wizard recorded it.

    The wizard writes ``build-info.txt`` (``commit <hash>``) into the install
    folder, one level above the private Python environment. Without that file, a
    copy run from a git checkout gives the checkout's commit, marked as such
    (``_checkout_commit``); a copy installed another way returns None.
    """
    import sys
    from pathlib import Path

    try:
        text = (Path(sys.prefix).parent / "build-info.txt").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return _checkout_commit()
    for line in text.splitlines():
        if line.startswith("commit "):
            value = line[7:].strip()
            return value or None
    return None


CHECKOUT_NOTE = "source checkout; uncommitted changes not checked"


def _checkout_commit(root=None) -> str | None:
    """The commit of the git checkout the package runs from, read from ``.git`` with the standard library, as
    "<hash> (source checkout; ...)"; None outside a checkout. So an output made from a checkout records the code it
    came from (review of 9 December 2026, finding 6). Worktrees (``.git`` a file naming the real folder), branch
    refs, ``packed-refs`` and a detached HEAD are read; nothing is run."""
    import re
    from pathlib import Path

    try:
        git = Path(root) if root is not None else Path(__file__).resolve().parent.parent / ".git"
        if git.is_file():
            line = git.read_text(encoding="utf-8", errors="replace").strip()
            if not line.startswith("gitdir:"):
                return None
            git = (git.parent / line[7:].strip()).resolve()
        head = (git / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
        common = git
        if (git / "commondir").is_file():
            common = (git / (git / "commondir").read_text(encoding="utf-8").strip()).resolve()
        value = head
        if head.startswith("ref:"):
            ref = head[4:].strip()
            value = ""
            for folder in (git, common):
                if (folder / ref).is_file():
                    value = (folder / ref).read_text(encoding="utf-8", errors="replace").strip()
                    break
            if not value and (common / "packed-refs").is_file():
                for line in (common / "packed-refs").read_text(encoding="utf-8", errors="replace").splitlines():
                    parts = line.split()
                    if len(parts) == 2 and parts[1] == ref:
                        value = parts[0]
                        break
    except OSError:
        return None
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        return None
    return f"{value} ({CHECKOUT_NOTE})"


def version_line() -> str:
    """Name, version and (when known) commit, for --version and the window header."""
    commit = build_commit()
    return f"{DISPLAY_NAME} ({TOOL_NAME}) {__version__}" + (f", commit {commit}" if commit else "")
