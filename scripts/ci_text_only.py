"""Decide whether a pull request changes text only, for the self-hosted checks.

A development script, not part of the tool. The self-hosted workflow runs it
as the first step of each job:

    py -3 scripts/ci_text_only.py

For a pull_request event it fetches the pull request's base and head commits
and lists the paths that changed between them (git diff --name-only, from the
point where the branch left its base). The change is text only when every path
is under docs/ (pictures included) or project/, or is a Markdown file at
the top level of the repository, and is not a file a test reads
(READ_BY_TESTS). Anything else, and any push, manual run or
git failure, means the full checks.

It prints its decision and writes text_only=true or text_only=false to the
file named by GITHUB_OUTPUT when that is set. It exits 0 whatever it decides.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

TEXT_FOLDERS = ("docs/", "project/")
# Text files a test reads: a change to one of these needs the full checks.
READ_BY_TESTS = ("docs/guides/using-the-command-line.md",)
SKIPPED_LINE = "text-only change: full tests skipped"


def is_text_path(path: str) -> bool:
    """True for a path that only text checks are needed for."""
    if path in READ_BY_TESTS:
        return False
    if "/" not in path:
        return path.endswith(".md")
    return path.startswith(TEXT_FOLDERS)


def first_non_text(paths: list[str]) -> str:
    """The first changed path that needs the full checks; empty when there is none."""
    for path in paths:
        if not is_text_path(path):
            return path
    return ""


def is_text_only(paths: list[str]) -> bool:
    """True when at least one path changed and every one of them is text."""
    paths = [path for path in paths if path]
    return bool(paths) and not first_non_text(paths)


def git(*args: str) -> str | None:
    """Output of a git command, or None when it fails."""
    try:
        done = subprocess.run(["git", "-c", "core.quotepath=false", *args], capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return done.stdout.decode("utf-8", "replace")


def changed_paths(base: str, head: str) -> list[str] | None:
    """Paths the pull request changes, or None when git cannot tell."""
    # Not fatal: the commits may already be here, and the diff below fails if they are not.
    git("fetch", "--no-tags", "--quiet", "origin", base, head)
    for spec in (f"{base}...{head}", f"{base}..{head}"):
        out = git("diff", "--name-only", "--no-renames", spec)
        if out is not None:
            return [line.strip() for line in out.splitlines() if line.strip()]
    return None


def decide(event_name: str, event: dict) -> tuple[bool, str]:
    """(text only, reason in plain words)."""
    if event_name != "pull_request":
        return False, f"full checks: {event_name or 'unknown'} event"
    pull = event.get("pull_request") or {}
    base = (pull.get("base") or {}).get("sha") or ""
    head = (pull.get("head") or {}).get("sha") or ""
    if not base or not head:
        return False, "full checks: the event does not name the base and head commits"
    paths = changed_paths(base, head)
    if paths is None:
        return False, "full checks: git could not list the changed files"
    if not paths:
        return False, "full checks: no changed files listed"
    other = first_non_text(paths)
    if other:
        return False, f"full checks: {other} is not text only ({len(paths)} files changed)"
    return True, f"{SKIPPED_LINE} ({len(paths)} files changed, all text)"


def read_event(path: str) -> dict:
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def main(argv: list[str] | None = None) -> int:
    del argv
    text_only, reason = decide(os.environ.get("GITHUB_EVENT_NAME", ""),
                               read_event(os.environ.get("GITHUB_EVENT_PATH", "")))
    print(reason)
    output = os.environ.get("GITHUB_OUTPUT", "")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"text_only={'true' if text_only else 'false'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
