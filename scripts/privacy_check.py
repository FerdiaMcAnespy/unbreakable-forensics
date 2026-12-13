"""Check the lines a staged diff adds for things that must not be committed.

A development script, not part of the tool. Run it from the repository root
before each commit, after staging files by name:

    python scripts/privacy_check.py

or through scripts/privacy_check.sh. It reads `git diff --cached` and looks
only at added lines. It reports, by file and line:

- IPv4 addresses;
- email-like text;
- user profile paths on Windows, Linux and macOS;
- binary files other than pictures, which it cannot read;
- in Python files, any non-ASCII character or exclamation mark (other than
  the != operator and regular-expression lookarounds).

It exits 0 when nothing is found, 1 when something is, and 2 when git fails.
A line that has to stay as it is can end with the marker `privacy-check: allow`.
The check is mechanical: it does not find names, phone numbers, device
identifiers or text derived from a capture, so the diff still needs reading.
"""

from __future__ import annotations

import re
import subprocess
import sys

ALLOW = "privacy-check: allow"

IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
# Windows profile paths in any case; /home/ and /Users/ only as written, so Android's
# /data/system/users/0/ is not a user path.
USER_PATH = re.compile(r"(?i:[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s\"'$%]+)"
                       r"|(?<![\w.-])/+(?:home|Users)/[A-Za-z0-9._-]+|(?<![\w.-])/+root/")
# An exclamation mark, except in the != operator, the regular-expression lookarounds (?<\x21 and (?\x21,
# f-string conversions such as {value\x21r}, and a #\x21 line at the top of a script.
BANG = re.compile(r"(?<!\(\?)(?<!\(\?<)(?<!^#)\x21(?!=)(?![rsa][}:])")
NON_ASCII = re.compile(r"[^\x00-\x7f]")


def added_lines(diff: str) -> list[tuple[str, int, str]]:
    """(file, line number in the new file, text) for every line the unified diff adds."""
    out = []
    path = ""
    line = 0
    header = False      # between "diff --git" and the first "@@", where "+++ " names the file
    for raw in diff.splitlines():
        if raw.startswith("diff --git "):
            header = True
        elif header and raw.startswith("+++ "):
            name = raw[4:].strip()
            path = name[2:] if name.startswith("b/") else ("" if name == "/dev/null" else name)
        elif raw.startswith("@@"):
            header = False
            found = re.search(r"\+(\d+)", raw)
            line = int(found.group(1)) if found else 0
        elif header:
            continue
        elif raw.startswith("+"):
            out.append((path, line, raw[1:]))
            line += 1
        elif raw.startswith(" "):
            line += 1
    return out


def problems_in(path: str, text: str) -> list[str]:
    """What is wrong with one added line, in plain words; empty when nothing is."""
    if ALLOW in text:
        return []
    found = []
    if IPV4.search(text):
        found.append("IP address")
    if EMAIL.search(text):
        found.append("email-like text")
    if USER_PATH.search(text):
        found.append("user profile path")
    if path.endswith(".py"):
        if NON_ASCII.search(text):
            found.append("non-ASCII character in Python")
        if BANG.search(text):
            found.append("exclamation mark in Python")
    return found


# Pictures the window and the installer use; any other binary file could be a capture or a dump.
PICTURES = (".png", ".ico", ".bmp", ".gif", ".jpg", ".jpeg")
BINARY = re.compile(r"^Binary files (?:\S+|/dev/null) and b/(.+) differ$")


def binary_files(diff: str) -> list[str]:
    """The binary files the diff adds or changes, which cannot be read line by line."""
    out = []
    for raw in diff.splitlines():
        found = BINARY.match(raw)
        if found:
            out.append(found.group(1))
    return out


def check(diff: str) -> list[str]:
    """One report line per problem, as file:line: what."""
    report = []
    for path in binary_files(diff):
        if not path.lower().endswith(PICTURES):
            report.append(f"{path}: binary file, not checked (a capture or dump must not be committed)")
    for path, number, text in added_lines(diff):
        for what in problems_in(path, text):
            report.append(f"{path}:{number}: {what}")
    return report


def main(argv: list[str] | None = None) -> int:
    del argv
    try:
        # Fixed settings, so the user's git configuration cannot change the paths or hide a file.
        diff = subprocess.run(["git", "-c", "core.quotepath=false", "diff", "--cached", "--no-color",
                               "--no-ext-diff", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", "-U0"],
                              capture_output=True, check=True).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"privacy check: git diff failed: {error}")
        return 2
    report = check(diff)
    for line in report:
        print(line)
    print(f"privacy problems: {len(report)}")
    return 1 if report else 0


if __name__ == "__main__":
    sys.exit(main())
