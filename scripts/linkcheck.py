"""Check the repository's Markdown files for links to files or headings that do not exist.

A development script, not part of the tool. Run it from the repository root:

    python scripts/linkcheck.py

It reads every Markdown file git tracks (`git ls-files "*.md"`) and checks
each inline link `[text](target)` and each reference definition `[name]: target`:

- a relative target must name a file or folder in the repository;
- a `#heading` part must match a heading in the target Markdown file, using
  GitHub's rule for heading anchors (lower case, punctuation removed, spaces
  as hyphens, -1, -2 and so on for repeats), or an explicit `<a id="...">`.

A target must match the file's name in letter case, as it must on GitHub.
Web addresses (http, https, mailto and similar) are not fetched, so a dead web
page is not found. Links inside code blocks and inline code are skipped. It
prints one line per problem and then `link problems: N`, and exits 0 only
when N is 0. It exits 2 when git fails.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

INLINE = re.compile(r"\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*(<[^>]*>|[^)\s]+)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
REFERENCE = re.compile(r"^\s{0,3}\[(?!\^)[^\]]+\]:\s*(<[^>]*>|\S+)")   # not a [^1]: footnote
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
ANCHOR_TAG = re.compile(r"<a\s+(?:name|id)=[\"']([^\"']+)[\"']", re.IGNORECASE)
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
SETEXT = re.compile(r"^\s{0,3}(=+|-+)\s*$")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
CODE_SPAN = re.compile(r"(`+).+?\1")
# Public guides are written for the place the public copy puts them (docs/guides/), so their
# links are checked there, by scripts/make_public_copy.py, and not where they are kept.
CHECKED_ELSEWHERE = ("public/guides/",)


def slug(heading: str) -> str:
    """GitHub's anchor for a heading's text, before any -1 for repeats."""
    text = re.sub(r"<[^>]+>", "", heading)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def prose_lines(text: str) -> list[tuple[int, str]]:
    """(line number, line) outside fenced code blocks, as written."""
    out = []
    fence = ""
    for number, line in enumerate(text.splitlines(), 1):
        found = FENCE.match(line)
        if fence:
            if found and found.group(1)[0] == fence[0] and len(found.group(1)) >= len(fence):
                fence = ""
            continue
        if found:
            fence = found.group(1)
            continue
        out.append((number, line))
    return out


def anchors(text: str) -> set[str]:
    """Every anchor a Markdown file offers: its headings' slugs (with repeats numbered) and <a id> tags."""
    seen: dict[str, int] = {}
    found = set()
    previous = ""
    for _, line in prose_lines(text):
        for name in ANCHOR_TAG.findall(line):
            found.add(name)
        heading = HEADING.match(line)
        # A setext heading: a line of = or - under a line of text.
        underlined = SETEXT.match(line) and previous.strip() and not HEADING.match(previous) \
            and not previous.lstrip().startswith(("|", ">", "-", "*", "+"))
        title = heading.group(2) if heading else (previous.strip() if underlined else None)
        previous = line
        if title is None:
            continue
        base = slug(title)
        count = seen.get(base, 0)
        seen[base] = count + 1
        found.add(base if count == 0 else f"{base}-{count}")
    return found


def targets(text: str) -> list[tuple[int, str]]:
    """(line number, target) for every link in the file's prose."""
    out = []
    for number, line in prose_lines(text):
        line = CODE_SPAN.sub("", line)
        for match in INLINE.finditer(line):
            out.append((number, match.group(1)))
        reference = REFERENCE.match(line)
        if reference:
            out.append((number, reference.group(1)))
    return out


def exists_as_written(root: Path, path: Path) -> bool:
    """True when the path exists with the same letter case in each part, as GitHub needs, even on a
    file system (Windows, macOS) that ignores case."""
    if not path.exists():
        return False
    # The path as written, made absolute without asking the file system: resolve() on Windows returns
    # the name as stored on disk, which would hide a letter-case mistake.
    base = os.path.abspath(root)
    try:
        parts = Path(os.path.relpath(os.path.abspath(path), base)).parts
    except ValueError:
        return True   # on another drive: existence is all that can be checked
    if parts and parts[0] == os.pardir:
        return True   # outside the repository: existence is all that can be checked
    folder = Path(base)
    for part in parts:
        try:
            names = {entry.name for entry in folder.iterdir()}
        except OSError:
            return False
        if part not in names:
            return False
        folder = folder / part
    return True


def check_file(root: Path, rel: str, cache: dict[Path, set[str]]) -> list[str]:
    """One report line per broken link in one Markdown file."""
    path = root / rel
    text = path.read_text(encoding="utf-8", errors="replace")
    report = []
    for number, target in targets(text):
        target = target.strip("<>")
        if not target or SCHEME.match(target) or target.startswith("//"):
            continue
        where, _, fragment = target.partition("#")
        where = unquote(where.split("?", 1)[0])
        if where:
            resolved = (root / where.lstrip("/")) if where.startswith("/") else (path.parent / where)
            if not exists_as_written(root, resolved):
                report.append(f"{rel}:{number}: no such file: {where}")
                continue
        else:
            resolved = path
        if fragment and resolved.is_file() and resolved.suffix.lower() == ".md":
            if resolved not in cache:
                cache[resolved] = anchors(resolved.read_text(encoding="utf-8", errors="replace"))
            if unquote(fragment).lower() not in {a.lower() for a in cache[resolved]}:
                report.append(f"{rel}:{number}: no heading #{fragment} in {resolved.relative_to(root).as_posix()}")
    return report


def check(root: Path, files: list[str]) -> list[str]:
    cache: dict[Path, set[str]] = {}
    report = []
    for rel in files:
        report.extend(check_file(root, rel, cache))
    return report


def main(argv: list[str] | None = None) -> int:
    del argv
    root = Path.cwd()
    try:
        listed = subprocess.run(["git", "ls-files", "-z", "*.md"], capture_output=True, check=True, cwd=root).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"link check: git ls-files failed: {error}")
        return 2
    files = sorted(name for name in listed.decode("utf-8", "replace").split("\0")
                   if name and not name.startswith(CHECKED_ELSEWHERE))
    report = check(root, files)
    for line in report:
        print(line)
    print(f"link problems: {len(report)}")
    return 1 if report else 0


if __name__ == "__main__":
    sys.exit(main())
