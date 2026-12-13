"""Split the test files into shards, for the self-hosted checks.

A development script, not part of the tool. Each Python test job on my PC runs

    py -3 scripts/test_shards.py N TOTAL > shard.txt
    python -m pytest @shard.txt

and gets shard N of TOTAL (counted from 1). Every tests/test_*.py file goes to
exactly one shard. Files are taken largest first, ties by name, and each goes
to the shard with the fewest bytes so far, so the split is the same on every
runner and the shards take about the same time.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def split(files: dict[str, int], total: int) -> list[list[str]]:
    """Share the files (name to size in bytes) between `total` shards, each list sorted by name."""
    shards: list[list[str]] = [[] for _ in range(total)]
    loads = [0] * total
    for name in sorted(files, key=lambda name: (-files[name], name)):
        lightest = loads.index(min(loads))
        shards[lightest].append(name)
        loads[lightest] += files[name]
    return [sorted(shard) for shard in shards]


def test_files(root: Path = ROOT) -> dict[str, int]:
    """Every test file pytest collects from tests/, as a path relative to the root, with its size."""
    return {path.relative_to(root).as_posix(): path.stat().st_size
            for path in (root / "tests").rglob("test_*.py")}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not all(arg.isdigit() for arg in argv) or not 1 <= int(argv[0]) <= int(argv[1]):
        print("usage: test_shards.py N TOTAL (1 <= N <= TOTAL)", file=sys.stderr)
        return 2
    for name in split(test_files(), int(argv[1]))[int(argv[0]) - 1]:
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
