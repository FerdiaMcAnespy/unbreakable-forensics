"""scripts/test_shards.py gives every test file to exactly one shard."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location("test_shards", ROOT / "scripts" / "test_shards.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_real_test_file_is_in_exactly_one_of_two_shards():
    shards = load()
    files = shards.test_files()
    one, two = shards.split(files, 2)
    assert "tests/test_test_shards.py" in files
    assert len(files) > 100
    assert not set(one) & set(two)
    assert sorted(one + two) == sorted(files)
    assert one and two


def test_split_balances_by_size_and_is_the_same_every_time():
    shards = load()
    files = {"tests/test_a.py": 50, "tests/test_b.py": 30, "tests/test_c.py": 30, "tests/test_d.py": 10}
    assert shards.split(files, 2) == [["tests/test_a.py", "tests/test_d.py"], ["tests/test_b.py", "tests/test_c.py"]]
    assert shards.split(dict(reversed(list(files.items()))), 2) == shards.split(files, 2)


def test_command_line_prints_its_shard_and_refuses_a_bad_number(capsys):
    shards = load()
    assert shards.main(["2", "2"]) == 0
    printed = capsys.readouterr().out.split()
    assert printed == shards.split(shards.test_files(), 2)[1]
    assert shards.main(["3", "2"]) == 2
    assert shards.main(["0", "2"]) == 2
    assert shards.main(["x"]) == 2
