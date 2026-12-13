"""PhysicalMemory.find_all reads the image in bounded windows and gives the same matches as the old whole-map search.

Every image here is built by the test. The old search is kept below as the reference.
"""

import json

from test_kernel import (BASE, kallsyms_layout, sample_symbols, synthetic_arm64_capture)

from unbreakableforensics.kernel import kallsyms
from unbreakableforensics.kernel.memory import PhysicalMemory
from unbreakableforensics.lime import MemoryImage, write_lime

WINDOW = 4096


def old_find_all(memory, needle, limit=None):
    """The search as it was before windows: mmap.find over every range."""
    found = []
    for item in memory._ranges:
        start, end = item.data_offset, item.data_offset + item.size
        position = memory._map.find(needle, start, end)
        while position != -1:
            found.append(item.start + (position - start))
            if limit is not None and len(found) >= limit:
                return found
            position = memory._map.find(needle, position + 1, end)
    return found


def image_with(tmp_path, ranges):
    path = tmp_path / "windowed.lime"
    write_lime(path, ranges)
    return PhysicalMemory(MemoryImage(path))


def test_a_pattern_exactly_across_a_window_edge_is_found_once(tmp_path):
    needle = b"EDGE-PATTERN"
    data = bytearray(WINDOW * 3)
    at = WINDOW - 5  # five bytes before the first window edge, the rest after it
    data[at:at + len(needle)] = needle
    with image_with(tmp_path, [(0x1000, bytes(data))]) as memory:
        assert memory.find_all(needle, window=WINDOW) == [0x1000 + at]


def test_a_pattern_ending_on_the_window_edge_and_one_starting_on_it_are_each_found_once(tmp_path):
    needle = b"ABCDEFGH"
    data = bytearray(WINDOW * 4)
    ending = WINDOW - len(needle)
    starting = WINDOW * 2 - (len(needle) - 1)  # starts in the overlap of windows 2 and 3
    for at in (ending, starting, WINDOW * 3):
        data[at:at + len(needle)] = needle
    with image_with(tmp_path, [(0, bytes(data))]) as memory:
        assert memory.find_all(needle, window=WINDOW) == old_find_all(memory, needle)
        assert len(memory.find_all(needle, window=WINDOW)) == 3


def test_a_pattern_in_the_first_and_last_bytes_of_a_range_is_found(tmp_path):
    needle = b"\xde\xad\xbe\xef"
    first = needle + bytes(WINDOW * 2 + 100)
    second = bytes(WINDOW + 7) + needle
    with image_with(tmp_path, [(0x10000, first), (0x90000, second)]) as memory:
        got = memory.find_all(needle, window=WINDOW)
        assert got == [0x10000, 0x90000 + WINDOW + 7]
        assert got == old_find_all(memory, needle)


def test_overlapping_matches_are_all_reported_as_before(tmp_path):
    data = bytearray(WINDOW * 3)
    for index in range(WINDOW - 20, WINDOW + 20):
        data[index] = 0x41
    needle = b"AAAA"
    with image_with(tmp_path, [(0, bytes(data))]) as memory:
        got = memory.find_all(needle, window=WINDOW)
        assert got == old_find_all(memory, needle)
        assert got == list(range(WINDOW - 20, WINDOW + 20 - 3))


def test_a_match_is_never_taken_across_two_ranges(tmp_path):
    needle = b"SPLIT"
    with image_with(tmp_path, [(0, bytes(100) + needle[:3]), (0x100, needle[3:] + bytes(100))]) as memory:
        assert memory.find_all(needle, window=WINDOW) == [] == old_find_all(memory, needle)


def test_the_limit_stops_the_search_after_that_many_matches(tmp_path):
    needle = b"hit?"
    data = bytearray(WINDOW * 3)
    for at in (10, WINDOW + 10, WINDOW * 2 + 10):
        data[at:at + 4] = needle
    with image_with(tmp_path, [(0, bytes(data))]) as memory:
        assert memory.find_all(needle, limit=2, window=WINDOW) == [10, WINDOW + 10]


def test_a_window_smaller_than_the_pattern_still_finds_it(tmp_path):
    needle = b"0123456789abcdef"
    data = bytearray(500)
    data[100:116] = needle
    with image_with(tmp_path, [(0, bytes(data))]) as memory:
        assert memory.find_all(needle, window=4) == [100]


def test_the_default_window_gives_the_same_matches_as_the_old_search(tmp_path):
    needle = b"\x00\x01\x02"
    data = bytes(range(256)) * 40
    with image_with(tmp_path, [(0, data), (0x20000, data[::-1])]) as memory:
        assert memory.find_all(needle) == old_find_all(memory, needle)


def test_kallsyms_recovery_is_identical_with_small_windows_and_the_old_search(tmp_path, monkeypatch):
    blob, _, _, _ = kallsyms_layout(sample_symbols(), BASE)
    data = bytes(4096) + blob + bytes(-len(blob) % 4096) + bytes(4096)
    with image_with(tmp_path, [(0x100000, data)]) as memory:
        reference = kallsyms.recover(memory)
        original = PhysicalMemory.find_all
        monkeypatch.setattr(PhysicalMemory, "find_all",
                            lambda self, needle, limit=None: original(self, needle, limit, window=WINDOW))
        windowed = kallsyms.recover(memory)
    assert len(windowed) == len(reference) == 1
    assert windowed[0].token_table_address == reference[0].token_table_address
    assert [(s.address, s.type, s.name) for s in windowed[0].symbols] == \
           [(s.address, s.type, s.name) for s in reference[0].symbols]


def test_profile_output_is_identical_with_small_windows_and_the_old_search(tmp_path, monkeypatch):
    path, text, blob, offset, profile_mod = synthetic_arm64_capture(tmp_path)
    original = PhysicalMemory.find_all
    with PhysicalMemory(MemoryImage(path)) as memory:
        monkeypatch.setattr(PhysicalMemory, "find_all",
                            lambda self, needle, limit=None: old_find_all(self, needle, limit))
        before = profile_mod.build(memory, text, blob)
        before_text = json.dumps(before.describe(), sort_keys=True, default=str)
        before_checks = [(c.name, c.passed, c.detail) for c in before.checks]
        monkeypatch.setattr(PhysicalMemory, "find_all",
                            lambda self, needle, limit=None: original(self, needle, limit, window=WINDOW))
        after = profile_mod.build(memory, text, blob)
        after_text = json.dumps(after.describe(), sort_keys=True, default=str)
        after_checks = [(c.name, c.passed, c.detail) for c in after.checks]
    assert after_text == before_text
    assert after_checks == before_checks
    assert after.btf_address == before.btf_address and after.btf_copies == before.btf_copies
