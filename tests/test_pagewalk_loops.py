"""Finding 12: a page table reached twice in one walk is walked once only, and counted."""

from unbreakableforensics.kernel import arch as arch_mod
from unbreakableforensics.kernel import memory as memory_mod


class Tables:
    """Page-table pages by physical address; missing pages read as empty."""

    def __init__(self):
        self.pages = {}

    def table(self, address):
        return self.pages.get(address & memory_mod.PHYS_MASK) or (0,) * 512


def test_x86_64_walk_does_not_walk_a_shared_table_twice():
    tables, present = Tables(), memory_mod.PRESENT
    pgd, pud, pmd, pte = 0x1000, 0x2000, 0x3000, 0x4000
    tables.pages[pgd] = (pud | present,) + (0,) * 511
    # two upper entries name one middle table: a crafted table could repeat this 512 times at every level
    tables.pages[pud] = (pmd | present, pmd | present) + (0,) * 510
    tables.pages[pmd] = (pte | present,) + (0,) * 511
    tables.pages[pte] = (0x9000 | present,) + (0,) * 511
    assert list(memory_mod.user_mappings(tables, pgd)) == [(0, 0x9000, 4096)]
    assert tables.repeated_tables == 1


def test_x86_64_walk_stops_at_a_table_that_points_at_itself():
    tables, present = Tables(), memory_mod.PRESENT
    pgd, pud = 0x1000, 0x2000
    tables.pages[pgd] = (pud | present,) + (0,) * 511
    tables.pages[pud] = (pud | present,) + (0,) * 511  # the entry names its own table
    assert list(memory_mod.user_mappings(tables, pgd)) == []
    assert tables.repeated_tables == 1


def test_arm64_walk_does_not_walk_a_shared_table_twice():
    tables = Tables()
    root, middle, leaf = 0x1000, 0x2000, 0x3000
    tables.pages[root] = (middle | 3,) + (0,) * 511
    tables.pages[middle] = (leaf | 3, leaf | 3) + (0,) * 510
    tables.pages[leaf] = (0x9000 | 3,) + (0,) * 511
    assert list(arch_mod.ARM64_39.user_mappings(tables, root)) == [(0, 0x9000, 4096)]
    assert tables.repeated_tables == 1
