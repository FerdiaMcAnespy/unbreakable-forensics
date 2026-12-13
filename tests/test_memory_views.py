"""view 1 in the run report: where the memory went, by owner. Synthetic data only."""

from __future__ import annotations

import csv
import re
from pathlib import Path
from types import SimpleNamespace

from unbreakableforensics import report_rammap, runreport
from unbreakableforensics.kernel import pages, rammap
from unbreakableforensics.report_wifi import PageOwners, read_owners

from test_report_wifi import RUNS, add_wifi, wifi_row
from test_runreport import make_run, row

FIRST = 0x80000   # first page frame of the planted map (physical 0x80000000)

# The planted page uses, in page order: (class, owning process ID or None, pages).
PLANTED = [("anon", 4242, 5), ("file", None, 3), ("anon", 5150, 2), ("free_buddy", None, 4),
           ("kernel_other", None, 2), ("anon", 4242, 1), ("zsmalloc", None, 3), ("anon", None, 1),
           ("slab", None, 2)]
NAMES = {4242: "com.android.messaging", 5150: "com.whatsapp"}


def _planted_page_runs(tmp_path: Path) -> Path:
    """A planted page map run through the RAM map's own run writer into page-runs.csv."""
    codes = bytearray()
    owners = {}
    for cls, pid, count in PLANTED:
        for _ in range(count):
            if pid is not None:
                owners[FIRST + len(codes)] = SimpleNamespace(pid=pid, processes=1)
            codes.append(pages.CODE[cls])
    pm = pages.PageMap(FIRST, FIRST + len(codes), codes, bytearray(len(codes)))
    file_pfns = [FIRST + i for i, code in enumerate(codes) if code == pages.CODE["file"]]
    pm.mapping_of = {pfn: 0x1000 for pfn in file_pfns}
    processes = [SimpleNamespace(pid=pid, argv0=name, comm=name, kernel_thread=False) for pid, name in NAMES.items()]
    ctx = SimpleNamespace(p=SimpleNamespace(offset=lambda struct, field: 8), u64=lambda address: 0x2000)
    paths = SimpleNamespace(inode_summary=lambda host: {"path": "/data/app/base.apk"})
    result = {"pages": {"page_bytes": 4096},
              "_runs": list(rammap._runs(pm, owners, {}, processes, ctx, paths, True))}
    out = tmp_path / "page-runs.csv"
    with open(out, "w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(rammap.run_rows(result))
    return out


def _owners(path: Path) -> PageOwners:
    with open(path, newline="", encoding="utf-8") as handle:
        return PageOwners([(int(r["first_physical_address"], 0), int(r["end_physical_address"], 0), r["class"],
                            r["detail"]) for r in csv.DictReader(handle)])


def test_group_sizes_equal_the_planted_page_uses(tmp_path):
    owners = _owners(_planted_page_runs(tmp_path))
    sizes = {g["group"]: g["bytes"] // 4096 for g in report_rammap.owner_groups(owners)}
    assert sizes == {"process 4242 com.android.messaging": 6, "process 5150 com.whatsapp": 2,
                     "file cache and shared memory": 3, "free memory": 4, "compressed swap": 3, "kernel": 2,
                     "not explained": 3}
    assert sum(sizes.values()) == sum(count for _cls, _pid, count in PLANTED)


def test_candidates_are_counted_in_the_group_whose_page_holds_them(tmp_path):
    owners = _owners(_planted_page_runs(tmp_path))
    base = FIRST << 12
    sections = {"sms": [{"address_hex": hex(base + 0x10)}, {"address_hex": hex(base + 20 * 4096)}],
                "wifi": [{"address": str(base + 5 * 4096 + 8)}, {"address_hex": "0x10"}, {"address_hex": ""}]}
    groups = {g["group"]: g for g in report_rammap.owner_groups(owners, sections)}
    assert groups["process 4242 com.android.messaging"]["found"] == {"sms": 1}
    assert groups["file cache and shared memory"]["found"] == {"wifi": 1}
    # one SMS in the planted anonymous page no process maps, one Wi-Fi row outside the map: both not explained
    assert groups["not explained"]["found"] == {"sms": 1, "wifi": 1}
    assert groups["not explained"]["bytes"] == 3 * 4096


def test_owner_group_wording_follows_the_kernel_records_only():
    assert report_rammap.owner_group("anon", "4242 com.android.messaging") == "process 4242 com.android.messaging"
    assert report_rammap.owner_group("kernel_user_mapped", "77 surfaceflinger") == "process 77 surfaceflinger"
    assert report_rammap.owner_group("anon", "4242 a and 2 more") == "shared by more than one process"
    assert report_rammap.owner_group("anon", "not mapped by any process") == "not explained"
    assert report_rammap.owner_group("kernel_other", "") == "not explained"
    assert report_rammap.owner_group("struct_page_unreadable", "") == "not explained"
    assert report_rammap.owner_group("", "") == "not explained"
    assert report_rammap.owner_group("something new", "x") == "not explained"


def test_every_page_class_has_a_group_and_no_group_names_a_kind_of_data():
    names = {report_rammap.owner_group(cls, "") for cls, _label in pages.CLASSES}
    names.add(report_rammap.owner_group("anon", "1 init"))
    forbidden = re.compile(r"message|sms|password|location|photo|chat|keyboard|wi-?fi", re.IGNORECASE)
    assert all(not forbidden.search(name) for name in names - {"process 1 init"})
    assert "not explained" in names


def test_the_viewer_uses_the_same_group_names():
    source = (Path(__file__).resolve().parents[1] / "viewer" / "src" / "memview.rs").read_text(encoding="utf-8")
    for name in set(report_rammap.OWNER_KINDS.values()) | {report_rammap.NOT_EXPLAINED, report_rammap.SHARED}:
        assert f'"{name}"' in source, name


def test_the_run_report_shows_where_the_memory_went(tmp_path):
    run = add_wifi(make_run(tmp_path, [row()]), [wifi_row()], page_runs=RUNS)
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    panel = full.split("id='s-where-the-memory-went'")[1].split("</table>")[0]
    assert "process 4242 com.android.systemui</td><td>16.0 MiB</td>" in panel
    assert "file cache and shared memory</td><td>4.0 KiB</td>" in panel
    assert "1 Wi-Fi candidate" in panel
    assert "Groups are owners, not kinds of data" in panel and "not explained" in panel


def test_a_clean_run_without_a_ram_map_says_the_owners_are_not_known(tmp_path):
    run = make_run(tmp_path, [row()])
    assert not read_owners(run, {"steps": []})
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    panel = full.split("id='s-where-the-memory-went'")[1].split("</details>")[0]
    assert "owners of the memory are not known" in panel and "<table" not in panel
