"""Same input, same output: the main commands run twice on one synthetic image write the same bytes.

The finders, survey, scan, ram-map, channels, the run report (report) and the viewer bundle (bundle) are each run
twice into two new folders, and every file the two runs wrote is compared. Only the fields listed below may
differ; each records the time, the output folder or the run itself, never the input. The two runs are made in
two separate Python processes with different string hash seeds, so an output that depends on the order of a set
or of a dictionary built from one would differ here.

The ram-map and channels analyses read kernel structures that a synthetic image does not hold, so, as in the
other tests of these commands, the analysis itself is planted (test_compare.py, test_kernel_pageperms.py and
test_ipc.py) and everything the commands write from it is real. Synthetic data only; this is not a run on a
capture.
"""

from __future__ import annotations

import copy
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from unbreakableforensics import cli
from unbreakableforensics.kernel import ipc, rammap

from test_compare import FILE_HEADER, code_row
from test_ipc import planted
from test_kernel_pageperms import arm64_check, arm64_image
from test_process_indicators_outputs import stub_ram_map

TESTS = Path(__file__).resolve().parent
FINDERS = ("survey", "scan", "sms", "wifi", "keyboard", "location", "search", "camera", "appdb", "messaging",
           "email", "bluetooth", "cell")

# JSON and JSON-lines fields that may differ, removed wherever they appear:
EXCLUDED_KEYS = (
    "generated_utc",   # when a finder or the run report wrote its summary (the wall clock)
    "created_utc",     # when survey, ram-map or channels wrote its document (the wall clock)
    "utc",             # when a case log entry was written (the wall clock)
    "seconds",         # how long survey or ram-map took on this PC
    "timing",          # how long a finder or scan took on this PC, and its speed in MiB per second
    "entry_sha256",    # the case log's hash chain: each entry's hash covers its own "utc"
    "prev_sha256",     # the same chain: the hash of the entry before, which covers that entry's "utc"
    "json_sha256",     # a case log's hash of the finder's summary file, which holds "generated_utc"
    "report_json_sha256",  # a case log's hash of scan's report.json, which holds "generated_utc"
    "report_md_sha256",    # a case log's hash of scan's report.md, which holds the time it was generated
    "sha256sums",          # the report's and bundle's case log: the hash of SHA256SUMS, whose files hold times
    "bundle_sha256",       # the bundle's case log: the hash of viewer.sqlite, which holds "created_utc"
)
# A case log's "outputs" names each file the command wrote with its hash. The names are compared; the hashes
# are not, because the files they cover hold the times above (each such file is itself compared here).
HASHED_OUTPUTS = "outputs"
# The same in other forms: a time or a duration in a page or a text file, and a hash of a file that holds one.
EXCLUDED_TEXT = (
    re.compile(r"Generated \(UTC\): \S+"),                          # scan report.md: when it was written
    re.compile(r"Scan time [0-9.]+ s \([0-9.]+ MiB/s\)"),           # scan report.md: how long it took
    re.compile(r"- Time: [0-9.]+ s\."),                             # survey.md: how long it took
    re.compile(r"&middot; \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"),        # survey report.html: when it was written
    re.compile(r"<th>Run time</th><td>[0-9.]+ s</td>"),             # survey report.html: how long it took
    re.compile(r"<th>Generated utc</th><td>[^<]*</td>"),            # report.html: when it was written
    re.compile(r"Report generated \(UTC\)</dt><dd>[^<]*</dd>"),     # run-report.html: when it was written
    re.compile(r"SMS output written \(UTC\)</dt><dd>[^<]*</dd>"),   # run-report.html: the sms step's own time
    re.compile(r"^[0-9a-f]{64}  (?=(channels\.json|viewer\.sqlite)\r?$)", re.M),  # hashes of files that hold a time
)
# Bundle rows that may differ: the meta row that records when the bundle was written.
EXCLUDED_ROWS = ("INSERT INTO \"meta\" VALUES('created_utc',",)


def scrub(value):
    """A parsed JSON value with the excluded fields removed, at any depth."""
    if isinstance(value, dict):
        return {key: (sorted(item) if key == HASHED_OUTPUTS and isinstance(item, dict) else scrub(item))
                for key, item in value.items() if key not in EXCLUDED_KEYS}
    if isinstance(value, list):
        return [scrub(item) for item in value]
    return value


def normalised(path: Path, root: Path) -> str:
    """A file's content with the run's own folder named <RUN> and the excluded fields taken out."""
    if path.suffix == ".sqlite":
        with sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True) as db:
            text = "\n".join(line for line in db.iterdump() if not line.startswith(EXCLUDED_ROWS))
    else:
        text = path.read_bytes().decode("utf-8")
    # The output folder, in each form a file can hold it (as written, with forward slashes, and JSON-escaped).
    for form in sorted({str(root), root.as_posix(), json.dumps(str(root))[1:-1]}, key=len, reverse=True):
        text = text.replace(form, "<RUN>")
    if path.name == "SHA256SUMS":
        # The report's and the bundle's list of their own files. The names are compared; the
        # hashes are not, because the files they cover hold the times above (each such file is itself compared).
        return "\n".join(line.split("  ", 1)[1] for line in text.splitlines())
    if path.suffix == ".json":
        return json.dumps(scrub(json.loads(text)))
    if path.suffix == ".jsonl":
        return "\n".join(json.dumps(scrub(json.loads(line))) for line in text.splitlines() if line)
    for pattern in EXCLUDED_TEXT:
        text = pattern.sub("<EXCLUDED>", text)
    return text


def plant_ram_map(patch):
    """A planted ram-map analysis with processes, kernel checks, a changed code page and page-permission rows;
    a fresh copy for each call, so nothing a command changes in it reaches a later call."""
    stub_ram_map(patch, [("app.one", 10000), ("app.two", 10001)])
    template = rammap.analyse()
    tables, root = arm64_image(wx_block=True)
    section, rows = arm64_check(tables, root)
    template.update(tool="unbreakableforensics test", kernel={"banner": "Linux version 6.1.0-synthetic"},
                    modules=[{"name": "moda", "size": 4096, "symbols": 1}],
                    _code_rows=[code_row("differs from the file")], _pageperm_rows=rows,
                    kernel_checks={"format": "unbreakableforensics-kernel-checks/1",
                                   "hook_tables": {"status": "found an indicator", "indicators": [
                                       {"part": "lsm", "target": "0x1", "symbol": "", "where": "slot 0",
                                        "detail": "outside the kernel text"}], "weak_flags": []},
                                   "kernel_page_permissions": section})
    patch.setattr(rammap, "analyse", lambda *a, **k: copy.deepcopy(template))
    patch.setattr(rammap, "open_file_rows",
                  lambda r: iter([FILE_HEADER, [10, "app.one", 3, "file", "/data/x", "file"]]))


def one_run(top: Path, image: Path) -> None:
    """Every command once, into new folders under ``top``. Run in its own process by the test."""
    run = top / "run"
    with pytest.MonkeyPatch.context() as patch:
        for name in FINDERS:
            assert cli.main([name, str(image), "--out", str(run / name), "--quiet"]) == 0, name
        plant_ram_map(patch)
        assert cli.main(["ram-map", str(image), "--out", str(run / "ram-map"), "--quiet"]) == 0
        w, processes = planted()

        class Image:
            path = str(image)

        patch.setattr(cli, "_open", lambda args: Image())
        patch.setattr(ipc, "from_image", lambda image, info, show_paths, progress, text, data:
                      ipc.build(w.ctx, processes, dict(info, kernel={"kernel": "synthetic"}), show_paths))
        assert cli.main(["channels", str(image), "--out", str(run / "channels"), "--quiet"]) == 0
    assert cli.main(["report", str(run), "--out", str(top / "report")]) == 0
    assert cli.main(["bundle", str(run), "--out", str(top / "bundle")]) == 0


def run_in_own_process(top: Path, image: Path, seed: str) -> None:
    env = dict(os.environ, PYTHONHASHSEED=seed,
               PYTHONPATH=os.pathsep.join([str(TESTS.parent), str(TESTS), os.environ.get("PYTHONPATH", "")]))
    code = ("import sys; from pathlib import Path; import test_same_output as t; "
            "t.one_run(Path(sys.argv[1]), Path(sys.argv[2]))")
    done = subprocess.run([sys.executable, "-c", code, str(top), str(image)], env=env, capture_output=True,
                          text=True, stdin=subprocess.DEVNULL, timeout=600)
    assert done.returncode == 0, done.stdout[-4000:] + done.stderr[-4000:]


def test_two_runs_on_one_image_write_the_same_bytes_apart_from_the_listed_fields(tmp_path):
    image = tmp_path / "image.lime"
    assert cli.main(["synth", str(image)]) == 0
    first, second = tmp_path / "a", tmp_path / "b"
    run_in_own_process(first, image, "1")
    run_in_own_process(second, image, "2")
    names = sorted(p.relative_to(first).as_posix() for p in first.rglob("*") if p.is_file())
    assert names == sorted(p.relative_to(second).as_posix() for p in second.rglob("*") if p.is_file())
    # Every command wrote something, so a command that silently wrote nothing cannot pass.
    for folder in (*(f"run/{name}" for name in FINDERS), "run/ram-map", "run/channels", "report", "bundle"):
        assert any(name.startswith(folder + "/") for name in names), folder
    assert "run/ram-map/kernel-page-permissions.csv" in names and "bundle/viewer.sqlite" in names
    differing = [name for name in names if normalised(first / name, first) != normalised(second / name, second)]
    assert differing == []


def test_the_comparison_sees_a_difference_that_is_not_an_excluded_field(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    for root, rows in ((first, ["b", "a"]), (second, ["a", "b"])):
        root.mkdir()
        (root / "out.json").write_text(json.dumps({"generated_utc": str(root), "rows": rows}), encoding="utf-8")
        (root / "out.md").write_text(f"- Generated (UTC): {root.name}\n", encoding="utf-8")
    assert normalised(first / "out.md", first) == normalised(second / "out.md", second)
    assert normalised(first / "out.json", first) != normalised(second / "out.json", second)
