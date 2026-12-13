"""The validation pack's new checks and its outcome writer.

``validate`` runs checks V17 to V23 after V01 to V16 and then writes ``assessment.md`` into its output folder: one
row per criterion of my validation records, in the table format of 06-assessment.md, each
"met", "not met" or "not tested" with the file the value can be seen in. The committed template is never edited.

What an outcome rests on. A synthetic criterion names checks of this command, tests of the suite, or both. The
checks are run here. The tests are not: this command reads the result files that pytest writes with
``--junitxml`` and looks each named test up in every file given. Without a result file a criterion that names
tests is "not tested", whatever its checks say, and "not tested" is never counted as met. The accuracy criterion
(AC-05-S2) is about the sealed seeds, so it is "not tested" on the development seed. Every emulator and
physical-device criterion is "not tested" here: no capture is read by this command, and those rows are filled in
. Passing shows that the code behaves on data I made; it is not a validation for casework.
Standard library only.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import struct
from importlib import resources
from pathlib import Path
from xml.etree import ElementTree

from . import jsonfile
from .integrity import hash_file

MET, NOT_MET, NOT_TESTED = "met", "not met", "not tested"
ASSESSMENT_FILE = "assessment.md"
MAX_RESULT_BYTES = 64 * 1024 * 1024
COMMANDS = ("survey", "scan", "sms", "wifi", "keyboard", "location", "search", "camera", "appdb", "messaging",
            "email", "bluetooth", "cell")
# Fields of a JSON output that record the run and not the input: the wall clock and how long this PC took.
RUN_FIELDS = ("generated_utc", "created_utc", "utc", "seconds", "timing")
NO_CAPTURE = "no phone or emulator test is run here: this command reads no capture"
NOT_BUILT = {"AC-14-S2": "the package's own check with the network off is not part of this command"}
SEALED_ONLY = "AC-05-S2"


def _synthetic() -> dict:
    """Synthetic criteria: {criterion: (checks of this command, tests of the suite)}. A test is (file, name); a
    name of None means every test in the file. The table is data/validation_criteria.json, and
    tests/test_validate_pack.py compares it with 04-validation-plan.md."""
    text = resources.files("unbreakableforensics").joinpath("data/validation_criteria.json").read_text(encoding="utf-8")
    return {criterion: (tuple(row["checks"]), tuple((name, test) for name, test in row["tests"]))
            for criterion, row in jsonfile.loads(text).items()}


SYNTHETIC = _synthetic()
EMULATOR = tuple(f"AC-{n:02d}-E" for n in (1, 2, 4, 5, 7, 8, 9, 10, 11, 13, 14, 15, 18))
PHYSICAL = tuple(f"AC-{n:02d}-P" for n in (1, 2, 4, 5, 7, 8, 9, 10, 11, 13, 14, 15, 17, 18))


def _check(results: list, check_id: str, requirement: str, passed: bool, detail: str) -> None:
    results.append({"id": check_id, "requirement": requirement, "result": "pass" if passed else "FAIL",
                    "detail": detail})


# ---- V17 and V18: every command on one image, twice ----

def _scrubbed(value, folder: Path):
    """A parsed JSON output without the fields that record the run, and with the run's own folder named <RUN>."""
    if isinstance(value, dict):
        return {key: _scrubbed(item, folder) for key, item in value.items() if key not in RUN_FIELDS}
    if isinstance(value, list):
        return [_scrubbed(item, folder) for item in value]
    if isinstance(value, str):
        for form in (str(folder), folder.as_posix()):
            value = value.replace(form, "<RUN>")
    return value


def _comparable(path: Path, folder: Path):
    """What of a file two runs must share: a CSV's bytes, a JSON document without its run fields. None for a
    file that holds times as text (Markdown, HTML, the case log), which tests/test_same_output.py compares."""
    if path.suffix == ".csv":
        return path.read_bytes()
    if path.suffix == ".json":
        return json.dumps(_scrubbed(json.loads(path.read_text(encoding="utf-8")), folder), sort_keys=True)
    return None


def _commands_twice(checks: list, work: Path, image: Path) -> None:
    from . import cli

    top = work / "twice"
    changed, failed = [], []
    for run in ("first", "second"):
        for name in COMMANDS:
            before = hash_file(image, ("sha256",))["sha256"]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                try:
                    code = cli.main([name, str(image), "--out", str(top / run / name), "--quiet"])
                except SystemExit as error:
                    code = error.code
            if code != 0:
                failed.append(f"{name} exited {code}")
            if hash_file(image, ("sha256",))["sha256"] != before:
                changed.append(name)
    runs = len(COMMANDS) * 2
    _check(checks, "V17", "The image's SHA-256 is the same before and after every command run on it (each finder, "
                          "survey and scan, twice)",
           not changed and not failed,
           f"{runs - len(changed)}/{runs} runs left the image's SHA-256 as it was"
           + (f"; changed by: {', '.join(changed)}" if changed else "") + (f"; {'; '.join(failed)}" if failed else "")
           + "; ram-map and channels are not run here: a synthetic image holds no kernel")
    first, second = top / "first", top / "second"
    names = sorted(p.relative_to(first).as_posix() for p in first.rglob("*") if p.is_file()) if first.is_dir() else []
    other = sorted(p.relative_to(second).as_posix() for p in second.rglob("*") if p.is_file()) if second.is_dir() else []
    compared, differing, left = 0, [], 0
    for name in names if names == other else []:
        one, two = _comparable(first / name, first), _comparable(second / name, second)
        if one is None:
            left += 1
            continue
        compared += 1
        if one != two:
            differing.append(name)
    _check(checks, "V18", "One image analysed twice gives the same outputs: every CSV byte for byte, every JSON "
                          "document apart from its time stamps and timings",
           bool(names) and names == other and compared > 0 and not differing and not failed,
           f"{len(names)} files in each run (same names: {names == other}); {compared} compared, {len(differing)} differ"
           + (f" ({', '.join(differing[:5])})" if differing else "")
           + f"; {left} files that hold times as text are not compared here (tests/test_same_output.py compares "
             "them, in two processes)")


# ---- V19: the accuracy table against AC-05-S2 ----

def _accuracy(checks: list, work: Path, seed: int, seeds_commit: str | None) -> dict:
    from .corpus import build_corpus
    from .score import accuracy_criterion, score_corpus, seeds_from_commit

    seeds = seeds_from_commit(seeds_commit) if seeds_commit else [seed]
    met, details, planted, right = True, [], 0, 0
    for index, value in enumerate(seeds):
        folder = work / "accuracy" / f"seed-{index:02d}"
        build_corpus(folder, seed=value)
        result = score_corpus(folder)
        ok, detail = accuracy_criterion(result)
        met = met and ok
        planted += sum(row["planted"] for row in result["finders"].values())
        right += sum(row["right"] for row in result["finders"].values())
        if not ok:
            details.append(f"seed {value}: {detail}")
    which = (f"the {len(seeds)} sealed seeds of commit {seeds_commit.lower()}" if seeds_commit
             else f"the development seed {seed}, which is not an outcome")
    _check(checks, "V19", "Every finder meets criterion AC-05-S2 on the labelled synthetic corpus: wrong 0, extra 0, "
                          "near misses reported 0, decoys reported 0, silent 0 inside one page",
           met, f"{which}: {right}/{planted} planted artefacts right" + ("; " + "; ".join(details) if details else ""))
    return {"seeds": seeds, "sealed_commit": seeds_commit.lower() if seeds_commit else None}


# ---- V20: named refusals ----

def _refusals(checks: list, work: Path) -> None:
    from . import indicator_file, jsonfile, lime
    from .collect import acqlog, smear
    from .kernel import bootimg, btf, elf64, isfread, kallsyms, lz4legacy
    from .phone import abx

    folder = work / "refusals"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "bad.lime").write_bytes(b"not a LiME image " * 8)
    (folder / "page-runs.csv").write_text("first_physical_address,end_physical_address,pages,class\nzz,1,1,a\n",
                                          encoding="utf-8")
    readers = (
        ("LiME image", lime.LimeFormatError, lambda: lime.MemoryImage(folder / "bad.lime")),
        ("JSON nested too deeply", jsonfile.JsonRefused, lambda: jsonfile.loads("[" * 100000)),
        ("ELF file", elf64.ElfError, lambda: elf64.ElfFile(b"\x7fELF" + b"\xff" * 80)),
        ("LZ4 legacy stream", lz4legacy.Lz4Error, lambda: lz4legacy.decompress(b"\x02\x21\x4c\x18" + b"\xff" * 40)),
        ("boot image", bootimg.BootImageError, lambda: bootimg.unwrap(bootimg.BOOT_MAGIC + b"\xff" * 40)),
        ("BTF", btf.BtfError, lambda: btf.parse(b"\x9f\xeb\x01\x00" + b"\xff" * 40)),
        ("symbol file", isfread.IsfError, lambda: isfread.parse(b"{not json")),
        ("Android binary XML", abx.AbxError, lambda: abx.read(b"ABX\x00" + b"\xff" * 10)),
        ("kallsyms text", kallsyms.KallsymsFileError, lambda: kallsyms.parse_text("this is not kallsyms\n")),
        ("indicator file", indicator_file.IndicatorFileError, lambda: indicator_file.parse_indicator_bytes(b"{")),
        ("RAM map page runs", ValueError, lambda: smear.PageKinds(folder)),
    )
    wrong = []
    for name, expected, read in readers:
        try:
            read()
            wrong.append(f"{name}: accepted")
        except expected as error:
            if not str(error):
                wrong.append(f"{name}: refused with no reason")
        except Exception as error:  # the point of the check: any other error is the failure it looks for
            wrong.append(f"{name}: {type(error).__name__} instead of {expected.__name__}")
    (folder / "log.jsonl").write_text('{"seq": 1}\nnot json\n', encoding="utf-8")
    _entries, problems = acqlog.read_entries(folder / "log.jsonl")
    if not (problems and "line 1 breaks the chain" in problems[0]):
        wrong.append("acquisition log: a damaged line was not named")
    total = len(readers) + 1
    _check(checks, "V20", "Each reader refuses damaged input with its own named error and a reason",
           not wrong, f"{total - len(wrong)}/{total} readers refused by name" + ("; " + "; ".join(wrong) if wrong else "")
           + "; the full inventory is tested by the hostile-input test files")


# ---- V21 and V22: the measuring layer ----

def _measuring(checks: list, work: Path, image: Path) -> None:
    from .collect import acqlog, smear
    from .kernel import footprint
    from .lime import MemoryImage

    folder = work / "measuring"
    folder.mkdir(parents=True, exist_ok=True)
    data = image.read_bytes()
    chunk = 64 * 1024
    key = b"a key made for this check only"

    def logged(name: str, payload: bytes, log_key, close: bool = True):
        (folder / name).mkdir()
        (folder / name / "memory.lime").write_bytes(payload)
        log = acqlog.AcquisitionLog(folder / name / acqlog.LOG_NAME)
        log.open_log(chunk_bytes=chunk)
        hasher = acqlog.ChunkHasher(log, chunk)
        hasher.update(payload)
        if close:
            log.append("chunks-end", **hasher.finish())
            log.append("image", name="memory.lime", bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest())
            log.seal(log_key)
        return folder / name / "memory.lime", log.path

    good_image, good_log = logged("good", data, key)
    good = acqlog.verify(good_image, key=key)
    flipped = bytearray(data)
    flipped[chunk * 3 + 17] ^= 0x01
    (folder / "flipped.lime").write_bytes(bytes(flipped))
    bad = acqlog.verify(folder / "flipped.lime", good_log, key=key)
    lines = good_log.read_text(encoding="utf-8").splitlines()
    (folder / "edited.jsonl").write_text("\n".join([lines[0], lines[1].replace('"chunk": 0', '"chunk": 9'), *lines[2:]])
                                         + "\n", encoding="utf-8")
    edited = acqlog.verify(good_image, folder / "edited.jsonl", key=key)
    no_key_image, _log = logged("closed-without-a-key", data, None)
    removed = acqlog.verify(no_key_image, key=key)
    cut_image, _log = logged("stopped-early", data[:chunk * 2 + 100], key, close=False)
    cut_image.write_bytes(data[:chunk * 2])
    prefix = acqlog.verify(cut_image)

    seed = hashlib.sha256(data).hexdigest()
    memory = MemoryImage(image)
    sample = smear.sampled_addresses(seed, memory.ranges)
    planted = max(1, len(sample) // 2)
    second = bytearray(data)
    for address in sample[:planted]:
        second[memory.offset_of(address) + 100] ^= 0xFF
    outside = next(item.start + page * smear.PAGE for item in memory.ranges
                   for page in range((item.end - item.start + 1) // smear.PAGE)
                   if item.start + page * smear.PAGE not in set(sample))
    second[memory.offset_of(outside) + 100] ^= 0xFF
    sampler = smear.StreamSampler(seed)
    for offset in range(0, len(second), 7001):
        sampler.update(bytes(second[offset:offset + 7001]))
    passes = smear.compare_passes(smear.first_pass_hashes(memory, seed), sampler.pages)
    parts = {
        "the log verifies with its key": good["ok"] and good["keyed_hash"].startswith("verified"),
        "one changed byte fails at its chunk": (not bad["ok"]) and bad["first_bad_chunk"] == 3,
        "an edited line fails the chain": (not edited["ok"]) and "breaks the chain" in " ".join(edited["problems"]),
        "a log with no keyed hash is a problem when the key is given": acqlog.NO_KEYED_HASH in removed["problems"],
        "a stream that stops early leaves a prefix that verifies": prefix["ok"] and prefix["chunks_checked"] == 2,
        "the second pass counts the planted changed pages": (sampler.error is None and len(sample) > 0
                                                             and passes["changed"] == planted),
    }
    _check(checks, "V21", "The acquisition log shows alteration, and the second pass counts exactly the planted "
                          "changed sampled pages",
           all(parts.values()),
           "; ".join(f"{name}: {'yes' if ok else 'NO'}" for name, ok in parts.items())
           + f"; second pass {passes['changed']}/{passes['sampled_in_both']} sampled pages changed, {planted} planted")

    document = {"processes": [{"comm": "lemon", "resident_pages": 77, "only_this_process": 70},
                              {"comm": "adbd", "resident_pages": 31, "only_this_process": 30},
                              {"comm": "other", "resident_pages": 1000, "only_this_process": 900}],
                "file_cache": [{"path": footprint.ACQUIRER_FILE, "pages": 12}]}
    found = footprint.from_ram_map(document)
    absent = footprint.from_ram_map({"processes": [], "file_cache": []})
    ok = (isinstance(found["acquirer_process"], dict) and found["acquirer_process"]["resident_pages"] == 77
          and found["acquirer_process"]["only_this_process_pages"] == 70
          and isinstance(found["adbd_process"], dict) and found["adbd_process"]["resident_pages"] == 31
          and found["acquirer_file_cache_pages"] == 12
          and str(absent["acquirer_process"]).startswith("not measured"))
    _check(checks, "V22", "The footprint read from a RAM map with a planted acquirer process equals the planted "
                          "counts, and a figure that cannot be read is not measured, never 0",
           ok, f"acquirer {found['acquirer_process']}; adbd {found['adbd_process']}; file pages "
               f"{found['acquirer_file_cache_pages']}; with no such process: {str(absent['acquirer_process'])[:40]}")


# ---- V23: kernel page permissions on synthetic page tables ----

class _Tables:
    """Page-table pages by physical address; a page that was never set is not in the image."""

    def __init__(self):
        self.pages: dict[int, list[int]] = {}

    def put(self, table: int, index: int, value: int) -> None:
        self.pages.setdefault(table, [0] * 512)[index] = value

    def table(self, address: int):
        from .kernel import memory

        address &= memory.PHYS_MASK
        if address not in self.pages:
            raise ValueError("not in the image")
        return tuple(self.pages[address])

    def read(self, address: int, length: int) -> bytes:
        return struct.pack(f"<{length // 8}Q", *self.table(address))


def _page_permissions(checks: list) -> None:
    from .kernel import arch, pageperms

    read_only, not_executable, page = 1 << 7, 1 << 53, 4096
    text = 0xFFFF_FF80_0000_0000 | (1 << 30)  # arm64 with 39-bit addresses: level 1 slot 1
    text_pa = 0x8000_0000
    expected = [(".text", text, text + 2 * page, False, True, "synthetic"),
                (".rodata", text + 2 * page, text + 3 * page, False, False, "synthetic")]

    def image(second_text: int = read_only, block: bool = False, middle_table: int = 0x2000) -> _Tables:
        tables = _Tables()
        tables.put(0x1000, 1, middle_table | 3)
        tables.put(0x2000, 0, 0x3000 | 3)
        tables.put(0x3000, 0, text_pa | 3 | read_only)
        tables.put(0x3000, 1, (text_pa + page) | 3 | second_text)
        tables.put(0x3000, 2, (text_pa + 2 * page) | 3 | read_only | not_executable)
        if block:
            tables.put(0x1000, 2, 0x4000 | 3)
            tables.put(0x4000, 5, 0x9020_0000 | 1)  # a 2 MiB block, writable and executable
        return tables

    def run(tables: _Tables):
        return pageperms.check(arch.ARM64_39, tables, 0x1000, expected=expected, image=(text, text + 3 * page),
                               image_phys=(text_pa, text_pa + 3 * page))

    section, rows = run(image())
    unchanged = (section["status"] == "none found in what was read"
                 and {row["result"] for row in rows} == {pageperms.AS_EXPECTED})
    section, rows = run(image(second_text=0, block=True))
    results = [row["result"] for row in rows]
    planted = (section["status"] == "found an indicator" and results.count(pageperms.DIFFERS) == 1
               and results.count(pageperms.WRITABLE_EXECUTABLE) == 1
               and next(row for row in rows if row["result"] == pageperms.DIFFERS)["virtual_start"] == hex(text + page))
    section, rows = run(image(middle_table=0x7000))  # the table at 0x7000 is not in the image
    unreadable = section["status"] == "unknown" and [row["result"] for row in rows] == ["unknown"]
    _check(checks, "V23", "The kernel page-permission check reports each planted permission change with its row, "
                          "gives only 'as expected' rows on unchanged synthetic tables, and 'unknown' for a table "
                          "it cannot read",
           unchanged and planted and unreadable,
           f"unchanged tables as expected only: {unchanged}; planted writable text page and writable and executable "
           f"block each reported once: {planted}; unreadable table unknown: {unreadable}")


def run_checks(work: Path, image: Path, seed: int, seeds_commit: str | None = None) -> tuple[list[dict], dict]:
    """Checks V17 to V23 on the seeded fixture ``image``; the checks and what the accuracy check ran on."""
    checks: list[dict] = []
    _commands_twice(checks, work, image)
    accuracy = _accuracy(checks, work, seed, seeds_commit)
    _refusals(checks, work)
    _measuring(checks, work, image)
    _page_permissions(checks)
    shutil.rmtree(work / "twice", ignore_errors=True)  # the outputs of 26 runs; the fixtures themselves are kept
    return checks, accuracy


# ---- the test results pytest wrote ----

def read_test_results(path: str | Path) -> dict:
    """The outcome of each test in a pytest ``--junitxml`` file: {"name", "sha256", "tests": {(file, test): word}}
    with the words passed, failed and skipped. A file that is not such a document is refused by name."""
    path = Path(path)
    refused = f"{path.name} is not a pytest --junitxml result file"
    if not path.is_file():
        raise ValueError(f"{refused}: it is not a file")
    if path.stat().st_size > MAX_RESULT_BYTES:
        raise ValueError(f"{refused}: it is larger than {MAX_RESULT_BYTES:,} bytes")
    data = path.read_bytes()
    if b"<\x21DOCTYPE" in data or b"<\x21ENTITY" in data:  # pytest writes neither; entities are how XML is made to grow
        raise ValueError(f"{refused}: it declares a document type or an entity")
    try:
        root = ElementTree.fromstring(data)
    except (ElementTree.ParseError, ValueError, RecursionError) as error:
        raise ValueError(f"{refused}: {type(error).__name__}") from None
    tests: dict[tuple[str, str], str] = {}
    for case in root.iter("testcase"):
        file_name = str(case.get("classname", "")).rsplit(".", 1)[-1] + ".py"
        if any(child.tag in ("failure", "error") for child in case):
            word = "failed"
        else:
            word = "skipped" if any(child.tag == "skipped" for child in case) else "passed"
        key = (file_name, str(case.get("name", "")))
        tests[key] = "failed" if "failed" in (word, tests.get(key)) else word
    if root.tag not in ("testsuites", "testsuite") or not tests:
        raise ValueError(f"{refused}: it holds no test case")
    return {"name": path.name, "sha256": hashlib.sha256(data).hexdigest(), "tests": tests}


def _named_tests(named, results: list[dict]) -> tuple[list[str], list[str], str]:
    """(failed, not run, words) for a criterion's tests over every result file."""
    failed, missing, passed, skipped_in_files = [], [], 0, 0
    for file_name, test in named:
        for result in results:
            if test is None:
                words = [word for (name, _test), word in result["tests"].items() if name == file_name]
                failed += [f"{file_name} ({words.count('failed')} failed) in {result['name']}"] if "failed" in words else []
                if "passed" not in words:
                    missing.append(f"{file_name} (no test of it passed) in {result['name']}")
                passed += words.count("passed")
                skipped_in_files += words.count("skipped")
                continue
            word = result["tests"].get((file_name, test))
            if word == "failed":
                failed.append(f"{file_name}::{test} in {result['name']}")
            elif word != "passed":
                missing.append(f"{file_name}::{test} ({word or 'not in the file'}) in {result['name']}")
            else:
                passed += 1
    words = f"{passed} named test results passed in {len(results)} result file{'s' if len(results) != 1 else ''}"
    if skipped_in_files:
        words += f" ({skipped_in_files} skipped in files named whole)"
    return failed, missing, words


def assess(checks: list[dict], results: list[dict], sealed_commit: str | None) -> list[dict]:
    """One row per criterion: outcome, measured value, evidence and reason. See the module's text for the rules."""
    by_id = {check["id"]: check["result"] == "pass" for check in checks}
    rows = []
    for criterion, (wanted, named) in SYNTHETIC.items():
        bad_checks = [check for check in wanted if not by_id.get(check, False)]
        failed, missing, words = _named_tests(named, results) if results else ([], [], "")
        value = "; ".join(part for part in (
            f"checks {', '.join(wanted)}: {len(wanted) - len(bad_checks)} of {len(wanted)} pass"
            if wanted else "", words) if part)
        evidence = "; ".join(["validation.json"] * bool(wanted) + [result["name"] for result in results] * bool(named))
        if criterion in NOT_BUILT:
            outcome, value, evidence, reason = NOT_TESTED, "", "", NOT_BUILT[criterion]
        elif bad_checks or failed:
            outcome = NOT_MET
            reason = "; ".join((["failed or not run: " + ", ".join(bad_checks)] if bad_checks else []) + failed)
        elif criterion == SEALED_ONLY and not sealed_commit:
            outcome = NOT_TESTED
            reason = ("the criterion is about the sealed seeds; this run used the development seed, which is not "
                      "an outcome (give --seeds-from-commit at the frozen commit)")
        elif named and not results:
            outcome = NOT_TESTED
            reason = (f"its {len(named)} named tests were not looked up: no pytest result file was given "
                      "(--test-results)")
        elif missing:
            outcome, reason = NOT_TESTED, "not run: " + "; ".join(missing)
        else:
            outcome, reason = MET, ""
        rows.append({"criterion": criterion, "class": "synthetic", "outcome": outcome, "value": value,
                     "evidence": evidence, "reason": reason})
    for criteria, name in ((EMULATOR, "emulator"), (PHYSICAL, "physical device")):
        rows += [{"criterion": criterion, "class": name, "outcome": NOT_TESTED, "value": "", "evidence": "",
                  "reason": NO_CAPTURE} for criterion in criteria]
    return rows


def _criteria_file_hash() -> str:
    path = Path(__file__).resolve().parents[1] / "docs" / "validation-pack" / "03-acceptance-criteria.md"
    if not path.is_file():
        return "not found beside this copy of the tool"
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest() + " (line endings as LF)"


def assessment_markdown(result: dict) -> str:
    rows = result["assessment"]
    accuracy = result.get("accuracy") or {}
    sealed = accuracy.get("sealed_commit")
    files = result.get("test_results") or []
    lines = [
        "# The assessment against the acceptance criteria: outcomes",
        "",
        "Generated by `python -m unbreakableforensics validate`. Do not edit by hand; rerun the command. This is not "
        "a validation of the tool for casework.",
        "",
        "How a row is decided: a synthetic criterion is met when every check it names passed in this run and every "
        "test it names passed in every pytest result file given. With no result file, a criterion that names tests "
        "is not tested. Emulator and physical-device criteria are not tested here: this command reads no capture. "
        "\"Not tested\" is never counted as met.",
        "",
        "## The state this was run in",
        "",
        "| What | Value |",
        "|---|---|",
        f"| Version and commit of the tool | {result['tool']} (commit {result['commit']}) |",
        f"| Generated (UTC) | {result['generated_utc']} |",
        f"| Python | {result['python']} |",
        f"| SHA-256 of `03-acceptance-criteria.md` as found | {_criteria_file_hash()} |",
        "| Seeds of the accuracy check | " + (f"{len(accuracy.get('seeds', []))} sealed seeds from commit {sealed}"
                                              if sealed else f"development seed {result['seed']}; not an outcome") + " |",
        "| Pytest result files | " + ("; ".join(f"{item['name']} ({item['tests']} test results, SHA-256 {item['sha256']})"
                                                for item in files) or "none given") + " |",
        "| SHA-256 of the package, project record of the freeze, commit of each prediction file | not recorded by "
        "this command; they go in the project record of the freeze |",
        "",
    ]
    for title, name in (("Synthetic", "synthetic"), ("Emulator", "emulator"), ("Physical device", "physical device")):
        lines += [f"## {title}", "",
                  "| Criterion | Outcome (met, not met or not tested) | Measured value | Evidence | Reason or note |",
                  "|---|---|---|---|---|"]
        lines += [f"| {row['criterion']} | {row['outcome']} | {row['value']} | {row['evidence']} | "
                  + row["reason"].replace("|", "\\|") + " |" for row in rows if row["class"] == name]
        lines.append("")
    lines += ["## Totals, by evidence class", "",
              "The three rows are not added together, and no share is worked out across them.", "",
              "| Class | Criteria | Met | Not met | Not tested |", "|---|---|---|---|---|"]
    for title, name in (("Synthetic", "synthetic"), ("Emulator", "emulator"), ("Physical device", "physical device")):
        mine = [row["outcome"] for row in rows if row["class"] == name]
        lines.append(f"| {title} | {len(mine)} | {mine.count(MET)} | {mine.count(NOT_MET)} | {mine.count(NOT_TESTED)} |")
    lines.append("")
    return "\n".join(lines)


def totals(rows: list[dict]) -> dict:
    return {name: {word: sum(1 for row in rows if row["class"] == name and row["outcome"] == word)
                   for word in (MET, NOT_MET, NOT_TESTED)} for name in ("synthetic", "emulator", "physical device")}
