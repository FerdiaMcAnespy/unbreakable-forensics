"""The measuring layer around LEMON, on synthetic images and a fake device only.

No phone, no emulator, no adb, no LEMON and no capture is used here.
"""

import hashlib
import inspect
import json
import shutil
import socket
import subprocess

import pytest

from unbreakableforensics import runreport
from unbreakableforensics.caselog import verify as verify_case_log
from unbreakableforensics.cli import capture as cli_capture
from unbreakableforensics.cli import main
from unbreakableforensics.collect import acqlog, acquire, smear
from unbreakableforensics.collect.acquire import StreamReceiver, acquire_lemon
from unbreakableforensics.collect.adb import Adb
from unbreakableforensics.kernel import footprint
from unbreakableforensics.lime import MemoryImage, write_lime

PAGE = smear.PAGE
LOOPBACK = acquire.LOOPBACK
LEMON_RUN = f"-n {LOOPBACK} -p"
START = 0x80000000
PAGES = 64 * 8
KEY = b"a key kept outside the case folder"
SMALL = 4096 * 4  # a small chunk size, so several chunks fit in a small synthetic image


def page_bytes(index: int, salt: bytes = b"") -> bytes:
    return hashlib.sha256(salt + index.to_bytes(4, "big")).digest() * (PAGE // 32)


def synthetic_image(path, pages: int = PAGES):
    write_lime(path, [(START, b"".join(page_bytes(i) for i in range(pages)))])
    return path


def logged(tmp_path, data: bytes, key=KEY, block: int = 5000):
    """An image file and its closed log, made the way the receiver makes them."""
    image = tmp_path / "memory.lime"
    image.write_bytes(data)
    log = acqlog.AcquisitionLog(tmp_path / acqlog.LOG_NAME)
    log.open_log(chunk_bytes=SMALL)
    hasher = acqlog.ChunkHasher(log, SMALL)
    for offset in range(0, len(data), block):
        hasher.update(data[offset:offset + block])
    log.append("chunks-end", **hasher.finish())
    log.append("image", name=image.name, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    log.seal(key)
    return image, log


# ---- the log: a hash per chunk, the chain and the keyed hash ----

def test_chunk_hashes_verify_and_do_not_depend_on_how_the_socket_delivered_the_bytes(tmp_path):
    data = bytes(range(256)) * 300  # 76,800 bytes: four whole chunks and a shorter fifth
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    image, log = logged(tmp_path / "a", data, block=5000)
    _other, other_log = logged(tmp_path / "b", data, block=77)
    result = acqlog.verify(image, key=KEY)
    assert result["ok"], result["problems"]
    assert result["chunks_logged"] == result["chunks_checked"] == 5
    assert result["whole_sha256_matches"] is True
    assert result["keyed_hash"].startswith("verified")
    chunks = [e["sha256"] for e in acqlog.read_entries(log.path)[0] if e["kind"] == "chunk"]
    other = [e["sha256"] for e in acqlog.read_entries(other_log.path)[0] if e["kind"] == "chunk"]
    assert chunks == other
    assert chunks[0] == hashlib.sha256(data[:SMALL]).hexdigest()


def test_a_flipped_byte_in_the_image_is_caught_at_the_right_chunk(tmp_path):
    data = bytearray(bytes(range(256)) * 300)
    image, _log = logged(tmp_path, bytes(data))
    data[SMALL * 2 + 17] ^= 0x01
    image.write_bytes(bytes(data))
    result = acqlog.verify(image, key=KEY)
    assert not result["ok"]
    assert result["first_bad_chunk"] == 2
    assert result["first_bad_offset"] == SMALL * 2
    assert result["chunks_checked"] == 2


def test_a_changed_line_fails_the_chain(tmp_path):
    image, log = logged(tmp_path, bytes(range(256)) * 300)
    lines = log.path.read_text(encoding="utf-8").splitlines()
    lines[2] = lines[2].replace('"chunk": 1', '"chunk": 7')
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = acqlog.verify(image, key=KEY)
    assert not result["ok"]
    assert "line 3 breaks the chain" in result["problems"][0]
    assert not result["keyed_hash"].startswith("verified")


def test_a_changed_line_with_the_chain_rebuilt_still_fails_the_keyed_hash(tmp_path):
    image, log = logged(tmp_path, bytes(range(256)) * 300)
    entries, _problems = acqlog.read_entries(log.path)
    forged = tmp_path / "forged.jsonl"
    again = acqlog.AcquisitionLog(forged)
    for entry in entries:  # someone without the key rewrites one field and every hash after it
        body = {k: v for k, v in entry.items() if k not in ("seq", "kind", "utc", "prev_sha256", "entry_sha256")}
        if entry["kind"] == "header":
            body["tool"] = "another tool"
        if entry["kind"] == "seal":
            body["head_sha256"] = again.head
        again.append(entry["kind"], **body)
    result = acqlog.verify(image, forged, key=KEY)
    assert result["chunks_checked"] == result["chunks_logged"]  # the chain and the chunks check
    assert result["keyed_hash"].startswith("FAILED")
    assert not result["ok"]


def test_the_keyed_hash_needs_the_right_key_and_says_so_when_none_is_given(tmp_path):
    image, _log = logged(tmp_path, bytes(range(256)) * 300)
    assert acqlog.verify(image, key=b"some other key, also long enough")["keyed_hash"].startswith("FAILED")
    without = acqlog.verify(image)
    assert without["keyed_hash"] == "not checked: no key was given"
    assert without["ok"]  # the chain and the chunks still check


def test_a_log_closed_without_a_key_says_it_is_hash_chained_only(tmp_path):
    image, log = logged(tmp_path, bytes(range(256)) * 300, key=None)
    assert "hash-chained only" in acqlog.read_entries(log.path)[0][-1]["keyed_hash"]
    assert acqlog.verify(image, key=KEY)["keyed_hash"] == "not present: the log was closed without a key"


def test_a_stream_that_stops_early_leaves_a_prefix_that_verifies(tmp_path):
    data = bytes(range(256)) * 300
    log = acqlog.AcquisitionLog(tmp_path / acqlog.LOG_NAME)
    log.open_log(chunk_bytes=SMALL)
    hasher = acqlog.ChunkHasher(log, SMALL)
    hasher.update(data[:SMALL * 2 + 100])  # the capture stopped here: no last chunk, no closing entry
    image = tmp_path / "memory.lime"
    image.write_bytes(data[:SMALL * 2])
    result = acqlog.verify(image)
    assert result["ok"], result["problems"]
    assert result["chunks_checked"] == 2
    assert result["closed"] is False
    assert result["keyed_hash"].startswith("not present: the log was not closed")


def test_chunks_out_of_order_are_refused(tmp_path):
    data = bytes(range(256)) * 300
    image = tmp_path / "memory.lime"
    image.write_bytes(data)
    log = acqlog.AcquisitionLog(tmp_path / acqlog.LOG_NAME)
    log.open_log(chunk_bytes=SMALL)
    for number in (1, 0):
        piece = data[number * SMALL:(number + 1) * SMALL]
        log.append("chunk", chunk=number, offset=number * SMALL, length=SMALL, sha256=hashlib.sha256(piece).hexdigest())
    result = acqlog.verify(image)
    assert not result["ok"]
    assert "out of order at chunk 0: refused" in result["problems"][0]


def test_an_entry_after_the_closing_entry_is_reported(tmp_path):
    image, log = logged(tmp_path, bytes(range(256)) * 300)
    with open(log.path, "a", encoding="utf-8") as handle:
        handle.write(log.path.read_text(encoding="utf-8").splitlines()[1] + "\n")
    assert not acqlog.verify(image, key=KEY)["ok"]
    with pytest.raises(acqlog.AcquisitionLogError):
        log.append("chunk", chunk=99)


def test_an_earlier_log_is_never_replaced(tmp_path):
    acqlog.AcquisitionLog(tmp_path / acqlog.LOG_NAME).open_log()
    with pytest.raises(acqlog.AcquisitionLogError, match="never replaced"):
        acqlog.AcquisitionLog(tmp_path / acqlog.LOG_NAME)


def test_the_header_states_the_limits(tmp_path):
    log = acqlog.AcquisitionLog(tmp_path / acqlog.LOG_NAME)
    header = log.open_log()
    text = " ".join(header["limits"])
    assert header["format"] == "unbreakableforensics-acquisition-log/1"
    assert header["chunk_bytes"] == 16 * 1024 * 1024
    assert "nothing is signed on the phone" in text
    assert "does not show who made it" in text
    assert "anyone with the key can make another" in text
    assert header["public_key_signature"] == "no public-key signature"


def test_the_key_is_made_once_and_refused_inside_the_case_folder(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    with pytest.raises(acqlog.AcquisitionLogError, match="inside the case folder"):
        acqlog.load_key(case / "log.key", case, create=True)
    assert not (case / "log.key").exists()
    key = acqlog.load_key(tmp_path / "log.key", case, create=True)
    assert len(key) == 64
    assert acqlog.load_key(tmp_path / "log.key", case, create=True) == key
    with pytest.raises(acqlog.AcquisitionLogError, match="not found"):
        acqlog.load_key(tmp_path / "absent.key")
    (tmp_path / "short.key").write_bytes(b"abc")
    with pytest.raises(acqlog.AcquisitionLogError, match="shorter"):
        acqlog.load_key(tmp_path / "short.key")


# ---- the optional public-key signature (ssh-keygen, an outside program) ----

def test_without_ssh_keygen_the_log_says_no_public_key_signature(tmp_path, monkeypatch):
    _image, log = logged(tmp_path, b"x" * 100)
    monkeypatch.setattr(acqlog.shutil, "which", lambda name: None)
    assert acqlog.ssh_sign(log.path, tmp_path / "id").startswith("no public-key signature")
    assert acqlog.ssh_verify(log.path) == "not present: there is no acquisition_log.jsonl.sig"


def test_ssh_sign_and_verify_start_ssh_keygen_with_the_log_and_report_its_answer(tmp_path):
    _image, log = logged(tmp_path, b"x" * 100)
    calls = []

    def fake(argv, **kwargs):
        calls.append(argv)
        if "sign" in argv:
            (tmp_path / "acquisition_log.jsonl.sig").write_text("signature", encoding="ascii")
        return subprocess.CompletedProcess(argv, 1 if "bad" in argv else 0, b"", b"")

    assert "detached signature" in acqlog.ssh_sign(log.path, tmp_path / "id", runner=fake, program="ssh-keygen")
    assert calls[0][:3] == ["ssh-keygen", "-Y", "sign"] and calls[0][-1] == str(log.path)
    assert "never replaced" in acqlog.ssh_sign(log.path, tmp_path / "id", runner=fake, program="ssh-keygen")
    loose = acqlog.ssh_verify(log.path, runner=fake, program="ssh-keygen")
    assert "check-novalidate" in loose and "was not checked" in loose
    assert acqlog.ssh_verify(log.path, tmp_path / "signers", "me", runner=fake, program="ssh-keygen").startswith("verified")
    assert acqlog.ssh_verify(log.path, tmp_path / "signers", "bad", runner=fake, program="ssh-keygen").startswith("FAILED")


def test_a_real_ssh_keygen_signature_verifies_and_fails_on_a_changed_log(tmp_path):
    program = shutil.which("ssh-keygen")
    if not program:
        pytest.skip("ssh-keygen is not installed")
    key = tmp_path / "id_test"
    try:
        made = subprocess.run([program, "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    except (OSError, subprocess.SubprocessError):
        pytest.skip("ssh-keygen could not make a test key")
    if made.returncode != 0:
        pytest.skip("ssh-keygen could not make a test key")
    case = tmp_path / "case"
    case.mkdir()
    _image, log = logged(case, b"x" * 100)
    status = acqlog.ssh_sign(log.path, key)
    if status.startswith("no public-key signature"):
        pytest.skip("this ssh-keygen does not sign files: " + status)
    signers = tmp_path / "signers"
    signers.write_text("me " + key.with_suffix(".pub").read_text(encoding="ascii"), encoding="ascii")
    assert acqlog.ssh_verify(log.path, signers, "me").startswith("verified")
    with open(log.path, "a", encoding="utf-8") as handle:
        handle.write("{}\n")
    assert acqlog.ssh_verify(log.path, signers, "me").startswith("FAILED")


# ---- the second pass: a seeded sample of pages hashed from the stream ----

def planted_second_stream(first: bytes, seed: str, image: MemoryImage, sampled_changes: int, other_changes: int):
    """A second stream in which a known number of sampled pages, and some pages outside the sample, differ."""
    sample = smear.sampled_addresses(seed, image.ranges)
    outside = [START + i * PAGE for i in range(PAGES) if START + i * PAGE not in set(sample)]
    data = bytearray(first)
    for address in sample[:sampled_changes] + outside[:other_changes]:
        offset = image.offset_of(address)
        data[offset + 100] ^= 0xFF
    return bytes(data), sample


def test_the_sample_is_one_page_in_every_64_and_fixed_by_the_seed(tmp_path):
    image = MemoryImage(synthetic_image(tmp_path / "a.lime"))
    one = smear.sampled_addresses("seed-one", image.ranges)
    assert len(one) == PAGES // 64
    assert one == smear.sampled_addresses("seed-one", image.ranges)
    assert one != smear.sampled_addresses("seed-two", image.ranges)
    assert all(address % PAGE == 0 for address in one)
    assert sorted({(address - START) // smear.BLOCK for address in one}) == list(range(PAGES // 64))


def test_the_second_pass_counts_exactly_the_planted_changed_pages(tmp_path):
    path = synthetic_image(tmp_path / "a.lime")
    first = path.read_bytes()
    seed = hashlib.sha256(first).hexdigest()
    image = MemoryImage(path)
    second, sample = planted_second_stream(first, seed, image, sampled_changes=3, other_changes=40)
    sampler = smear.StreamSampler(seed)
    for offset in range(0, len(second), 7001):  # blocks that cut headers and pages anywhere
        sampler.update(second[offset:offset + 7001])
    compared = smear.compare_passes(smear.first_pass_hashes(image, seed), sampler.pages)
    assert sampler.error is None
    assert compared["sampled_in_both"] == len(sample) == 8
    assert compared["changed"] == 3
    assert compared["changed_addresses"] == sorted(sample[:3])
    assert compared["only_in_first_image"] == compared["only_in_second_pass"] == 0
    assert "upper bound" in compared["meaning"] and "not the smear itself" in compared["meaning"]


def test_a_second_stream_with_no_change_counts_none_and_one_that_stops_early_says_what_is_missing(tmp_path):
    path = synthetic_image(tmp_path / "a.lime")
    first = path.read_bytes()
    image = MemoryImage(path)
    whole = smear.StreamSampler("s")
    whole.update(first)
    assert smear.compare_passes(smear.first_pass_hashes(image, "s"), whole.pages)["changed"] == 0
    cut = smear.StreamSampler("s")
    cut.update(first[:len(first) // 2])
    compared = smear.compare_passes(smear.first_pass_hashes(image, "s"), cut.pages)
    assert compared["sampled_in_both"] + compared["only_in_first_image"] == 8
    assert compared["only_in_first_image"] > 0 and compared["changed"] == 0


def test_a_second_stream_that_is_not_lime_is_an_error_and_not_a_count():
    sampler = smear.StreamSampler("s")
    sampler.update(b"not a LiME stream at all, but long enough for one header")
    assert "not LiME" in sampler.error
    assert sampler.pages == {}


def write_runs(folder, rows):
    folder.mkdir()
    lines = ["first_physical_address,end_physical_address,pages,class,detail"]
    lines += [f"{first:#x},{end:#x},{(end - first) // PAGE},{name}," for first, end, name in rows]
    (folder / "page-runs.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder


def test_changed_pages_are_counted_per_kind_of_page_from_a_ram_map(tmp_path):
    half = START + PAGES // 2 * PAGE
    kinds = smear.PageKinds(write_runs(tmp_path / "ram-map", [(START, half, "anon"), (half, half + 64 * PAGE, "free")]))
    image = MemoryImage(synthetic_image(tmp_path / "a.lime"))
    sample = smear.sampled_addresses("s", image.ranges)
    rows = smear.by_kind(sample, [sample[0], sample[1], sample[4]], kinds)
    assert rows == [{"kind": "anon", "sampled": 4, "changed": 2}, {"kind": "free", "sampled": 1, "changed": 1},
                    {"kind": "not in the RAM map", "sampled": 3, "changed": 0}]


# ---- a paused copy (emulator only): synthetic stand-ins here ----

def test_the_live_capture_against_a_paused_copy_counts_the_planted_differing_pages(tmp_path):
    live_path = synthetic_image(tmp_path / "live.lime")
    data = bytearray(live_path.read_bytes())
    image = MemoryImage(live_path)
    for index in (0, 5, 6, 300):
        data[image.offset_of(START + index * PAGE) + 9] ^= 0x01
    (tmp_path / "paused.lime").write_bytes(bytes(data))
    half = START + PAGES // 2 * PAGE
    kinds = smear.PageKinds(write_runs(tmp_path / "ram-map", [(START, half, "anon"), (half, START + PAGES * PAGE, "file")]))
    compared = smear.compare_images(image, MemoryImage(tmp_path / "paused.lime"), kinds)
    assert compared["pages_compared"] == PAGES
    assert compared["pages_differing"] == 4
    assert [(row["kind"], row["differing"]) for row in compared["differing_by_kind"]] == [("anon", 3), ("file", 1)]
    assert "upper bound" in compared["meaning"] and "emulator only" in compared["meaning"]
    plain = smear.compare_images(image, image)
    assert plain["pages_differing"] == 0 and plain["differing_by_kind"] == smear.NO_RAM_MAP


def test_pages_that_only_one_image_holds_are_counted_apart(tmp_path):
    live = MemoryImage(synthetic_image(tmp_path / "live.lime"))
    paused = MemoryImage(synthetic_image(tmp_path / "paused.lime", pages=PAGES // 2))
    compared = smear.compare_images(live, paused)
    assert compared["pages_compared"] == PAGES // 2
    assert compared["pages_only_in_live"] == PAGES // 2
    assert compared["pages_only_in_paused"] == 0


# ---- the footprint ----

def test_the_footprint_of_a_ram_map_with_a_planted_acquirer_equals_the_planted_counts():
    document = {
        "processes": [
            {"comm": "lemon", "name": "lemon", "exe_path": "/data/local/tmp/lemon", "resident_pages": 412, "only_this_process": 398},
            {"comm": "adbd", "name": "adbd", "resident_pages": 1200, "only_this_process": 700},
            {"comm": "system_server", "name": "system_server", "resident_pages": 90000, "only_this_process": 60000},
        ],
        "file_cache": [{"pages": 310, "path": "/data/local/tmp/lemon"}, {"pages": 5000, "path": "/system/lib64/libc.so"}],
    }
    found = footprint.from_ram_map(document)
    assert found["acquirer_process"] == {"processes": 1, "resident_pages": 412, "only_this_process_pages": 398}
    assert found["adbd_process"] == {"processes": 1, "resident_pages": 1200, "only_this_process_pages": 700}
    assert found["acquirer_file_cache_pages"] == 310
    assert found["basis"].startswith("at least")
    assert found["kernel_memory_without_owner"].startswith("not measured")


def test_a_footprint_figure_that_cannot_be_read_is_not_measured_and_never_zero():
    found = footprint.from_ram_map({"processes": [{"comm": "init", "resident_pages": 5}], "file_cache": []})
    assert found["acquirer_process"] == "not measured: no process named lemon is in the RAM map"
    assert found["adbd_process"].startswith("not measured")
    assert found["acquirer_file_cache_pages"].startswith("not measured")
    assert footprint.from_ram_map({})["acquirer_process"] == "not measured: the RAM map holds no process table"


# ---- wired into the acquisition path, against a fake rooted device ----

IOMEM = f"{START:x}-{START + PAGES * PAGE - 1:x} : System RAM\n"
MEMINFO = "MemTotal:  8000000 kB\nMemFree:   500000 kB\nMemAvailable: 900000 kB\nBuffers: 1000 kB\nCached: 300000 kB\n"


def rooted_device(streams: list[bytes]):
    """A fake rooted phone whose collector sends the next of ``streams`` each time it runs."""
    sent = []

    def lemon(argv, stdout):
        port = int(argv[-1].rsplit(" ", 1)[1])
        data = streams[min(len(sent), len(streams) - 1)]
        sent.append(len(data))
        with socket.create_connection((LOOPBACK, port), timeout=5) as connection:
            connection.sendall(data)
        return (0, "Dump completed\n", "")

    return {
        "get-state": (0, "device\n", ""),
        "uname -r -m": (0, "5.10.198-android13 aarch64\n", ""),
        "shell id -u": (0, "0\n", ""),
        "cat /proc/iomem": (0, IOMEM, ""),
        "cat /proc/meminfo": (0, MEMINFO, ""),
        "cat /proc/sys/kernel/kptr_restrict": (0, "2\n", ""),
        LEMON_RUN: lemon,
    }


@pytest.fixture
def binary(tmp_path):
    path = tmp_path / "lemon.core.aarch64"
    path.write_bytes(b"\x7fELF fake collector")
    return path


def test_with_the_option_off_nothing_changes(fake_runner, binary, tmp_path):
    first = synthetic_image(tmp_path / "source.lime").read_bytes()
    runner = fake_runner(rooted_device([first]))
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(runner=runner), binary, out, echo=lambda line: None)
    assert (out / "memory.lime").read_bytes() == first
    assert "measuring" not in record
    assert sorted(path.name for path in out.iterdir()) == [
        "acquisition.json", "case_log.jsonl", "iomem.txt", "lemon_stderr.txt", "lemon_stdout.txt", "memory.lime",
        "memory.lime.sha256"]
    assert not runner.ran("cat /proc/meminfo")
    assert sum(1 for call in runner.calls if LEMON_RUN in " ".join(call)) == 1
    assert [step["step"] for step in record["steps"]] == [
        "device-state", "kernel", "root-check", "iomem", "free-space", "kptr_restrict-read", "device-clock",
        "device-battery", "device-identity", "binary-pushed", "kptr_restrict-set", "reverse-forward", "lemon-finished", "stream-received",
        "kptr_restrict-restored", "binary-removed"]
    ok, problems, count = verify_case_log(out)
    assert ok and count == 2, problems


def test_measure_writes_a_log_that_verifies_and_a_summary_in_the_case_log(fake_runner, binary, tmp_path):
    first = synthetic_image(tmp_path / "source.lime").read_bytes()
    runner = fake_runner(rooted_device([first]))
    out = tmp_path / "acq"
    lines = []
    record = acquire_lemon(Adb(runner=runner), binary, out, echo=lines.append, measure=True,
                           log_key=tmp_path / "log.key")
    assert (out / "memory.lime").read_bytes() == first
    result = acqlog.verify(out / "memory.lime", key=acqlog.load_key(tmp_path / "log.key"))
    assert result["ok"], result["problems"]
    assert result["keyed_hash"].startswith("verified")
    measuring = record["measuring"]
    assert measuring["chunks"] == 1 and measuring["bytes"] == len(first)
    assert measuring["second_pass"] == "not run: the second pass was not asked for"
    assert measuring["footprint_counters"]["before"] == {"MemFree": 500000, "MemAvailable": 900000, "Buffers": 1000,
                                                         "Cached": 300000}
    assert measuring["footprint_counters"]["note"].startswith("coarse")
    assert measuring["public_key_signature"] == "no public-key signature"
    assert any(measuring["head_sha256"] in line for line in lines)
    assert sum(1 for call in runner.calls if LEMON_RUN in " ".join(call)) == 1
    entries, _problems = acqlog.read_entries(out / acqlog.LOG_NAME)
    header = entries[0]
    assert header["acquirer"] == "lemon.core.aarch64" and header["kernel"] == "5.10.198-android13 aarch64"
    assert header["acquirer_sha256"] == hashlib.sha256(b"\x7fELF fake collector").hexdigest()
    assert [e["kind"] for e in entries] == ["header", "counters", "chunk", "chunks-end", "counters", "image",
                                            "timings", "seal"]
    ok, problems, count = verify_case_log(out)
    assert ok and count == 3, problems
    case_lines = [json.loads(line) for line in (out / "case_log.jsonl").read_text(encoding="utf-8").splitlines()]
    assert case_lines[1]["action"] == "acquire-measured"
    assert case_lines[1]["head_sha256"] == measuring["head_sha256"]
    assert json.loads((out / "acquisition.json").read_text(encoding="utf-8"))["measuring"] == measuring


def test_the_second_pass_counts_the_planted_changed_pages_and_stores_no_second_image(fake_runner, binary, tmp_path):
    path = synthetic_image(tmp_path / "source.lime")
    first = path.read_bytes()
    seed = hashlib.sha256(first).hexdigest()
    second, sample = planted_second_stream(first, seed, MemoryImage(path), sampled_changes=2, other_changes=25)
    runner = fake_runner(rooted_device([first, second]))
    out = tmp_path / "acq"
    lines = []
    record = acquire_lemon(Adb(runner=runner), binary, out, echo=lines.append, second_pass=True)
    assert (out / "memory.lime").read_bytes() == first
    assert sum(1 for call in runner.calls if LEMON_RUN in " ".join(call)) == 2
    found = record["measuring"]["second_pass"]
    assert found["sampled_in_both"] == 8 and found["changed"] == 2 and found["unchanged"] == 6
    assert "upper bound" in found["meaning"]
    assert found["seconds_between_reads"]["least"] >= 0
    said = [line for line in lines if line.startswith("second pass:")]
    assert len(said) == 1 and "2 of 8 sampled pages changed" in said[0] and "upper bound" in said[0]
    entries, _problems = acqlog.read_entries(out / acqlog.LOG_NAME)
    changed = [e for e in entries if e["kind"] == "page-changed"]
    assert sorted(int(e["address"], 16) for e in changed) == sorted(sample[:2])
    assert all(e["first_sha256"] != e["second_sha256"] and e["first_chunk"] == 0 for e in changed)
    assert acqlog.verify(out / "memory.lime")["ok"]
    assert not [p.name for p in out.iterdir() if p.suffix == ".lime" and p.name != "memory.lime"]
    assert runner.ran("rm -f /data/local/tmp/lemon")
    assert sum(1 for call in runner.calls if "reverse --remove" in " ".join(call)) == 2
    order = [s["step"] for s in record["steps"]]
    assert order.index("stream-received") < order.index("second-pass-received") < order.index("binary-removed")


def test_disk_mode_hashes_the_pulled_file_and_does_not_run_a_second_pass(fake_runner, binary, tmp_path):
    first = synthetic_image(tmp_path / "source.lime").read_bytes()
    responses = rooted_device([first])

    def pull(argv, stdout):
        with open(argv[-1], "wb") as handle:
            handle.write(first)
        return (0, "1 file pulled\n", "")

    responses["pull /data"] = pull
    responses["sha256sum /data/local/tmp/memory.lime"] = (0, hashlib.sha256(first).hexdigest() + "  memory.lime\n", "")
    runner = fake_runner(responses)
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(runner=runner), binary, out, mode="disk", echo=lambda line: None, second_pass=True)
    assert record["measuring"]["second_pass"].startswith("not measured: the second pass needs network mode")
    entries, _problems = acqlog.read_entries(out / acqlog.LOG_NAME)
    chunk = next(e for e in entries if e["kind"] == "chunk")
    assert chunk["source"].startswith("file hashed after it was pulled")
    assert acqlog.verify(out / "memory.lime")["ok"]


def test_a_key_inside_the_case_folder_stops_the_capture_before_the_device_is_touched(fake_runner, binary, tmp_path):
    runner = fake_runner(rooted_device([b"unused"]))
    out = tmp_path / "acq"
    with pytest.raises(acqlog.AcquisitionLogError):
        acquire_lemon(Adb(runner=runner), binary, out, echo=lambda line: None, measure=True, log_key=out / "log.key")
    assert runner.calls == []


def test_a_dry_run_with_the_options_writes_nothing(binary, tmp_path):
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(dry_run=True, echo=lambda line: None), binary, out, echo=lambda line: None,
                           second_pass=True, log_key=tmp_path / "log.key")
    assert record["dry_run"] is True
    assert not out.exists() and not (tmp_path / "log.key").exists()


def test_an_observer_that_fails_never_stops_the_image_being_saved(tmp_path):
    class Broken:
        def update(self, block):
            raise RuntimeError("measuring went wrong")

    receiver = StreamReceiver(tmp_path / "memory.lime", observer=Broken())
    receiver.start()
    with socket.create_connection((LOOPBACK, receiver.port), timeout=5) as connection:
        connection.sendall(b"abc" * 1000)
    receiver.join(timeout=10)
    assert (tmp_path / "memory.lime").read_bytes() == b"abc" * 1000
    assert receiver.result["bytes"] == 3000 and receiver.error is None
    assert "measuring went wrong" in receiver.observer_error


# ---- the command and the report ----

def test_acquire_verify_reports_the_measures_and_fails_on_a_changed_image(fake_runner, binary, tmp_path, capsys):
    path = synthetic_image(tmp_path / "source.lime")
    first = path.read_bytes()
    second, _sample = planted_second_stream(first, hashlib.sha256(first).hexdigest(), MemoryImage(path), 2, 5)
    out = tmp_path / "acq"
    acquire_lemon(Adb(runner=fake_runner(rooted_device([first, second]))), binary, out, echo=lambda line: None,
                  second_pass=True, log_key=tmp_path / "log.key")
    ram_map = write_runs(tmp_path / "ram-map", [(START, START + PAGES * PAGE, "anon")])
    (ram_map / "ram-map.json").write_text(json.dumps({"processes": [
        {"comm": "lemon", "resident_pages": 77, "only_this_process": 70}], "file_cache": []}), encoding="utf-8")
    (tmp_path / "paused.lime").write_bytes(second)
    code = main(["acquire", "verify", str(out / "memory.lime"), "--log-key", str(tmp_path / "log.key"),
                 "--ram-map", str(ram_map), "--paused", str(tmp_path / "paused.lime"),
                 "--out", str(tmp_path / "measures.json")])
    text = capsys.readouterr().out
    assert code == 0
    assert "1 of 1 chunks match the image" in text
    assert "keyed hash: verified" in text
    assert "second pass: 2 of 8 sampled pages changed" in text and "upper bound" in text
    assert "anon: 2 of 8 sampled pages changed" in text
    assert "paused copy (emulator only): 7 of 512 pages differ" in text
    measures = json.loads((tmp_path / "measures.json").read_text(encoding="utf-8"))
    assert measures["footprint_from_image"]["acquirer_process"]["resident_pages"] == 77
    assert measures["paused_copy"]["pages_differing"] == 7
    assert main(["acquire", "verify", str(out / "memory.lime"), "--out", str(tmp_path / "measures.json")]) == 2
    data = bytearray(first)
    data[5000] ^= 0x01
    (out / "memory.lime").write_bytes(bytes(data))
    assert main(["acquire", "verify", str(out / "memory.lime")]) == 3
    assert "problem: chunk 0" in capsys.readouterr().out
    ok, problems, _count = verify_case_log(out)
    assert ok, problems


# ---- a review: B2, N1 and item 7.4 ----

def rebuilt_without_the_key(tmp_path, entries, name="forged.jsonl", seal=True, change=None):
    """The whole chain written again by someone who does not hold the key, closed with no keyed hash or not
    closed at all."""
    again = acqlog.AcquisitionLog(tmp_path / name)
    for entry in entries:
        if entry["kind"] == "seal":
            continue
        body = {k: v for k, v in entry.items() if k not in ("seq", "kind", "utc", "prev_sha256", "entry_sha256")}
        if change is not None:
            change(entry["kind"], body)
        again.append(entry["kind"], **body)
    if seal:
        again.seal(None)
    return again.path


def changed_image_with_a_rebuilt_log(tmp_path, seal=True):
    data = bytearray(bytes(range(256)) * 300)
    data[SMALL + 5] ^= 0x01  # the image is changed, and the log is rebuilt to match it
    (tmp_path / "case").mkdir()
    image, log = logged(tmp_path / "case", bytes(data))
    entries, _problems = acqlog.read_entries(log.path)
    (tmp_path / "log.key").write_bytes(KEY)
    return image, rebuilt_without_the_key(tmp_path, entries, seal=seal)


def test_a_log_whose_keyed_hash_was_removed_is_a_problem_when_the_key_is_given(tmp_path):
    image, forged = changed_image_with_a_rebuilt_log(tmp_path)
    result = acqlog.verify(image, forged, key=KEY)
    assert result["chunks_checked"] == result["chunks_logged"]  # the chain and the chunks check: no secret in them
    assert result["keyed_hash"] == "not present: the log was closed without a key"
    assert acqlog.NO_KEYED_HASH in result["problems"] and not result["ok"]
    without = acqlog.verify(image, forged)
    assert without["ok"] and without["keyed_hash"] == "not present: the log was closed without a key"


def test_a_log_whose_closing_entry_was_dropped_is_a_problem_when_the_key_is_given(tmp_path):
    image, forged = changed_image_with_a_rebuilt_log(tmp_path, seal=False)
    result = acqlog.verify(image, forged, key=KEY)
    assert result["keyed_hash"].startswith("not present: the log was not closed")
    assert acqlog.NO_KEYED_HASH in result["problems"] and not result["ok"]
    assert acqlog.verify(image, forged)["ok"]  # without a key the chained prefix is all that can be checked


def test_acquire_verify_with_a_key_does_not_pass_a_log_with_no_keyed_hash(tmp_path, capsys):
    image, forged = changed_image_with_a_rebuilt_log(tmp_path)
    code = main(["acquire", "verify", str(image), "--log", str(forged), "--log-key", str(tmp_path / "log.key")])
    text = capsys.readouterr().out
    assert code == 3
    assert "problem: a key was given but the log carries no keyed hash" in text
    assert main(["acquire", "verify", str(image), "--log", str(forged)]) == 0


def test_acquire_verify_with_a_signer_does_not_pass_a_log_with_no_signature_file(tmp_path, capsys):
    (tmp_path / "case").mkdir()
    image, _log = logged(tmp_path / "case", bytes(range(256)) * 300)
    signers = tmp_path / "allowed_signers"
    signers.write_text("me ssh-ed25519 AAAA\n", encoding="ascii")
    assert main(["acquire", "verify", str(image)]) == 0
    assert "public-key signature: not present" in capsys.readouterr().out
    code = main(["acquire", "verify", str(image), "--allowed-signers", str(signers), "--signer", "me"])
    text = capsys.readouterr().out
    assert code == 3
    assert "problem: a signer was given but there is no signature file beside the log" in text


def test_acquire_verify_names_a_second_pass_entry_without_its_counts(tmp_path, capsys):
    (tmp_path / "case").mkdir()
    image, log = logged(tmp_path / "case", bytes(range(256)) * 300)
    entries, _problems = acqlog.read_entries(log.path)
    entries.insert(-1, {"kind": "second-pass", "seed": "ab" * 32})  # no "changed", no "sampled_in_both"
    forged = rebuilt_without_the_key(tmp_path, entries)
    code = main(["acquire", "verify", str(image), "--log", str(forged)])
    text = capsys.readouterr().out
    assert code == 3
    assert "problem: the log's second-pass entry does not hold its two counts" in text
    entries[-2].update(changed="7", sampled_in_both=8)  # text where a whole number belongs
    forged = rebuilt_without_the_key(tmp_path, entries, name="forged2.jsonl")
    assert main(["acquire", "verify", str(image), "--log", str(forged)]) == 3


def test_acquire_verify_refuses_a_damaged_ram_map_with_a_message(tmp_path, capsys):
    (tmp_path / "case").mkdir()
    image, _log = logged(tmp_path / "case", bytes(range(256)) * 300)
    ram_map = write_runs(tmp_path / "ram-map", [(START, START + PAGE, "anon")])
    (ram_map / "ram-map.json").write_text("{not json", encoding="utf-8")
    assert main(["acquire", "verify", str(image), "--ram-map", str(ram_map)]) == 2
    assert "error: the RAM map folder ram-map cannot be read" in capsys.readouterr().err
    (ram_map / "ram-map.json").write_text("{}", encoding="utf-8")
    (ram_map / "page-runs.csv").write_text("first_physical_address,end_physical_address,pages,class\nzz,1,1,a\n",
                                           encoding="utf-8")
    assert main(["acquire", "verify", str(image), "--ram-map", str(ram_map)]) == 2
    assert "page-runs.csv" in capsys.readouterr().err


def copy_with_changed_pages(source, target, pages):
    data = bytearray(source.read_bytes())
    image = MemoryImage(source)
    for index in pages:
        data[image.offset_of(START + index * PAGE) + 3] ^= 0x01
    target.write_bytes(bytes(data))
    return target


def test_two_paused_copies_are_compared_page_by_page_with_their_own_wording(tmp_path):
    first = synthetic_image(tmp_path / "paused-1.lime")
    second = copy_with_changed_pages(first, tmp_path / "paused-2.lime", (1, 2, 400))
    half = START + PAGES // 2 * PAGE
    kinds = smear.PageKinds(write_runs(tmp_path / "ram-map", [(START, half, "anon"), (half, START + PAGES * PAGE, "file")]))
    compared = smear.compare_paused(MemoryImage(first), MemoryImage(second), smear.CONTROL, kinds)
    assert compared["pages_compared"] == PAGES and compared["pages_differing"] == 3
    assert compared["pages_only_in_first"] == compared["pages_only_in_second"] == 0
    assert [(row["kind"], row["differing"]) for row in compared["differing_by_kind"]] == [("anon", 2), ("file", 1)]
    assert compared["meaning"] == smear.CONTROL and "pages_only_in_live" not in compared
    assert "no capture between them" in smear.CONTROL and "never subtracted" in smear.CONTROL
    assert "emulator only" in smear.CONTROL and "emulator only" in smear.ACROSS_CAPTURE
    same = smear.compare_paused(MemoryImage(first), MemoryImage(first), smear.ACROSS_CAPTURE)
    assert same["pages_differing"] == 0 and same["pages_same"] == PAGES


def test_acquire_verify_reports_the_control_pair_beside_the_copies_before_and_after(tmp_path, capsys):
    (tmp_path / "case").mkdir()
    source = synthetic_image(tmp_path / "source.lime")
    image, _log = logged(tmp_path / "case", copy_with_changed_pages(source, tmp_path / "live.lime", (9,)).read_bytes())
    before = source
    after = copy_with_changed_pages(source, tmp_path / "after.lime", (9, 10, 11, 12, 13))
    control_one = copy_with_changed_pages(source, tmp_path / "control-1.lime", (20,))
    control_two = copy_with_changed_pages(source, tmp_path / "control-2.lime", (21, 22))
    out = tmp_path / "measures.json"
    code = main(["acquire", "verify", str(image), "--paused", str(after), "--paused-before", str(before),
                 "--control", str(control_one), str(control_two), "--out", str(out)])
    text = capsys.readouterr().out
    assert code == 0
    assert "paused copy (emulator only): 4 of 512 pages differ" in text
    assert "paused copies before and after the capture (emulator only): 5 of 512 pages differ" in text
    assert "control, two paused copies with no capture between them (emulator only): 3 of 512 pages differ" in text
    assert "side by side" in text and "never subtracted" in text
    measures = json.loads(out.read_text(encoding="utf-8"))
    assert measures["paused_before_and_after"]["pages_differing"] == 5
    assert measures["paused_before_and_after"]["first_sha256"] == hashlib.sha256(before.read_bytes()).hexdigest()
    assert measures["control_pair"]["pages_differing"] == 3
    assert measures["control_pair"]["second_sha256"] == hashlib.sha256(control_two.read_bytes()).hexdigest()
    assert "difference" not in measures  # the two counts are never subtracted into one figure
    ok, problems, _count = verify_case_log(tmp_path / "case")
    assert ok, problems
    plain = tmp_path / "plain.json"
    assert main(["acquire", "verify", str(image), "--out", str(plain)]) == 0
    measures = json.loads(plain.read_text(encoding="utf-8"))
    assert measures["paused_before_and_after"].startswith("not measured")
    assert measures["control_pair"].startswith("not measured")


def test_acquire_verify_refuses_a_copy_before_the_capture_without_the_copy_after(tmp_path, capsys):
    (tmp_path / "case").mkdir()
    source = synthetic_image(tmp_path / "source.lime")
    image, _log = logged(tmp_path / "case", source.read_bytes())
    assert main(["acquire", "verify", str(image), "--paused-before", str(source)]) == 2
    assert "--paused-before needs --paused" in capsys.readouterr().err
    assert main(["acquire", "verify", str(image), "--control", str(source), str(tmp_path / "absent.lime")]) == 2
    assert "is not a file" in capsys.readouterr().err


def test_the_report_rows_appear_only_for_a_measured_capture():
    assert runreport.measuring_rows(None) == []
    rows = dict(runreport.measuring_rows({
        "log": "acquisition_log.jsonl", "chunks": 3, "head_sha256": "ab" * 32, "keyed_hash": "none",
        "public_key_signature": "no public-key signature",
        "second_pass": {"changed": 4, "sampled_in_both": 100, "meaning": smear.UPPER_BOUND},
        "footprint_counters": {"before": {"MemFree": 5000}, "after": {"MemFree": 4000}, "note": "coarse"},
        "footprint_from_image": "not measured here"}))
    assert "4 of 100 sampled pages changed" in rows["Second pass (an upper bound on smear)"]
    assert "upper bound" in rows["Second pass (an upper bound on smear)"]
    assert rows["Footprint, from the phone's counters"].startswith("MemFree 5,000 kB before, 4,000 kB after")
    assert dict(runreport.measuring_rows({"second_pass": "not run"}))["Footprint, from the phone's counters"] == "not measured"


def test_the_wording_says_upper_bound_and_never_smear_measured():
    sources = [inspect.getsource(module) for module in (acqlog, smear, footprint, acquire, cli_capture)]
    sources.append(inspect.getsource(runreport.measuring_rows))
    for text in sources:
        assert "smear measured" not in text.lower()
        assert "measured smear" not in text.lower()
        assert "measures the smear" not in text.lower()
    assert "upper bound" in smear.UPPER_BOUND and "not the smear itself" in smear.UPPER_BOUND
    assert "upper bound" in inspect.getsource(cli_capture.add_acquire)
