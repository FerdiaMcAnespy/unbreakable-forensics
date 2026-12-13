import hashlib
import json

from unbreakableforensics.caselog import CaseLog, verify
from unbreakableforensics.integrity import check_sidecars, hash_file, read_sidecar, save_sidecars, write_sidecar


def test_hash_file_matches_hashlib(tmp_path):
    path = tmp_path / "blob.bin"
    data = bytes(range(256)) * 40000  # larger than one read block
    path.write_bytes(data)
    calls = []
    hashes = hash_file(path, ("sha256", "md5", "sha1"), progress=lambda done, total: calls.append((done, total)))
    assert hashes["sha256"] == hashlib.sha256(data).hexdigest()
    assert hashes["md5"] == hashlib.md5(data).hexdigest()
    assert hashes["sha1"] == hashlib.sha1(data).hexdigest()
    assert calls[-1] == (len(data), len(data))


def test_sidecars_match_mismatch_and_formats(tmp_path):
    image = tmp_path / "ram.lime"
    image.write_bytes(b"memory")
    digest = hashlib.sha256(b"memory").hexdigest()
    write_sidecar(image, "sha256", digest)
    assert check_sidecars(image, {"sha256": digest})[0]["match"] is True
    # sha256sum style, upper case, with a file name after the digest
    (tmp_path / "ram.lime.md5").write_text(hashlib.md5(b"memory").hexdigest().upper() + "  ram.lime\n")
    results = {r["algorithm"]: r for r in check_sidecars(image, {"sha256": digest})}
    assert results["md5"]["match"] is True
    # a sidecar is never replaced by write_sidecar, so the mismatch is written by hand
    (tmp_path / "ram.lime.sha256").write_text("0" * 64 + "\n")
    assert check_sidecars(image, {"sha256": digest})[0]["match"] is False
    (tmp_path / "bad.sha256").write_text("not a digest")
    assert read_sidecar(tmp_path / "bad.sha256", "sha256") is None


def test_save_sidecars_writes_missing_and_never_overwrites(tmp_path):
    image = tmp_path / "ram.lime"
    image.write_bytes(b"memory")
    sha = hashlib.sha256(b"memory").hexdigest()
    md5 = hashlib.md5(b"memory").hexdigest()
    # A matching md5 sidecar is already there; the sha256 sidecar is missing.
    write_sidecar(image, "md5", md5)
    results = {r["algorithm"]: r for r in save_sidecars(image, {"sha256": sha, "md5": md5})}
    assert results["sha256"]["action"] == "written"
    assert results["md5"]["action"] == "already there and matches"
    assert read_sidecar(tmp_path / "ram.lime.sha256", "sha256") == sha
    # Running it again changes nothing: both now match.
    results = {r["algorithm"]: r for r in save_sidecars(image, {"sha256": sha, "md5": md5})}
    assert all(r["action"] == "already there and matches" for r in results.values())
    # A sidecar that does not match the image is reported and left exactly as it was.
    (tmp_path / "ram.lime.sha256").write_text("1" * 64 + "\n")
    results = {r["algorithm"]: r for r in save_sidecars(image, {"sha256": sha, "md5": md5})}
    assert results["sha256"]["action"] == "NOT overwritten (does not match)"
    assert read_sidecar(tmp_path / "ram.lime.sha256", "sha256") == "1" * 64


def test_case_log_chain_and_tamper_detection(tmp_path):
    log = CaseLog(tmp_path)
    first = log.append("scan-start", sha256="a" * 64)
    second = log.append("scan-finish", unchanged=True)
    assert second["prev_sha256"] == first["entry_sha256"]
    assert second["seq"] == 2
    ok, problems, count = verify(tmp_path)
    assert ok and not problems and count == 2

    lines = log.path.read_text(encoding="utf-8").splitlines()
    edited = json.loads(lines[0])
    edited["sha256"] = "b" * 64
    log.path.write_text(json.dumps(edited, sort_keys=True) + "\n" + lines[1] + "\n")
    ok, problems, _ = verify(log.path)
    assert not ok and any("entry_sha256" in p for p in problems)

    log.path.write_text(lines[1] + "\n")  # first entry deleted
    ok, problems, _ = verify(tmp_path)
    assert not ok and any("sequence" in p for p in problems) and any("prev_sha256" in p for p in problems)


def test_verify_missing_log(tmp_path):
    ok, problems, count = verify(tmp_path)
    assert not ok and count == 0 and "does not exist" in problems[0]


def test_shareable_copy_withholds_the_user_and_home_folders_and_leaves_the_log_alone(tmp_path, monkeypatch):
    from unbreakableforensics import caselog

    monkeypatch.setattr(caselog, "_user", lambda: "someone")
    # synthetic home folders of a made-up user, built so the privacy check's path pattern is not written out
    windows, posix = "C:\\" + "Users\\someone", "/" + "home/someone"
    monkeypatch.setattr(caselog.sys, "argv", ["uf", "survey", windows + "\\caps\\ram.lime"])
    log = CaseLog(tmp_path / "case")
    log.append("survey-start", image=windows.replace("\\", "/") + "/caps/ram.lime", notes=[posix + "/x", "D:\\data"])
    original = log.path.read_bytes()
    out = tmp_path / "shown.jsonl"
    assert caselog.shareable_copy(tmp_path / "case", out) == 1
    text = out.read_text(encoding="ascii")
    assert "someone" not in text
    header, entry = [json.loads(line) for line in text.splitlines()]
    assert header["withheld"] == ["user", "examiner", "home folders in paths"]
    assert entry["user"] == "withheld"
    assert entry["argv"] == ["survey", "%USERPROFILE%\\caps\\ram.lime"]
    assert entry["image"] == "%USERPROFILE%/caps/ram.lime"
    assert entry["notes"] == ["%USERPROFILE%/x", "D:\\data"]
    assert log.path.read_bytes() == original  # the full log is the evidence and stays as it was
    try:
        caselog.shareable_copy(tmp_path / "case", out)
    except FileExistsError as error:
        assert "never overwritten" in str(error)
    else:
        raise AssertionError("an existing copy was overwritten")
