"""Tests for the on-demand GUI updater (offline: urllib is replaced by stand-ins, no network)."""

from __future__ import annotations

import hashlib
import io
import json
from types import SimpleNamespace

from unbreakableforensics.gui import updater


REPO_PAGE = "https://github.com/FerdiaMcAnespy/unbreakable-forensics/releases"
DOWNLOAD = REPO_PAGE + "/download/"


def _release(tag="v1.9.0", assets=("UnbreakableForensics-Setup-1.9.0-abcdef1.exe", "SHA256SUMS"), **extra):
    """A stand-in for urllib.request.urlopen answering the public API's latest-release call, with no network."""
    seen = []

    def fake_open(request, timeout=None):
        seen.append((request, timeout))
        payload = dict({"tag_name": tag, "published_at": "2026-11-28T17:00:00Z",
                        "html_url": REPO_PAGE + "/tag/" + tag, "draft": False, "prerelease": False,
                        "assets": [{"name": name, "browser_download_url": DOWNLOAD + tag + "/" + name}
                                   for name in assets]}, **extra)
        return io.BytesIO(json.dumps(payload).encode("utf-8"))

    fake_open.seen = seen
    return fake_open


def test_the_repository_is_one_public_constant():
    assert updater.REPO == "FerdiaMcAnespy/unbreakable-forensics"
    assert updater.API_URL == "https://api.github.com/repos/FerdiaMcAnespy/unbreakable-forensics/releases/latest"
    assert updater.RELEASES_PAGE == REPO_PAGE


def test_check_latest_uses_the_public_api_without_gh_or_personal_details(monkeypatch):
    def no_gh(*_args, **_kwargs):
        raise AssertionError("the update check must not run gh or any other program")

    monkeypatch.setattr(updater.subprocess, "run", no_gh)
    opener = _release()
    updater.check_latest(installed_version="1.8.1", opener=opener)
    request, timeout = opener.seen[0]
    assert request.full_url == updater.API_URL
    assert request.get_method() == "GET" and request.data is None
    assert request.get_header("User-agent") == "UnbreakableForensics-update-check"
    assert {name.lower() for name, _ in request.header_items()} <= {"user-agent", "accept"}
    assert timeout is not None and timeout <= 15


def test_check_latest_asks_for_the_published_release_not_a_main_build():
    # finding 19: the updater named a release tag but took the newest main build's artefact
    same = updater.check_latest(installed_version="1.9.0", opener=_release())
    assert same.error == "" and same.update_available is False
    newer = updater.check_latest(installed_version="1.8.1", opener=_release())
    assert newer.error == "" and newer.update_available is True and newer.tag == "v1.9.0"
    assert newer.run_url == REPO_PAGE + "/tag/v1.9.0"


def test_offline_or_any_error_gives_the_plain_message_and_the_releases_page():
    def offline(_request, timeout=None):
        raise updater.urllib.error.URLError("no network")

    def garbage(_request, timeout=None):
        return io.BytesIO(b"<html>not json")

    for opener in (offline, garbage):
        result = updater.check_latest(installed_version="1.0.0", opener=opener)
        assert result.error == ("Could not check for updates. Your copy still works. "
                                "Check the releases page by hand.")
        assert result.update_available is False and result.run_url == REPO_PAGE


def test_a_release_without_a_setup_wizard_and_sums_or_a_pre_release_is_not_offered():
    for opener in (_release(assets=("SHA256SUMS",)), _release(assets=("UnbreakableForensics-Setup-1.9.0.exe",)),
                   _release(prerelease=True), _release(tag="nightly")):
        result = updater.check_latest(installed_version="1.0.0", opener=opener)
        assert result.error and result.update_available is False
        assert result.run_url.startswith(REPO_PAGE)


def _downloads(files):
    seen = []

    def fake_open(request, timeout=None):
        seen.append(request.full_url)
        assert request.get_header("User-agent") == "UnbreakableForensics-update-check"
        return io.BytesIO(files[request.full_url])

    fake_open.seen = seen
    return fake_open


def _offered(exe_bytes, sums_text, exe_name="UnbreakableForensics-Setup-1.10.0-abcdef1.exe"):
    tag = "v1.10.0"
    result = updater.check_latest(installed_version="1.9.0",
                                  opener=_release(tag=tag, assets=(exe_name, "SHA256SUMS")))
    files = {DOWNLOAD + tag + "/" + exe_name: exe_bytes,
             DOWNLOAD + tag + "/SHA256SUMS": sums_text.encode("ascii")}
    return result, files


def test_download_installer_verifies_sha256_against_the_release_sums(tmp_path):
    body = b"MZ fake installer"
    name = "UnbreakableForensics-Setup-1.10.0-abcdef1.exe"
    result, files = _offered(body, hashlib.sha256(body).hexdigest() + "  " + name + "\n")
    opener = _downloads(files)
    exe = updater.download_installer(result, dest_dir=tmp_path / "dl", opener=opener)
    assert exe.name == name and exe.read_bytes() == body
    assert opener.seen[0].endswith("/SHA256SUMS")


def test_download_installer_refuses_a_mismatched_hash_and_keeps_the_file(tmp_path):
    name = "UnbreakableForensics-Setup-1.10.0-abcdef1.exe"
    result, files = _offered(b"MZ tampered", "0" * 64 + "  " + name + "\n")
    try:
        updater.download_installer(result, dest_dir=tmp_path / "dl", opener=_downloads(files))
    except updater.InstallerRefused as exc:
        assert "does not match" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    assert (tmp_path / "dl" / name).exists()


def test_download_installer_refuses_an_address_outside_the_repository_s_releases(tmp_path):
    result = updater.UpdateCheck(repo=updater.REPO, installed_commit="", release_tag="v1.10.0",
                                 setup_url="https://example.invalid/UnbreakableForensics-Setup-1.10.0.exe",
                                 sums_url=DOWNLOAD + "v1.10.0/SHA256SUMS")
    try:
        updater.download_installer(result, dest_dir=tmp_path / "dl", opener=_downloads({}))
    except RuntimeError as exc:
        assert "releases" in str(exc)
    else:
        raise AssertionError("expected a refusal")


def test_launch_installer_passes_silent_flags(tmp_path):
    exe = tmp_path / "UnbreakableForensics-Setup-0.45.0.exe"
    exe.write_bytes(b"MZ")
    seen = []
    argv = updater.launch_installer(exe, silent=True, popen=lambda cmd: seen.append(cmd))
    assert seen == [argv]
    assert argv[0] == str(exe)
    assert "/SILENT" in argv
    assert "/CLOSEAPPLICATIONS" in argv
    assert "/RESTARTAPPLICATIONS" in argv


def _fake_runner(version):
    return _release(tag="v" + version, assets=(f"UnbreakableForensics-Setup-{version}-abcdef1.exe", "SHA256SUMS"))


def test_version_comparison_is_numeric():
    assert updater.is_newer("1.10.0", "1.9.0")
    assert not updater.is_newer("1.9.0", "1.10.0")
    assert not updater.is_newer("1.9.0", "1.9.0")
    assert not updater.is_newer("1.9", "1.9.0")
    assert not updater.is_newer("junk", "1.9.0")
    assert updater.is_newer("v6.10.0", "6.9.3")
    assert updater.is_newer("6.1.1", "6.1.0")


def test_older_build_is_not_offered():
    res = updater.check_latest(installed_version="1.8.1", opener=_fake_runner("1.7.0"))
    assert res.error == ""
    assert res.update_available is False


def test_newer_build_is_offered_with_tag():
    res = updater.check_latest(installed_version="1.9.0", opener=_fake_runner("1.10.0"))
    assert res.update_available is True
    assert res.tag == "v1.10.0"


def test_prompt_names_repository_tag_and_release_page():
    res = updater.UpdateCheck(repo="example/tool", installed_commit="1111111",
                              latest_commit="abcdef1234567890", latest_version="1.10.0",
                              created_at="2026-11-28T17:00:00Z", update_available=True,
                              run_url="https://github.com/example/tool/releases/tag/v1.10.0")
    text = updater.update_prompt_text(res, "unbreakableforensics 1.9.0 (1111111)")
    assert "example/tool" in text
    assert "v1.10.0" in text
    assert "https://github.com/example/tool/releases/tag/v1.10.0" in text


def _exe(tmp_path):
    exe = tmp_path / "UnbreakableForensics-Setup-1.10.0-abcdef1.exe"
    exe.write_bytes(b"MZ fake installer")
    return exe


def test_missing_hash_file_refuses_and_keeps_file(tmp_path):
    exe = _exe(tmp_path)
    try:
        updater.verify_installer_hash(exe)
    except updater.InstallerRefused as exc:
        assert "no SHA-256" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    assert exe.exists()


def test_mismatched_hash_refuses_and_keeps_file(tmp_path):
    exe = _exe(tmp_path)
    (tmp_path / "SHA256SUMS").write_text("0" * 64 + "  " + exe.name + "\n", encoding="ascii")
    try:
        updater.verify_installer_hash(exe)
    except updater.InstallerRefused as exc:
        assert "does not match" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    assert exe.exists()


def test_matching_hash_in_sums_file_proceeds_to_launch(tmp_path):
    import hashlib
    exe = _exe(tmp_path)
    good = hashlib.sha256(exe.read_bytes()).hexdigest()
    (tmp_path / "SHA256SUMS").write_text(f"{good}  {exe.name}\n", encoding="ascii")
    assert updater.verify_installer_hash(exe) == good
    seen = []
    updater.launch_installer(exe, popen=lambda cmd: seen.append(cmd))
    assert seen


def test_matching_sidecar_sha256_is_accepted(tmp_path):
    import hashlib
    exe = _exe(tmp_path)
    good = hashlib.sha256(exe.read_bytes()).hexdigest()
    (tmp_path / (exe.name + ".sha256")).write_text(good + "\n", encoding="ascii")
    assert updater.verify_installer_hash(exe) == good


def test_a_file_name_with_quotes_stays_one_powershell_string(tmp_path):
    # finding 19: the name went into a single-quoted PowerShell string unescaped
    seen = []

    def fake_run(cmd, **_kwargs):
        seen.append(cmd)
        return SimpleNamespace(returncode=0, stdout="Valid\n", stderr="")

    name = tmp_path / "it's \u2019x.exe"
    assert updater.signature_status(name, runner=fake_run, platform="win32") == "signed"
    script = seen[0][-1]
    assert script == "(Get-AuthenticodeSignature -LiteralPath " + updater.ps_quote(str(name)) + ").Status"
    assert "it''s \u2019\u2019x.exe'" in script


def test_signature_status_reports_unsigned_on_windows(tmp_path):
    def fake_run(cmd, **_kwargs):
        return SimpleNamespace(returncode=0, stdout="NotSigned\n", stderr="")
    exe = _exe(tmp_path)
    assert updater.signature_status(exe, runner=fake_run, platform="win32") == "unsigned"
    assert updater.signature_status(exe, runner=fake_run, platform="linux") == "unknown"
