"""The separate reference fetch command, tested offline: the network layer is always stubbed.

No test here makes a real request. Every fixture is a few synthetic bytes.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import pathlib
import socket
import sys
import urllib.request

import pytest

from unbreakableforensics import cli, fetchref
from unbreakableforensics.kernel import cleanref

import clean_kernel_fixture as fx
import kernel_text_fixture as kt
from test_kernel_textcmp import LDR_X17_8, BR_X17, booted, put, standard
from test_kernel_textcmp_cli import recording_stub, image as lime_image

BUILD = "13202960"


def elf_header(bits=2, endian=1, machine=183):
    """A synthetic 64-byte ELF header; machine 183 is AArch64."""
    return (b"\x7fELF" + bytes([bits, endian, 1]) + bytes(9) + (2).to_bytes(2, "little")
            + machine.to_bytes(2, "little") + bytes(40))


def padded(header, size=fetchref.MIN_VMLINUX_BYTES + 64):
    return header + b"synthetic padding " * ((size - len(header)) // 18 + 1)


HTML_PAGE = b"<html><head><title>Artifact Viewer</title></head><body></body></html>\n" * 50
VMLINUX_BYTES = padded(elf_header())
MAP_BYTES = b"ffffffc008000000 T _text\n"
PACKAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent / "unbreakableforensics"


class FakeResponse:
    def __init__(self, url, data, declared=None, fail_after=None):
        self._url = url
        self._data = data
        self._pos = 0
        self._fail_after = fail_after
        self.headers = {} if declared is False else {"Content-Length": str(len(data) if declared is None else declared)}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def geturl(self):
        return self._url

    def read(self, n=-1):
        if self._fail_after is not None and self._pos >= self._fail_after:
            raise ConnectionResetError("connection reset")
        end = len(self._data) if n < 0 else self._pos + n
        if self._fail_after is not None:
            end = min(end, self._fail_after)
        block = self._data[self._pos:end]
        self._pos = end
        return block


class Network:
    """Stand-in for fetchref._urlopen that records every request."""

    def __init__(self, bodies=None, **options):
        self.requests = []
        self.bodies = bodies or {"vmlinux": VMLINUX_BYTES, "System.map": MAP_BYTES}
        self.options = options

    def __call__(self, request, timeout):
        self.requests.append(request)
        name = request.full_url.rsplit("/", 1)[1]
        options = self.options.get(name, {})
        return FakeResponse(options.pop("url", request.full_url), self.bodies[name], **options)


def stub(monkeypatch, **kwargs):
    network = Network(**kwargs)
    monkeypatch.setattr(fetchref, "_urlopen", network)
    return network


def forbid_network(monkeypatch, calls):
    """Make any real network use fail the test, and record it."""
    def refuse(*args, **kwargs):
        calls.append("network call")
        raise AssertionError("the network was used")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", refuse)
    monkeypatch.setattr(fetchref, "_urlopen", refuse)


def test_only_the_build_identifier_appears_in_any_request(tmp_path, monkeypatch):
    network = stub(monkeypatch)
    out = tmp_path / "cache"
    banner = ("Linux version 6.1.124-android14-11-g8d713f9e8e7b-ab13202960 (kleaf@build) (clang) "
              "#1 SMP PREEMPT Tue Jan 7 2025")
    assert cli.main(["fetch-reference", "--build", banner, "--out", str(out)]) == 0
    assert len(network.requests) == 2
    for request in network.requests:
        assert request.get_method() == "GET"
        assert request.data is None
        assert request.full_url.startswith("https://ci.android.com/builds/submitted/13202960/kernel_aarch64/latest/raw/")
        assert request.full_url.rsplit("/", 1)[1] in ("vmlinux", "System.map")
        assert dict(request.header_items()) == {"User-agent": fetchref.USER_AGENT}
        assert "Linux version" not in request.full_url and "kleaf" not in request.full_url
    assert fetchref.USER_AGENT == "reference-fetch"


def test_hashes_sizes_and_index_are_written_correctly(tmp_path, monkeypatch):
    stub(monkeypatch)
    out = tmp_path / "cache"
    assert cli.main(["fetch-reference", "--build", BUILD, "--out", str(out)]) == 0
    assert (out / "vmlinux").read_bytes() == VMLINUX_BYTES
    assert (out / "System.map").read_bytes() == MAP_BYTES
    index = json.loads((out / fetchref.INDEX_NAME).read_text(encoding="utf-8"))
    assert index["format"] == "unbreakableforensics-reference-fetch/1"
    assert index["identifier_sent"] == BUILD
    assert index["complete"] is True
    rows = {row["name"]: row for row in index["files"]}
    assert rows["vmlinux"]["size"] == len(VMLINUX_BYTES)
    assert rows["vmlinux"]["sha256"] == hashlib.sha256(VMLINUX_BYTES).hexdigest()
    assert rows["System.map"]["sha256"] == hashlib.sha256(MAP_BYTES).hexdigest()
    assert rows["vmlinux"]["source_url"] == f"https://ci.android.com/builds/submitted/{BUILD}/kernel_aarch64/latest/raw/vmlinux"
    assert rows["vmlinux"]["state"] == "complete"
    assert rows["vmlinux"]["fetched_utc"].endswith("Z")
    assert sorted(path.name for path in out.iterdir()) == ["System.map", fetchref.INDEX_NAME, "vmlinux"]


def test_an_existing_output_folder_is_refused_and_untouched(tmp_path, monkeypatch, capsys):
    network = stub(monkeypatch)
    out = tmp_path / "cache"
    out.mkdir()
    (out / "earlier.txt").write_text("earlier", encoding="ascii")
    assert cli.main(["fetch-reference", "--build", BUILD, "--out", str(out)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert network.requests == []
    assert [path.name for path in out.iterdir()] == ["earlier.txt"]


def test_an_empty_existing_output_folder_is_also_refused(tmp_path, monkeypatch):
    network = stub(monkeypatch)
    out = tmp_path / "cache"
    out.mkdir()
    assert cli.main(["fetch-reference", "--build", BUILD, "--out", str(out)]) == 2
    assert network.requests == []


def test_there_is_no_overwrite_option(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["fetch-reference", "--build", BUILD, "--out", str(tmp_path / "o"), "--overwrite"])


def test_a_vendor_build_with_no_official_source_makes_no_request(tmp_path, monkeypatch, capsys):
    network = stub(monkeypatch)
    out = tmp_path / "cache"
    release = "5.15.197-android13-8-o-01214-gbee5b6ef6244"
    assert cli.main(["fetch-reference", "--build", release, "--out", str(out)]) == 1
    assert "no official source" in capsys.readouterr().err
    assert network.requests == []
    assert not out.exists()


def test_a_build_id_inside_another_word_is_not_taken_as_a_google_build(tmp_path, monkeypatch):
    network = stub(monkeypatch)
    assert cli.main(["fetch-reference", "--build", "6.1.0-abc123-ab12x", "--out", str(tmp_path / "c")]) == 1
    assert network.requests == []


def test_a_truncated_download_leaves_no_complete_file(tmp_path, monkeypatch):
    stub(monkeypatch, vmlinux={"declared": len(VMLINUX_BYTES) + 500})
    out = tmp_path / "cache"
    assert cli.main(["fetch-reference", "--build", BUILD, "--out", str(out)]) == 1
    assert not (out / "vmlinux").exists()
    assert not (out / "vmlinux.part").exists()
    index = json.loads((out / fetchref.INDEX_NAME).read_text(encoding="utf-8"))
    rows = {row["name"]: row for row in index["files"]}
    assert index["complete"] is False
    assert rows["vmlinux"]["state"] == "failed" and "truncated" in rows["vmlinux"]["reason"]
    assert "sha256" not in rows["vmlinux"]
    assert rows["System.map"]["state"] == "complete"


def test_a_connection_that_breaks_part_way_leaves_no_file(tmp_path, monkeypatch):
    stub(monkeypatch, vmlinux={"fail_after": 100})
    out = tmp_path / "cache"
    assert cli.main(["fetch-reference", "--build", BUILD, "--out", str(out)]) == 1
    assert not (out / "vmlinux").exists()
    assert not (out / "vmlinux.part").exists()
    index = json.loads((out / fetchref.INDEX_NAME).read_text(encoding="utf-8"))
    assert {row["name"]: row["state"] for row in index["files"]}["vmlinux"] == "failed"


def test_a_failed_request_is_recorded_as_failed(tmp_path, monkeypatch):
    def refuse(request, timeout):
        raise OSError("name resolution failed")

    monkeypatch.setattr(fetchref, "_urlopen", refuse)
    out = tmp_path / "cache"
    assert cli.main(["fetch-reference", "--build", BUILD, "--out", str(out)]) == 1
    assert sorted(path.name for path in out.iterdir()) == [fetchref.INDEX_NAME]
    index = json.loads((out / fetchref.INDEX_NAME).read_text(encoding="utf-8"))
    assert index["complete"] is False


def test_an_answer_from_an_unofficial_host_is_refused(tmp_path, monkeypatch):
    stub(monkeypatch, vmlinux={"url": "https://example.invalid/vmlinux"})
    out = tmp_path / "cache"
    assert cli.main(["fetch-reference", "--build", BUILD, "--out", str(out)]) == 1
    assert not (out / "vmlinux").exists() and not (out / "vmlinux.part").exists()


def test_a_redirect_off_the_official_hosts_or_to_http_is_refused():
    handler = fetchref._OfficialRedirects()
    request = urllib.request.Request("https://ci.android.com/builds/x")
    with pytest.raises(Exception):
        handler.redirect_request(request, None, 302, "Found", {}, "https://example.invalid/file")
    with pytest.raises(Exception):
        handler.redirect_request(request, None, 302, "Found", {}, "http://ci.android.com/file")
    assert fetchref.host_is_official("https://ci.android.com/a")
    assert not fetchref.host_is_official("https://evilandroid.com/a")


def test_the_dry_run_prints_the_addresses_and_makes_no_request(tmp_path, monkeypatch, capsys):
    network = stub(monkeypatch)
    out = tmp_path / "cache"
    assert cli.main(["fetch-reference", "--build", BUILD, "--out", str(out), "--dry-run"]) == 0
    text = capsys.readouterr().out
    assert "no request was made" in text and f"/{BUILD}/" in text
    assert network.requests == []
    assert not out.exists()


def test_tls_verification_is_never_disabled():
    source = (PACKAGE_ROOT / "fetchref.py").read_text(encoding="ascii")
    for word in ("CERT_NONE", "_create_unverified_context", "check_hostname", "verify=False"):
        assert word not in source
    assert "context=" not in source


def test_no_analysis_module_imports_the_fetch_code():
    for path in sorted(PACKAGE_ROOT.rglob("*.py")):
        if path.name == "fetchref.py":
            continue
        text = path.read_text(encoding="utf-8")
        if path.relative_to(PACKAGE_ROOT).as_posix() == "cli/online.py":
            # the one place that names it is the command's own function, as a late import (cli.py until F4.0)
            assert text.count("fetchref") == text.count("from .. import fetchref") + text.count("fetchref.")
            assert "import fetchref" not in text.split("def cmd_fetch_reference")[0]
            continue
        assert "fetchref" not in text, path.name


def test_ram_map_makes_no_network_call_and_does_not_load_the_fetch_code(tmp_path, monkeypatch):
    sys.modules.pop("unbreakableforensics.fetchref", None)
    calls = []
    forbid_network(monkeypatch, calls)
    kernel = standard()
    kernel.finish()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BR_X17, 0x06000040, 0xFFFFFFC0)
    refs = tmp_path / "refs"
    refs.mkdir()
    kernel.load(refs).close()
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)
    recording_stub(monkeypatch, [], kernel, ram)
    out = tmp_path / "map"
    code = cli.main(["ram-map", str(lime_image(tmp_path)), "--out", str(out), "--quiet",
                     "--clean-kernel", str(refs / "Image"), "--clean-system-map", str(refs / "System.map")])
    assert code == 0
    assert calls == []
    assert "unbreakableforensics.fetchref" not in sys.modules


def test_clean_kernel_makes_no_network_call_and_does_not_load_the_fetch_code(tmp_path, monkeypatch):
    sys.modules.pop("unbreakableforensics.fetchref", None)
    calls = []
    forbid_network(monkeypatch, calls)
    vm = tmp_path / "vmlinux"
    vm.write_bytes(fx.vmlinux())
    out = tmp_path / "ref"
    assert cli.main(["clean-kernel", "--clean-kernel", str(vm), "--out", str(out)]) == 0
    assert calls == []
    assert "unbreakableforensics.fetchref" not in sys.modules


def refused_files(tmp_path, monkeypatch, bodies):
    stub(monkeypatch, bodies=bodies)
    out = tmp_path / "cache"
    code = cli.main(["fetch-reference", "--build", BUILD, "--out", str(out)])
    index = json.loads((out / fetchref.INDEX_NAME).read_text(encoding="utf-8"))
    return code, out, index, {row["name"]: row for row in index["files"]}


def test_an_html_page_served_for_vmlinux_is_refused_and_leaves_no_file(tmp_path, monkeypatch):
    code, out, index, rows = refused_files(tmp_path, monkeypatch, {"vmlinux": HTML_PAGE, "System.map": MAP_BYTES})
    assert code == 1
    assert not (out / "vmlinux").exists() and not (out / "vmlinux.part").exists()
    assert index["complete"] is False
    assert rows["vmlinux"]["state"] == "failed"
    assert rows["vmlinux"]["reason"] == "not an ELF vmlinux for AArch64"
    assert "sha256" not in rows["vmlinux"]
    assert rows["System.map"]["state"] == "complete"


def test_an_html_page_served_for_system_map_is_refused(tmp_path, monkeypatch):
    code, out, index, rows = refused_files(tmp_path, monkeypatch, {"vmlinux": VMLINUX_BYTES, "System.map": HTML_PAGE})
    assert code == 1
    assert not (out / "System.map").exists() and not (out / "System.map.part").exists()
    assert rows["System.map"]["state"] == "failed"
    assert rows["System.map"]["reason"] == "looks like an HTML page, not a System.map"
    assert rows["vmlinux"]["state"] == "complete"


def test_a_system_map_with_an_html_tag_after_leading_text_is_refused(tmp_path, monkeypatch):
    body = MAP_BYTES + b"<HTML><body>sorry</body></HTML>\n"
    code, out, index, rows = refused_files(tmp_path, monkeypatch, {"vmlinux": VMLINUX_BYTES, "System.map": body})
    assert code == 1
    assert rows["System.map"]["state"] == "failed"
    assert not (out / "System.map").exists()


def test_a_valid_small_synthetic_aarch64_elf_padded_past_the_minimum_is_accepted(tmp_path, monkeypatch):
    code, out, index, rows = refused_files(tmp_path, monkeypatch, {"vmlinux": padded(elf_header(), 1024 * 1024 + 1),
                                                                   "System.map": MAP_BYTES})
    assert code == 0
    assert index["complete"] is True
    assert rows["vmlinux"]["state"] == "complete"
    assert (out / "vmlinux").exists() and not (out / "vmlinux.part").exists()


def test_a_32_bit_elf_is_refused(tmp_path, monkeypatch):
    code, out, index, rows = refused_files(tmp_path, monkeypatch,
                                           {"vmlinux": padded(elf_header(bits=1)), "System.map": MAP_BYTES})
    assert code == 1
    assert rows["vmlinux"]["reason"] == "not an ELF vmlinux for AArch64"
    assert not (out / "vmlinux").exists() and not (out / "vmlinux.part").exists()


def test_an_x86_64_elf_is_refused(tmp_path, monkeypatch):
    code, out, index, rows = refused_files(tmp_path, monkeypatch,
                                           {"vmlinux": padded(elf_header(machine=62)), "System.map": MAP_BYTES})
    assert code == 1
    assert rows["vmlinux"]["reason"] == "not an ELF vmlinux for AArch64"
    assert not (out / "vmlinux").exists()


def test_a_big_endian_elf_is_refused(tmp_path, monkeypatch):
    code, out, index, rows = refused_files(tmp_path, monkeypatch,
                                           {"vmlinux": padded(elf_header(endian=2)), "System.map": MAP_BYTES})
    assert code == 1
    assert rows["vmlinux"]["state"] == "failed"


def test_an_aarch64_elf_smaller_than_the_minimum_is_refused(tmp_path, monkeypatch):
    small = padded(elf_header(), 4096)
    code, out, index, rows = refused_files(tmp_path, monkeypatch, {"vmlinux": small, "System.map": MAP_BYTES})
    assert code == 1
    assert rows["vmlinux"]["state"] == "failed" and "minimum" in rows["vmlinux"]["reason"]
    assert not (out / "vmlinux").exists() and not (out / "vmlinux.part").exists()


def test_a_valid_system_map_text_is_accepted(tmp_path, monkeypatch):
    body = (b"\nffffffc008000000 T _text\nffffffc008010000 t do_one\nffffffc008020000 D some_data\n"
            b"ffffffc008030000 b __bss_stop\n")
    code, out, index, rows = refused_files(tmp_path, monkeypatch, {"vmlinux": VMLINUX_BYTES, "System.map": body})
    assert code == 0
    assert (out / "System.map").read_bytes() == body


def test_a_text_file_that_is_not_in_system_map_form_is_refused(tmp_path, monkeypatch):
    code, out, index, rows = refused_files(tmp_path, monkeypatch,
                                           {"vmlinux": VMLINUX_BYTES, "System.map": b"hello world\nthis is not a map\n"})
    assert code == 1
    assert rows["System.map"]["state"] == "failed"
    assert not (out / "System.map").exists() and not (out / "System.map.part").exists()


def test_a_signed_storage_address_is_followed_and_its_keys_are_never_recorded(tmp_path, monkeypatch):
    signed = ("https://storage.googleapis.com/android-build/builds/x/13202960/abc/0/vmlinux"
              "?GoogleAccessId=someone&Expires=1&Signature=SECRETSIGNATURE")
    stub(monkeypatch, vmlinux={"url": signed})
    out = tmp_path / "fetched"
    fetchref.fetch(BUILD, out)
    text = (out / fetchref.INDEX_NAME).read_text(encoding="utf-8")
    index = json.loads(text)
    rows = {row["name"]: row for row in index["files"]}
    assert rows["vmlinux"]["state"] == "complete"
    assert rows["vmlinux"]["served_from"] == "https://storage.googleapis.com/android-build/builds/x/13202960/abc/0/vmlinux"
    assert "Signature" not in text
    assert "GoogleAccessId" not in text
    assert "SECRETSIGNATURE" not in text


def test_hosts_other_than_ci_android_and_google_storage_are_not_official():
    assert fetchref.host_is_official("https://storage.googleapis.com/android-build/x")
    assert not fetchref.host_is_official("https://www.googleapis.com/x")
    assert not fetchref.host_is_official("https://googleusercontent.com/x")
    assert not fetchref.host_is_official("https://source.android.com/x")


def test_the_x86_64_target_asks_for_its_own_files_and_takes_only_an_x86_64_vmlinux(tmp_path, monkeypatch):
    network = stub(monkeypatch, bodies={"vmlinux": padded(elf_header(machine=62)), "System.map": MAP_BYTES})
    out = tmp_path / "cache"
    assert cli.main(["fetch-reference", "--build", BUILD, "--target", "kernel_x86_64", "--out", str(out)]) == 0
    assert all(f"/{BUILD}/kernel_x86_64/latest/raw/" in r.full_url for r in network.requests)
    index = json.loads((out / fetchref.INDEX_NAME).read_text(encoding="utf-8"))
    assert index["complete"] is True and index["target"] == "kernel_x86_64" and "x86_64 ELF" in index["note"]
    stub(monkeypatch)  # an AArch64 vmlinux served for the x86_64 target
    assert cli.main(["fetch-reference", "--build", BUILD, "--target", "kernel_x86_64", "--out", str(tmp_path / "b")]) == 1
    rows = {r["name"]: r for r in json.loads((tmp_path / "b" / fetchref.INDEX_NAME).read_text(encoding="utf-8"))["files"]}
    assert rows["vmlinux"]["reason"] == "not an ELF vmlinux for x86_64" and not (tmp_path / "b" / "vmlinux").exists()
    assert "/kernel_virt_x86_64/" in fetchref.artifact_url(BUILD, "vmlinux", "kernel_virt_x86_64")
    with pytest.raises(fetchref.FetchError):
        fetchref.artifact_url(BUILD, "vmlinux", "kernel_x86_64/../x")
