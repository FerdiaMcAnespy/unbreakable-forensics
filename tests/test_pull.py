"""The hashed pull (collect/pull.py, milestone 2.8) against a stand-in phone."""
import csv
import hashlib
import shlex
import types

from unbreakableforensics.collect import pull


class FakePhone:
    """A phone with some files; records every command, and can change a file between hash and copy."""

    def __init__(self, files, changes=None):
        self.files, self.changes, self.commands = dict(files), dict(changes or {}), []

    def _path(self, command):
        return shlex.split(command)[1]  # sha256sum PATH, cat PATH, find PATH -type f

    def shell(self, command, root=False, check=True):
        self.commands.append(command)
        verb, path = command.split()[0], self._path(command)
        if verb == "sha256sum" and path in self.files:
            return types.SimpleNamespace(returncode=0, text=f"{hashlib.sha256(self.files[path]).hexdigest()}  {path}\n")
        if verb == "find":
            found = [p for p in self.files if p.startswith(path.rstrip("/") + "/")]
            return types.SimpleNamespace(returncode=0, text="\n".join(found) + "\n")
        return types.SimpleNamespace(returncode=1, text="")

    def exec_out(self, command, stdout_path, root=False, check=True):
        self.commands.append(command)
        path = self._path(command)
        data = self.changes.get(path, self.files.get(path, b""))
        with open(stdout_path, "wb") as handle:
            handle.write(data)
        return types.SimpleNamespace(returncode=0)


def row(kind, path, pid="700"):
    return {"pid": pid, "process": "app", "why_flagged": "x", "kind": kind, "path": path, "on_storage": "", "sha256": ""}


def test_each_file_is_hashed_on_the_phone_and_the_pc_and_only_read_only_commands_are_sent(tmp_path):
    phone = FakePhone({"/system/bin/app_process64": b"elf", "/data/data/app/db": b"rows", "/data/data/app/x/y": b"y"})
    rows = [row("program", "/system/bin/app_process64"), row("app data folder", "/data/data/app"),
            row("deleted or memory-only open file (not pullable by path)", "/memfd:jit (deleted)"),
            row("open file", "/data/data/app/gone")]
    summary = pull.pull(phone, rows, tmp_path / "out")
    assert summary["counts"] == {"files": 3, "match": 3, "differs": 0, "not_read": 1, "not_pullable": 1,
                                 "adb_errors": 0}
    assert all(command.split()[0] in pull.READ_ONLY for command in phone.commands)
    with open(tmp_path / "out" / "pull.csv", newline="", encoding="utf-8") as handle:
        written = {r["phone_path"]: r for r in csv.DictReader(handle)}
    db = written["/data/data/app/db"]
    assert db["result"] == "match" and db["phone_sha256"] == hashlib.sha256(b"rows").hexdigest()
    assert (tmp_path / "out" / db["local_path"]).read_bytes() == b"rows"
    assert written["/memfd:jit (deleted)"]["result"] == pull.NOT_PULLED


def test_a_file_that_changes_between_hash_and_copy_is_reported_as_differing(tmp_path):
    phone = FakePhone({"/data/data/app/db": b"before"}, changes={"/data/data/app/db": b"after"})
    summary = pull.pull(phone, [row("open file", "/data/data/app/db")], tmp_path / "out")
    assert summary["counts"]["differs"] == 1


def test_local_names_stay_inside_the_output_folder():
    name = pull._local_name("/../../etc/passwd")
    assert "/" not in name and "\\" not in name and not name.startswith(".")


def test_hostile_and_pseudo_file_paths_are_refused_without_a_command(tmp_path):
    phone = FakePhone({"/proc/kmsg": b"k"})
    rows = [row("open file", "/proc/kmsg"), row("app data folder", "/data/data/../.."),
            row("open file", "relative/path"), row("open file", "/sys/kernel/tracing/trace_pipe")]
    summary = pull.pull(phone, rows, tmp_path / "out")
    assert summary["counts"]["not_pullable"] == 4 and phone.commands == []


def test_an_adb_failure_part_way_keeps_the_record_and_stops_after_repeated_errors(tmp_path):
    class Breaking(FakePhone):
        def exec_out(self, command, stdout_path, root=False, check=True):
            if "/b" in command:
                raise RuntimeError("adb timed out")
            return super().exec_out(command, stdout_path, root, check)

    files = {f"/data/f{i}/b": b"x" for i in range(7)}
    files["/data/a"] = b"a"
    phone = Breaking(files)
    rows = [row("open file", "/data/a")] + [row("open file", path) for path in sorted(files) if path != "/data/a"]
    summary = pull.pull(phone, rows, tmp_path / "out")
    assert summary["counts"]["match"] == 1 and summary["counts"]["adb_errors"] == pull.STOP_AFTER_ERRORS
    assert any("stopped after" in note for note in summary["notes"])
    with open(tmp_path / "out" / "pull.csv", newline="", encoding="utf-8") as handle:
        assert len(list(csv.DictReader(handle))) == 1 + pull.STOP_AFTER_ERRORS
    assert "no write command was sent" in summary["written_on_phone"]


def test_a_phone_that_goes_offline_is_an_adb_error_not_an_unreadable_file(tmp_path):
    class Offline(FakePhone):
        def shell(self, command, root=False, check=True):
            self.commands.append(command)
            return types.SimpleNamespace(returncode=1, text="", error_text="error: device offline\n")

    rows = [row("open file", f"/data/data/app/f{index}") for index in range(7)]
    summary = pull.pull(Offline({}), rows, tmp_path / "out")
    assert summary["counts"]["adb_errors"] == pull.STOP_AFTER_ERRORS and summary["counts"]["not_read"] == 0
    assert any("stopped after" in note for note in summary["notes"])


def test_a_file_the_phone_cannot_hash_is_not_read_and_not_an_adb_error(tmp_path):
    class Refusing(FakePhone):
        def shell(self, command, root=False, check=True):
            self.commands.append(command)
            return types.SimpleNamespace(returncode=1, text="",
                                         error_text="sha256sum: /data/x: No such file or directory\n")

    summary = pull.pull(Refusing({}), [row("open file", "/data/x")], tmp_path / "out")
    assert summary["counts"]["not_read"] == 1 and summary["counts"]["adb_errors"] == 0


class DirectPhone(FakePhone):
    """A phone whose root tool keeps a BusyBox with dd iflag=direct. Paths in ``refused`` give EINVAL to a direct
    read (as erofs does); ``storage`` holds bytes a direct read returns where they differ from the cached bytes."""

    TOOL = "/data/adb/magisk/busybox"

    def __init__(self, files, refused=(), storage=None, has_tool=True):
        super().__init__(files)
        self.refused, self.storage, self.has_tool = set(refused), dict(storage or {}), has_tool

    def shell(self, command, root=False, check=True):
        if command.startswith("stat -c %s "):
            self.commands.append(command)
            path = shlex.split(command)[3]
            known = path in self.files
            text = f"{len(self.files[path])}\n" if known else ""
            return types.SimpleNamespace(returncode=0 if known else 1, text=text)
        if command.startswith("/data/adb/"):
            self.commands.append(command)
            if self.has_tool and command == f"{self.TOOL} dd --help 2>&1":
                return types.SimpleNamespace(returncode=1, text="[iflag=skip_bytes|count_bytes|fullblock|direct]\n")
            return types.SimpleNamespace(returncode=127, text="not found\n")
        return super().shell(command, root, check)

    def exec_out(self, command, stdout_path, root=False, check=True):
        if not command.startswith(self.TOOL):
            return super().exec_out(command, stdout_path, root, check)
        self.commands.append(command)
        path = shlex.split(command)[2][len("if="):]
        if path in self.refused:  # adb exec-out gives no exit status: a refusal arrives as an empty success
            open(stdout_path, "wb").close()
            return types.SimpleNamespace(returncode=0)
        with open(stdout_path, "wb") as handle:
            handle.write(self.storage.get(path, self.files[path]))
        return types.SimpleNamespace(returncode=0)


def read_rows(out):
    with open(out / "pull.csv", newline="", encoding="utf-8") as handle:
        return {r["phone_path"]: r for r in csv.DictReader(handle)}


def test_a_direct_pull_reads_past_the_cache_where_allowed_and_falls_back_with_the_reason(tmp_path):
    phone = DirectPhone({"/system/lib64/libc.so": b"system", "/data/app/x/base.apk": b"apk"},
                        refused={"/system/lib64/libc.so"})
    summary = pull.pull(phone, [row("program", "/system/lib64/libc.so"), row("open file", "/data/app/x/base.apk")],
                        tmp_path / "out", direct=True)
    written = read_rows(tmp_path / "out")
    assert written["/data/app/x/base.apk"]["read"] == pull.DIRECT
    assert written["/data/app/x/base.apk"]["result"] == "match"
    system = written["/system/lib64/libc.so"]
    assert system["read"].startswith(pull.THROUGH_CACHE) and "gave 0 of 6 bytes" in system["read"]
    assert system["result"] == "match" and (tmp_path / "out" / system["local_path"]).read_bytes() == b"system"
    assert summary["counts"]["match"] == 2 and sum(summary["reads"].values()) == 2
    assert all(command.split()[0] in pull.READ_ONLY for command in phone.commands)
    for command in phone.commands:
        if command.startswith(DirectPhone.TOOL):  # BusyBox only to ask dd for help or to read a file to stdout
            words = shlex.split(command)
            assert words[1] == "dd" and (words[2] == "--help" or (words[2].startswith("if=") and "iflag=direct" in words))
            assert not any(w.startswith("of=") for w in words)


def test_a_direct_read_that_differs_from_the_cached_hash_says_so(tmp_path):
    phone = DirectPhone({"/data/app/x/base.apk": b"cached"}, storage={"/data/app/x/base.apk": b"stored"})
    summary = pull.pull(phone, [row("open file", "/data/app/x/base.apk")], tmp_path / "out", direct=True)
    result = read_rows(tmp_path / "out")["/data/app/x/base.apk"]["result"]
    assert summary["counts"]["differs"] == 1 and "cache may differ from storage" in result


def test_without_a_direct_dd_every_file_is_read_through_the_cache_and_the_pull_says_why(tmp_path):
    phone = DirectPhone({"/data/app/x/base.apk": b"apk"}, has_tool=False)
    summary = pull.pull(phone, [row("open file", "/data/app/x/base.apk")], tmp_path / "out", direct=True)
    assert read_rows(tmp_path / "out")["/data/app/x/base.apk"]["read"] == pull.THROUGH_CACHE
    assert any("no dd with iflag=direct" in note for note in summary["notes"])
    plain = pull.pull(FakePhone({"/data/a": b"a"}), [row("open file", "/data/a")], tmp_path / "plain")
    assert read_rows(tmp_path / "plain")["/data/a"]["read"] == pull.THROUGH_CACHE and plain["notes"] == []
