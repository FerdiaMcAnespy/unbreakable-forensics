"""Writable-and-executable memory and the linker environment (unbreakableforensics/kernel/procenv.py, V4.4c)."""
import types

from unbreakableforensics.kernel import procenv, rammap, trust
from unbreakableforensics.kernel.tasks import Region


def process(pid, regions, mm=None):
    return types.SimpleNamespace(pid=pid, comm=f"p{pid}", mm=mm or pid * 0x1000, regions=regions)


def test_only_regions_both_writable_and_executable_are_listed():
    regions = [Region(0x1000, 0x2000, 0x5, "/system/lib64/libc.so"),   # r-x: normal code
               Region(0x2000, 0x3000, 0x3, "[anon:scudo]"),             # rw-: normal data
               Region(0x3000, 0x5000, 0x7, ""),                         # rwx with no file
               Region(0x5000, 0x6000, 0x7, "/data/local/tmp/x.so")]     # rwx from a file
    section, rows = procenv.wx_regions([process(700, regions)], show_paths=True)
    assert [(row["region"], row["perms"], row["bytes"]) for row in rows] == [("[anon]", "rwxp", 0x2000),
                                                                           ("/data/local/tmp/x.so", "rwxp", 0x1000)]
    assert section["status"] == "found an indicator" and section["counts"] == {"regions": 2, "file_backed": 1}
    assert all(row["explanation"] == procenv.NOT_EXPLAINED for row in rows)
    clean, rows = procenv.wx_regions([process(701, regions[:2])], show_paths=True)
    assert rows == [] and clean["status"] == "none found in what was read"


def test_the_linker_variables_are_parsed_as_getenv_does():
    env = ["PATH=/system/bin", "LD_PRELOAD=/data/local/tmp/hook.so", "LD_PRELOAD=/other.so",
           "LD_LIBRARY_PATH=/vendor/lib64:/odm/lib64", "LD_PRELOADX=no", "SECRET=never-read"]
    assert procenv.parse(env) == {"LD_PRELOAD": "/data/local/tmp/hook.so",
                                  "LD_LIBRARY_PATH": "/vendor/lib64:/odm/lib64"}


class Reader:
    o = {"env_start": 0x10, "env_end": 0x18}

    def __init__(self, environments):
        self.environments = environments

    def environment(self, process):
        return self.environments.get(process.pid, [])


def test_ld_preload_is_an_indicator_with_whether_the_library_is_mapped():
    hooked = process(700, [Region(0x1000, 0x2000, 0x5, "/data/local/tmp/hook.so")])
    quiet = process(701, [])
    reader = Reader({700: ["LD_PRELOAD=/data/local/tmp/hook.so /data/local/tmp/missing.so", "HOME=/x"],
                     701: ["LD_LIBRARY_PATH=/vendor/lib64"]})
    section, rows = procenv.linker_environment([hooked, quiet], reader, show_paths=True)
    preload = [(row["value"], row["mapped"]) for row in rows if row["variable"] == "LD_PRELOAD"]
    assert preload == [("/data/local/tmp/hook.so", True), ("/data/local/tmp/missing.so", False)]
    assert section["status"] == "found an indicator" and section["counts"]["preload_processes"] == 1
    assert section["counts"]["library_path_processes"] == 1
    assert not any("HOME" in str(row) or "/x" == row["value"] for row in rows)  # no other value is read out


def test_no_env_start_in_the_profile_gives_unknown():
    reader = Reader({})
    reader.o = {"env_start": None}
    section, rows = procenv.linker_environment([process(700, [])], reader, show_paths=True)
    assert section["status"] == "unknown" and rows == []


def test_both_checks_are_in_the_missing_document_and_capture_trust():
    missing = rammap.kernel_checks_missing()
    assert "writable_executable" in missing and "linker_environment" in missing
    assert {"writable_executable", "linker_environment"} <= set(trust.RESULT_RECORDS)
