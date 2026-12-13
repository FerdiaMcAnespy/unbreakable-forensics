"""The handover to an external tool: prepared and printed, then started and recorded, following .

Tool paths come only from a settings file I fill in myself (``reverse-tools.json``, beside the GUI's settings; the
environment variable ``UF_REVERSE_TOOLS`` names another file, for tests). The tool never searches ``PATH`` and never
downloads a tool. ``check()`` reads each configured path without starting anything: it checks the path is a regular
file, takes its SHA-256 and reads the version from a file beside the program:

- Ghidra: ``analyzeHeadless`` sits in the release's ``support`` folder and the release's ``Ghidra/application.properties``
  holds ``application.version=`` (read in the Ghidra 12.2 release on my PC);
- JADX: the release's ``lib`` folder holds ``jadx-<version>-all.jar`` (``jadx-1.5.7-all.jar`` in the JADX 1.5.7
  release on my PC);
- Java: the JDK's ``release`` file holds ``JAVA_VERSION="..."``.

``prepare()`` makes a new job folder for one code object of a triage folder (``reverse-process``): it checks the triage
folder and the export against their ``SHA256SUMS``, copies the object's bytes into ``input/`` under a name made from
its address (never a name from the capture), marks the copy read-only, hashes it, and builds the command from a
fixed template as a list of arguments. Nothing from the capture is ever an argument. ``job.json`` records the command
with the program's file name only (not its full path, which could hold my user profile path) and the job folder as
``<job>``. With ``--dry-run`` nothing is started: the command is printed for me to run by hand.

``run()`` starts a prepared job (section 2.5, steps 5 to 7): the program's SHA-256 must still be the one recorded,
standard input is closed, the job folder is the working directory, the environment is cut down to a short named list
(the Java folder from the settings as ``JAVA_HOME``, and a temporary and a home folder inside the job folder), the
program's output goes to two files under ``logs`` with a size limit, and there is a time limit. On the limit, or on
Ctrl+C, the process and its children are stopped (``taskkill /T /F`` on Windows, the process group elsewhere).
Afterwards the input copy is hashed again, every file the program wrote is hashed into ``SHA256SUMS``, and
``job.json`` records how it ended. Ghidra writes my PC's library path and Windows user name into its log and project
, so ``job.json`` says the folder stays on this PC.

Templates (Ghidra's options from ``support/analyzeHeadlessREADME.md`` in the Ghidra 12.2 release, whose zip's
SHA-256 is recorded in an earlier session):

- Ghidra, for an ELF image or any arm64 code: the object as a raw binary (``BinaryLoader``) in language
  ``AARCH64:LE:64:v8A`` at its own virtual address (``-loader-baseAddr``), as in an earlier session, with a time limit
  and a CPU limit, then the tool's own script ``ghidra_scripts/UFExport.java`` (decision 11), which writes
  ``<job>/output/ghidra.json``: the functions, imports and strings, and the strings holding a name of the API table
  (``input/api-names.txt``, written from ``sensitive_apis.ROWS``). ``job.json`` records the script folder as
  ``<scripts>`` and the script's SHA-256; a run refuses a script that has changed since. A DEX is refused for Ghidra here: its loader is confirmed.
- JADX, for a whole DEX only: ``jadx -d <job>/output/jadx --no-res --log-level error -j 2
  -Pdex-input.verify-checksum=no <job>/input/<file>``. JADX 1.5.7 refuses a DEX whose Adler-32 checksum does not
  match, and a DEX copied from memory with a page not present, or changed in memory, is the case that
  matters here; so JADX's own check is off and ``job.json`` records whether the checksum matches. Two threads, as
  Ghidra's ``-max-cpu``.

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import zlib
from pathlib import Path

from . import sensitive_apis
from . import triage as triage_mod
from .. import jsonfile

FORMAT = "unbreakableforensics-reverse-job/1"
TOOLS = ("ghidra", "jadx", "java")
MAX_INPUT = 256 * 1024 * 1024
GHIDRA_LANGUAGE = "AARCH64:LE:64:v8A"
GHIDRA_TIMEOUT_SECONDS = 1800
GHIDRA_MAX_CPU = 2
JADX_THREADS = 2
SCRIPTS = Path(__file__).parent / "ghidra_scripts"
SCRIPT = "UFExport.java"
GHIDRA_FORMAT = "unbreakableforensics-ghidra/1"
MAX_GHIDRA_JSON = 512 * 1024 * 1024
NOT_STARTED = "prepared only: nothing was started; run the printed command by hand"
JOB_TIMEOUT_SECONDS = GHIDRA_TIMEOUT_SECONDS + 600
MAX_LOG = 16 * 1024 * 1024
MAX_OUTPUT_FILES = 100_000
MAX_OUTPUT_BYTES = 4 * 1024 * 1024 * 1024
OWN_FILES = ("job.json", "SHA256SUMS", "case_log.jsonl")
NAMES_FILE = "input/api-names.txt"
STAYS_ON_PC = ("Ghidra writes this PC's library search path and Windows user name into its log and project "
               "so this job folder stays on this PC and is never committed or shared")


class HandoverRefused(Exception):
    """A named refusal (design section 5)."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def settings_path() -> Path:
    override = os.environ.get("UF_REVERSE_TOOLS")
    if override:
        return Path(override)
    if sys.platform.startswith("win") and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "UnbreakableForensics" / "reverse-tools.json"
    return Path.home() / ".config" / "unbreakableforensics" / "reverse-tools.json"


def load_settings() -> dict:
    """The configured paths, as strings; a missing or unreadable file gives none."""
    try:
        values = jsonfile.loads(settings_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(values, dict):
        return {}
    return {name: values[name] for name in TOOLS if isinstance(values.get(name), str) and values[name].strip()}


def save_setting(name: str, path: str, keep_set: bool = False) -> Path:
    """Set one tool's path in the settings file (the other entries are kept). With keep_set, a tool
    that already has a path keeps it and nothing is written (the setup wizard fills in only empty ones)."""
    if name not in TOOLS:
        raise ValueError(f"unknown tool {name!r}; one of {', '.join(TOOLS)}")
    values = load_settings()
    if keep_set and name in values:
        return settings_path()
    values[name] = str(path)
    target = settings_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(values, indent=2), encoding="utf-8")
    return target


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _version(name: str, program: Path) -> str | None:
    """The version read from a file beside the program, or None when it cannot be found."""
    try:
        if name == "ghidra":
            properties = program.parent.parent / "Ghidra" / "application.properties"
            for line in properties.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("application.version="):
                    return line.split("=", 1)[1].strip() or None
        elif name == "jadx":
            for jar in sorted((program.parent.parent / "lib").glob("jadx-*-all.jar")):
                found = re.fullmatch(r"jadx-(.+)-all\.jar", jar.name)
                if found:
                    return found.group(1)
        elif name == "java":
            release = program.parent.parent / "release"
            for line in release.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("JAVA_VERSION="):
                    return line.split("=", 1)[1].strip().strip('"') or None
    except OSError:
        return None
    return None


def check_tool(name: str, path: str | None) -> dict:
    """One tool's check: whether its path is set and a regular file, its SHA-256 and version. Starts nothing."""
    row = {"tool": name, "path_set": bool(path), "file": "", "sha256": "", "version": "", "state": ""}
    if not path:
        row["state"] = "tool_path_not_set"
        return row
    program = Path(path)
    row["file"] = program.name
    if not program.is_file():
        row["state"] = "tool_not_a_file"
        return row
    row["sha256"] = _sha256(program)
    row["version"] = _version(name, program) or ""
    row["state"] = "found" if row["version"] else "tool_version_unknown"
    return row


def check() -> list[dict]:
    settings = load_settings()
    return [check_tool(name, settings.get(name)) for name in TOOLS]


def _triage(folder: Path) -> dict:
    """The triage document, after its SHA256SUMS is checked."""
    sums = folder / "SHA256SUMS"
    if not (folder / "triage.json").is_file() or not sums.is_file():
        raise HandoverRefused("export_format_not_supported", f"{folder.name} is not a reverse-process folder")
    for line in sums.read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        target = (folder / name).resolve()
        if folder.resolve() not in target.parents or not target.is_file() or _sha256(target) != digest:
            raise HandoverRefused("export_hash_mismatch", f"{name} does not match the triage folder's SHA256SUMS")
    try:
        document = jsonfile.loads((folder / "triage.json").read_bytes().decode("utf-8", "replace"))
    except (ValueError, RecursionError) as error:
        raise HandoverRefused("export_format_not_supported", f"triage.json is not JSON this tool reads "
                              f"({type(error).__name__})") from None
    if not isinstance(document, dict) or document.get("format") != triage_mod.FORMAT:
        raise HandoverRefused("export_format_not_supported", "triage.json is not a triage document")
    return document


def _object_bytes(export: Path, row: dict) -> tuple[bytes, list, str, str]:
    """The object's bytes, the (start, end) offsets present, how they were taken, and the image's SHA-256 as the
    export records it ("" for a single-app dump, which has no image)."""
    export_doc, runs = triage_mod._load(export)
    image = (export_doc.get("image") or {}).get("sha256", "")
    data = {start: path.read_bytes() for start, path in runs}
    address = int(row["address"], 16)

    def read_at(va: int, length: int):
        for start, blob in data.items():
            if start <= va and va + length <= start + len(blob):
                return blob[va - start:va - start + length]
        return None

    if row["kind"] == "DEX":
        header = read_at(address, 0x70) or b""
        data_out, ranges = triage_mod._gather(read_at, address, header)
        return data_out, ranges, "the DEX's file_size bytes from its address; pages not present are zero", image
    for start, blob in data.items():
        if start <= address < start + len(blob):
            piece = blob[address - start:][:MAX_INPUT]
            return (piece, [(0, len(piece))], "from the object's address to the end of the run of present pages",
                    image)
    raise HandoverRefused("export_hash_mismatch", f"no run of the export holds {row['address']}")


def command(tool: str, program: str, job: Path, input_name: str, address: int) -> list[str]:
    """The argument list from the fixed template. No string from the capture is used."""
    if tool == "ghidra":
        return [program, str(job / "project"), "handover", "-import", str(job / "input" / input_name),
                "-loader", "BinaryLoader", "-loader-baseAddr", f"{address:#x}", "-processor", GHIDRA_LANGUAGE,
                "-log", str(job / "logs" / "ghidra.log"),
                "-analysisTimeoutPerFile", str(GHIDRA_TIMEOUT_SECONDS), "-max-cpu", str(GHIDRA_MAX_CPU),
                "-scriptPath", str(SCRIPTS), "-postScript", SCRIPT, str(job / "output" / "ghidra.json"),
                str(job / "input" / "api-names.txt"), "-scriptlog", str(job / "logs" / "script.log")]
    return [program, "-d", str(job / "output" / "jadx"), "--no-res", "--log-level", "error", "-j",
            str(JADX_THREADS), "-Pdex-input.verify-checksum=no", str(job / "input" / input_name)]


def api_names() -> list[str]:
    """The names the Ghidra script looks for in strings: each API table class (dotted) and member."""
    names = []
    for _family, _kind, cls, member, _wording, _page in sensitive_apis.ROWS:
        for name in (sensitive_apis._dotted(cls), member):
            if name and name not in names:
                names.append(name)
    return names


def ghidra_results(out: Path) -> dict:
    """Counts from the script's JSON, read as untrusted output under a size limit; never the rows themselves."""
    path = out / "output" / "ghidra.json"
    if not path.is_file():
        return {"state": "not written: see logs/script.log and logs/ghidra.log"}
    if path.stat().st_size > MAX_GHIDRA_JSON:
        return {"state": f"not read: larger than {MAX_GHIDRA_JSON:,} bytes"}
    try:
        document = jsonfile.loads(path.read_text(encoding="ascii"))
    except (OSError, ValueError, RecursionError):
        return {"state": "not read: not ASCII JSON"}
    if not isinstance(document, dict) or document.get("format") != GHIDRA_FORMAT:
        return {"state": "not read: not the script's format"}
    counts = {key: len(document[key]) if isinstance(document.get(key), list) else 0
              for key in ("functions", "imports", "strings", "api_names")}
    return {"state": "read", **counts, "truncated": document.get("truncated") is True,
            "cancelled": document.get("cancelled") is True, "basis": "counts from output/ghidra.json"}


def dex_checksum(data: bytes) -> str:
    """Whether a DEX's header checksum (Adler-32 of everything after it) matches its bytes."""
    if len(data) < 12:
        return "not read: shorter than the header"
    stored = int.from_bytes(data[8:12], "little")
    return "matches" if zlib.adler32(data[12:]) & 0xFFFFFFFF == stored else (
        f"differs: header {stored:#010x}, bytes {zlib.adler32(data[12:]) & 0xFFFFFFFF:#010x}")


def prepare(triage_folder, export, object_address: str, tool: str, out, dry_run: bool = True) -> dict:
    """Make the job folder for one object and return job.json's document. Starts nothing."""
    if tool not in ("ghidra", "jadx"):
        raise HandoverRefused("tool_path_not_set", f"no handover template for {tool!r}")
    out = Path(out)
    if out.exists():
        raise HandoverRefused("output_folder_exists", f"{out} already exists; choose a new folder")
    triage_folder, export = Path(triage_folder), Path(export)
    document = _triage(triage_folder)
    if document["export"]["folder"] != export.name:
        raise HandoverRefused("export_hash_mismatch", f"the triage was made from {document['export']['folder']}, "
                              f"not {export.name}")
    wanted = int(object_address, 16)
    row = next((r for r in document["objects"] if int(r["address"], 16) == wanted), None)
    if row is None:
        raise HandoverRefused("object_not_listed", f"{object_address} is not a code object of this triage")
    if row["kind"] not in ("DEX", "ELF"):
        raise HandoverRefused("container_not_supported", f"{row['kind']} containers are listed, not handed over")
    if tool == "ghidra" and row["kind"] == "DEX":
        raise HandoverRefused("handover_not_supported", "a DEX is not handed to Ghidra before its loader is "
                              "confirmed; use --tool jadx for a whole DEX")
    if tool == "jadx" and (row["kind"] != "DEX" or row["state"] != "whole"):
        raise HandoverRefused("handover_not_supported", "JADX is given whole DEX files only "
                              f"(this object: {row['kind']}, {row['state'] or 'not read'})")
    settings = load_settings()
    tool_row = check_tool(tool, settings.get(tool))
    if tool_row["state"] in ("tool_path_not_set", "tool_not_a_file"):
        raise HandoverRefused(tool_row["state"], f"{tool}: set its path with reverse-tools --set {tool} PATH")
    if not dry_run:
        java_home(settings)
    data, ranges, basis, image_sha256 = _object_bytes(export, row)
    if len(data) > MAX_INPUT:
        raise HandoverRefused("object_too_large", f"{len(data):,} bytes is above {MAX_INPUT:,}")
    staging = out.with_name(out.name + ".partial")
    if staging.exists():
        raise HandoverRefused("output_folder_exists", f"{staging} already exists; choose a new folder")
    for part in ("input", "output", "logs", "project"):
        (staging / part).mkdir(parents=True)
    input_name = f"{row['kind'].lower()}-{wanted:016x}.bin"
    copy = staging / "input" / input_name
    copy.write_bytes(data)
    os.chmod(copy, stat.S_IREAD)
    names = [f"input/{input_name}", "job.json"]
    script = "none: JADX takes no script"
    if tool == "ghidra":
        listed = staging / "input" / "api-names.txt"
        listed.write_text("".join(f"{n}\n" for n in api_names()), encoding="ascii", newline="\n")
        os.chmod(listed, stat.S_IREAD)
        names.append(NAMES_FILE)
        script = {"file": SCRIPT, "sha256": _sha256(SCRIPTS / SCRIPT), "names_file": NAMES_FILE,
                  "names": len(api_names())}
    program = Path(settings[tool])
    argv = command(tool, str(program), out, input_name, wanted)
    recorded = [program.name] + [a.replace(str(out), "<job>").replace(str(SCRIPTS), "<scripts>")
                                 for a in argv[1:]]
    job = {
        "format": FORMAT, "state": NOT_STARTED if dry_run else "prepared", "dry_run": dry_run,
        "tool": {"name": tool, "file": tool_row["file"], "version": tool_row["version"] or "unknown",
                 "sha256": tool_row["sha256"], "version_state": tool_row["state"]},
        "arguments": recorded,
        "script": script,
        "input": {"file": f"input/{input_name}", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                  "object": row["address"], "kind": row["kind"], "state": row["state"], "basis": basis,
                  "present_ranges": [[s, e] for s, e in ranges],
                  "dex_checksum": dex_checksum(data) if row["kind"] == "DEX" else "not a DEX",
                  "triage": triage_folder.name, "export": export.name},
        "image_sha256": image_sha256 or "none: the export came from a single-app dump",
        "capture_kind": document.get("capture_kind") or {"kind": "unknown", "basis": "not recorded in the triage"},
        "network": "the command passes no option that makes the tool use the network; this does not stop the "
                   "program from opening a connection",
        "stays_on_pc": STAYS_ON_PC,
    }
    (staging / "job.json").write_text(json.dumps(job, indent=2), encoding="utf-8")
    (staging / "SHA256SUMS").write_text(
        "".join(f"{_sha256(staging / n)}  {n}\n" for n in sorted(names)), encoding="utf-8", newline="\n")
    from ..kernel.procexport import _rename_folder

    _rename_folder(staging, out)
    job["argv"] = argv
    return job


def java_home(settings: dict) -> Path:
    """The JDK folder above the configured java program; a run needs it."""
    java = settings.get("java")
    if not java or not Path(java).is_file():
        raise HandoverRefused("java_path_not_set", "set the java program with reverse-tools --set java PATH")
    return Path(java).parent.parent


def environment(job: Path, java: Path) -> dict:
    """The child's whole environment: a short named list, nothing else of mine."""
    home, temp = job / "home", job / "tmp"
    if sys.platform.startswith("win"):
        root = os.environ.get("SystemRoot", r"C:\Windows")
        env = {"SystemRoot": root, "WINDIR": root, "COMSPEC": os.path.join(root, "System32", "cmd.exe"),
               "PATHEXT": ".COM;.EXE;.BAT;.CMD", "PATH": os.pathsep.join(
                   [str(java / "bin"), os.path.join(root, "System32"), root]),
               "USERPROFILE": str(home), "APPDATA": str(home / "AppData" / "Roaming"),
               "LOCALAPPDATA": str(home / "AppData" / "Local")}
        for name in ("SystemDrive", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"):
            if os.environ.get(name):
                env[name] = os.environ[name]
    else:
        env = {"PATH": os.pathsep.join([str(java / "bin"), "/usr/bin", "/bin"]), "HOME": str(home),
               "LANG": "C.UTF-8", "TMPDIR": str(temp)}
    env.update({"JAVA_HOME": str(java), "TEMP": str(temp), "TMP": str(temp)})
    return env


def _stop_tree(process) -> None:
    """Stop the process and every child it started."""
    if process.poll() is not None:
        return
    if sys.platform.startswith("win"):
        import subprocess

        taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        subprocess.run([taskkill, "/T", "/F", "/PID", str(process.pid)], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    else:
        import signal

        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        process.wait(timeout=30)
    except Exception:  # noqa: BLE001 - the record still says it was stopped
        process.kill()


def _is_link(path: Path) -> bool:
    """A symbolic link or any other reparse point, such as a Windows junction, which is_symlink() misses on
    Python 3.10 (finding 16)."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0)
                                              & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _walk(root: Path) -> list[Path]:
    """Every path under ``root``, sorted, never entering a link or junction (rglob enters a junction on 3.10)."""
    found, pending = [], [root]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                path = Path(entry.path)
                found.append(path)
                if entry.is_dir(follow_symlinks=False) and not _is_link(path):
                    pending.append(path)
    return sorted(found)


def _outputs(job: Path) -> tuple[list[dict], str]:
    """Every file the program left in the job folder, hashed, within the limits; links are listed, not followed."""
    rows, total, note = [], 0, ""
    for path in _walk(job):
        relative = path.relative_to(job).as_posix()
        if relative in OWN_FILES or relative.startswith("input/"):
            continue
        if _is_link(path):
            rows.append({"file": relative, "bytes": 0, "sha256": "", "note": "a link: not followed"})
            continue
        if not path.is_file():
            continue
        if len(rows) >= MAX_OUTPUT_FILES or total >= MAX_OUTPUT_BYTES:
            note = f"not every file was hashed: the limit is {MAX_OUTPUT_FILES:,} files or {MAX_OUTPUT_BYTES:,} bytes"
            break
        size = path.stat().st_size
        total += size
        rows.append({"file": relative, "bytes": size, "sha256": _sha256(path)})
    return rows, note


INPUT_NAME = re.compile(r"input/((?:dex|elf)-[0-9a-f]{16}\.bin)")


def _checked_command(job: dict, program: str, out: Path) -> list[str]:
    """The command rebuilt from the fixed template; refused if job.json's recorded arguments differ from it, so an
    edited job folder cannot add an option or point the input elsewhere (review, 9 December 2026)."""
    found = INPUT_NAME.fullmatch(str(job.get("input", {}).get("file", "")))
    try:
        address = int(job["input"]["object"], 16)
    except (KeyError, TypeError, ValueError):
        found = None
    if found is None or job["tool"]["name"] not in ("ghidra", "jadx"):
        raise HandoverRefused("job_not_prepared", "job.json does not name an input this tool prepared")
    argv = command(job["tool"]["name"], program, out, found.group(1), address)
    recorded = [a.replace(str(out), "<job>").replace(str(SCRIPTS), "<scripts>") for a in argv[1:]]
    if recorded != job["arguments"][1:]:
        raise HandoverRefused("job_changed", "the arguments in job.json are not the fixed template's")
    return argv


def run(out, timeout: float = JOB_TIMEOUT_SECONDS, poll: float = 0.5) -> dict:
    """Start a prepared job, wait for it under the limits and record how it ended. Returns job.json's document."""
    import subprocess
    import time

    from .. import build_commit, tool_id
    from ..caselog import utc_now

    out = Path(out).resolve()
    try:
        job = jsonfile.loads((out / "job.json").read_bytes().decode("utf-8", "replace"))
    except (OSError, ValueError, RecursionError) as error:
        raise HandoverRefused("job_not_prepared", f"job.json cannot be read ({type(error).__name__})") from None
    if not isinstance(job, dict):
        raise HandoverRefused("job_not_prepared", "job.json is not a JSON object")
    if job.get("format") != FORMAT or job.get("state") != "prepared":
        raise HandoverRefused("job_not_prepared", f"{out.name} is not a prepared job (state {job.get('state')!r})")
    try:  # every field read below, so an edited job.json is a named refusal, not a KeyError
        name = job["tool"]["name"]
        _ = (job["tool"]["sha256"], job["input"]["file"], job["input"]["sha256"], job["arguments"][1:])
        if not isinstance(name, str):
            raise TypeError("the tool's name is not text")
    except (KeyError, TypeError, IndexError):
        raise HandoverRefused("job_not_prepared", "job.json lacks the tool, input or arguments this tool records") \
            from None
    settings = load_settings()
    tool_row = check_tool(name, settings.get(name))
    if tool_row["sha256"] != job["tool"]["sha256"]:
        raise HandoverRefused("tool_changed", f"{name}: the program is not the one the job was prepared with")
    java = java_home(settings)
    argv = _checked_command(job, settings[name], out)
    copy = out / job["input"]["file"]
    if _sha256(copy) != job["input"]["sha256"]:
        raise HandoverRefused("input_changed", f"{job['input']['file']} does not match job.json")
    if isinstance(job.get("script"), dict) and _sha256(SCRIPTS / SCRIPT) != job["script"]["sha256"]:
        raise HandoverRefused("script_changed", f"{SCRIPT} is not the one the job was prepared with")
    for part in ("home", "tmp"):
        (out / part).mkdir(exist_ok=True)
    flags = {}
    if sys.platform.startswith("win"):
        flags["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.BELOW_NORMAL_PRIORITY_CLASS
                                  | subprocess.CREATE_NO_WINDOW)
    else:
        flags["start_new_session"] = True
    logs = out / "logs"
    stdout, stderr = logs / "stdout.txt", logs / "stderr.txt"
    started, stopped = utc_now(), ""
    # recorded before the start, so a run stopped from outside (the viewer's cancel stops this process too) is
    # never taken for a job that was only prepared, and is never started again into the same folder
    job.update({"state": "running: if this stays, the run was stopped before it could record how it ended",
                "started_utc": started})
    (out / "job.json").write_text(json.dumps(job, indent=2), encoding="utf-8")
    with open(stdout, "wb") as out_file, open(stderr, "wb") as err_file:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out_file, stderr=err_file, cwd=out,
                                   env=environment(out, java), **flags)
        deadline = time.monotonic() + timeout
        try:
            while process.poll() is None:
                if time.monotonic() > deadline:
                    stopped = "time_limit"
                elif max(stdout.stat().st_size, stderr.stat().st_size) > MAX_LOG:
                    stopped = "output_limit"
                if stopped:
                    _stop_tree(process)
                    break
                time.sleep(poll)
        except KeyboardInterrupt:
            stopped = "cancelled"
            _stop_tree(process)
    code = process.returncode
    after = _sha256(copy)
    outputs, note = _outputs(out)
    if stopped:
        state = f"stopped: {stopped}"
    else:
        state = "finished" if code == 0 else f"failed: exit code {code}"
        # JADX exits non-zero when some methods are not decompiled; its own last line says so
        with open(stdout, "rb") as handle:
            handle.seek(max(0, stdout.stat().st_size - 4096))
            reported = re.search(rb"finished with errors, count: (\d+)", handle.read())
        if code and name == "jadx" and reported:
            state = f"finished with errors: JADX reports {int(reported.group(1)):,} errors (exit code {code})"
    job.update({
        "state": state, "started_utc": started, "ended_utc": utc_now(), "exit_code": code, "stopped": stopped,
        "limits": {"seconds": timeout, "log_bytes": MAX_LOG},
        "environment": sorted(environment(out, java)),
        "outputs": outputs, "outputs_note": note,
        "run_by": {"tool": tool_id(), "commit": build_commit() or "unknown: not installed by the setup wizard"},
    })
    job["input"]["sha256_after"] = after
    job["input"]["unchanged"] = after == job["input"]["sha256"]
    if name == "ghidra":
        job["results"] = ghidra_results(out)
        if job["state"] == "finished" and job["results"]["state"] != "read":
            job["state"] = "failed: the script's output was not read"
    (out / "job.json").write_text(json.dumps(job, indent=2), encoding="utf-8")
    names = [job["input"]["file"], "job.json"] + [r["file"] for r in outputs if r["sha256"]]
    if isinstance(job.get("script"), dict):
        names.append(NAMES_FILE)  # the constant, never a name read back from job.json (release review point 5)
    (out / "SHA256SUMS").write_text(
        "".join(f"{_sha256(out / n)}  {n}\n" for n in sorted(names)), encoding="utf-8", newline="\n")
    return job
