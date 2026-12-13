"""Run a plan's steps one at a time, off the window's thread.

A :class:`Job` runs each step as a child process (see ``child``), reads what it
prints line by line, and reports through ``emit``, a function called from the
worker thread with small dictionaries. The window puts these on a queue and
reads them with ``after()``; the tests collect them in a list. No Tkinter here.

Events (``type`` key):

- ``state``: the job's state word (see ``core.STATES``);
- ``step``: one step's status changed, with ``key``, ``status`` and ``detail``;
- ``log``: one line, with ``stream`` ("out", "err" or "gui");
- ``progress``: real progress the backend printed, with ``label`` and ``percent``;
- ``activity``: work with no known total (the bar should be indeterminate);
- ``bytes``: bytes of the capture file on this PC so far (total unknown);
- ``cancel-slow``: the step has not stopped after Cancel; Force stop is possible;
- ``error``: an unexpected problem in the window's own code, in plain words;
- ``finished``: the final state and the path of the run record.
"""

from __future__ import annotations

import collections
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

from .. import tool_id
from ..caselog import CaseLog
from ..caselog import head as caselog_head
from . import core

PACKAGE_PARENT = str(Path(__file__).resolve().parents[2])
TAIL_LINES = 400


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Cancelled(Exception):
    """Raised inside a check the window makes itself (such as hashing) when Cancel is pressed."""


def child_environment() -> dict:
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    # The child must run the same code as the window, installed or not.
    env["PYTHONPATH"] = PACKAGE_PARENT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    # ... and checks that it did (gui/child.py), so a step never runs another copy under this one's name.
    env["UF_EXPECTED_PACKAGE"] = PACKAGE_PARENT
    return env


class Job:
    """One run of a plan. Only one job runs at a time; the window enforces that."""

    def __init__(self, plan: core.Plan, emit, popen=subprocess.Popen, verifier=None, watcher=None,
                 cancel_grace: float = 15.0, poll: float = 0.2, watch_every: float = 3.0):
        self.plan = plan
        self.emit = emit
        self.popen = popen
        self.verifier = verifier          # checks a capture (slice 2); see capture.verify_capture
        self.watcher = watcher            # returns a problem with the selected device, or None
        self.cancel_grace = cancel_grace
        self.poll = poll
        self.watch_every = watch_every
        self.state = core.IDLE
        self.started_utc: str | None = None
        self.finished_utc: str | None = None
        self.record_path = plan.run_dir / plan.record_name
        self.log_path = plan.run_dir / (Path(plan.record_name).stem + "-log.txt")
        self.notes: list[str] = []        # problems found during the run, kept in the record
        self.cleanup: list[str] = []      # what may still need doing on the device after a cancel
        self._cancel = threading.Event()
        self._lock = threading.Lock()
        self._processes: set[subprocess.Popen] = set()
        self._thread: threading.Thread | None = None
        self._log_handle = None

    # --- control from the window's thread ---------------------------------

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def cancel_requested(self) -> bool:
        return self._cancel.is_set()

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("a job runs once")
        self._thread = threading.Thread(target=self._run, name="uf-job", daemon=True)
        self._thread.start()

    def wait(self, timeout: float | None = None) -> bool:
        if self._thread is not None:
            self._thread.join(timeout)
        return not self.running

    def cancel(self, reason: str = "Cancel pressed") -> None:
        """Ask the current step to stop the way Ctrl+C would, so its cleanup runs."""
        if self._cancel.is_set():
            return
        self._cancel.set()
        self.notes.append(f"cancelled: {reason}")
        self._log("gui", f"cancelling: {reason}")
        with self._lock:
            processes = list(self._processes)
        for process in processes:
            if process.poll() is None:
                try:
                    process.stdin.write("cancel\n")
                    process.stdin.flush()
                except (OSError, ValueError, AttributeError):
                    pass

    def force_stop(self) -> None:
        """Terminate all running steps at once. Their cleanup does not run."""
        self.cancel("Force stop pressed")
        with self._lock:
            processes = list(self._processes)
        for process in processes:
            if process.poll() is None:
                self.notes.append("force stop: the step was terminated, so its own cleanup did not run")
                self._log("gui", "force stop: terminating the step; its cleanup will not run")
                try:
                    process.kill()
                except OSError:
                    pass

    # --- the worker thread --------------------------------------------------

    def _set_state(self, state: str) -> None:
        self.state = state
        self.emit({"type": "state", "state": state})

    def _log(self, stream: str, text: str) -> None:
        stamp = utc_now()
        with self._lock:
            if self._log_handle is not None:
                try:
                    self._log_handle.write(f"{stamp} [{stream}] {text}\n")
                    self._log_handle.flush()
                except (OSError, ValueError):
                    pass
        self.emit({"type": "log", "stream": stream, "text": text})

    def _set_step(self, step: core.Step, status: str, detail: str = "") -> None:
        step.status = status
        step.detail = detail
        self.emit({"type": "step", "key": step.key, "status": status, "detail": detail})
        if status not in (core.WAITING, core.RUNNING):
            self._log_step(step)

    def _log_step(self, step: core.Step) -> None:
        """One line per finished step in the run folder's own case_log.jsonl: the step, its exit code, its output
        folder and the last entry hash of that folder's case log, which ties the per-step logs (kept as they
        are) into one chain for the run. A log that cannot be written is said in the run's notes."""
        folder = step.out if step.out is not None and step.out.is_dir() else None
        try:
            with self._lock:
                CaseLog(self.plan.run_dir).append(
                    "gui-step", step=step.key, title=step.title, status=step.status, exit_code=step.exit_code,
                    output=str(step.out) if step.out is not None else None,
                    output_log_head=caselog_head(folder) if folder is not None else None)
        except (OSError, ValueError) as error:
            self.notes.append(f"the run's case log could not be written for step {step.key}: {error}")

    def write_record(self) -> None:
        plan = self.plan
        with self._lock:
            record = {
                "tool": tool_id(),
                "interface": "desktop window (unbreakableforensics.gui)",
                "python": sys.version.split()[0],
                "platform": sys.platform,
                "route": plan.route,
                "case": plan.case,
                "run_folder": str(plan.run_dir),
                "image": str(plan.image),
                "device": plan.device,
                "choices": plan.choices.record(),
                "disclosed_before_start": core.disclosures(plan.choices),
                "started_utc": self.started_utc,
                "finished_utc": self.finished_utc,
                "state": self.state,
                "stages": core.stage_states(plan, self._cancel.is_set()),
                "report": core.report_state(plan),
                "notes": list(self.notes),
                "device_cleanup_not_confirmed": list(self.cleanup),
                "steps": [step.record() for step in plan.steps],
            }
            temporary = self.record_path.with_suffix(".tmp")
            temporary.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(temporary, self.record_path)

    def _run(self) -> None:
        plan = self.plan
        self.started_utc = utc_now()
        try:
            (plan.run_dir / "logs").mkdir(parents=True, exist_ok=True)
            self._log_handle = open(self.log_path, "a", encoding="utf-8")
            self._log("gui", f"{tool_id()}: run folder {plan.run_dir}")
            self.write_record()
            self._run_steps()
        except Exception as error:  # noqa: BLE001 - shown to the examiner, never swallowed
            self.notes.append(f"window error: {error!r}")
            self.emit({"type": "error", "message": f"The run stopped because of an unexpected problem: {error}"})
            for line in traceback.format_exc().splitlines():
                self._log("gui", line)
            for step in plan.steps:
                if step.status in (core.WAITING, core.RUNNING):
                    self._set_step(step, core.STEP_FAILED if step.status == core.RUNNING else core.NOT_RUN,
                                   "stopped by an unexpected problem in the window")
            self.state = core.FAILED
        else:
            self.state = core.final_state(plan.steps, self._cancel.is_set())
        self.finished_utc = utc_now()
        try:
            self.write_record()
        except OSError as error:
            self.emit({"type": "error", "message": f"The run record could not be written: {error}"})
        self._log("gui", f"finished: {self.state}")
        if self._log_handle is not None:
            self._log_handle.close()
            self._log_handle = None
        self.emit({"type": "state", "state": self.state})
        self.emit({"type": "finished", "state": self.state, "record": str(self.record_path)})

    def _run_parallel_step(self, step: core.Step, index: int) -> None:
        self._set_step(step, core.RUNNING)
        clock = time.monotonic()
        try:
            status, detail, warnings = self._run_child(step, index)
        except Exception as error:  # noqa: BLE001
            status = core.STEP_FAILED
            detail = f"background step failed: {error}"
            warnings = []
        step.seconds = time.monotonic() - clock
        step.warnings = warnings
        self._set_step(step, status, detail)
        self.write_record()

    def _run_steps(self) -> None:
        plan = self.plan
        stop_reason = ""
        bg_threads: dict[str, threading.Thread] = {}
        try:
            for index, step in enumerate(plan.steps):
                if self._cancel.is_set():
                    self._set_step(step, core.NOT_RUN, "not run because the job was cancelled")
                    continue
                ran = any(earlier.kind == "command" and earlier.status not in (core.NOT_RUN, core.WAITING,
                                                                                core.NOT_AVAILABLE)
                          for earlier in plan.steps[:index])
                if stop_reason and not (step.always and ran):
                    self._set_step(step, core.NOT_RUN, stop_reason)
                    continue
                if step.needs:
                    bg = bg_threads.pop(step.needs, None)
                    if bg is not None:
                        self._log("gui", f"waiting for {step.needs} to finish before {step.key}")
                        bg.join()
                    needed = plan.step(step.needs)
                    if needed.status not in core.GOOD_STEP:
                        if needed.status == core.NOT_AVAILABLE:
                            self._set_step(step, core.NOT_AVAILABLE, f"needs the {needed.title.lower()}, which is not "
                                                                     "available for this kernel")
                        else:
                            self._set_step(step, core.NOT_RUN, f"needs the {needed.title.lower()}, which did not complete")
                        continue
                if step.parallel and step.kind == "command":
                    self._log("gui", f"starting {step.key} in parallel while analysis runs")
                    thread = threading.Thread(target=self._run_parallel_step, args=(step, index),
                                              name=f"uf-step-{step.key}", daemon=True)
                    bg_threads[step.key] = thread
                    thread.start()
                    continue
                self._set_state({"capture": core.CAPTURING, "verify": core.VERIFYING}.get(step.kind, core.ANALYSING))
                self._set_step(step, core.RUNNING)
                clock = time.monotonic()
                if step.kind == "verify":
                    status, detail, warnings = self._verify(step)
                else:
                    status, detail, warnings = self._run_child(step, index)
                step.seconds = time.monotonic() - clock
                step.warnings = warnings
                self._set_step(step, status, detail)
                self.write_record()
                if status in (core.STEP_FAILED, core.PARTIAL, core.STEP_CANCELLED) and not (step.always or step.optional):
                    stop_reason = "not run because an earlier step did not complete"
        finally:
            for bg in bg_threads.values():
                bg.join()

    def _verify(self, step: core.Step):
        if self.verifier is None:
            return core.STEP_FAILED, "no capture check is available", []

        def progress(done: int, total: int) -> None:
            if self._cancel.is_set():
                raise Cancelled()
            if total:
                self.emit({"type": "progress", "key": step.key, "label": "checking the capture's hash",
                           "percent": 100.0 * done / total})

        try:
            return self.verifier(step, self.plan, progress, self._log)
        except Cancelled:
            return core.STEP_CANCELLED, "cancelled while checking the capture", []

    def _run_child(self, step: core.Step, index: int):
        command = core.child_command(step.argv)
        self._log("gui", "running: " + core.command_text(step.argv))
        stem = self.plan.run_dir / "logs" / f"{index + 1:02d}-{step.key}"
        kwargs = {}
        if sys.platform.startswith("win"):
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            process = self.popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True, encoding="utf-8", errors="replace", bufsize=1,
                                 env=child_environment(), **kwargs)
        except OSError as error:
            return core.STEP_FAILED, f"the step could not be started: {error}", []
        with self._lock:
            self._processes.add(process)
        tails = {"out": collections.deque(maxlen=TAIL_LINES), "err": collections.deque(maxlen=TAIL_LINES)}
        notable = {"out": [], "err": []}
        saved = []

        def reader(stream_name, stream, path):
            with open(path, "w", encoding="utf-8") as handle:
                for raw in stream:
                    line = raw.rstrip("\r\n")
                    handle.write(line + "\n")
                    tails[stream_name].append(line)
                    lowered = line.strip().lower()
                    if lowered.startswith(("warning:", "error:")) or core.KERNEL_REFUSAL in line or "DOES NOT MATCH" in line:
                        notable[stream_name].append(line)
                    progress = core.parse_progress(line)
                    if progress:
                        label, percent, _ = progress
                        self.emit({"type": "progress", "key": step.key, "label": label, "percent": percent})
                    self._log(stream_name, line)
            saved.append(path)

        readers = [
            threading.Thread(target=reader, args=("out", process.stdout, stem.with_suffix(".stdout.txt")), daemon=True),
            threading.Thread(target=reader, args=("err", process.stderr, stem.with_suffix(".stderr.txt")), daemon=True),
        ]
        for thread in readers:
            thread.start()
        self.emit({"type": "activity", "key": step.key})
        cancel_sent_at = None
        slow_reported = False
        last_watch = time.monotonic()
        last_size = -1
        capture_file = step.out / "memory.lime" if step.kind == "capture" and step.out else None
        while process.poll() is None:
            time.sleep(self.poll)
            now = time.monotonic()
            if capture_file is not None:
                try:
                    size = capture_file.stat().st_size
                except OSError:
                    size = -1
                if size != last_size and size >= 0:
                    last_size = size
                    self.emit({"type": "bytes", "key": step.key, "bytes": size})
            if self.watcher is not None and step.kind == "capture" and now - last_watch >= self.watch_every and not self._cancel.is_set():
                last_watch = now
                problem = self.watcher()
                if problem:
                    self.notes.append(problem)
                    self.emit({"type": "error", "message": problem})
                    self.cancel(problem)
            if self._cancel.is_set():
                if cancel_sent_at is None:
                    cancel_sent_at = now
                    try:
                        process.stdin.write("cancel\n")
                        process.stdin.flush()
                    except (OSError, ValueError):
                        pass
                elif not slow_reported and now - cancel_sent_at >= self.cancel_grace:
                    slow_reported = True
                    self.emit({"type": "cancel-slow", "key": step.key})
        for thread in readers:
            thread.join(timeout=10)
        try:
            process.stdin.close()
        except (OSError, ValueError):
            pass
        with self._lock:
            self._processes.discard(process)
        code = process.returncode
        stdout = list(notable["out"]) + list(tails["out"])
        stderr = list(notable["err"]) + list(tails["err"])
        status, detail, warnings = core.classify(step, code, stdout, stderr, self._cancel.is_set())
        step.exit_code = code
        if step.save_stdout and step.out is not None and status in core.GOOD_STEP:
            step.out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(stem.with_suffix(".stdout.txt"), step.out)
        if step.kind == "capture":
            from .capture import cleanup_left
            self.cleanup = cleanup_left(list(notable["out"]) + list(tails["out"]), status,
                                        (self.plan.device or {}).get("mode", "network"))
            for item in self.cleanup:
                self._log("gui", "device: " + item)
        return status, detail, sorted(set(warnings), key=warnings.index)
