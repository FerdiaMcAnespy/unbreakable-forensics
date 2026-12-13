"""Run one command-line step for the window, so that Cancel can stop it cleanly.

The window starts every step as::

    python -u -c CHILD_BOOT <command> <options>

where ``CHILD_BOOT`` (``gui/core.py``) removes the current folder from the
import path and then runs this module (from 1.0.2; before, ``-m``).

This is the ordinary command line (``cli.main``) with one addition: a thread
reads the child's standard input, and the line ``cancel`` stops the step the
same way Ctrl+C would. The backend's ``finally`` blocks then run, which for a
capture means restoring ``kptr_restrict`` and removing the LEMON binary from the
device. Terminating the process outright (as the window's Force stop does)
skips those blocks, which is why it is only offered as a second step.

Any ``adb`` process that is running at the moment of cancelling is killed, so
that a blocking wait (for example the LEMON run itself) returns and the
interrupt can be handled. Commands started after that, which are the cleanup
commands, are left to run. Nothing here confirms that LEMON stopped on the
device; the window says so.

Starting a process and remembering it happen under one lock, and Cancel takes
the same lock, so a command that is being started at the moment Cancel arrives
is either remembered (and stopped) or never started. Before this, a command
caught half-way through starting could be left running, holding the step's
output open; on a slow Windows PC that made Cancel take about 20 seconds. The
interrupt is delivered once: a second one, arriving while the cleanup runs, is
ignored so that it cannot cut the cleanup short.
"""

from __future__ import annotations

import _thread
import signal
import subprocess
import sys
import threading
import weakref

CANCEL = "cancel"

_running: "weakref.WeakSet[subprocess.Popen]" = weakref.WeakSet()
_starting = threading.Lock()  # held while a process starts, and while Cancel acts
cancelled = threading.Event()
delivered = threading.Event()  # the interrupt has been raised in the main thread


def _interrupt() -> None:
    delivered.set()
    raise KeyboardInterrupt


def _on_interrupt(signum, frame) -> None:
    """Raise the interrupt the first time only; later ones would cut the cleanup short."""
    if not delivered.is_set():
        _interrupt()


class _TrackedPopen(subprocess.Popen):
    """subprocess.Popen that remembers its processes so Cancel can stop them."""

    def __init__(self, *args, **kwargs):
        with _starting:
            if cancelled.is_set() and not delivered.is_set():
                # Cancel arrived just before this command started: do not start it.
                _interrupt()
            super().__init__(*args, **kwargs)
            _running.add(self)


def _stop_running_children() -> None:
    for process in list(_running):
        try:
            if process.poll() is None:
                process.kill()
        except OSError:
            pass


def _watch_stdin(stream) -> None:
    for line in stream:
        if line.strip() == CANCEL and not cancelled.is_set():
            with _starting:
                cancelled.set()
                _stop_running_children()
                _thread.interrupt_main()
            return
    # End of input without "cancel" (for example the window was force-closed):
    # the step carries on and finishes normally, cleanup included.


def wrong_package() -> str | None:
    """Why this step must not run, or None. The window names its own package folder in
    UF_EXPECTED_PACKAGE; a step that imported a different copy (another checkout or version) stops."""
    import os
    from pathlib import Path

    expected = os.environ.get("UF_EXPECTED_PACKAGE")
    if not expected:
        return None   # started by hand, not by the window
    here = Path(__file__).resolve().parents[2]
    try:
        same = here == Path(expected).resolve()
    except OSError:
        same = False
    if same:
        return None
    return (f"error: this step loaded unbreakableforensics from {here}, which is not the window's own "
            f"package ({expected}); stopping so that the step does not run other code under this name")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    problem = wrong_package()
    if problem:
        print(problem, file=sys.stderr)
        return 2
    subprocess.Popen = _TrackedPopen  # subprocess.run looks this name up when it is called
    try:
        signal.signal(signal.SIGINT, _on_interrupt)
    except ValueError:  # not the main thread (only in tests); the default handler stays
        pass
    threading.Thread(target=_watch_stdin, args=(sys.stdin,), daemon=True, name="cancel-watch").start()
    from .. import cli

    try:
        return cli.main(argv)
    except KeyboardInterrupt:
        # The step's own cleanup has run by now; stop anything it left behind.
        _stop_running_children()
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
