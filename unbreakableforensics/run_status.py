"""One record of what a reader must know before trusting a run's results ("read this first").

Built once by ``ram-map`` and stored as ``run_status`` in ``ram-map.json``, so the report, the run report, the
bundle, the viewer and the window all show the same sentences. It gathers what is otherwise spread over several
files: whether the capture was partial (from the acquisition record beside the image), whether the kernel's
process list was read to its end, whether the release or the kind of kernel (16 KiB pages, 32-bit) is accepted only
as experimental, kernel checks that
stopped on an internal error, and processes the hidden process check could not explain. Standard library only.
"""

from __future__ import annotations

FORMAT = "unbreakableforensics-run-status/1"
NO_RECORD = ("No acquisition record for this image was found beside it, so whether the capture was partial is not "
             "known.")
RECORD_DIFFERS = ("An acquisition record was found beside this image, but it records {recorded} where this image's "
                  "SHA-256 is expected: the record is of another file, the image changed after the capture, or the "
                  "capture did not finish. Nothing was taken from the record, so whether the capture was partial "
                  "is not known.")
CLOCK_WARN_SECONDS = 60  # the phone's clock against this PC's at the capture; a second or two is the adb round trip
CLEAR = "Nothing in this run's own records limits its results beyond the notes in each section."


def build(record: dict | None, result: dict, image_warnings=(), record_differs: str | None = None) -> dict:
    """The run status for one ram-map result. ``record`` is the matching acquisition.json, or None;
    ``image_warnings`` are the reader's warnings about the image (a lenient read of a damaged one);
    ``record_differs`` says what a record found beside the image holds when it is not this image's SHA-256."""
    from .collect.acquire import clock_difference, partial_reasons_of
    from .kernel import releases, tasks

    warnings: list[str] = []
    capture = {"record": record is not None, "partial_reasons": [],
               "record_state": "matches" if record is not None else "differs" if record_differs else "none"}
    if record is None and record_differs:
        warnings.append(RECORD_DIFFERS.format(recorded=record_differs))
    elif record is None:
        warnings.append(NO_RECORD)
    else:
        capture["partial_reasons"] = partial_reasons_of(record)
        warnings += [f"The capture is partial: {reason}." for reason in capture["partial_reasons"]]
        clock = record.get("clock") if isinstance(record.get("clock"), dict) else {}
        skew = clock_difference(clock.get("device_utc"), clock.get("host_utc"))
        capture["device_minus_host_seconds"] = skew
        if skew is not None and abs(skew) > CLOCK_WARN_SECONDS:
            warnings.append(f"At the capture the phone's clock was {abs(skew):,} seconds "
                            f"{'ahead of' if skew > 0 else 'behind'} this PC's (more than the {CLOCK_WARN_SECONDS} "
                            "seconds allowed for): times taken from the phone and times recorded by this PC differ "
                            "by that much, and which clock was right is not known.")
    warnings += [f"The image was read leniently: {warning}." for warning in image_warnings]
    walk = result.get("process_list") or {}
    walk_text = tasks.walk_sentence(walk)
    if walk_text:
        warnings.append(walk_text)
    support = result.get("release_support") or {}
    if support.get("evidence") == releases.SYNTHETIC:
        warnings.append(f"Linux {support.get('release')} is accepted as {releases.SYNTHETIC} "
                        f"({support.get('checked_on')}); read every result as untested on a real capture of it.")
    elif support.get("evidence") == releases.PHONE and support.get("architecture_checked") is False:
        warnings.append(f"Linux {support.get('release')} was checked on an {releases.PHONE_ARCH} phone "
                        f"({support.get('checked_on')}); this capture is {support.get('architecture')}, which has "
                        "not itself been checked on a phone.")
    label = (result.get("kernel") or {}).get("experimental")
    if label:  # 16 KiB arm64, 32-bit ARM or 32-bit x86 (kernel/arch.py, decided 11 December 2026)
        warnings.append(f"This kernel's results are {label}.")
    errors = []
    checks = result.get("kernel_checks") or {}
    for name, section in checks.items():
        if isinstance(section, dict) and section.get("internal_error"):
            errors.append(name)
            warnings.append(f"The kernel check {name} stopped on an internal error in the tool; its result says "
                            "nothing about the phone.")
    for name, label in (("hook_tables", "hook-table"), ("exception_vectors", "exception-vector")):
        section = checks.get(name)
        if isinstance(section, dict) and section.get("layout_verified") is False and section.get("status") != "unknown":
            warnings.append(f"The {label} layouts were read against the Linux 6.1 source only; on this release the "
                            f"{label} result is not verified.")
    text = checks.get("kernel_text") if isinstance(checks.get("kernel_text"), dict) else {}
    level = text.get("reference_level")
    if level in (1, 2):
        warnings.append(f"The kernel text comparison ran with a level {level} reference, not the build's vmlinux "
                        "(level 3); kernel-text.json says where the reference came from and whether it is "
                        "independent of the phone.")
    from .kernel import trust

    warnings += trust.sentences(result.get("capture_trust"))
    hidden = checks.get("hidden_processes") if isinstance(checks.get("hidden_processes"), dict) else {}
    if hidden.get("partial"):
        warnings.append("The hidden process check is partial: part of the PID table or of a thread group could not "
                        "be read, so some tasks were not checked (kernel-checks.json gives the counts).")
    in_runs = (hidden.get("counts") or {}).get("in_skipped_runs") or 0
    if in_runs:
        runs = hidden["counts"].get("skipped_runs") or 0
        warnings.append(f"{in_runs:,} tasks in {runs:,} runs of processes that the task list as copied skips are not "
                        "explained (hidden process check); clean emulator captures show the same, and a block of "
                        "processes unlinked from the list on purpose would look the same.")
    return {"format": FORMAT, "capture": capture, "process_list_complete": walk.get("complete"),
            "release": support, "internal_errors": errors, "skipped_run_tasks": in_runs,
            "warnings": warnings, "clear": not warnings}


def markdown(status: dict | None) -> list[str]:
    """The report lines for a run status: a "Read this first" section, or nothing when there is no status."""
    if not status:
        return []
    lines = ["## Read this first", ""]
    lines += [f"- {warning}" for warning in status.get("warnings") or []] or [CLEAR]
    return lines + [""]
