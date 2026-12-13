# How I test Unbreakable Forensics

What this guide is for: I explain here, in plain words, how I check that Unbreakable Forensics gives the right answers and leaves the evidence unchanged. It is written for anyone curious about the tool and for a forensic examiner who wants to know how far to trust a result.

Written on 13 December 2026 for version 6.1. Every number below comes from my own test records. Nothing here is a new measurement.

## The short version

- I put every change to the code through automatic checks before it can reach `main`, the main copy of the code.
- I test the tool on four kinds of material, and I keep their results apart, never adding them together: synthetic images I build with known answers, Linux machines run in QEMU, Android emulators, and my two test phones (a Pixel 6a and a OnePlus 11).
- On the synthetic images the tool found every planted item and reported none of the decoys. On the phones it found most of what was planted and missed some things, which are named below.
- The tool opens a memory image read-only, records its SHA-256 fingerprint before and after, and stops with an error if the fingerprint changed.
- These are the results of one developer with two phones. Nobody independent has checked them yet.

## The automatic checks

### What runs, and when

Before a release, these checks run in my working repository, on my own Windows PC. Two of them must pass before a change can be merged into its `main`. This public repository runs the tests on GitHub's own machines, as set out in the files in `.github/workflows`. The checks in my working repository are:

1. "self-hosted Windows / Python tests": the full Python test suite, then the validation suite (`validate`) on synthetic images.
2. "self-hosted Windows / viewer and setup wizard": the Rust viewer's own tests, Clippy (Rust's strict code checker, with every warning treated as a failure), a release build of the viewer, and a build of the setup wizard. The wizard is built but not installed, so the copy on my PC is left alone.

The rules for `main` ("Protect main") stop anyone deleting it, force-pushing to it or changing it without a pull request.

### The safe skips

In my working repository, running every check takes a long time, so some runs are skipped when it is safe to do so.

- A pull request that changes only text (files under `docs/`, or a Markdown file at the top of the repository) gets only the link check and the privacy check. The script [scripts/ci_text_only.py](../scripts/ci_text_only.py) decides this. A text file that a test reads, such as the command-line guide, always gets the full checks.
- The checks on GitHub's own machines (Ubuntu with Python 3.10 and 3.13, and Windows with Python 3.13) are skipped while a repository setting says the account's Actions minutes have run out. The checks on my PC still run.
- Every push to `main` and every manual run always gets the full checks, whatever changed. So nothing reaches `main` without the full checks having run on it.

### The checks I run by hand

Before each commit I also run these, on Python 3.10 and again on Python 3.13:

```bash
python -m pytest -q
python -m unbreakableforensics validate --out .validation
bash scripts/privacy_check.sh
python scripts/linkcheck.py
```

The privacy check looks for personal data, device identifiers and captured text in the staged changes. It works by matching patterns, so I still read each change by hand. The link check makes sure every link between the documents points at a file that exists.

## The kinds of test

### Unit tests

There are more than 3,000 small tests in [tests/](../tests/), each checking one piece of the tool. Many build a tiny memory image in the test itself, with known contents, and check what the tool reads from it. At the frozen version 6.0.1 there were 3,266 that passed, and 3 that were skipped because they need a POSIX system such as Linux (frozen evaluation).

### Synthetic images with sealed answer keys

The `accuracy` command builds memory images filled with background noise and plants items in them: text messages, Wi-Fi networks, locations, searches, pictures and so on. It also plants near misses (something that looks almost right but should not be reported) and decoys. Then it runs the tool and scores every item as right, wrong, silent (missed) or extra.

To stop me tuning the tool to one set of images, the ten random seeds that build the images come from the commit hash of the version under test. The hash cannot be known until the code is final, so the images cannot be known in advance either. At 6.0.1 the result was 880 of 880 planted items right, 0 wrong, 0 missed, 0 extra, 0 of 490 near misses reported and 0 of 260 decoys reported (frozen evaluation, table E1).

These numbers are weaker than they look. I wrote both the images and the finders, and the ten sets of images differ in their values, not in the layouts they use. They show that the finders read the layouts they were built for. They do not show how the tool does on a real phone.

### The validation pack

`validate` runs a fixed list of checks and compares the results with written acceptance criteria. At 6.0.1: 23 of 23 checks passed, 22 synthetic criteria were met and 1 was not tested, because this command does not switch the network off (frozen evaluation). The criteria are in the requirement and specification.

### Linux machines in QEMU

QEMU is a program that runs a whole computer in a window. I captured the memory of an arm64 Debian machine and an x86_64 Ubuntu machine. They are not Android and not phones, but they let me test the kernel checks on ordinary Linux kernels. At 6.0.1 both gave the same results as earlier versions (frozen evaluation).

### Android emulators

An emulator runs Android on the PC. I planted a code change in an Android 13 emulator and captured its memory. At 6.0.1 the tool found the planted page and reported it as not explained, as before (frozen evaluation). Emulator results are reported apart from phone results, and the tool hides anything in an emulator capture that looks like it came from my PC.

### The two test phones

The Pixel 6a (Linux 6.1) and the OnePlus 11 (Linux 5.15) are set up for this project and hold test data only. Before each capture I wrote an answer key that says what should and should not be found, and recorded its SHA-256, so it could not be changed after I saw the results. The main results at 6.0.1 (frozen evaluation):

- The kernel layout recovered from the memory image alone matched what the running phone reported, on both phones.
- Six kernel hooking tests with KernelPatch modules on the Pixel came out as their answer keys predicted, 6 of 6.
- In the two baseline captures of a made-up case, 10 of 13 testable items were found on the OnePlus and 9 of 12 on the Pixel, with 0 wrong. The misses were clipboard text and some contacts. Every negative control held. The clipboard was found later, in 6.1.
- One known miss: Vector's code hidden inside a memory area named `jit-cache` was labelled as normal. This was fixed in 6.1.

### The repeat runs

A single capture can be lucky. So I captured the Pixel 6a 16 more times: five times with nothing planted, five with the Frida tool running and three with Vector and Hide My Applist, plus three after removing them (repeat runs). I fixed the rules for what counts as a finding before the first capture.

- Frida: every answer-key item right in 5 of 5 runs. With only five runs, the true rate could be as low as 47.8% (the 95% interval is 47.8% to 100%).
- Vector: every item found in 3 of 3 runs except the `jit-cache` one above.
- With nothing planted, 2 of 5 captures had a false alarm, not counting the capture program's own page, which was reported every time. After the 6.1 fixes it is 1 of 5. That later figure was measured on the same captures that guided the fixes, so it is a fit, not an independent test.

### The held-back captures

Because tuning and scoring on the same captures flatters the tool, I set four captures aside: the third Pixel test group, the second OnePlus test group, a second clean OnePlus capture and one emulator test group (capture split). No version 7 finder may be tuned or scored on them until version 7 is frozen. They were read by earlier versions, so they are held back, not unseen.

### Comparison with free tools

I also ran free memory-forensics tools on the same captures and scored them against the same answer keys (tool comparison). This is not yet the planned Volatility 3 comparison under its own written rules.

## Keeping the evidence unchanged

- Every command that reads an image opens it read-only.
- The analysing commands record the image's SHA-256 fingerprint before and after the work and stop with exit status 3 if it changed.
- Commands that write results need a new, empty output folder. They never overwrite an earlier run, and there is no option to make them.
- Each writing command adds a line to `case_log.jsonl` in its folder, so every step can be traced.
- A capture is checked against its acquisition log before it is analysed (`acquire verify`).

The details are in the [command-line guide](guides/using-the-command-line.md).

## Known limits

- Two phones, one kernel build each. Nothing here says how the tool does on other phones, kernels or Android versions.
- Small numbers. Five runs give wide intervals, and a zero in five does not show that something never happens.
- I wrote the tool, the answer keys, the planted items and the scoring scripts. Nobody independent has checked a result.
- No kernel rootkit other than KernelPatch modules has been tested on a phone.
- The Frida tests ran with no client attached, so Frida's agent inside an app was not tested.
- Structural checks show that bytes have the right shape. They do not prove that a message was sent or that a person did something.


## How to rerun the tests

Anyone with the source code can rerun the synthetic tests. No phone or capture is needed.

1. Install Python 3.10 or later and get the source, as in [the README](../README.md).
2. Install the tool with its test tools: `python -m pip install -e ".[dev]"`.
3. Run the unit tests: `python -m pytest -q`.
4. Run the validation suite into a new folder: `python -m unbreakableforensics validate --out my-validation`.
5. Run the sealed-seed accuracy test for a commit: `python -m unbreakableforensics accuracy --out my-accuracy --seeds-from-commit COMMIT`, where COMMIT is the full 40-character commit hash, from a git checkout of that commit, so the tool can check that it is the running code.
6. For the viewer, install Rust and run `cargo test` in the `viewer` folder.

Others cannot rerun the phone and emulator results, because the captures hold the phones' data and are not shared.
