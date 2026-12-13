"""scripts/privacy_check.py and scripts/linkcheck.py find what they should and nothing else."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BANG = chr(33)
# Sample values are put together here, so that this file passes the check it tests.
AT = chr(64)
LAN = ".".join(["192", "168", "1", "20"])
PRIVATE = ".".join(["172", "16", "0", "9"])
OTHER = ".".join(["172", "16", "0", "10"])
TEN = ".".join(["10", "0", "0", "1"])
TEN2 = ".".join(["10", "0", "0", "2"])
HOME = "/" + "home/someone"
MAC = "/" + "Users/someone"
WINDOWS = "C:" + "\\Users\\someone"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def diff_adding(path, *lines):
    body = "".join(f"+{line}\n" for line in lines)
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -10,0 +11,{len(lines)} @@\n{body}")


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


def new_repo(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    return repo


# ---------------------------------------------------------------- privacy check

def test_an_ip_address_is_reported_with_its_file_and_line():
    check = load("privacy_check")
    report = check.check(diff_adding("docs/notes.md", "nothing here", f"the phone was at {LAN} then"))
    assert report == ["docs/notes.md:12: IP address"]


def test_a_version_number_or_a_longer_dotted_number_is_not_an_ip_address():
    check = load("privacy_check")
    assert check.check(diff_adding("CHANGELOG.md", "version 0.54.0", "build 1.2.3.4.5", "999.1.1.1")) == []


def test_email_like_text_is_reported():
    check = load("privacy_check")
    assert check.check(diff_adding("README.md", f"write to someone{AT}example.org")) == ["README.md:11: email-like text"]


def test_windows_and_unix_user_profile_paths_are_reported():
    check = load("privacy_check")
    report = check.check(diff_adding("docs/a.md", WINDOWS + "\\Desktop", HOME + "/x", MAC + "/y"))
    assert report == ["docs/a.md:11: user profile path", "docs/a.md:12: user profile path",
                      "docs/a.md:13: user profile path"]


def test_android_user_folders_and_the_userprofile_variable_are_not_profile_paths():
    check = load("privacy_check")
    lines = ("/data/system/users/0/settings_secure.xml", "$env:USERPROFILE\\venvs",
             "data/system/users/0/settings_global.xml")
    assert check.check(diff_adding("tests/test_phone.py", *lines)) == []


def test_non_ascii_and_exclamation_marks_are_reported_only_in_python():
    check = load("privacy_check")
    text = "print(\"caf\u00e9" + BANG + "\")"
    assert check.check(diff_adding("unbreakableforensics/a.py", text)) == [
        "unbreakableforensics/a.py:11: non-ASCII character in Python",
        "unbreakableforensics/a.py:11: exclamation mark in Python",
    ]
    assert check.check(diff_adding("viewer/src/a.rs", "assert" + BANG + "(x);")) == []


def test_the_not_equal_operator_and_regex_lookarounds_are_not_exclamation_marks():
    check = load("privacy_check")
    lines = ("if a " + BANG + "= b:", "START = rb\"(?<" + BANG + "[A-Za-z0-9_])\"", "END = r\"(?" + BANG + "\\d)\"")
    assert check.check(diff_adding("unbreakableforensics/a.py", *lines)) == []


def test_a_line_marked_allow_is_not_reported():
    check = load("privacy_check")
    assert check.check(diff_adding("docs/a.md", f"example {TEN} privacy-check: allow")) == []


def test_removed_and_unchanged_lines_are_not_checked():
    check = load("privacy_check")
    diff = f"diff --git a/docs/a.md b/docs/a.md\n--- a/docs/a.md\n+++ b/docs/a.md\n@@ -1,2 +1,2 @@\n-old {TEN}\n {TEN2} kept\n+new line\n"
    assert check.check(diff) == []
    assert check.added_lines(diff) == [("docs/a.md", 2, "new line")]


def test_line_numbers_follow_each_hunk_and_file_and_skip_deleted_files():
    check = load("privacy_check")
    diff = "\n".join([
        "diff --git a/a.md b/a.md", "--- a/a.md", "+++ b/a.md",
        "@@ -1 +1 @@", "+first",
        "@@ -9,0 +20,2 @@", "+twentieth", "+twenty-first",
        "diff --git a/gone.md b/gone.md", "deleted file mode 100644", "--- a/gone.md", "+++ /dev/null",
        "@@ -1 +0,0 @@", "-old",
        "diff --git a/b.py b/b.py", "--- a/b.py", "+++ b/b.py",
        "@@ -0,0 +7 @@", "+x = 1", "\\ No newline at end of file",
    ]) + "\n"
    assert check.added_lines(diff) == [("a.md", 1, "first"), ("a.md", 20, "twentieth"), ("a.md", 21, "twenty-first"),
                                       ("b.py", 7, "x = 1")]


def test_an_added_line_starting_with_two_plus_signs_is_not_taken_for_a_file_name():
    check = load("privacy_check")
    diff = ("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -0,0 +1,2 @@\n"
            "+++ counter\n+print(\"done" + BANG + "\")\n")
    assert check.added_lines(diff) == [("a.py", 1, "++ counter"), ("a.py", 2, "print(\"done" + BANG + "\")")]
    assert check.check(diff) == ["a.py:2: exclamation mark in Python"]


def test_a_binary_file_other_than_a_picture_is_reported():
    check = load("privacy_check")
    diff = ("diff --git a/case/mem.lime b/case/mem.lime\nnew file mode 100644\n"
            "Binary files /dev/null and b/case/mem.lime differ\n"
            "diff --git a/gui/assets/icon.png b/gui/assets/icon.png\n"
            "Binary files a/gui/assets/icon.png and b/gui/assets/icon.png differ\n")
    assert check.check(diff) == [
        "case/mem.lime: binary file, not checked (a capture or dump must not be committed)"]


def test_f_string_conversions_and_a_script_first_line_are_not_exclamation_marks():
    check = load("privacy_check")
    lines = ("#" + BANG + "/usr/bin/env python3", "print(f\"{error" + BANG + "r} {name" + BANG + "s:>10}\")")
    assert check.check(diff_adding("scripts/a.py", *lines)) == []
    assert check.check(diff_adding("scripts/a.py", "# done" + BANG)) == ["scripts/a.py:11: exclamation mark in Python"]


def test_file_addresses_and_the_root_home_folder_are_profile_paths():
    check = load("privacy_check")
    report = check.check(diff_adding("docs/a.md", "file://" + HOME + "/notes.txt", "/" + "root/.ssh/x"))
    assert report == ["docs/a.md:11: user profile path", "docs/a.md:12: user profile path"]


def test_the_check_reads_only_the_staged_diff_and_exits_1_on_a_problem(tmp_path, monkeypatch, capsys):
    check = load("privacy_check")
    repo = new_repo(tmp_path)
    (repo / "staged.md").write_text(f"server {PRIVATE}\n", encoding="ascii")
    (repo / "unstaged.md").write_text(f"server {OTHER}\n", encoding="ascii")
    git(repo, "add", "staged.md")
    monkeypatch.chdir(repo)
    assert check.main([]) == 1
    out = capsys.readouterr().out.splitlines()
    assert out == ["staged.md:1: IP address", "privacy problems: 1"]


def test_a_clean_staged_diff_exits_0(tmp_path, monkeypatch, capsys):
    check = load("privacy_check")
    repo = new_repo(tmp_path)
    (repo / "clean.md").write_text("nothing personal\n", encoding="ascii")
    git(repo, "add", "clean.md")
    monkeypatch.chdir(repo)
    assert check.main([]) == 0
    assert capsys.readouterr().out.splitlines() == ["privacy problems: 0"]


def test_the_shell_wrapper_runs_the_python_check(tmp_path):
    bash = shutil.which("bash")
    if bash is None or sys.platform == "win32":
        pytest.skip("no POSIX bash here")
    repo = new_repo(tmp_path)
    (repo / "staged.md").write_text(f"server {PRIVATE}\n", encoding="ascii")
    git(repo, "add", "staged.md")
    done = subprocess.run([bash, str(ROOT / "scripts" / "privacy_check.sh")], cwd=repo, capture_output=True,
                          text=True, env={"PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin",
                                          "PYTHON": sys.executable})
    assert done.returncode == 1
    assert done.stdout.splitlines()[-1] == "privacy problems: 1"


# ---------------------------------------------------------------- link check

def write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_missing_files_and_headings_are_reported_and_good_links_are_not(tmp_path):
    links = load("linkcheck")
    write(tmp_path, "docs/guide.md", "# Guide\n\n## How it works (0.6.0)\n\n## Steps\n\n## Steps\n")
    write(tmp_path, "README.md", "\n".join([
        "[guide](docs/guide.md)",
        "[section](docs/guide.md#how-it-works-060)",
        "[second steps](docs/guide.md#steps-1)",
        "[gone](docs/missing.md)",
        "[bad heading](docs/guide.md#nowhere)",
        "[web](https://example.org/missing)",
        "[folder](docs/)",
        "[ref]: docs/also-missing.md",
    ]) + "\n")
    report = links.check(tmp_path, ["README.md", "docs/guide.md"])
    assert report == [
        "README.md:4: no such file: docs/missing.md",
        "README.md:5: no heading #nowhere in docs/guide.md",
        "README.md:8: no such file: docs/also-missing.md",
    ]


def test_links_in_code_are_skipped_and_same_file_anchors_are_checked(tmp_path):
    links = load("linkcheck")
    write(tmp_path, "a.md", "\n".join([
        "# Top",
        "```",
        "[not a link](nowhere.md)",
        "```",
        "`[also not](nowhere.md)`",
        "[up](#top)",
        "[down](#bottom)",
        '<a id="kept"></a>',
        "[kept](#kept)",
    ]) + "\n")
    assert links.check(tmp_path, ["a.md"]) == ["a.md:7: no heading #bottom in a.md"]


def test_headings_with_inline_code_and_underlined_headings_get_their_anchors(tmp_path):
    links = load("linkcheck")
    found = links.anchors("## The `provenance` table\n\n### `profile`\n\nTitle\n=====\n\nPart two\n---\n")
    assert {"the-provenance-table", "profile", "title", "part-two"} <= found
    write(tmp_path, "a.md", "[t](#the-provenance-table) [p](#profile) [u](#title)\n\n## The `provenance` table\n"
                            "\n### `profile`\n\nTitle\n=====\n")
    assert links.check(tmp_path, ["a.md"]) == []


def test_a_footnote_is_not_a_link():
    links = load("linkcheck")
    assert links.targets("[^1]: See the report\n[ref]: docs/a.md\n") == [(2, "docs/a.md")]


def test_a_link_whose_letter_case_differs_from_the_file_is_reported(tmp_path):
    links = load("linkcheck")
    write(tmp_path, "docs/Guide.md", "# Guide\n")
    write(tmp_path, "README.md", "[good](docs/Guide.md)\n[bad](docs/guide.md)\n")
    assert links.check(tmp_path, ["README.md"]) == ["README.md:2: no such file: docs/guide.md"]


def test_github_heading_anchors():
    links = load("linkcheck")
    assert links.slug("0.54.0: every sign behind a verdict") == "0540-every-sign-behind-a-verdict"
    assert links.slug("Part 88 (cloud sandbox, overnight run)") == "part-88-cloud-sandbox-overnight-run"
    assert links.slug("The `provenance` table") == "the-provenance-table"


def test_this_repository_has_no_link_problems(monkeypatch, capsys):
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    listed = subprocess.run(["git", "ls-files", "README.md"], cwd=ROOT, capture_output=True)
    if listed.returncode != 0:
        pytest.skip("git cannot read this checkout here (for example, owned by another account)")
    links = load("linkcheck")
    monkeypatch.chdir(ROOT)
    code = links.main([])
    out = capsys.readouterr().out.splitlines()
    assert out[-1] == "link problems: 0", out
    assert code == 0


def test_letter_case_is_checked_on_a_file_system_that_ignores_case(tmp_path, monkeypatch):
    # As on Windows: any spelling of the name exists, and resolve() returns the name as stored on disk.
    links = load("linkcheck")
    write(tmp_path, "docs/Guide.md", "# Guide\n")
    real = tmp_path / "docs" / "Guide.md"
    stored = {str(p).lower(): p for p in (tmp_path, tmp_path / "docs", real)}
    original_exists, original_resolve = Path.exists, Path.resolve

    def exists(self, *args, **kwargs):
        return str(self).lower() in stored or original_exists(self, *args, **kwargs)

    def resolve(self, *args, **kwargs):
        return stored.get(str(self).lower()) or original_resolve(self, *args, **kwargs)

    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(Path, "resolve", resolve)
    assert links.exists_as_written(tmp_path, tmp_path / "docs" / "Guide.md")
    assert not links.exists_as_written(tmp_path, tmp_path / "docs" / "guide.md")
    assert not links.exists_as_written(tmp_path, tmp_path / "DOCS" / "Guide.md")


# ---------------------------------------------------------------- text-only decision

def commit_files(repo, *names):
    for name in names:
        write(repo, name, f"{name}\n")
        git(repo, "add", name)
    git(repo, "-c", "user.name=ci", "-c", f"user.email=ci{AT}example.invalid", "commit", "-q", "-m", "change")
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
                          text=True).stdout.strip()


def pull_request_event(tmp_path, base, head):
    path = tmp_path / "event.json"
    path.write_text(json.dumps({"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}),
                    encoding="ascii")
    return path


def run_decision(monkeypatch, capsys, tmp_path, event_name, event_path):
    kind = load("ci_text_only")
    output = tmp_path / "github-output.txt"
    monkeypatch.setenv("GITHUB_EVENT_NAME", event_name)
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    assert kind.main([]) == 0
    return capsys.readouterr().out.strip(), output.read_text(encoding="utf-8")


def test_docs_project_and_top_level_markdown_are_text():
    kind = load("ci_text_only")
    assert kind.is_text_only(["docs/lab-records/2026-12-02-s165-x.md", "project/03-methods.md",
                              "CHANGELOG.md", "HANDOFF.md", "docs/images/figure.png"])


def test_code_tests_viewer_installer_workflows_data_and_scripts_are_not_text():
    kind = load("ci_text_only")
    assert not kind.is_text_only(["docs/guide.md", "unbreakableforensics/cli.py"])
    assert not kind.is_text_only(["tests/test_cli.py"])
    assert not kind.is_text_only(["viewer/README.md"])
    assert not kind.is_text_only(["installer/windows/build_local.py"])
    assert not kind.is_text_only([".github/workflows/selfhosted.yml"])
    assert not kind.is_text_only(["data/patterns.json"])
    assert not kind.is_text_only(["scripts/linkcheck.py"])
    assert not kind.is_text_only(["pyproject.toml"])


def test_an_empty_change_is_not_text_only():
    kind = load("ci_text_only")
    assert not kind.is_text_only([])
    assert not kind.is_text_only([""])


def test_a_pull_request_that_changes_only_text_is_text_only(tmp_path, monkeypatch, capsys):
    repo = new_repo(tmp_path)
    base = commit_files(repo, "README.md", "unbreakableforensics/cli.py")
    head = commit_files(repo, "CHANGELOG.md", "docs/guides/new.md")
    event = pull_request_event(tmp_path, base, head)
    monkeypatch.chdir(repo)
    out, written = run_decision(monkeypatch, capsys, tmp_path, "pull_request", event)
    assert out == "text-only change: full tests skipped (2 files changed, all text)"
    assert written == "text_only=true\n"


def test_a_pull_request_that_changes_code_gets_the_full_checks(tmp_path, monkeypatch, capsys):
    repo = new_repo(tmp_path)
    base = commit_files(repo, "README.md")
    head = commit_files(repo, "docs/guide.md", "unbreakableforensics/cli.py")
    event = pull_request_event(tmp_path, base, head)
    monkeypatch.chdir(repo)
    out, written = run_decision(monkeypatch, capsys, tmp_path, "pull_request", event)
    assert out == "full checks: unbreakableforensics/cli.py is not text only (2 files changed)"
    assert written == "text_only=false\n"


def test_a_push_gets_the_full_checks_even_for_text(tmp_path, monkeypatch, capsys):
    repo = new_repo(tmp_path)
    base = commit_files(repo, "README.md")
    head = commit_files(repo, "docs/guide.md")
    event = pull_request_event(tmp_path, base, head)
    monkeypatch.chdir(repo)
    out, written = run_decision(monkeypatch, capsys, tmp_path, "push", event)
    assert out == "full checks: push event"
    assert written == "text_only=false\n"


def test_unknown_commits_get_the_full_checks(tmp_path, monkeypatch, capsys):
    repo = new_repo(tmp_path)
    commit_files(repo, "README.md")
    event = pull_request_event(tmp_path, "0" * 40, "1" * 40)
    monkeypatch.chdir(repo)
    out, written = run_decision(monkeypatch, capsys, tmp_path, "pull_request", event)
    assert out == "full checks: git could not list the changed files"
    assert written == "text_only=false\n"


def test_ci_text_only_cli_guide_needs_full_checks_because_a_test_reads_it():
    path = Path(__file__).resolve().parents[1] / "scripts" / "ci_text_only.py"
    spec = importlib.util.spec_from_file_location("ci_text_only_guide", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.is_text_path("docs/guides/how-the-tool-reads-a-memory-image.md")
    assert not module.is_text_path("docs/guides/using-the-command-line.md")
    assert not module.is_text_only(["docs/a.md", "docs/guides/using-the-command-line.md"])


def test_the_public_guides_are_left_to_the_public_copy_check(tmp_path, monkeypatch, capsys):
    links = load("linkcheck")
    write(tmp_path, "README.md", "[guide](docs/g.md)\n")
    write(tmp_path, "docs/g.md", "# Guide\n")
    write(tmp_path, "public/guides/g.md", "[picture](images/missing.png)\n")
    listed = b"README.md\0docs/g.md\0public/guides/g.md\0"
    monkeypatch.setattr(links.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, listed, b""))
    monkeypatch.chdir(tmp_path)
    assert links.main([]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "link problems: 0"
