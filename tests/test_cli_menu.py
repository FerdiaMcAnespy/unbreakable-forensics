"""The startup banner and numbered menu shown by a bare ``unbreakableforensics`` in a terminal."""

import io
import sys

import pytest

from unbreakableforensics import __version__, cli
from unbreakableforensics.cli import menu

TAGLINE = "Analyses Android memory copies. My own capture works only on rooted phones and emulators. It uses no exploits."


class FakeStream(io.StringIO):
    def __init__(self, tty):
        super().__init__()
        self.tty = tty

    def isatty(self):
        return self.tty


class Session:
    """Scripted answers in, printed lines and the commands that would have run out."""

    def __init__(self, answers, exit_status=0):
        self.answers = list(answers)
        self.lines = []
        self.ran = []
        self.launched = []
        self.exit_status = exit_status

    def ask(self, prompt):
        self.lines.append(prompt)
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)

    def out(self, text=""):
        self.lines.append(text)

    def run(self, argv):
        self.ran.append(argv)
        return self.exit_status

    def launch(self, argv):
        self.launched.append(argv)

    def go(self, show_banner=False, viewer=None):
        return menu.run_menu(show_banner=show_banner, ask=self.ask, out=self.out, run=self.run,
                             launch=self.launch, colour=False, find_viewer=lambda: viewer, fancy=False,
                             depth=16, find_adb=lambda: None)

    def text(self):
        return "\n".join(self.lines)


# --- banner -------------------------------------------------------------------------------------------

def test_banner_has_block_letters_version_and_tagline():
    text = menu.banner_text(colour=False)
    assert text.isascii()
    assert "\x1b[" not in text
    assert __version__ in text
    assert TAGLINE in text
    lines = text.splitlines()
    for row in menu.block_letters("UNBREAKABLE") + menu.block_letters("FORENSICS"):
        assert row in lines
    assert max(len(line) for line in lines if "#" in line) <= 79


def test_banner_spells_its_words_from_the_font():
    assert set("UNBREAKABLEFORENSICS") <= set(menu.FONT)
    for letter, rows in menu.FONT.items():
        assert len(rows) == 5, letter
        assert len({len(row) for row in rows}) == 1, letter


def test_banner_colour_adds_ansi_codes_and_keeps_the_text():
    plain = menu.banner_text(colour=False)
    coloured = menu.banner_text(colour=True)
    assert "\x1b[" in coloured
    assert menu.strip_ansi(coloured) == plain


def test_fancy_banner_uses_blocks_and_a_minotaur_head():
    text = menu.banner_text(colour=False, fancy=True)
    lines = text.splitlines()
    for row in menu.half_blocks(menu.block_letters("UNBREAKABLE")):
        assert row in lines
    head = menu.half_blocks(menu.MINOTAUR)
    assert len(head) == 6
    assert lines[0].strip() == head[0].strip()
    assert "#" not in text
    assert "\u2500" in text  # the accent line


def test_half_blocks_pair_pixel_rows():
    assert menu.half_blocks(["##", "# ", " #"]) == ["\u2588\u2580", " \u2580"]
    assert menu.half_blocks([" #", "##"]) == ["\u2584\u2588"]


def test_ascii_banner_has_no_block_characters_but_keeps_the_head():
    text = menu.banner_text(colour=False, fancy=False)
    assert text.isascii()
    assert len([line for line in text.splitlines() if '"' in line or "," in line]) >= 3


def test_unicode_ok_follows_the_stream_encoding():
    class Encoded:
        def __init__(self, encoding):
            self.encoding = encoding

    assert menu.unicode_ok(Encoded("utf-8"))
    assert not menu.unicode_ok(Encoded("ascii"))
    assert not menu.unicode_ok(Encoded("cp1252"))
    assert not menu.unicode_ok(Encoded(None))
    assert not menu.unicode_ok(Encoded("no-such-encoding"))


def test_256_colour_banner_is_shaded_top_to_bottom():
    lines = menu.banner_text(colour=True, fancy=True, depth=256).splitlines()
    name_codes = [line[:line.index("m") + 1] for line in lines if "\u2588" in line and "38;5;2" in line]
    assert len(set(name_codes)) > 1
    assert "\x1b[38;5;160m" in "\n".join(lines)  # the red accent line


def test_16_colour_banner_has_no_256_colour_codes():
    assert "38;5;" not in menu.banner_text(colour=True, fancy=True, depth=16)


def test_colour_depth():
    assert menu.colour_depth({"TERM": "xterm-256color"}, "linux") == 256
    assert menu.colour_depth({"COLORTERM": "truecolor"}, "linux") == 256
    assert menu.colour_depth({}, "win32") == 256
    assert menu.colour_depth({"TERM": "xterm"}, "linux") == 16


def test_status_line_says_what_was_found():
    assert menu.status_line("adb", None) == ("Version " + __version__ + "   adb found   "
                                             "viewer not found (needed only to open it)")
    assert "adb not found (needed only to capture)" in menu.status_line(None, "ufviewer")
    assert "viewer found" in menu.status_line(None, "ufviewer")


def test_menu_box_ascii_fallback_and_box_characters():
    plain = menu.menu_box(colour=False, fancy=False)
    assert plain[0].startswith("+-") and plain[1].startswith("| 1  ")
    assert all(line.isascii() for line in plain)
    assert len({len(line) for line in plain}) == 1
    assert max(len(line) for line in plain) <= 80
    fancy = menu.menu_box(colour=False, fancy=True)
    assert fancy[0][0] == "\u250c" and fancy[1][0] == "\u2502"
    coloured = menu.menu_box(colour=True, fancy=True, depth=256)
    assert "\x1b[1;38;5;160m1\x1b[0m" in coloured[1]  # the number in red
    assert [menu.strip_ansi(line) for line in coloured] == fancy


def test_banner_in_the_menu_has_the_status_line():
    session = Session(["7"])
    menu.run_menu(show_banner=True, ask=session.ask, out=session.out, run=session.run, launch=session.launch,
                  colour=False, find_viewer=lambda: None, fancy=True, depth=16, find_adb=lambda: "adb")
    text = session.text()
    assert "adb found   viewer not found" in text
    assert "\u250c" in text


# --- terminal and colour detection --------------------------------------------------------------------

def test_interactive_needs_both_streams_to_be_terminals():
    assert menu.interactive(FakeStream(True), FakeStream(True))
    assert not menu.interactive(FakeStream(False), FakeStream(True))
    assert not menu.interactive(FakeStream(True), FakeStream(False))


def test_colour_only_on_a_terminal():
    assert menu.use_colour(FakeStream(True), env={}, platform="linux")
    assert not menu.use_colour(FakeStream(False), env={}, platform="linux")


def test_no_color_turns_colour_off():
    assert not menu.use_colour(FakeStream(True), env={"NO_COLOR": "1"}, platform="linux")


def test_empty_no_color_does_not_count():
    # https://no-color.org/ : only a value that is present and not empty turns colour off
    assert menu.use_colour(FakeStream(True), env={"NO_COLOR": ""}, platform="linux")


def test_windows_colour_needs_vt_mode():
    assert menu.use_colour(FakeStream(True), env={}, platform="win32", enable_vt=lambda: True)
    assert not menu.use_colour(FakeStream(True), env={}, platform="win32", enable_vt=lambda: False)


def test_windows_vt_never_raises():
    assert menu.enable_windows_vt() in (True, False)


# --- menu paths ---------------------------------------------------------------------------------------

def test_menu_lists_every_job_with_numbers():
    session = Session(["7"])
    assert session.go() == 0
    text = session.text()
    for label in ("1  Analyse a memory copy", "2  Capture from a rooted phone or emulator", "3  Open the viewer",
                  "4  Check an image", "5  Compare two captures", "6  Read the guide", "7  Quit"):
        assert label in text
    assert "signs of malware, and traces" in text
    assert session.ran == []


def test_menu_shows_banner_unless_told_not_to():
    shown = Session(["7"])
    shown.go(show_banner=True)
    assert TAGLINE in shown.text()
    hidden = Session(["7"])
    hidden.go(show_banner=False)
    assert TAGLINE not in hidden.text()


def test_analyse_runs_survey_and_shows_the_command(tmp_path):
    image = tmp_path / "phone.lime"
    image.write_bytes(b"x")
    out = tmp_path / "my-survey"
    session = Session(["1", '"' + str(image) + '"', str(out), "7"])
    assert session.go() == 0
    assert session.ran == [["survey", str(image), "--out", str(out)]]
    assert "Running: unbreakableforensics survey" in session.text()


def test_analyse_default_folder_is_new_and_named_after_the_image(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    image = tmp_path / "phone.lime"
    image.write_bytes(b"x")
    session = Session(["1", str(image), "", "7"])
    session.go()
    out = session.ran[0][3]
    assert out.startswith("survey-phone-")
    assert not (tmp_path / out).exists()


def test_capture_runs_lemon_after_a_yes(tmp_path):
    binary = tmp_path / "lemon"
    binary.write_bytes(b"x")
    out = tmp_path / "cap"
    session = Session(["2", str(binary), str(out), "SERIAL1", "y", "7"])
    session.go()
    assert session.ran == [["acquire", "lemon", "--binary", str(binary), "--out", str(out), "--serial", "SERIAL1"]]


def test_capture_without_serial_and_stops_on_no(tmp_path):
    binary = tmp_path / "lemon"
    binary.write_bytes(b"x")
    session = Session(["2", str(binary), str(tmp_path / "cap"), "", "n", "7"])
    session.go()
    assert session.ran == []
    assert "Nothing was run" in session.text()


def test_viewer_launches_on_the_run_bundle_and_image(tmp_path):
    run = tmp_path / "run"
    (run / "viewer-1").mkdir(parents=True)
    bundle = run / "viewer-1" / "viewer.sqlite"
    bundle.write_bytes(b"x")
    (run / "viewer-1" / "viewer.sqlite.sha256").write_text("0")
    image = tmp_path / "phone.lime"
    image.write_bytes(b"x")
    viewer = tmp_path / "ufviewer"
    session = Session(["3", str(run), str(image), "7"])
    session.go(viewer=viewer)
    assert session.ran == []
    assert session.launched == [[str(viewer), str(bundle), str(image)]]
    assert any(line.startswith("Running: ") and "ufviewer" in line for line in session.lines)


def test_viewer_makes_a_bundle_first_when_there_is_none(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    viewer = tmp_path / "ufviewer"
    session = Session(["3", str(run), "", "7"])
    session.go(viewer=viewer)
    assert session.ran == [["bundle", str(run)]]


def test_viewer_missing_gives_a_fix(tmp_path):
    session = Session(["3", "7"])
    session.go(viewer=None)
    text = session.text()
    assert "Problem: the viewer (ufviewer) was not found." in text
    assert "Try: " in text and "UF_VIEWER" in text
    assert session.launched == []


def test_check_runs_info_with_hashes(tmp_path):
    image = tmp_path / "phone.lime"
    image.write_bytes(b"x")
    session = Session(["4", str(image), "7"])
    session.go()
    assert session.ran == [["info", str(image), "--hash"]]


def test_compare_runs_two_folders(tmp_path):
    first = tmp_path / "a"
    second = tmp_path / "b"
    first.mkdir()
    second.mkdir()
    out = tmp_path / "diff"
    session = Session(["5", str(first), str(second), str(out), "7"])
    session.go()
    assert session.ran == [["compare-runs", str(first), str(second), "--out", str(out)]]


def test_guide_shows_help_and_where_the_guide_is():
    session = Session(["6", "7"])
    session.go()
    assert session.ran == [["--help"]]
    assert "docs/guides/using-the-command-line.md" in session.text()


def test_unknown_choice_explains_and_asks_again():
    session = Session(["9", "7"])
    assert session.go() == 0
    assert 'Problem: "9" is not one of the choices.' in session.text()
    assert "Try: type a number from 1 to 7" in session.text()


def test_missing_image_explains_and_runs_nothing(tmp_path):
    session = Session(["4", str(tmp_path / "nope.lime"), "7"])
    session.go()
    assert session.ran == []
    assert "Problem: there is no file at" in session.text()


def test_used_output_folder_is_refused_before_running(tmp_path):
    image = tmp_path / "phone.lime"
    image.write_bytes(b"x")
    used = tmp_path / "used"
    used.mkdir()
    (used / "keep.txt").write_text("old")
    session = Session(["1", str(image), str(used), "7"])
    session.go()
    assert session.ran == []
    assert "already holds files" in session.text()


def test_failed_command_explains_its_exit_status(tmp_path):
    image = tmp_path / "phone.lime"
    image.write_bytes(b"x")
    session = Session(["4", str(image), "7"], exit_status=2)
    session.go()
    text = session.text()
    assert "Problem: the command stopped with exit status 2." in text
    assert "unbreakableforensics info --help" in text


def test_end_of_input_quits_cleanly():
    assert Session([]).go() == 0


def test_run_command_sets_argv_for_the_case_log(monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "main", lambda argv: seen.append((list(argv), list(sys.argv))) or 0)
    assert menu.run_command(["info", "x.lime"]) == 0
    assert seen[0][0] == ["info", "x.lime"]
    assert seen[0][1][1:] == ["info", "x.lime"]


def test_run_command_turns_argparse_exit_into_a_status():
    assert menu.run_command(["--help"]) == 0
    assert menu.run_command(["no-such-command"]) == 2


def test_check_image_end_to_end(tmp_path, capsys):
    image = tmp_path / "fx.lime"
    assert cli.main(["synth", str(image)]) == 0
    capsys.readouterr()
    session = Session(["4", str(image), "7"])
    session.run = menu.run_command
    session.go()
    assert "Ranges:" in capsys.readouterr().out


# --- the main entry point -----------------------------------------------------------------------------

def test_main_without_a_terminal_is_unchanged(monkeypatch):
    monkeypatch.setattr(sys, "stdin", FakeStream(False))
    monkeypatch.setattr(menu, "run_menu", lambda **kw: pytest.fail("menu shown"))
    with pytest.raises(SystemExit) as raised:
        cli.main([])
    assert raised.value.code == 2


def test_main_with_arguments_never_shows_the_menu(monkeypatch, capsys):
    monkeypatch.setattr(menu, "interactive", lambda *a: True)
    monkeypatch.setattr(menu, "run_menu", lambda **kw: pytest.fail("menu shown"))
    with pytest.raises(SystemExit) as raised:
        cli.main(["--version"])
    assert raised.value.code == 0


def test_main_in_a_terminal_shows_the_menu(monkeypatch):
    calls = []
    monkeypatch.setattr(menu, "interactive", lambda *a: True)
    monkeypatch.setattr(menu, "run_menu", lambda **kw: calls.append(kw) or 0)
    assert cli.main([]) == 0
    assert cli.main(["--no-banner"]) == 0
    assert calls == [{"show_banner": True}, {"show_banner": False}]


def test_no_banner_is_accepted_with_a_command(tmp_path):
    image = tmp_path / "fx.lime"
    assert cli.main(["synth", str(image)]) == 0
    assert cli.main(["--no-banner", "info", str(image)]) == 0
