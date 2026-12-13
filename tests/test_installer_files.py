"""The Windows setup wizard's files: present, the sizes Inno Setup expects, and consistent.

The wizard itself is built and tested by .github/workflows/installer.yml on a
Windows runner (silent install, the installed command line and pictures, the
synthetic image's hash, silent uninstall). These checks run everywhere and
catch a missing or wrongly sized file before that.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WIZARD = ROOT / "installer" / "windows"
SCRIPT = WIZARD / "unbreakableforensics.iss"


def bmp_size(path: Path) -> tuple[int, int, int]:
    data = path.read_bytes()[:30]
    assert data[:2] == b"BM", path.name
    width, height = struct.unpack("<ii", data[18:26])
    bits = struct.unpack("<H", data[28:30])[0]
    return width, abs(height), bits


def test_every_file_the_script_names_exists():
    text = SCRIPT.read_text(encoding="utf-8")
    names = re.findall(r"^(?:LicenseFile|InfoBeforeFile|SetupIconFile)=(.+)$", text, re.M)
    names += [part for line in re.findall(r"^Wizard(?:Small)?ImageFile=(.+)$", text, re.M) for part in line.split(",")]
    names += [source for source in re.findall(r'^Source: "([^"]+)"', text, re.M) if "{#" not in source]
    assert len(names) >= 9
    for name in names:
        assert (WIZARD / name.strip().replace("\\", "/")).resolve().is_file(), name


def test_the_wizard_pictures_have_the_sizes_inno_setup_expects():
    assert bmp_size(WIZARD / "wizard-large.bmp") == (164, 314, 24)
    assert bmp_size(WIZARD / "wizard-large-2x.bmp") == (328, 628, 24)
    assert bmp_size(WIZARD / "wizard-small.bmp") == (55, 55, 24)
    assert bmp_size(WIZARD / "wizard-small-2x.bmp") == (110, 110, 24)


def test_the_icon_holds_the_usual_windows_sizes():
    data = (WIZARD / "unbreakableforensics.ico").read_bytes()
    reserved, kind, count = struct.unpack("<HHH", data[:6])
    assert (reserved, kind) == (0, 1)
    sizes = {(data[6 + 16 * i] or 256, data[7 + 16 * i] or 256) for i in range(count)}
    assert {(16, 16), (32, 32), (48, 48), (256, 256)} <= sizes


def test_the_script_installs_for_the_user_only_and_from_the_copied_wheel():
    text = SCRIPT.read_text(encoding="utf-8")
    assert "PrivilegesRequired=lowest" in text
    assert re.search(r"^AppId=\{\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$", text, re.M)
    assert "--no-index --no-deps" in text  # nothing is downloaded
    assert "--overwrite" not in text and "--lenient" not in text


def test_the_window_pictures_are_in_the_package_data():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"unbreakableforensics.gui" = ["assets/*.png", "assets/*.ico"]' in pyproject
    pytest.importorskip("tkinter", reason="the window pictures are read through the tkinter window code")
    from unbreakableforensics.gui import art
    for name in art.PICTURE_NAMES:
        assert (art.ASSETS / f"{name}.png").is_file(), name


def test_the_shortcuts_share_the_window_taskbar_identity():
    pytest.importorskip("tkinter", reason="the taskbar identity is read from the tkinter window code")
    from unbreakableforensics.gui import app
    text = SCRIPT.read_text(encoding="utf-8")
    window_shortcuts = [line for line in text.splitlines() if "unbreakableforensics-gui.exe" in line and line.startswith("Name:")]
    assert len(window_shortcuts) == 2
    for line in window_shortcuts:
        assert f'AppUserModelID: "{app.APP_USER_MODEL_ID}"' in line
    assert (ROOT / "unbreakableforensics" / "gui" / "assets" / "unbreakableforensics.ico").is_file()


def test_the_viewer_shortcut_shows_the_viewer_icon_built_into_its_exe():
    text = SCRIPT.read_text(encoding="utf-8")
    viewer = [line for line in text.splitlines() if line.startswith("Name:") and "ufviewer.exe" in line]
    assert len(viewer) == 1
    assert 'IconFilename: "{app}\\viewer\\ufviewer.exe"' in viewer[0]
    assert (ROOT / "viewer" / "assets" / "ufviewer.ico").is_file()
    assert "assets/ufviewer.ico" in (ROOT / "viewer" / "build.rs").read_text(encoding="utf-8")


def test_the_firewall_step_is_the_only_elevated_step_and_is_optional():
    text = SCRIPT.read_text(encoding="utf-8")
    assert "PrivilegesRequired=lowest" in text
    elevated = [line for line in text.splitlines() if 'Verb: "runas"' in line]
    assert len(elevated) == 2  # adding the rules, and removing them on uninstall
    for line in elevated:
        assert line.startswith('Filename: "{sys}\\cmd.exe"')
        assert "Tasks: javafirewall" in line and "netsh advfirewall firewall" in line
    assert "{app}\\java\\bin\\java.exe" in elevated[0] and "{app}\\java\\bin\\javaw.exe" in elevated[0]
    assert re.search(r'^Name: "javafirewall"; Description: "[^"]*administrator rights', text, re.M)


def test_the_bundled_programs_are_copied_only_when_given():
    text = SCRIPT.read_text(encoding="utf-8").replace("\r\n", "\n")
    for define, folder in (("PythonDir", "python"), ("JavaDir", "java"), ("GhidraDir", "ghidra"), ("JadxDir", "jadx")):
        assert f'#ifdef {define}\nSource: "{{#{define}}}\\*"; DestDir: "{{app}}\\{folder}"' in text
    assert "PythonExe := ExpandConstant('{app}\\python\\python.exe');" in text


def test_the_uninstaller_removes_each_bundled_program_folder_but_not_the_whole_install_folder():
    text = SCRIPT.read_text(encoding="utf-8").replace("\r\n", "\n")
    block = text.split("[UninstallDelete]\n", 1)[1].split("\n[Code]", 1)[0]
    # Ghidra writes .sla.lock files into its own folder on first run; the uninstall log does not list them.
    for define, folder in (("PythonDir", "python"), ("JavaDir", "java"), ("GhidraDir", "ghidra"), ("JadxDir", "jadx")):
        assert f'#ifdef {define}\nType: filesandordirs; Name: "{{app}}\\{folder}"\n#endif' in block
    assert 'Type: filesandordirs; Name: "{app}"\n' not in block
    assert 'Type: dirifempty; Name: "{app}"' in block


def test_the_bundled_tools_fill_in_only_empty_handover_settings():
    text = SCRIPT.read_text(encoding="utf-8").replace("\r\n", "\n")
    block = text.split("#ifdef GhidraDir\n  { Fill in")[1].split("#endif")[0]
    for name, program in (("ghidra", "{app}\\ghidra\\support\\analyzeHeadless.bat"),
                          ("jadx", "{app}\\jadx\\bin\\jadx.bat"), ("java", "{app}\\java\\bin\\java.exe")):
        assert f"'reverse-tools --keep-set --set {name} \"' + ExpandConstant('{program}')" in block
