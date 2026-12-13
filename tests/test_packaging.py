"""Every package folder is listed in pyproject.toml, so the wheel and the installer carry it."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_every_package_folder_is_listed_for_the_build():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    listed = set(re.findall(r'"(unbreakableforensics(?:\.[a-z_]+)*)"', re.search(r"packages = \[(.*?)\]", text).group(1)))
    found = {".".join(path.parent.relative_to(ROOT).parts) for path in (ROOT / "unbreakableforensics").rglob("__init__.py")
             if "__pycache__" not in path.parts}
    assert found <= listed, f"package folders missing from pyproject.toml: {sorted(found - listed)}"
