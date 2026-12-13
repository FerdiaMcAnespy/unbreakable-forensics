"""The survey report carries the minotaur icon as an embedded favicon."""
import base64
from importlib.resources import files

from unbreakableforensics import survey


def test_favicon_link_embeds_the_packaged_icon():
    link = survey._favicon_link()
    data = (files("unbreakableforensics.gui") / "assets" / "icon-32.png").read_bytes()
    assert link.startswith("<link rel='icon' type='image/png' href='data:image/png;base64,")
    assert base64.b64encode(data).decode("ascii") in link
    assert "http" not in link  # no network fetch from the report
