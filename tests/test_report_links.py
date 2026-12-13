"""The "Findings that share a memory page" panel, on made-up rows only."""

from unbreakableforensics import report_links

SOURCES = {
    "App database": [{"address_hex": "0x1000010", "kind": "sms-row", "value": "sent to +447700900123: hi",
                      "party": "+447700900123", "body": "hi"}],
    "Messaging": [{"address_hex": "0x5000000", "value": "447700900123" + chr(64) + "s.whatsapp.net"}],
    "Search": [{"address_hex": "0x1000800", "value": "https://www.google.com/search?q=leeds"},
               {"address_hex": "0x9000000", "value": "@@@@@@@@"}],
}


def test_shared_values_and_pages_are_found():
    found = report_links.connections(SOURCES)
    shared = dict(found["values"])
    assert set(shared[("phone number", "+447700900123")]) == {"App database", "Messaging"}
    pages = dict(found["pages"])
    assert set(pages[0x1000000]) == {"App database", "Search"}
    assert 0x9000000 not in pages


def test_panel_shows_the_shared_values_in_full():
    def panel(title, body, **_k):
        return title + body
    full = "".join(report_links.section(SOURCES, panel))
    assert "Findings that share a memory page" in full and "+447700900123" in full


def test_nothing_shared_means_no_panel():
    assert report_links.section({"Search": SOURCES["Search"]}, lambda *a, **k: "x") == []


def test_wording_states_only_co_location():
    def panel(title, body, **_k):
        return title + body
    full = "".join(report_links.section(SOURCES, panel))
    assert "Connections" not in full
    assert full.count("recorded together") == 1
    assert "These findings sit on the same 4 KiB page of physical memory." in full
    assert "Sharing a page does not show that they are related or were recorded together." in full
