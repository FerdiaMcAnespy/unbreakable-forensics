"""Working out what a value says: sites, searches, click-through links, times, numbers and pairs."""

AT = chr(64)

from unbreakableforensics.interpret import entities, phone, readings, url_parts, utc


def test_search_address_gives_site_and_words():
    got = readings("https://www.google.com/search?q=train+times+leeds&hl=en")
    assert got[0] == 'search on www.google.com for "train times leeds"'


def test_google_result_link_is_a_click_through():
    got = readings("https://www.google.com/url?q=https://example.org/page&sa=U")
    assert got[0] == "Google result link (a click-through address) to https://example.org/page"


def test_times_numbers_emails_and_pairs():
    assert utc(1794128400000) == "2026-11-08 09:00:00 UTC" == utc(1794128400)
    assert phone("07700 900123") == "+447700900123" and phone("12345") is None
    got = readings('sender="+447700900123" at 1794128400000 mail ALICE' + AT + 'example.org')
    assert "phone number +447700900123" in got
    assert "1794128400000 read as a time: 2026-11-08 09:00:00 UTC" in got
    assert "email address alice" + AT + "example.org" in got
    assert "sender: +447700900123" in got
    assert readings("plain words only") == []


def test_entities_are_normalised_for_linking():
    found = entities("07700900123 and www.bbc.co.uk/news and Bob" + AT + "Example.org")
    assert ("phone number (national form)", "07700900123") in found
    assert ("website", "bbc.co.uk") in found
    assert ("email address", "bob" + AT + "example.org") in found


def test_hexadecimal_text_that_decodes_to_words_is_read():
    got = readings("6d65657420617420746865206361666520617420333")
    assert got == []   # an odd number of digits is not read as bytes
    assert readings("6d65657420617420746865206361666520") == ['hexadecimal for the text "meet at the cafe "']
    utf16 = "meet".encode("utf-16-le").hex()
    assert readings(utf16) == ['hexadecimal for the UTF-16 text "meet"']
    assert readings("deadbeefcafebabe0011") == []   # bytes that are not text give no reading
    assert not any("hexadecimal" in r for r in readings("41424344"))   # digits alone stay a number


def test_base64_that_decodes_to_words_is_read_and_random_base64_is_not():
    assert readings("bWVldCBhdCB0aGUgY2FmZQ==") == ['base64 for the text "meet at the cafe"']
    assert readings("aGVsbG8gd29ybGQ") == ['base64 for the text "hello world"']   # base64url without padding
    assert readings("q83vASNFZ4mrze8BI0VniQ==") == []
    assert readings("abcdefghijklmnop") == []   # letters only: not treated as base64


def test_percent_encoded_and_escaped_utf16_text_is_read():
    assert readings("caf%C3%A9%20at%20noon") == ['percent-encoded text "caf\u00e9 at noon"']
    assert readings("m\\x00e\\x00e\\x00t\\x00 \\x00u\\x00p\\x00") == ['UTF-16 text "meet up"']


def test_a_json_web_token_names_its_fields_and_expiry():
    header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"          # {"alg":"HS256","typ":"JWT"}
    payload = "eyJzdWIiOiJ0ZXN0IiwiZXhwIjoxNzk0MTI4NDAwfQ"  # {"sub":"test","exp":1794128400}
    got = readings(header + "." + payload + ".c2lnbmF0dXJl")
    assert got[0] == "a JSON Web Token (a login or session token), signed with HS256; fields: exp, sub"
    assert "it expires 2026-11-08 09:00:00 UTC" in got


def test_webkit_times_uuids_and_hardware_addresses():
    # WebKit (Chrome) time: microseconds since 1601-01-01.
    assert "13410602000000000 read as a WebKit time: 2025-12-19 07:13:20 UTC" in readings("13410602000000000")
    assert readings("123e4567-e89b-12d3-a456-426614174000") == [
        "a UUID (an identifier; version 1, which holds a time and a machine address)"]
    assert readings("f8:1a:67:00:0b:ad") == ["a hardware (MAC) address f8:1a:67:00:0b:ad"]


def test_format_strings_paths_and_odd_tokens_give_no_false_decoding():
    assert not any("percent" in r for r in readings("%02d:%02d"))
    assert not any("percent" in r for r in readings("www.bbc.co.uk/news%20x"))
    assert not any("base64" in r for r in readings("binary/ascii"))
    header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    payload = "eyJzdWIiOiJ0ZXN0IiwiZXhwIjp0cnVlfQ"   # {"sub":"test","exp":true}
    got = readings(header + "." + payload + ".c2ln")
    assert got and not any("expires" in r for r in got)


def test_a_recovered_address_that_is_not_a_valid_url_does_not_stop_the_readings():
    # Shape seen on the Pixel 6a run of 30 November 2026: host with dots, a port and an unbalanced bracket.
    for value in ("https://a.b.c:443[x", "http://[a.b:1", "www.a.b:12]3[", "http://a.b.c:99999[]x"):
        assert isinstance(readings(value), list), value
        assert isinstance(entities(value), list), value
    assert url_parts("https://a.b.c:443[x") == {"site": "", "path": "", "words": ""}
    # A valid address beside a broken one is still read.
    got = readings("https://www.google.com/search?q=leeds+trains and https://a.b.c:443[x")
    assert 'search on www.google.com for "leeds trains"' in got


def test_07_number_is_labelled_as_an_assumed_uk_reading():
    got = readings("call 07700900123 now")
    assert any("assumed UK (+44) from the 07 prefix" in item for item in got)
    assert not any("assumed" in item for item in readings("call +447700900123 now"))


def test_national_and_international_forms_are_not_linked_by_assumption():
    national = entities("07700900123")
    international = entities("+447700900123")
    assert not set(national) & set(international)
    assert set(entities("07700900123")) == set(national)
    assert set(entities("+44 7700 900123")) == set(international)
