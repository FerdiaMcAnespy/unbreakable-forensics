"""The readability filter: what goes in the main tables and what is folded away."""

from unbreakableforensics.readable import readable, reason


def test_text_numbers_and_links_are_readable():
    for value in ("Are you coming tonight", "+447700900123", "51.50735, -0.12776", "https://www.bbc.co.uk/news",
                  "alice | hello from the test phone", "07700 900123", "2026-11-08 09:00"):
        assert readable(value), value


def test_noise_is_not_readable_and_says_why():
    assert reason("@@@@@@@@@@") == "one character repeated"
    assert reason("\\x00\\x01\\x02\\x03ab") == "control bytes"
    assert reason("ab~~~~~~~~~~cd") == "a long run of one character"
    assert reason("#$%^&*" + chr(33) + "<>~") in ("mostly symbols", "no word or number")
    assert reason("x") == "too short"
    assert reason("%1$s") != ""
    assert reason("qwrtpsdfgh zxcvbnm") == "letters with no vowels (random)"
    assert reason("aKbJcLdMeNfOgPhQ") == "random mixed-case letters"
