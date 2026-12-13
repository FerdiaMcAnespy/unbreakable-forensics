"""The sensitive API list (unbreakableforensics/reverse/sensitive_apis.py)."""
from unbreakableforensics.reverse import dex, sensitive_apis

from test_reverse_dex import build


def test_a_method_reference_is_found_and_worded_as_a_reference():
    rows = sensitive_apis.match(dex.read(build()))
    assert [(r["family"], r["basis"]) for r in rows] == [("SMS", "identifier list")]
    assert rows[0]["wording"] == "refers to sending SMS: an indicator to investigate"
    assert rows[0]["reference"].startswith("https://developer.android.com/reference/")


def test_a_name_only_in_the_strings_is_a_weaker_row():
    found = dex.read(build())
    found.methods = []  # no method reference, but the class name as a string
    found.strings.append("android.telephony.SmsManager")
    rows = sensitive_apis.match(found)
    assert [(r["family"], r["basis"], r["wording"]) for r in rows] == [("SMS", "string", sensitive_apis.STRING_ONLY)]


def test_a_defined_accessibility_service_is_found_from_its_superclass():
    found = dex.read(build())
    found.superclasses = {"Lcom/example/Main;": "Landroid/accessibilityservice/AccessibilityService;"}
    assert "Accessibility" in {r["family"] for r in sensitive_apis.match(found)}


def test_the_reader_keeps_each_class_superclass():
    assert dex.read(build()).superclasses == {"Lcom/example/Main;": "Ljava/lang/Object;"}


def test_no_row_uses_a_verdict_word():
    words = ("malicious", "malware", "clean", "safe", "benign")
    for row in sensitive_apis.ROWS:
        assert not any(word in row[4].lower() for word in words), row
    assert not any(word in sensitive_apis.STRING_ONLY for word in words)
