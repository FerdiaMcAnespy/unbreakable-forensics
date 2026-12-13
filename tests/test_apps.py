"""App roles from process names, for any Android phone."""

from __future__ import annotations

from unbreakableforensics import apps


def test_known_keyboards_from_several_makers():
    assert apps.classify("com.google.android.inputmethod.latin") == ("keyboard", "Gboard")
    assert apps.classify("com.samsung.android.honeyboard") == ("keyboard", "Samsung Keyboard (Honeyboard)")
    assert apps.classify("com.touchtype.swiftkey") == ("keyboard", "Microsoft SwiftKey")


def test_unlisted_keyboard_is_still_a_keyboard():
    assert apps.classify("com.maker.inputmethod.pro") == ("keyboard", "com.maker.inputmethod.pro")
    assert apps.classify("com.someone.coolkeyboard") == ("keyboard", "com.someone.coolkeyboard")


def test_sub_processes_belong_to_their_package():
    assert apps.package_of("com.android.chrome:sandboxed_process0") == "com.android.chrome"
    assert apps.classify("com.android.chrome:privileged_process1") == ("browser", "Chrome")
    assert apps.classify("/system/bin/com.whatsapp") == ("messaging", "WhatsApp")


def test_system_and_other():
    assert apps.classify("system_server")[0] == "system"
    assert apps.classify("com.example.notes") == ("other", "")
    assert apps.classify("") == ("other", "")


def test_keyboard_names_include_the_fallback_words():
    names = apps.keyboard_names()
    assert "com.samsung.android.honeyboard" in names
    assert "inputmethod" in names and "keyboard" in names
