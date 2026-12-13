"""Which kind of app a process is, from its name alone, for any Android phone.

The names are Android package names as they appear in a process's name (a
process such as ``com.android.chrome:sandboxed_process0`` belongs to
``com.android.chrome``). A process whose name is not listed is "other"; a
process whose name contains ``inputmethod`` or ``keyboard`` is treated as a
keyboard even when it is not listed, so keyboards the list does not know are
still read. This is a label from the name, not proof of what the app did.

Nothing here can tell an incognito or private browser tab from a normal one:
both run in the same browser processes.
"""

from __future__ import annotations

KEYBOARD = "keyboard"
BROWSER = "browser"
MESSAGING = "messaging"
SYSTEM = "system"
OTHER = "other"

KEYBOARDS = {
    "com.google.android.inputmethod.latin": "Gboard",
    "com.samsung.android.honeyboard": "Samsung Keyboard (Honeyboard)",
    "com.touchtype.swiftkey": "Microsoft SwiftKey",
    "com.touchtype.swiftkey.beta": "Microsoft SwiftKey Beta",
    "com.android.inputmethod.latin": "Android keyboard (AOSP)",
    "com.grammarly.android.keyboard": "Grammarly Keyboard",
    "com.syntellia.fleksy.keyboard": "Fleksy",
}

BROWSERS = {
    "com.android.chrome": "Chrome",
    "org.mozilla.firefox": "Firefox",
    "com.sec.android.app.sbrowser": "Samsung Internet",
    "com.microsoft.emmx": "Microsoft Edge",
    "com.brave.browser": "Brave",
    "com.opera.browser": "Opera",
    "com.duckduckgo.mobile.android": "DuckDuckGo",
}

MESSAGING_APPS = {
    "com.whatsapp": "WhatsApp",
    "com.snapchat.android": "Snapchat",
    "com.google.android.apps.messaging": "Google Messages",
    "com.samsung.android.messaging": "Samsung Messages",
    "org.telegram.messenger": "Telegram",
    "com.facebook.orca": "Messenger",
    "com.instagram.android": "Instagram",
    "org.thoughtcrime.securesms": "Signal",
}

SYSTEM_PROCESSES = {
    "system_server": "Android system (holds the clipboard service)",
}


def package_of(process_name: str) -> str:
    """The package part of a process name: text before ':' and any path."""
    name = (process_name or "").strip().split(":", 1)[0]
    return name.rsplit("/", 1)[-1]


def package_guess(process_name: str) -> str:
    """The app package a process belongs to, guessed from its name alone; empty when the name does not look
    like a package (no dot, a path, or a kernel thread's name). Always shown as a guess from the name."""
    name = (process_name or "").strip()
    if not name or name.startswith(("/", "[", ".")) or " " in name:
        return ""
    package = package_of(name)
    return package if "." in package else ""


def classify(process_name: str) -> tuple[str, str]:
    """(role, display name) for a process name; (OTHER, "") when unknown."""
    package = package_of(process_name)
    for table, role in ((KEYBOARDS, KEYBOARD), (BROWSERS, BROWSER), (MESSAGING_APPS, MESSAGING),
                        (SYSTEM_PROCESSES, SYSTEM)):
        if package in table:
            return role, table[package]
    lowered = package.lower()
    if package and ("inputmethod" in lowered or "keyboard" in lowered):
        return KEYBOARD, package
    return OTHER, ""


def keyboard_names() -> list[str]:
    """Name fragments that select every keyboard process for ``app-memory --keyboards``."""
    return sorted(KEYBOARDS) + ["inputmethod", "keyboard"]
