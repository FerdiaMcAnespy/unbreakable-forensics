"""The sensitive API list of the process triage.

One row per name, each confirmed on its reference page on developer.android.com on 5 December 2026. A row says what
a DEX's identifier lists hold, never that the code calls it, that the call ran, or that the app holds a permission.
Ordinary apps refer to all of these; no row never means the app does not do it (the DEX may be partial, packed or
loaded at run time). Further families are added one row at a time, each only after its reference page is opened.
"""

from __future__ import annotations

CHECKED = "5 December 2026"
REFERENCE = "https://developer.android.com/reference/"

# (family, kind, class descriptor, member or "", wording, reference page)
ROWS = (
    ("SMS", "method", "Landroid/telephony/SmsManager;", "sendTextMessage",
     "refers to sending SMS: an indicator to investigate", REFERENCE + "android/telephony/SmsManager"),
    ("Accessibility", "superclass", "Landroid/accessibilityservice/AccessibilityService;", "",
     "defines an accessibility service: an indicator to investigate",
     REFERENCE + "android/accessibilityservice/AccessibilityService"),
    ("Camera", "method", "Landroid/hardware/camera2/CameraManager;", "openCamera",
     "refers to opening a camera: an indicator to investigate", REFERENCE + "android/hardware/camera2/CameraManager"),
    ("Microphone", "method", "Landroid/media/MediaRecorder;", "setAudioSource",
     "refers to recording audio: an indicator to investigate", REFERENCE + "android/media/MediaRecorder"),
    ("Microphone", "method", "Landroid/media/AudioRecord;", "startRecording",
     "refers to recording audio: an indicator to investigate", REFERENCE + "android/media/AudioRecord"),
    ("Shell execution", "method", "Ljava/lang/Runtime;", "exec",
     "refers to running a command: an indicator to investigate", REFERENCE + "java/lang/Runtime"),
    ("Shell execution", "method", "Ljava/lang/ProcessBuilder;", "start",
     "refers to running a command: an indicator to investigate", REFERENCE + "java/lang/ProcessBuilder"),
    ("Code loaded at run time", "type", "Ldalvik/system/DexClassLoader;", "",
     "refers to loading code at run time: code loaded that way may not be in any DEX read here",
     REFERENCE + "dalvik/system/DexClassLoader"),
    ("Code loaded at run time", "type", "Ldalvik/system/InMemoryDexClassLoader;", "",
     "refers to loading code at run time: code loaded that way may not be in any DEX read here",
     REFERENCE + "dalvik/system/InMemoryDexClassLoader"),
)
STRING_ONLY = "named in a string only (a weaker sign: reflection uses strings)"


def _dotted(descriptor: str) -> str:
    """Landroid/telephony/SmsManager; -> android.telephony.SmsManager"""
    return descriptor[1:-1].replace("/", ".") if descriptor.startswith("L") and descriptor.endswith(";") else descriptor


def match(dex) -> list[dict]:
    """The rows a DEX gives: method and type references, defined subclasses, and names found in strings only."""
    found = []
    methods = {(owner, name) for owner, name, _defined in dex.methods}
    owners = {owner for owner, _name, _defined in dex.methods} | {owner for owner, _name, _d in dex.fields}
    strings = set(dex.strings)
    for family, kind, cls, member, wording, page in ROWS:
        if kind == "method":
            hit = (cls, member) in methods
        elif kind == "superclass":
            hit = cls in dex.superclasses.values()
        else:
            hit = cls in owners or cls in strings
        basis = "identifier list" if hit else ""
        if not hit and (_dotted(cls) in strings or (member and member in strings and cls in strings)):
            hit, basis, wording = True, "string", STRING_ONLY
        if hit:
            found.append({"family": family, "kind": kind, "class": cls, "member": member, "basis": basis,
                          "wording": wording, "reference": page, "checked": CHECKED})
    return found
