import json

import pytest

from unbreakableforensics import gsm7
from unbreakableforensics.collect.adb import Adb
from unbreakableforensics.importers.mobsf import firebase_hosts, import_report, without_query
from unbreakableforensics.lime import write_lime
from unbreakableforensics.lime import MemoryImage
from unbreakableforensics.patterns import load_patterns
from unbreakableforensics.scanner import scan
from unbreakableforensics.seed import device_command, emulator_sms_args, plan_trial, run_seeding
from unbreakableforensics.validate import run_validation, write_validation

REPORT = {
    "app_name": "Example Chat",
    "package_name": "org.example.chat",
    "domains": {"api.chat.example.org": {"bad": "no"}, "schemas.android.com": {}, "not a domain": {}},
    "urls": [{"urls": ["https://api.chat.example.org/v2/messages", "http://schemas.android.com/apk/res/android"], "path": "a/B.java"}],
    "emails": [{"emails": ["support@chat.example.org"], "path": "a/C.java"}],
    "firebase_urls": ["https://example-chat.firebaseio.com"],
}


def test_mobsf_import_and_scan(tmp_path):
    report = tmp_path / "report.json"
    report.write_text(json.dumps(REPORT))
    out = tmp_path / "app_patterns.json"
    result = import_report(report, out)
    document = json.loads(out.read_text(encoding="utf-8"))
    literals = [p["literal"] for p in document["patterns"]]
    assert result["package"] == "org.example.chat"
    assert "schemas.android.com" not in literals and "not a domain" not in literals
    assert {"org.example.chat", "api.chat.example.org", "support@chat.example.org"} <= set(literals)
    assert "example-chat.firebaseio.com" in literals

    data = bytearray(8192)
    data[100:116] = b"org.example.chat"
    wide = "org.example.chat".encode("utf-16-le")
    data[4000 : 4000 + len(wide)] = wide
    image_path = tmp_path / "app.lime"
    write_lime(image_path, [(0x1000, bytes(data))])
    patterns = load_patterns(out)
    hits = [h for h in scan(MemoryImage(image_path), patterns) if h.value == "org.example.chat"]
    assert sorted((h.encoding, h.address) for h in hits) == [("ascii", 0x1000 + 100), ("utf-16le", 0x1000 + 4000)]


# Shaped like MobSF 4.6.5 output (mobsf/StaticAnalyzer/views/common/firebase.py, FIREBASE_FINDINGS);
# the key is a made-up placeholder, not a real credential.
FAKE_KEY = "AIzaFAKE-placeholder-not-a-real-key-0000"
REPORT_465 = {
    "app_name": "Example Chat",
    "package_name": "org.example.chat",
    "urls": [{"urls": [f"https://api.chat.example.org/v2/login?token={FAKE_KEY}#frag"], "path": "a/B.java"}],
    "firebase_urls": [
        {"title": "App talks to a Firebase database", "severity": "info",
         "description": "The app talks to Firebase database at https://example-chat.firebaseio.com"},
        {"title": "Open Firebase database", "severity": "high",
         "description": "The Firebase database at https://Other-Chat.firebaseio.com/.json is exposed to internet without any authentication"},
        {"title": "Firebase Remote Config enabled", "severity": "warning",
         "description": "The Firebase Remote Config at https://firebaseremoteconfig.googleapis.com/v1/projects/example-chat/"
                        f"namespaces/firebase:fetch?key={FAKE_KEY} is enabled. Ensure that the configurations are not sensitive."
                        " This is indicated by the response: {'state': 'UPDATE'}"},
        {"title": "Firebase DB check failed", "severity": "info", "description": "Failed to check Firebase DB URL. Error: Timeout()"},
    ],
}


def test_mobsf_465_firebase_findings_keep_hosts_and_drop_keys(tmp_path):
    report = tmp_path / "report_465.json"
    report.write_text(json.dumps(REPORT_465))
    out = tmp_path / "app_patterns.json"
    import_report(report, out)
    text = out.read_text(encoding="utf-8")
    literals = [p["literal"] for p in json.loads(text)["patterns"]]
    assert "example-chat.firebaseio.com" in literals and "other-chat.firebaseio.com" in literals
    assert "https://api.chat.example.org/v2/login" in literals
    assert FAKE_KEY not in text and "token=" not in text and "#frag" not in text
    assert not any("googleapis" in literal for literal in literals)


def test_firebase_hosts_ignores_lookalikes():
    assert firebase_hosts(["https://a.firebaseio.com.evil.example/x", "https://b.firebaseapp.com/", "no url"]) == ["b.firebaseapp.com"]
    assert without_query("https://h.example.org/p?q=1#f") == "https://h.example.org/p"


def test_mobsf_rejects_a_list(tmp_path):
    report = tmp_path / "list.json"
    report.write_text("[]")
    with pytest.raises(ValueError):
        import_report(report, tmp_path / "out.json")


def test_trial_plan_is_unique_and_reproducible():
    first = plan_trial("T1", seed=4)
    assert first["artefacts"] == plan_trial("T1", seed=4)["artefacts"]
    tokens = [a["token"] for a in first["artefacts"]] + [d["token"] for d in first["decoys"]]
    assert len(set(tokens)) == len(tokens)
    assert all(not a["planted"] for a in first["artefacts"])
    with pytest.raises(ValueError):
        plan_trial("T1", categories=("fax",))


def test_device_commands():
    plan = plan_trial("T2", categories=("google_search", "sms_draft", "email_draft", "adb_text", "keyboard_text"), seed=1)
    commands = {a["category"]: device_command(a) for a in plan["artefacts"]}
    assert commands["google_search"].startswith("am start -a android.intent.action.VIEW -d 'https://www.google.com/search?q=limereport+")
    assert "--es sms_body 'LRMARK " in commands["sms_draft"] and "sms:07700900" in commands["sms_draft"]
    assert commands["email_draft"].startswith("am start -a android.intent.action.SENDTO -d mailto:lr.")
    assert commands["adb_text"].startswith("input text LRTEXT")
    assert commands["keyboard_text"] is None
    with pytest.raises(ValueError):
        device_command({"how": "adb-input", "value": "two words"})


def test_run_seeding_records_each_plant(fake_runner):
    plan = plan_trial("T3", categories=("url", "adb_text", "keyboard_text"), seed=2)
    runner = fake_runner({"get-state": (0, "device\n", ""), "input text": (1, "", "no focused field")})
    messages, asked = [], []
    run_seeding(Adb(serial="emulator-5554", runner=runner), plan, sleep=lambda s: None, echo=messages.append, ask=asked.append)
    url, typed, manual = plan["artefacts"]
    assert url["planted"] and url["planted_utc"] and url["command"].startswith("am start")
    assert not typed["planted"] and "no focused field" in typed["error"]
    assert manual["planted"] and len(asked) == 1 and manual["value"] in asked[0]
    assert runner.ran("input keyevent KEYCODE_HOME") and plan["device"]["serial"] == "emulator-5554"


def test_seeding_dry_run_and_non_interactive(fake_runner):
    plan = plan_trial("T4", categories=("url", "keyboard_text"), seed=3)
    printed = []
    run_seeding(Adb(dry_run=True, echo=printed.append), plan, echo=printed.append, sleep=lambda s: None)
    assert not any(a["planted"] for a in plan["artefacts"]) and "seeded_utc" not in plan
    assert any("would ask the examiner" in line for line in printed)
    runner = fake_runner({"get-state": (0, "device\n", "")})
    run_seeding(Adb(runner=runner), plan, interactive=False, echo=lambda line: None, sleep=lambda s: None)
    assert "skipped" in plan["artefacts"][1] and plan["artefacts"][0]["planted"]


def test_validation_suite_passes(tmp_path):
    result = run_validation(tmp_path / "work")
    assert result["passed"], [c for c in result["checks"] if c["result"] != "pass"]
    assert [c["id"] for c in result["checks"]] == [f"V{n:02d}" for n in range(1, 24)]
    assert result["sms"]["noise_candidates"] == 0 and result["sms"]["planted_pdus"] == 5
    written = write_validation(tmp_path / "out")
    assert (tmp_path / "out" / "validation.md").exists() and json.loads((tmp_path / "out" / "validation.json").read_text(encoding="utf-8"))["passed"]
    assert written


def test_sms_received_is_emulator_only_and_uses_the_console(fake_runner):
    with pytest.raises(ValueError, match="--kind emulator"):
        plan_trial("T5", categories=("sms_received",), seed=4)
    plan = plan_trial("T5", categories=("sms_received", "url"), seed=4, kind="emulator")
    sms, url = plan["artefacts"]
    assert sms["how"] == "emulator-sms" and sms["number"].startswith("07700900") and gsm7.can_encode(sms["value"])
    assert len(gsm7.encode(sms["value"])) >= gsm7.MIN_SEPTETS and device_command(sms) is None
    assert emulator_sms_args(sms) == ["emu", "sms", "send", sms["number"], sms["value"]]

    printed = []
    run_seeding(Adb(dry_run=True, echo=printed.append), plan, echo=printed.append, sleep=lambda s: None)
    assert any("emu sms send" in line for line in printed) and not sms["planted"]

    runner = fake_runner({"get-state": (0, "device\n", ""), "emu sms send": (0, "OK\n", "")})
    run_seeding(Adb(serial="emulator-5554", runner=runner), plan, echo=lambda line: None, sleep=lambda s: None)
    assert sms["planted"] and sms["console_reply"] == "OK" and sms["command"].startswith("adb -s emulator-5554 emu sms send 07700900")
    assert url["planted"]


def test_sms_received_refuses_a_non_emulator_serial_and_records_console_errors(fake_runner):
    plan = plan_trial("T6", categories=("sms_received",), seed=5, kind="emulator")
    runner = fake_runner({"get-state": (0, "device\n", "")})
    run_seeding(Adb(serial="R5CT1234ABC", runner=runner), plan, echo=lambda line: None, sleep=lambda s: None)  # privacy-check: allow
    assert not plan["artefacts"][0]["planted"] and "emulator serial" in plan["artefacts"][0]["skipped"]
    assert not runner.ran("emu sms send")

    plan = plan_trial("T7", categories=("sms_received",), seed=6, kind="emulator")
    runner = fake_runner({"get-state": (0, "device\n", ""), "emu sms send": (0, "KO: authentication required\n", "")})
    run_seeding(Adb(serial="emulator-5556", runner=runner), plan, echo=lambda line: None, sleep=lambda s: None)
    assert not plan["artefacts"][0]["planted"] and "authentication" in plan["artefacts"][0]["error"]
