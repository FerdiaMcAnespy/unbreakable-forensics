"""Process indicators from processes.csv rows (synthetic data only)."""

from __future__ import annotations

from unbreakableforensics import process_indicators as pi

FULL = "0x1ffffffffff"
APP_PROCESS = "/system/bin/app_process64"
INIT_FILE = "/system/bin/init"


def proc(pid, ppid, name, uid, euid=None, caps="0x0", differs="0", real_uid=None, kernel=0, exe=APP_PROCESS):
    return {
        "pid": str(pid), "ppid": str(ppid), "name": name, "comm": name[:15], "uid": str(uid),
        "kernel_thread": str(kernel), "exe_path": exe,
        "euid": str(uid if euid is None else euid),
        "real_cred_differs": differs,
        "real_cred_uid": str(uid if real_uid is None else real_uid),
        "cap_effective": caps, "cap_permitted": caps,
    }


def base_tree():
    return [
        proc(1, 0, "init", 0, exe=INIT_FILE),
        proc(500, 1, "zygote64", 0),
        proc(600, 500, "system_server", 1000),
    ]


def hits(rows, rule=None, kind=None):
    out = pi.check(rows)["rows"]
    if rule is not None:
        out = [h for h in out if h["rule"] == rule]
    if kind is not None:
        out = [h for h in out if h["kind"] == kind]
    return out


def test_range_app():
    assert pi.app_range(10123) == "app"


def test_range_app_second_user():
    assert pi.app_range(1010123) == "app"


def test_range_sdk_sandbox():
    assert pi.app_range(20001) == "SDK sandbox"


def test_range_app_zygote_isolated():
    assert pi.app_range(90005) == "app-zygote isolated"


def test_range_isolated():
    assert pi.app_range(99001) == "isolated"


def test_range_shell_is_none():
    assert pi.app_range(2000) is None


def test_range_boundaries_app():
    assert pi.app_range(9999) is None
    assert pi.app_range(10000) == "app"
    assert pi.app_range(19999) == "app"
    assert pi.app_range(20000) == "SDK sandbox"


def test_range_boundaries_isolated():
    assert pi.app_range(89999) is None
    assert pi.app_range(90000) == "app-zygote isolated"
    assert pi.app_range(98999) == "app-zygote isolated"
    assert pi.app_range(99000) == "isolated"
    assert pi.app_range(99999) == "isolated"


def test_range_user_one_system_uid_is_none():
    assert pi.app_range(100000) is None
    assert pi.app_range(101000) is None


def test_package_child_of_zygote_with_uid_zero_is_root_app():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 0)]
    found = hits(rows, "root_app")
    assert len(found) == 1
    assert found[0]["kind"] == "indicator"
    assert found[0]["pid"] == "700"
    assert found[0]["what"].endswith(pi.NOTE)


def test_usap_as_root_is_expected():
    rows = base_tree() + [proc(701, 500, "usap64", 0)]
    assert pi.check(rows)["rows"] == []


def test_the_usap_name_does_not_excuse_an_app_uid_acting_as_root():
    rows = base_tree() + [proc(701, 500, "usap64", 10123, euid=0)]
    assert [h["pid"] for h in hits(rows, "root_app")] == ["701"]


def test_app_uid_with_full_caps_is_indicator():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, caps=FULL)]
    found = hits(rows, "root_app", "indicator")
    assert len(found) == 1
    assert found[0]["strength"] == "medium"
    assert FULL in found[0]["what"]
    assert len(hits(rows, "app_caps", "indicator")) == 1


def test_caps_one_bit_short_of_full_are_app_caps_not_root_app():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, caps="0x0ffffffffff")]
    assert hits(rows, "root_app") == []
    found = hits(rows, "app_caps", "indicator")
    assert len(found) == 1
    assert found[0]["pid"] == "700"


def test_app_uid_with_zero_caps_is_clean():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, caps="0x0")]
    assert pi.check(rows)["rows"] == []


def test_app_uid_with_empty_caps_is_unchecked():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, caps="")]
    result = pi.check(rows)
    assert result["rows"] == []
    assert result["unchecked"]["app_caps"] == 1


def test_root_tools_under_app_are_labels_only():
    rows = base_tree() + [
        proc(700, 500, "com.example.pkg", 10123),
        proc(701, 700, "su", 0),
        proc(702, 701, "sh", 0),
        proc(703, 500, "magiskd", 0),
        proc(704, 703, "sh", 0),
    ]
    result = pi.check(rows)
    assert result["rows"]
    assert all(h["kind"] == "label" for h in result["rows"])
    assert all(h["known_tool"] == "1" for h in result["rows"])
    assert "701" in {h["pid"] for h in result["rows"]}


def test_shell_as_root_under_app_without_su_is_indicator():
    # The shell is not itself an app process (its uid is 0 and its name is not
    # a package), so root_app does not fire; uid_tree and shell_under_app do.
    rows = base_tree() + [
        proc(700, 500, "com.example.pkg", 10123),
        proc(701, 700, "sh", 0),
    ]
    assert hits(rows, "root_app") == []
    tree = hits(rows, "uid_tree", "indicator")
    assert len(tree) == 1
    assert tree[0]["pid"] == "701"
    assert tree[0]["strength"] == "medium"
    assert len(hits(rows, "shell_under_app", "indicator")) == 1


def test_package_child_of_app_zygote_with_uid_zero_is_root_app():
    rows = base_tree() + [
        proc(700, 500, "com.example.pkg_zygote", 10123),
        proc(701, 700, "com.example.pkg:isolated", 0),
    ]
    found = hits(rows, "root_app", "indicator")
    assert len(found) == 1
    assert found[0]["pid"] == "701"
    assert found[0]["strength"] == "high"


def test_children_of_system_server_are_not_app_children():
    rows = base_tree() + [
        proc(701, 600, "/system/bin/sh", 1000),
        proc(702, 600, "com.android.helper", 0),
        proc(703, 702, "sh", 1000),
    ]
    assert hits(rows, "shell_under_app") == []
    assert hits(rows, "root_app") == []
    assert hits(rows, "uid_tree") == []


def test_cred_split_medium_when_acting_root_and_real_not_root():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, euid=0, differs="1", real_uid=10123)]
    found = hits(rows, "cred_split")
    assert len(found) == 1
    assert found[0]["strength"] == "medium"


def test_cred_split_is_low_when_the_acting_uid_is_not_root():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, differs="1", real_uid=10123)]
    found = hits(rows, "cred_split")
    assert len(found) == 1
    assert found[0]["strength"] == "low"


def test_cred_split_with_unknown_real_uid_is_low_and_says_unknown():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, euid=0, differs="1", real_uid="")]
    found = hits(rows, "cred_split")
    assert len(found) == 1
    assert found[0]["strength"] == "low"
    assert found[0]["real_uid"] == ""
    assert "real uid unknown" in found[0]["what"]
    assert "real uid 10123" not in found[0]["what"]


def test_euid_differs_medium_when_euid_zero():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, euid=0)]
    found = hits(rows, "euid_differs")
    assert len(found) == 1
    assert found[0]["strength"] == "medium"


def test_euid_differs_low_when_euid_not_zero():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, euid=1000)]
    found = hits(rows, "euid_differs")
    assert len(found) == 1
    assert found[0]["strength"] == "low"


def test_uid_tree_child_of_app_with_other_uid():
    rows = base_tree() + [
        proc(700, 500, "com.example.pkg", 10123),
        proc(701, 700, "helper", 10456),
    ]
    found = hits(rows, "uid_tree")
    assert len(found) == 1
    assert found[0]["pid"] == "701"
    assert found[0]["strength"] == "low"


def test_uid_tree_child_with_same_uid_is_clean():
    rows = base_tree() + [
        proc(700, 500, "com.example.pkg", 10123),
        proc(701, 700, "helper", 10123),
    ]
    assert hits(rows, "uid_tree") == []


def test_uid_tree_app_uid_under_adbd():
    rows = base_tree() + [
        proc(800, 1, "adbd", 2000),
        proc(801, 800, "sh", 2000),
        proc(802, 801, "runner", 10123),
    ]
    found = hits(rows, "uid_tree")
    assert len(found) == 1
    assert found[0]["pid"] == "802"


def test_uid_tree_app_zygote_child_is_clean():
    rows = base_tree() + [
        proc(700, 500, "com.example.pkg_zygote", 10123),
        proc(701, 700, "com.example.pkg:isolated", 90005),
    ]
    assert hits(rows, "uid_tree") == []


def test_shell_under_app_flags_each_shell_name():
    rows = base_tree() + [
        proc(700, 500, "com.example.pkg", 10123),
        proc(701, 700, "toybox", 10123),
        proc(702, 700, "busybox", 10123),
    ]
    found = hits(rows, "shell_under_app")
    assert len(found) == 2
    assert {h["pid"] for h in found} == {"701", "702"}


def test_a_path_name_is_matched_by_its_base_name():
    rows = base_tree() + [
        proc(700, 500, "com.example.pkg", 10123),
        proc(701, 700, "/system/bin/sh", 10123),
        proc(800, 1, "adbd", 2000),
        proc(801, 800, "/system/bin/dumpsys", 2000),
    ]
    shell = hits(rows, "shell_under_app")
    assert len(shell) == 1
    assert shell[0]["pid"] == "701"
    adbd = hits(rows, "adbd_child")
    assert len(adbd) == 1
    assert adbd[0]["pid"] == "801"


def test_shell_under_system_process_is_clean():
    rows = base_tree() + [proc(800, 1, "adbd", 2000), proc(801, 800, "sh", 2000)]
    assert hits(rows, "shell_under_app") == []


def test_adbd_children_sh_and_abb_are_clean():
    rows = base_tree() + [
        proc(800, 1, "adbd", 2000),
        proc(801, 800, "sh", 2000),
        proc(802, 800, "abb", 2000),
    ]
    assert hits(rows, "adbd_child") == []


def test_adbd_other_child_is_flagged():
    rows = base_tree() + [proc(800, 1, "adbd", 2000), proc(803, 800, "dumpsys", 2000)]
    found = hits(rows, "adbd_child")
    assert len(found) == 1
    assert found[0]["pid"] == "803"
    assert found[0]["parent_name"] == "adbd"


def test_kernel_threads_are_never_flagged():
    rows = base_tree() + [
        proc(2, 0, "[kthreadd]", 0, euid=5, differs="1", kernel=1),
        proc(3, 2, "[kworker/0:0]", 0, euid=5, differs="1", caps=FULL, kernel=1),
    ]
    assert pi.check(rows)["rows"] == []


def test_missing_parent_is_unchecked_not_flagged():
    rows = base_tree() + [proc(900, 4242, "com.example.pkg", 10123)]
    result = pi.check(rows)
    assert result["rows"] == []
    assert result["unchecked"]["uid_tree"] == 1
    assert result["unchecked"]["adbd_child"] == 1


def test_old_csv_without_new_columns_lists_them_and_does_not_crash():
    rows = [
        {"pid": "1", "ppid": "0", "name": "init", "uid": "0"},
        {"pid": "500", "ppid": "1", "name": "zygote64", "uid": "0"},
        {"pid": "700", "ppid": "500", "name": "com.example.pkg", "uid": "10123"},
    ]
    result = pi.check(rows)
    for column in ["euid", "real_cred_differs", "real_cred_uid", "cap_effective", "cap_permitted"]:
        assert column in result["columns_missing"]
    assert result["rows"] == []
    assert result["unchecked"]["cred_split"] == 3
    assert result["unchecked"]["euid_differs"] == 3
    assert result["unchecked"]["app_caps"] == 1


def test_clean_realistic_tree_has_no_indicators():
    rows = base_tree() + [
        proc(2, 0, "[kthreadd]", 0, kernel=1),
        proc(700, 500, "com.example.mail", 10123),
        proc(701, 500, "com.example.maps", 10124),
        proc(702, 500, "usap64", 0),
        proc(800, 1, "adbd", 2000),
        proc(801, 800, "sh", 2000),
    ]
    result = pi.check(rows)
    assert [h for h in result["rows"] if h["kind"] == "indicator"] == []
    assert result["rows"] == []
    assert result["columns_missing"] == []


def test_csv_rows_has_header_and_one_row_per_hit():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 0)]
    result = pi.check(rows)
    out = list(pi.csv_rows(result))
    assert out[0] == pi.HIT_FIELDS
    assert len(out) == 1 + len(result["rows"])


def test_every_rule_has_the_table_fields():
    for rule in pi.RULES:
        assert rule["key"] and rule["wording"] and rule["baseline"] and rule["strength"]


def test_app_zygote_with_exactly_setgid_setuid_and_setpcap_caps_is_clean():
    rows = base_tree() + [proc(700, 500, "com.android.chrome_zygote", 10123, caps="0x1c0")]
    assert hits(rows, "app_caps") == []


def test_app_zygote_with_one_bit_more_than_setgid_setuid_and_setpcap_caps_is_an_indicator():
    clean = base_tree() + [proc(700, 500, "com.android.chrome_zygote", 10123, caps="0x1c0")]
    assert hits(clean, "app_caps") == []
    rows = base_tree() + [proc(700, 500, "com.android.chrome_zygote", 10123, caps="0x3c0")]
    assert len(hits(rows, "app_caps", "indicator")) == 1


def test_app_zygote_with_only_setuid_and_setgid_caps_is_an_indicator():
    rows = base_tree() + [proc(700, 500, "com.android.chrome_zygote", 10123, caps="0xc0")]
    assert len(hits(rows, "app_caps", "indicator")) == 1


def test_an_ordinary_app_with_the_app_zygote_caps_is_still_an_indicator():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, caps="0x1c0")]
    assert len(hits(rows, "app_caps", "indicator")) == 1


def test_the_app_caps_baseline_names_0x1c0_and_its_source():
    text = [r for r in pi.RULES if r["key"] == "app_caps"][0]["baseline"]
    assert "0x1c0" in text and "CAP_SETPCAP" in text and "0xc0" not in text
    assert "com_android_internal_os_Zygote.cpp" in text
    assert pi.APP_ZYGOTE_CAPS == 0x1C0


def test_an_ordinary_app_with_0xc0_caps_is_still_an_indicator():
    rows = base_tree() + [proc(700, 500, "com.example.pkg", 10123, caps="0xc0")]
    assert len(hits(rows, "app_caps", "indicator")) == 1


def test_a_ppid_cycle_ends_and_flags_each_row_once():
    rows = base_tree() + [
        proc(700, 701, "com.example.a", 10123),
        proc(701, 700, "com.example.b", 10456),
    ]
    result = pi.check(rows)
    assert len(result["rows"]) == 2
    assert all(h["rule"] == "uid_tree" for h in result["rows"])
    assert sorted(h["pid"] for h in result["rows"]) == ["700", "701"]


def test_duplicate_pid_rows_use_the_first():
    rows = base_tree() + [
        proc(700, 1, "adbd", 2000),
        proc(700, 500, "com.example.pkg", 10123),
        proc(701, 700, "dumpsys", 2000),
    ]
    found = hits(rows, "adbd_child")
    assert len(found) == 1
    assert found[0]["pid"] == "701"
    assert found[0]["parent_name"] == "adbd"
    assert hits(rows, "uid_tree") == []


def test_root_tool_labels_say_by_name_only():
    rows = base_tree() + [
        proc(700, 500, "com.example.pkg", 10123),
        proc(701, 700, "su", 0),
        proc(702, 701, "sh", 0),
    ]
    result = pi.check(rows)
    labels = [h for h in result["rows"] if h["kind"] == "label"]
    assert labels
    assert all("by name only" in h["what"] for h in labels)


# ---- recognising a zygote from the kernel's records, not from its name ----


def zygote_tree(name="main", uid=0, ppid=1, exe=APP_PROCESS, child_exe=APP_PROCESS):
    return [proc(1, 0, "init", 0, exe=INIT_FILE), proc(500, ppid, name, uid, exe=exe),
            proc(700, 500, "com.example.pkg", 10123, exe=child_exe)]


def test_a_zygote_under_another_name_is_recognised():
    result = pi.check(zygote_tree())
    assert result["rows"] == []
    assert result["unchecked"]["uid_tree"] == 0


def test_a_32_bit_zygote_is_recognised():
    exe = "/system/bin/app_process32"
    assert pi.check(zygote_tree(exe=exe, child_exe=exe))["rows"] == []


def test_the_name_zygote_alone_excuses_nothing():
    rows = zygote_tree(name="zygote64", exe="/data/local/tmp/zygote64", child_exe="/data/local/tmp/zygote64")
    assert [h["pid"] for h in hits(rows, "uid_tree")] == ["700"]


def test_app_process_alone_excuses_nothing_when_the_parent_is_not_init():
    rows = zygote_tree(name="zygote64", ppid=400) + [proc(400, 1, "sh", 0, exe="/system/bin/sh")]
    assert [h["pid"] for h in hits(rows, "uid_tree")] == ["700"]


def test_app_process_under_init_without_uid_zero_is_not_a_zygote():
    rows = zygote_tree(name="zygote64", uid=2000)
    assert [h["pid"] for h in hits(rows, "uid_tree")] == ["700"]


def test_a_child_that_runs_another_file_is_not_excused():
    rows = zygote_tree(child_exe="/data/local/tmp/payload")
    assert [h["pid"] for h in hits(rows, "uid_tree")] == ["700"]


def test_a_child_of_the_other_app_process_file_is_not_excused():
    rows = zygote_tree(child_exe="/system/bin/app_process32")
    assert [h["pid"] for h in hits(rows, "uid_tree")] == ["700"]


def test_an_unknown_parent_file_is_unchecked_not_flagged_or_passed():
    result = pi.check(zygote_tree(exe="unknown (the file's path could not be read)"))
    assert result["rows"] == []
    assert result["unchecked"]["uid_tree"] == 1


def test_an_unknown_child_file_is_unchecked():
    result = pi.check(zygote_tree(child_exe=""))
    assert result["rows"] == []
    assert result["unchecked"]["uid_tree"] == 1


def test_an_unknown_file_does_not_hide_a_parent_that_cannot_be_the_zygote():
    rows = zygote_tree(ppid=400, exe="") + [proc(400, 1, "sh", 0)]
    assert [h["pid"] for h in hits(rows, "uid_tree")] == ["700"]


def test_a_root_app_under_a_zygote_with_another_name_is_found():
    rows = zygote_tree() + [proc(701, 500, "com.example.rooted", 0)]
    assert [h["pid"] for h in hits(rows, "root_app")] == ["701"]


def test_the_zygote_name_still_adds_root_app_without_a_recognised_zygote():
    rows = zygote_tree(name="zygote64", exe="/data/local/tmp/x") + [proc(701, 500, "com.example.rooted", 0)]
    assert [h["pid"] for h in hits(rows, "root_app")] == ["701"]


def app_zygote_tree(child_uid=90005, child_exe=APP_PROCESS, zygote_exe=APP_PROCESS):
    return zygote_tree() + [proc(710, 500, "com.example.pkg_zygote", 10124, caps="0x1c0", exe=zygote_exe),
                            proc(711, 710, "com.example.pkg:isolated", child_uid, exe=child_exe)]


def test_an_app_zygote_and_its_isolated_child_are_clean():
    assert pi.check(app_zygote_tree())["rows"] == []


def test_a_webview_zygote_and_its_isolated_child_are_clean():
    rows = zygote_tree() + [proc(710, 500, "webview_zygote", 1053), proc(711, 710, "renderer", 99001)]
    assert pi.check(rows)["rows"] == []


def test_an_app_zygote_does_not_excuse_a_uid_zero_child():
    found = hits(app_zygote_tree(child_uid=0), "uid_tree")
    assert [h["pid"] for h in found] == ["711"]
    assert found[0]["strength"] == "medium"


def test_an_app_zygote_does_not_excuse_an_ordinary_app_uid_child():
    assert [h["pid"] for h in hits(app_zygote_tree(child_uid=10456), "uid_tree")] == ["711"]


def test_a_zygote_suffix_without_a_zygote_parent_excuses_nothing():
    rows = zygote_tree() + [proc(710, 700, "fake_zygote", 10123, caps="0x1c0"),
                            proc(711, 710, "child", 99001)]
    assert [h["pid"] for h in hits(rows, "uid_tree")] == ["711"]
    assert [h["pid"] for h in hits(rows, "app_caps")] == ["710"]


def test_a_zygote_suffix_with_another_file_excuses_nothing():
    rows = app_zygote_tree(zygote_exe="/data/local/tmp/x", child_exe="/data/local/tmp/x")
    assert [h["pid"] for h in hits(rows, "uid_tree")] == ["710", "711"]
    assert [h["pid"] for h in hits(rows, "app_caps")] == ["710"]


def test_an_app_zygote_with_an_unknown_file_is_unchecked():
    result = pi.check(app_zygote_tree(zygote_exe=""))
    assert result["rows"] == []
    assert result["unchecked"]["app_caps"] == 1
    assert result["unchecked"]["uid_tree"] == 2


def test_the_uid_tree_baseline_says_a_double_forked_helper_keeps_the_app_uid_and_stays_an_indicator():
    text = [r for r in pi.RULES if r["key"] == "uid_tree"][0]["baseline"]
    assert "double fork" in text and "Crashpad" in text
    assert "re-parented to init" in text and "keeps the app uid" in text
    assert "stays an indicator" in text
    assert "https://chromium.googlesource.com/crashpad/crashpad/" in text


def test_a_double_forked_app_helper_under_init_is_still_a_uid_tree_indicator():
    rows = base_tree() + [proc(900, 1, "libcrashpad_handler.so", 10123, exe="/system/bin/linker64")]
    assert [h["pid"] for h in hits(rows, "uid_tree")] == ["900"]
