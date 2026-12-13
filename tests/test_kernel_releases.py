"""The one table of accepted kernel releases (kernel/releases.py) and the places that ask it."""
import sys

from unbreakableforensics import cli
from unbreakableforensics.gui import core, devices
from unbreakableforensics.kernel import hooktables, profile, releases, vectors


def test_the_table_gives_each_accepted_release_its_region_shape_and_evidence():
    assert profile.expected_regions_shape("6.1.124-android14-11") == "maple"
    assert profile.expected_regions_shape("5.15.148-android13") == "list"
    assert profile.expected_regions_shape("6.6.143-android15") == "maple"
    assert profile.expected_regions_shape("6.12.92-android16") == "maple"
    assert profile.expected_regions_shape("6.13.1") is None
    assert profile.expected_regions_shape("6.8.0-147-generic") == "maple"
    assert releases.support("6.8.0-147-generic")["evidence"] == releases.SYNTHETIC
    assert profile.expected_regions_shape("6.7.12") is None
    assert profile.expected_regions_shape("6.9.1") is None
    assert releases.support("6.6.143")["evidence"] == releases.SYNTHETIC
    assert profile.expected_regions_shape("5.10.240-android13") == "list"
    assert releases.support("5.10.240")["evidence"] == releases.SYNTHETIC
    assert profile.expected_regions_shape("5.4.250") is None
    assert releases.support("6.1.124")["evidence"] == releases.PHONE
    assert releases.support("6.13.1") == {"release": "6.13.1", "accepted": False, "evidence": "",
                                          "checked_on": ""}


def test_the_accepted_releases_are_named_from_the_table():
    assert releases.accepted() == "Linux 6.1, 5.15, 6.6, 5.10, 6.12 and 6.8"
    assert devices.RAM_MAP_ITEM == "RAM map: Linux 6.1, 5.15, 6.6, 5.10, 6.12 or 6.8"


def test_the_printed_refusal_is_the_line_the_window_recognises(capsys):
    cli._kernel_error(ValueError("unsupported"))
    err = capsys.readouterr().err
    refusal = next(line for line in err.splitlines() if core.KERNEL_REFUSAL in line)
    assert refusal == releases.refusal_line()
    assert "has not been validated on a phone" not in err


def test_the_layout_checks_use_the_table_s_verified_release():
    assert hooktables.VERIFIED_RELEASE == vectors.VERIFIED_RELEASE == releases.LAYOUT_VERIFIED == "6.1."



def test_the_ram_map_report_marks_an_experimental_release_and_only_that():
    from unbreakableforensics.kernel import rammap
    line = rammap.release_warning({"release_support": releases.support("6.6.143-android15")})
    assert "Linux 6.6.143-android15 is accepted as experimental, synthetic only" in line
    assert "untested on a real capture" in line
    assert rammap.release_warning({"release_support": releases.support("6.1.124")}) == ""
    assert rammap.release_warning({}) == ""


def test_linux_5_10_page_types_sit_one_bit_higher_than_from_5_11():
    old = releases.page_types("5.10.240-android13-4-g0123456789ab")
    assert (old["table"], old["guard"], old["kmemcg"]) == (0x400, 0x800, 0x200)
    for release in ("5.15.148-android13", "6.1.124-android14-11", "6.6.143-android15-8"):
        assert releases.page_types(release) == {"buddy": 0x80, "offline": 0x100, "table": 0x200, "guard": 0x400}
    assert releases.page_types("unknown")["table"] == 0x200


def test_the_task_state_field_is_state_before_5_14_and_dunder_state_after():
    from unbreakableforensics.kernel import tasks

    class Profile:
        def __init__(self, fields):
            self.fields = fields

        def has_field(self, struct_name, field):
            return (struct_name, field) in self.fields

    assert tasks.state_field(Profile({("task_struct", "__state")})) == "__state"
    assert tasks.state_field(Profile({("task_struct", "state")})) == "state"


def test_page_kinds_from_the_type_bits_and_from_the_6_12_type_byte():
    from unbreakableforensics.kernel.pages import page_kind
    newer = tuple(releases.page_types("6.1.124")[k] for k in ("buddy", "table", "offline", "guard"))
    older = tuple(releases.page_types("5.10.240")[k] for k in ("buddy", "table", "offline", "guard"))
    assert page_kind(0xFFFFFF7F, None, newer) == "buddy"   # PAGE_TYPE_BASE with bit 0x80 cleared
    assert page_kind(0xFFFFFDFF, None, newer) == "table"   # 0x200 cleared
    assert page_kind(0xFFFFFDFF, None, older) is None      # on 5.10, 0x200 is PG_kmemcg, not a page table
    assert page_kind(0xFFFFFBFF, None, older) == "table"   # on 5.10, 0x400 is PG_table
    assert page_kind(0xFFFFFFFF, None, newer) is None      # no type (the _mapcount of -1)
    by_byte = {0xF0: "buddy", 0xF2: "table", 0xF5: "slab"}  # Linux 6.12 enum pagetype values
    assert page_kind(0xF5000000, by_byte, newer) == "slab"
    assert page_kind(0xF0000003, by_byte, newer) == "buddy"
    assert page_kind(0xFFFFFFFF, by_byte, newer) is None


def test_the_allocation_note_says_it_is_a_description_not_a_test_of_the_proximity_rule():
    from unbreakableforensics.kernel import allocation
    assert "does not test the rule that nothing is associated by proximity" in allocation.NOTE
    assert "owner of a neighbouring frame is not read" in allocation.NOTE


def test_every_command_on_an_experimental_release_warns_and_a_phone_checked_one_does_not(capsys):
    from unbreakableforensics.kernel import arch as arch_mod, rammap

    class Profile:
        banner = b"Linux version 6.6.143-android15 (build@host) #1 SMP PREEMPT\n\0"
        symbols = {"init_top_pgt": 1}
        arch = arch_mod.X86_64
        checks = []

    rammap.supported(Profile)
    assert "experimental, synthetic only" in capsys.readouterr().err
    Profile.banner = b"Linux version 6.1.23-android14 (build@host) #1 SMP PREEMPT\n\0"
    rammap.supported(Profile)
    assert capsys.readouterr().err == ""


def test_the_kernel_description_carries_the_release_support():
    assert profile._release_support(b"Linux version 6.12.30-android16 (b@h) #1\n\0")["evidence"] == releases.SYNTHETIC
    assert profile._release_support(b"Linux version 6.1.124 (b@h) #1")["evidence"] == releases.PHONE
    assert profile._release_support(b"")["accepted"] is False
