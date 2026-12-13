"""Linux 6.8 accepted as experimental, and the region cross-check line when the kernel
has no cache named vm_area_struct."""
from unbreakableforensics import explain
from unbreakableforensics.kernel import arch as arch_mod, rammap, releases

from test_kernel_checks_outputs import analysis_with
from test_explain import SUMMARY


class Profile:
    banner = b"Linux version 6.8.0-147-generic (buildd@host) #147-Ubuntu SMP PREEMPT_DYNAMIC\n\0"
    symbols = {"init_top_pgt": 1}
    arch = arch_mod.X86_64
    checks = []


def test_ram_map_accepts_linux_6_8_on_x86_64_and_labels_it_experimental(capsys):
    rammap.supported(Profile)
    err = capsys.readouterr().err
    assert "Linux 6.8.0-147-generic is accepted as experimental, synthetic only" in err
    assert "6.8.0-147-generic, x86_64)" in err
    assert releases.support("6.8.0-147-generic")["checked_on"].startswith("synthetic tests and one QEMU Linux")


def test_linux_6_7_and_6_9_are_still_refused():
    for release in (b"6.7.12", b"6.9.1"):
        class Other(Profile):
            banner = b"Linux version " + release + b" (b@h) #1 SMP\n\0"
        try:
            rammap.supported(Other)
        except Exception as error:  # noqa: BLE001 - ProfileError
            assert "has only been checked against" in str(error)
        else:
            raise AssertionError(f"{release!r} was accepted")


def test_linux_6_8_keeps_the_page_type_values_of_6_6():
    assert releases.page_types("6.8.0-147-generic") == releases.page_types("6.6.143-android15")


def test_the_region_line_says_one_way_only_when_no_region_objects_were_indexed():
    none = {"region_objects_indexed": 0, "processes_with_memory": 18,
            "processes_where_tree_and_object_cache_agree": 0}
    line = rammap.region_sources_line(none)
    assert line.startswith("Memory regions were found one way only")
    assert "were not compared" in line and "0 of 18" not in line
    some = dict(none, region_objects_indexed=900, processes_where_tree_and_object_cache_agree=17)
    assert "For 17 of 18 processes the two give exactly the same regions." in rammap.region_sources_line(some)


def test_the_explanation_does_not_count_agreement_when_no_region_objects_were_indexed(monkeypatch):
    def changed_text(consistency):
        monkeypatch.setitem(SUMMARY, "consistency", consistency)
        items = explain.findings(analysis_with(None))
        return next(i["text"] for i in items if i["title"] == "Signs that memory changed during the capture")

    base = {"regions_rejected": 0, "replaced_region_tree_nodes_missing": 0, "processes_with_memory": 18,
            "processes_where_tree_and_object_cache_agree": 0}
    assert "records of their memory agree" not in changed_text(dict(base, region_objects_indexed=0))
    assert "for 0 of 18 processes the two records" in changed_text(dict(base, region_objects_indexed=5))
    assert "for 0 of 18 processes the two records" in changed_text(base)  # older outputs have no count
