"""The window's run summary shows the RAM map's "read this first" sentences (gui/results.read_first)."""
import json
import types

from unbreakableforensics.gui import core, results


def plan_with(tmp_path, status=None, step_status=core.DONE):
    out = tmp_path / "04-ram-map"
    out.mkdir()
    document = {"pages": {}}
    if status is not None:
        document["run_status"] = status
    (out / "ram-map.json").write_text(json.dumps(document), encoding="utf-8")
    step = types.SimpleNamespace(key="ram-map", out=out, status=step_status, title="RAM map", detail="", warnings=[])
    choices = types.SimpleNamespace(lenient=False, partial=False)
    return types.SimpleNamespace(steps=[step], run_dir=tmp_path, route="capture", choices=choices)


def test_the_summary_lists_the_ram_map_warnings(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "stage_line", lambda plan: "")
    monkeypatch.setattr(results, "guard_of", lambda plan: {"guarded": False})
    plan = plan_with(tmp_path, {"warnings": ["The capture is partial: LEMON exited with code 2."]})
    lines = results.run_summary(plan, "Completed")
    assert lines[2:4] == ["Read this first:", "  - The capture is partial: LEMON exited with code 2."]


def test_a_clear_run_says_so_and_an_older_or_failed_ram_map_says_nothing(tmp_path):
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir(); (tmp_path / "c").mkdir()
    assert results.read_first(plan_with(tmp_path / "a", {"warnings": []})) == []
    assert results.read_first(plan_with(tmp_path / "b")) is None
    assert results.read_first(plan_with(tmp_path / "c", {"warnings": ["x"]}, step_status=core.STEP_FAILED)) is None


def test_a_clean_kernel_and_an_indicator_file_reach_ram_map_and_a_missing_one_is_a_problem(tmp_path):
    kernel = tmp_path / "vmlinux"
    kernel.write_bytes(b"x")
    rules = tmp_path / "indicators.json"
    rules.write_text("{}", encoding="utf-8")
    choices = core.Choices(clean_kernel=str(kernel), indicators=str(rules))
    steps = core.analysis_steps(tmp_path / "memory.lime", tmp_path / "run", "CASE", choices)
    ram = next(step for step in steps if step.key == "ram-map").argv
    assert ram[ram.index("--clean-kernel") + 1] == str(kernel)
    assert ram[ram.index("--indicators") + 1] == str(rules)
    assert choices.record()["clean_kernel"] == "vmlinux" and choices.record()["indicator_file"] == "indicators.json"
    assert core.kernel_input_problems(choices) == []
    missing = core.Choices(clean_kernel=str(tmp_path / "nope"))
    assert core.kernel_input_problems(missing) == [f"The clean kernel {tmp_path / 'nope'} does not exist or is not a file."]
    plain = next(s for s in core.analysis_steps(tmp_path / "m", tmp_path / "r", "C", core.Choices()) if s.key == "ram-map")
    assert "--clean-kernel" not in plain.argv and "--indicators" not in plain.argv
