//! Tests on temporary folders only. No emulator is started.

use std::fs;
use ufviewer::launch::{
    can_rebuild, find_cli, handover_blocker, handover_folder, handover_steps, handover_tool,
    rebuild_args, rebuild_blocker, reverse_blocker, reverse_folder, reverse_process_steps,
    reverse_tools_args, start_steps, CLI_NAME, REVERSE_TOOLS,
};

#[test]
fn the_installed_command_line_program_is_found_from_the_viewer() {
    let dir = tempfile::tempdir().unwrap();
    let scripts = dir.path().join("runtime").join("Scripts");
    fs::create_dir_all(&scripts).unwrap();
    fs::create_dir_all(dir.path().join("viewer")).unwrap();
    fs::write(scripts.join(CLI_NAME), b"").unwrap();
    let exe = dir.path().join("viewer").join("ufviewer.exe");
    assert_eq!(
        find_cli(None, Some(&exe), None),
        Some(scripts.join(CLI_NAME))
    );
    let missing = dir.path().join("nothing").display().to_string();
    assert_eq!(find_cli(Some(&missing), Some(&exe), None), None);
}

#[test]
fn only_a_combined_bundle_can_be_rebuilt_and_the_command_names_its_folder() {
    let dir = tempfile::tempdir().unwrap();
    let combined = dir.path().join("combined-20261127-120000");
    fs::create_dir_all(&combined).unwrap();
    let bundle = combined.join("viewer.sqlite");
    fs::write(&bundle, b"").unwrap();
    assert!(!can_rebuild(&bundle));
    assert!(rebuild_blocker(&bundle)
        .unwrap()
        .contains("no combined.json"));
    assert!(rebuild_blocker(std::path::Path::new(""))
        .unwrap()
        .contains("No bundle"));
    fs::write(combined.join("combined.json"), b"{}").unwrap();
    assert!(can_rebuild(&bundle));
    assert_eq!(rebuild_blocker(&bundle), None);
    let folder = combined.display().to_string();
    assert_eq!(
        rebuild_args(&bundle, false),
        vec!["rebuild".to_string(), folder.clone()]
    );
    assert_eq!(
        rebuild_args(&bundle, true),
        vec!["rebuild".to_string(), folder, "--dry-run".to_string()]
    );
}

#[test]
fn the_tools_page_sets_one_path_and_always_checks_each_tool() {
    assert_eq!(reverse_tools_args(None), ["reverse-tools", "--check"]);
    assert_eq!(
        reverse_tools_args(Some((
            "ghidra",
            "  /tools/ghidra 12/support/analyzeHeadless.bat "
        ))),
        [
            "reverse-tools",
            "--set",
            "ghidra",
            "/tools/ghidra 12/support/analyzeHeadless.bat",
            "--check"
        ]
    );
    assert_eq!(REVERSE_TOOLS, ["ghidra", "jadx", "java"]);
}

#[test]
fn start_reverse_engineering_exports_then_triages_into_a_new_folder_beside_the_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("viewer.sqlite");
    let folder = reverse_folder(&bundle, 4242, 1_765_000_000);
    assert_eq!(folder, dir.path().join("reverse-pid4242-1765000000"));
    let image = dir.path().join("memory.lime");
    let steps = reverse_process_steps(&image, 4242, &folder);
    let export = folder.join("export").display().to_string();
    assert_eq!(
        steps[0],
        [
            "process-export",
            &image.display().to_string(),
            "--pid",
            "4242",
            "--out",
            &export
        ]
    );
    assert_eq!(
        steps[1],
        [
            "reverse-process",
            &export,
            "--out",
            &folder.join("triage").display().to_string()
        ]
    );
    assert!(reverse_blocker(&image, &folder, true)
        .unwrap()
        .contains("No RAM image"));
    fs::write(&image, b"").unwrap();
    assert!(reverse_blocker(&image, &folder, false)
        .unwrap()
        .contains("not found"));
    assert_eq!(reverse_blocker(&image, &folder, true), None);
    fs::create_dir(&folder).unwrap();
    assert!(reverse_blocker(&image, &folder, true)
        .unwrap()
        .contains("already exists"));
}

#[test]
fn a_whole_dex_goes_to_jadx_an_elf_to_ghidra_and_nothing_else_is_handed_over() {
    assert_eq!(handover_tool("0x10000000", "DEX", "whole"), Some("jadx"));
    assert_eq!(handover_tool("0x7a1c000000", "ELF", "read"), Some("ghidra"));
    assert_eq!(handover_tool("0x10000000", "DEX", "partial"), None);
    assert_eq!(handover_tool("0x20000000", "compact DEX", "listed"), None);
    for address in [
        "",
        "0x",
        "10000000",
        "0x1/../x",
        "0x10000000000000000",
        "0xzz",
    ] {
        assert_eq!(handover_tool(address, "ELF", "read"), None, "{address}");
    }
}

#[test]
fn a_handover_runs_the_command_line_program_into_a_new_job_folder_beside_the_triage() {
    let dir = tempfile::tempdir().unwrap();
    let triage = dir.path().join("triage");
    let export = dir.path().join("export");
    let job = handover_folder(&triage, "ghidra", "0x7a1c000000", 1_765_000_000);
    assert_eq!(
        job,
        dir.path()
            .join("jobs")
            .join("ghidra-0x7a1c000000-1765000000")
    );
    let steps = handover_steps(&triage, &export, "0x7a1c000000", "ghidra", &job);
    assert_eq!(steps.len(), 1);
    assert_eq!(
        steps[0],
        [
            "reverse-handover",
            &triage.display().to_string(),
            "--export",
            &export.display().to_string(),
            "--object",
            "0x7a1c000000",
            "--tool",
            "ghidra",
            "--out",
            &job.display().to_string()
        ]
    );
    assert!(!steps[0].iter().any(|a| a == "--dry-run"));
    assert!(handover_blocker(&export, &job, true)
        .unwrap()
        .contains("not beside the triage"));
    fs::create_dir(&export).unwrap();
    assert!(handover_blocker(&export, &job, false)
        .unwrap()
        .contains("not found"));
    assert_eq!(handover_blocker(&export, &job, true), None);
    fs::create_dir_all(&job).unwrap();
    assert!(handover_blocker(&export, &job, true)
        .unwrap()
        .contains("already exists"));
}

/// A shell that runs one command line, as the program of a job.
fn shell(line: &str) -> (std::path::PathBuf, Vec<String>) {
    if cfg!(windows) {
        ("cmd".into(), vec!["/C".into(), line.into()])
    } else {
        ("sh".into(), vec!["-c".into(), line.into()])
    }
}

fn wait(slot: &ufviewer::launch::RebuildSlot) -> String {
    for _ in 0..300 {
        if let Some(how) = slot.lock().unwrap().ended.clone() {
            return how;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("the job did not end");
}

#[test]
fn a_job_runs_its_steps_in_order_and_a_failed_step_stops_the_rest() {
    let (program, first) = shell("echo one");
    let (_, second) = shell("exit 3");
    let (_, third) = shell("echo three");
    let slot = start_steps(&program, vec![first, second, third]);
    let how = wait(&slot);
    assert_eq!(how, "stopped with exit code 3 at step 2 of 3");
    let log = slot.lock().unwrap();
    assert!(log.lines.iter().any(|l| l.trim() == "one"));
    assert!(!log.lines.iter().any(|l| l.trim() == "three"));
}

#[test]
fn a_cancelled_job_stops_its_program() {
    let (program, long) = if cfg!(windows) {
        shell("ping -n 30 localhost")
    } else {
        shell("sleep 30")
    };
    let slot = start_steps(&program, vec![long]);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let asked = std::time::Instant::now();
    slot.lock().unwrap().cancel = true;
    assert_eq!(wait(&slot), "stopped (cancelled)");
    // The program the shell started is stopped too: otherwise the job waits for it to end.
    assert!(asked.elapsed() < std::time::Duration::from_secs(10));
}
