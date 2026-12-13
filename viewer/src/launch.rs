//! Open the main program (the Python window) from the viewer.

use std::path::{Path, PathBuf};

#[cfg(windows)]
pub const MAIN_NAME: &str = "unbreakableforensics-gui.exe";
#[cfg(not(windows))]
pub const MAIN_NAME: &str = "unbreakableforensics-gui";

/// Where the main program is, or None. In order: `UF_GUI` (a path); the setup
/// wizard's layout, where this viewer is `<install>/viewer/ufviewer.exe` and the
/// window is `<install>/runtime/Scripts/unbreakableforensics-gui.exe`; then each
/// folder in `PATH`.
pub fn find_main(uf_gui: Option<&str>, exe: Option<&Path>, path: Option<&str>) -> Option<PathBuf> {
    if let Some(given) = uf_gui.map(str::trim).filter(|g| !g.is_empty()) {
        let p = PathBuf::from(given);
        return p.is_file().then_some(p);
    }
    if let Some(install) = exe.and_then(Path::parent).and_then(Path::parent) {
        for sub in ["Scripts", "bin"] {
            let p = install.join("runtime").join(sub).join(MAIN_NAME);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let path = path?;
    std::env::split_paths(path)
        .map(|dir| dir.join(MAIN_NAME))
        .find(|p| p.is_file())
}

/// `find_main` with this process's own environment.
pub fn find_main_here() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok();
    find_main(
        std::env::var("UF_GUI").ok().as_deref(),
        exe.as_deref(),
        std::env::var("PATH").ok().as_deref(),
    )
}

/// Start the main program as its own process; the viewer does not wait for it.
pub fn start_main(program: &Path) -> std::io::Result<()> {
    std::process::Command::new(program)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
}

#[cfg(windows)]
pub const CLI_NAME: &str = "unbreakableforensics.exe";
#[cfg(not(windows))]
pub const CLI_NAME: &str = "unbreakableforensics";

/// Where the command-line program is, or None: `UF_CLI`, then the setup
/// wizard's layout (`<install>/runtime/Scripts/unbreakableforensics.exe`),
/// then `PATH`. Found the same way as the main program.
pub fn find_cli(uf_cli: Option<&str>, exe: Option<&Path>, path: Option<&str>) -> Option<PathBuf> {
    if let Some(given) = uf_cli.map(str::trim).filter(|g| !g.is_empty()) {
        let p = PathBuf::from(given);
        return p.is_file().then_some(p);
    }
    if let Some(install) = exe.and_then(Path::parent).and_then(Path::parent) {
        for sub in ["Scripts", "bin"] {
            let p = install.join("runtime").join(sub).join(CLI_NAME);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let path = path?;
    std::env::split_paths(path)
        .map(|dir| dir.join(CLI_NAME))
        .find(|p| p.is_file())
}

/// `find_cli` with this process's own environment.
pub fn find_cli_here() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok();
    find_cli(
        std::env::var("UF_CLI").ok().as_deref(),
        exe.as_deref(),
        std::env::var("PATH").ok().as_deref(),
    )
}

/// The arguments for `unbreakableforensics rebuild` on a bundle: its folder
/// (a combined-<date>-<time> folder, which says where the RAM and phone runs are),
/// and `--dry-run` to print the commands without creating or starting anything.
pub fn rebuild_args(bundle: &Path, dry_run: bool) -> Vec<String> {
    let folder = bundle
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut args = vec!["rebuild".to_string(), folder.display().to_string()];
    if dry_run {
        args.push("--dry-run".to_string());
    }
    args
}

/// Whether a bundle can be rebuilt: it sits in a folder with combined.json.
pub fn can_rebuild(bundle: &Path) -> bool {
    rebuild_blocker(bundle).is_none()
}

/// Why a bundle cannot be rebuilt, in plain words, or None when it can.
pub fn rebuild_blocker(bundle: &Path) -> Option<String> {
    if bundle.as_os_str().is_empty() {
        return Some("No bundle is open.".to_string());
    }
    let combined = bundle.parent().map(|p| p.join("combined.json"));
    if combined.as_deref().is_some_and(Path::is_file) {
        return None;
    }
    Some(
        "This bundle has no combined.json beside it, so it was not made by a combined RAM and phone run. A rebuild needs the phone run's app files and the phone's Android version: open the viewer.sqlite in a combined-<date>-<time> folder (Combined full scan, or the combine command)."
            .to_string(),
    )
}

/// Output of a running job, line by line, the step it is on, and how it ended (None while it
/// runs). Setting `cancel` stops the running step's program and the steps after it.
#[derive(Debug, Default)]
pub struct RebuildLog {
    pub lines: Vec<String>,
    pub ended: Option<String>,
    pub step: usize,
    pub steps: usize,
    pub cancel: bool,
}

pub type RebuildSlot = std::sync::Arc<std::sync::Mutex<RebuildLog>>;

/// Start the rebuild with no console window; its output goes into the returned log,
/// so the viewer can show it and nothing is lost when the program ends.
pub fn start_rebuild(program: &Path, bundle: &Path, dry_run: bool) -> RebuildSlot {
    start_cli(program, &rebuild_args(bundle, dry_run))
}

/// The external reverse-engineering tools whose paths the command-line program keeps
/// (`reverse-tools`): Ghidra's `analyzeHeadless`, JADX and Java.
pub const REVERSE_TOOLS: [&str; 3] = ["ghidra", "jadx", "java"];

/// The arguments for `unbreakableforensics reverse-tools`: set one tool's path, or, with
/// None, check each. Either way the program only reads the tools' folders; it starts nothing.
pub fn reverse_tools_args(set: Option<(&str, &str)>) -> Vec<String> {
    let mut args = vec!["reverse-tools".to_string()];
    if let Some((tool, path)) = set {
        args.extend([
            "--set".to_string(),
            tool.to_string(),
            path.trim().to_string(),
        ]);
    }
    args.push("--check".to_string());
    args
}

/// The folder for one "Start reverse engineering" on a process: beside the bundle, named by
/// the PID and the Unix time, so an earlier one is never written over.
pub fn reverse_folder(bundle: &Path, pid: i64, unix_secs: u64) -> PathBuf {
    bundle
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!("reverse-pid{pid}-{unix_secs}"))
}

/// The two steps of "Start reverse engineering" on a process (design section 3, item 1): the
/// process's present pages exported from the image, then the triage of that export. Both are
/// the command-line program; no external tool is started.
pub fn reverse_process_steps(image: &Path, pid: i64, folder: &Path) -> Vec<Vec<String>> {
    let export = folder.join("export").display().to_string();
    vec![
        vec![
            "process-export".to_string(),
            image.display().to_string(),
            "--pid".to_string(),
            pid.to_string(),
            "--out".to_string(),
            export.clone(),
        ],
        vec![
            "reverse-process".to_string(),
            export,
            "--out".to_string(),
            folder.join("triage").display().to_string(),
        ],
    ]
}

/// Why "Start reverse engineering" cannot run on a process, in plain words, or None.
pub fn reverse_blocker(image: &Path, folder: &Path, cli_found: bool) -> Option<String> {
    if image.as_os_str().is_empty() || !image.is_file() {
        return Some(
            "No RAM image is open: the export reads the process's pages from it.".to_string(),
        );
    }
    if !cli_found {
        return Some(format!(
            "{CLI_NAME} was not found: install with the setup wizard, or set UF_CLI to its path."
        ));
    }
    if folder.exists() {
        return Some(format!(
            "{} already exists; nothing is written over.",
            folder.display()
        ));
    }
    None
}

/// The external tool a code object of a triage can be handed to (design section 2.5, stage
/// V4.10): JADX for a whole DEX, Ghidra for an ELF, nothing else. The address must be the
/// `0x`-prefixed hex the triage writes, because it becomes part of a folder name.
pub fn handover_tool(address: &str, kind: &str, state: &str) -> Option<&'static str> {
    let hex = address.strip_prefix("0x")?;
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match (kind, state) {
        ("DEX", "whole") => Some("jadx"),
        ("ELF", _) => Some("ghidra"),
        _ => None,
    }
}

/// A handover's new job folder: `jobs/<tool>-<address>-<Unix time>` beside the triage folder
/// (design section 2.6).
pub fn handover_folder(triage: &Path, tool: &str, address: &str, unix_secs: u64) -> PathBuf {
    triage
        .parent()
        .unwrap_or(Path::new("."))
        .join("jobs")
        .join(format!("{tool}-{address}-{unix_secs}"))
}

/// The one step of a handover: the command-line program copies the object into the job folder,
/// starts the tool on the copy and records the run. The viewer starts only this program.
pub fn handover_steps(
    triage: &Path,
    export: &Path,
    address: &str,
    tool: &str,
    job: &Path,
) -> Vec<Vec<String>> {
    vec![vec![
        "reverse-handover".to_string(),
        triage.display().to_string(),
        "--export".to_string(),
        export.display().to_string(),
        "--object".to_string(),
        address.to_string(),
        "--tool".to_string(),
        tool.to_string(),
        "--out".to_string(),
        job.display().to_string(),
    ]]
}

/// Why a handover cannot start, in plain words, or None.
pub fn handover_blocker(export: &Path, job: &Path, cli_found: bool) -> Option<String> {
    if !export.is_dir() {
        return Some(format!(
            "The process export {} is not beside the triage folder.",
            export.display()
        ));
    }
    if !cli_found {
        return Some(format!(
            "{CLI_NAME} was not found: install with the setup wizard, or set UF_CLI to its path."
        ));
    }
    if job.exists() {
        return Some(format!(
            "{} already exists; nothing is written over.",
            job.display()
        ));
    }
    None
}

/// Start the command-line program with these arguments and no console window; its output
/// goes into the returned log, so the viewer can show it and nothing is lost when it ends.
pub fn start_cli(program: &Path, args: &[String]) -> RebuildSlot {
    start_steps(program, vec![args.to_vec()])
}

/// Run the command-line program once per step, one after another, each with no console
/// window. A step that does not finish stops the rest; so does `cancel`.
pub fn start_steps(program: &Path, steps: Vec<Vec<String>>) -> RebuildSlot {
    let slot = RebuildSlot::default();
    slot.lock().unwrap().steps = steps.len();
    let log = slot.clone();
    let program = program.to_path_buf();
    std::thread::spawn(move || {
        let total = steps.len();
        for (i, args) in steps.iter().enumerate() {
            {
                let mut l = log.lock().unwrap();
                l.step = i + 1;
                if total > 1 {
                    l.lines
                        .push(format!("step {} of {total}: {}", i + 1, args.join(" ")));
                }
            }
            let how = run_step(&program, args, &log);
            if how != "finished" {
                let at = if total > 1 {
                    format!(" at step {} of {total}", i + 1)
                } else {
                    String::new()
                };
                log.lock().unwrap().ended = Some(format!("{how}{at}"));
                return;
            }
        }
        log.lock().unwrap().ended = Some("finished".to_string());
    });
    slot
}

fn run_step(program: &Path, args: &[String], log: &RebuildSlot) -> String {
    use std::io::{BufRead, BufReader, Read};
    use std::process::Stdio;
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Its own process group, so a cancel can stop everything the step started.
        command.process_group(0);
    }
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => return format!("could not start {}: {e}", program.display()),
    };
    let pipe = |from: Box<dyn Read + Send>, log: RebuildSlot| {
        std::thread::spawn(move || {
            for line in BufReader::new(from).lines().map_while(Result::ok) {
                log.lock().unwrap().lines.push(line);
            }
        })
    };
    let out = child.stdout.take().map(|o| pipe(Box::new(o), log.clone()));
    let err = child.stderr.take().map(|e| pipe(Box::new(e), log.clone()));
    let how = loop {
        if log.lock().unwrap().cancel {
            stop_tree(&mut child);
            let _ = child.wait();
            break "stopped (cancelled)".to_string();
        }
        match child.try_wait() {
            Ok(Some(s)) if s.success() => break "finished".to_string(),
            Ok(Some(s)) => break format!("stopped with exit code {}", s.code().unwrap_or(-1)),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(e) => break format!("could not wait for it: {e}"),
        }
    };
    for reader in [out, err].into_iter().flatten() {
        let _ = reader.join();
    }
    how
}

/// Stop a program and everything it started. On Windows the installed program is a launcher
/// that starts Python as its own child, so killing the launcher alone would leave Python running
/// (and holding the output pipes open); `taskkill /T` stops the whole tree, and elsewhere the
/// step's own process group is stopped.
fn stop_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("taskkill")
            .args(["/T", "/F", "/PID", &child.id().to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    let _ = child.kill();
}
