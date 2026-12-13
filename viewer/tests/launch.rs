//! Tests on temporary folders only.

use std::fs;
use ufviewer::launch::{find_main, MAIN_NAME};

#[test]
fn the_installed_layout_is_found_from_the_viewer() {
    let dir = tempfile::tempdir().unwrap();
    let scripts = dir.path().join("runtime").join("Scripts");
    fs::create_dir_all(&scripts).unwrap();
    fs::create_dir_all(dir.path().join("viewer")).unwrap();
    fs::write(scripts.join(MAIN_NAME), b"").unwrap();
    let exe = dir.path().join("viewer").join("ufviewer.exe");
    assert_eq!(
        find_main(None, Some(&exe), None),
        Some(scripts.join(MAIN_NAME))
    );
}

#[test]
fn uf_gui_wins_and_a_missing_path_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let given = dir.path().join("gui");
    fs::write(&given, b"").unwrap();
    let text = given.display().to_string();
    assert_eq!(find_main(Some(&text), None, None), Some(given.clone()));
    let missing = dir.path().join("nothing").display().to_string();
    assert_eq!(find_main(Some(&missing), None, None), None);
}

#[test]
fn the_path_is_searched_last() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(bin.join(MAIN_NAME), b"").unwrap();
    let path = std::env::join_paths([dir.path().join("empty"), bin.clone()]).unwrap();
    let path = path.to_str().unwrap().to_string();
    assert_eq!(
        find_main(None, None, Some(&path)),
        Some(bin.join(MAIN_NAME))
    );
    assert_eq!(find_main(None, None, None), None);
}

#[cfg(unix)]
#[test]
fn start_main_runs_the_program_without_waiting() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("started");
    let script = dir.path().join("gui.sh");
    fs::write(
        &script,
        format!("#{}/bin/sh\ntouch '{}'\n", '\u{21}', marker.display()),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    ufviewer::launch::start_main(&script).unwrap();
    for _ in 0..100 {
        if marker.exists() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the program did not start");
}
