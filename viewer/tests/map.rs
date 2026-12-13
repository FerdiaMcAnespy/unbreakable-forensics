//! The Map view reads what the Python location step recorded, so its tests build
//! the shared --rich fixture (which includes location rows) and read it back.

use std::path::PathBuf;
use std::process::Command;

use ufviewer::bundle::Bundle;
use ufviewer::map;

/// Build the --rich fixture with the Python tool. Needs UF_PYTHON; CI sets
/// UF_REQUIRE_FIXTURE=1 so this cannot be skipped there.
fn rich_fixture() -> Option<(PathBuf, PathBuf)> {
    let py = std::env::var("UF_PYTHON").ok()?;
    // keep() holds on to the folder after this helper returns; a TempDir here
    // would delete the fixture before the test could open it.
    let out = tempfile::tempdir().unwrap().keep().join("fixture");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("make_fixture.py");
    let made = Command::new(py)
        .arg(script)
        .arg(&out)
        .arg("--rich")
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let text = String::from_utf8(made.stdout).unwrap();
    let mut lines = text.lines();
    let bundle = PathBuf::from(lines.next().unwrap());
    let image = PathBuf::from(lines.next().unwrap());
    Some((bundle, image))
}

#[test]
fn map_points_come_from_the_python_location_step() {
    let Some((bundle_path, _image)) = rich_fixture() else {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let bundle = Bundle::open(&bundle_path).unwrap();
    let points = bundle.locations();
    assert_eq!(points.len(), 4, "every location row in the fixture");
    let kinds: Vec<&str> = points.iter().map(|p| p.kind.as_str()).collect();
    assert!(kinds.contains(&"nmea-fix"));
    assert!(kinds.contains(&"location-record"));
    assert!(kinds.contains(&"e7-pair"));
    assert!(kinds.contains(&"json-pair"));
    for point in &points {
        assert!((-90.0..=90.0).contains(&point.latitude));
        assert!((-180.0..=180.0).contains(&point.longitude));
    }
    let fix = points.iter().find(|p| p.kind == "nmea-fix").unwrap();
    assert_eq!(fix.provider, "gps");
    assert_eq!(fix.time_utc, "2026-11-20T10:11:12Z");
    assert!(fix.physical_address.is_some());
    assert!(!fix.memory_label.is_empty(), "provenance is joined in");

    // The other finders' rows are not on the map.
    assert!(points
        .iter()
        .all(|p| p.latitude != 0.0 || p.longitude != 0.0));
    let google = map::google_maps_url(fix.latitude, fix.longitude);
    assert!(google.starts_with("https://www.google.com/maps?q="));
    assert!(google.contains("7.711111"));
}

#[test]
fn a_bundle_without_the_location_step_has_no_pins() {
    let Some(py) = std::env::var("UF_PYTHON").ok() else {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let out = tempfile::tempdir().unwrap().keep().join("fixture");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("make_fixture.py");
    let made = Command::new(py).arg(script).arg(&out).output().unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let text = String::from_utf8(made.stdout).unwrap();
    let bundle_path = text.lines().next().unwrap();
    let bundle = Bundle::open(std::path::Path::new(bundle_path)).unwrap();
    assert!(
        bundle.locations().is_empty(),
        "a run without the location step has no pins"
    );
}
