//! Region export for Ghidra and IDA. Tests on synthetic images only.

use std::path::{Path, PathBuf};
use ufviewer::export::{
    export, folder_name, kallsyms_beside, AddressKind, Request, Translation, MAX_LENGTH,
};
use ufviewer::image::{sha256_file, Image, LIME_MAGIC};

fn header(start: u64, end: u64) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&LIME_MAGIC.to_le_bytes());
    h.extend_from_slice(&1u32.to_le_bytes());
    h.extend_from_slice(&start.to_le_bytes());
    h.extend_from_slice(&end.to_le_bytes());
    h.extend_from_slice(&[0u8; 8]);
    h
}

/// Byte held at a physical address in the synthetic image: never zero, so zero-fill would show.
fn byte_at(physical: u64) -> u8 {
    (physical % 251) as u8 + 1
}

fn range(start: u64, end: u64) -> Vec<u8> {
    let mut data = header(start, end);
    data.extend((start..=end).map(byte_at));
    data
}

/// Physical 0x1000..0x3000 in two adjacent LiME ranges, a gap, then 0x8000..0x9000.
fn write_image(dir: &Path) -> PathBuf {
    let mut data = range(0x1000, 0x1fff);
    data.extend(range(0x2000, 0x2fff));
    data.extend(range(0x8000, 0x8fff));
    let path = dir.join("capture.lime");
    std::fs::write(&path, &data).unwrap();
    path
}

fn sha_of(path: &Path) -> String {
    sha256_file(path, |_, _| {}).unwrap()
}

fn request(image: &Path, out: &Path, kind: AddressKind, start: u64, length: u64) -> Request {
    Request {
        kind,
        start,
        length,
        translation: None,
        image_path: image.to_path_buf(),
        image_sha256: sha_of(image),
        tool: "unbreakableforensics 1.8.4".into(),
        kallsyms: None,
        parent: out.to_path_buf(),
        folder_name: "region-a".into(),
        now_unix: 1_795_824_000,
    }
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn a_physical_export_writes_the_exact_bytes_and_their_record() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let req = request(&image, dir.path(), AddressKind::Physical, 0x1100, 0x80);
    let folder = export(&img, &req).unwrap();
    assert_eq!(folder, dir.path().join("region-a"));
    let bin = std::fs::read(folder.join("region.bin")).unwrap();
    let expected: Vec<u8> = (0x1100..0x1180).map(byte_at).collect();
    assert_eq!(bin, expected);
    let record = read_json(&folder.join("region.json"));
    assert_eq!(record["address_kind"], "physical");
    assert_eq!(record["start_address"], "0x1100");
    assert_eq!(record["physical_start"], "0x1100");
    assert_eq!(record["length"], 0x80);
    assert_eq!(record["image"]["file_name"], "capture.lime");
    assert_eq!(record["image"]["sha256"], sha_of(&image));
    assert_eq!(record["region_sha256"], sha_of(&folder.join("region.bin")));
    assert_eq!(record["tool"], "unbreakableforensics 1.8.4");
    assert_eq!(
        record["viewer"],
        format!("ufviewer {}", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(record["exported_utc"], "2026-11-28 00:00:00 UTC");
    assert_eq!(record["gaps"], serde_json::json!([]));
    assert!(record["note"]
        .as_str()
        .unwrap()
        .contains("unknown bytes are not filled in"));
}

#[test]
fn a_physical_export_reads_across_two_adjacent_lime_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let req = request(&image, dir.path(), AddressKind::Physical, 0x1ff0, 0x20);
    let folder = export(&img, &req).unwrap();
    let bin = std::fs::read(folder.join("region.bin")).unwrap();
    let expected: Vec<u8> = (0x1ff0..0x2010).map(byte_at).collect();
    assert_eq!(bin, expected);
    let record = read_json(&folder.join("region.json"));
    // The second range's data sits after its own 32-byte header, so the file offsets jump.
    assert_eq!(
        record["file_spans"],
        serde_json::json!([["0x1010", "0x10"], ["0x1040", "0x10"]])
    );
}

#[test]
fn a_range_across_a_gap_is_refused_and_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let req = request(&image, dir.path(), AddressKind::Physical, 0x2f00, 0x5200);
    let error = export(&img, &req).unwrap_err();
    assert!(error.contains("gap"), "{error}");
    assert!(error.contains("offset 0x100 in the region"), "{error}");
    assert!(error.contains("0x5000 bytes"), "{error}");
    assert!(!dir.path().join("region-a").exists());
}

#[test]
fn an_existing_folder_is_refused_and_left_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let existing = dir.path().join("region-a");
    std::fs::create_dir(&existing).unwrap();
    std::fs::write(existing.join("region.bin"), b"earlier export").unwrap();
    let req = request(&image, dir.path(), AddressKind::Physical, 0x1100, 0x80);
    let error = export(&img, &req).unwrap_err();
    assert!(error.contains("already exists"), "{error}");
    assert_eq!(
        std::fs::read(existing.join("region.bin")).unwrap(),
        b"earlier export"
    );
    assert!(!existing.join("region.json").exists());
}

#[test]
fn a_physical_export_has_symbol_files_that_say_none_were_available() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let mut req = request(&image, dir.path(), AddressKind::Physical, 0x1100, 0x80);
    req.kallsyms = Some(write_kallsyms(dir.path()));
    let folder = export(&img, &req).unwrap();
    // Ghidra's script reads every line as a symbol, so the file is empty rather than commented.
    assert_eq!(
        std::fs::read_to_string(folder.join("ghidra-symbols.txt")).unwrap(),
        ""
    );
    let idc = std::fs::read_to_string(folder.join("ida-symbols.idc")).unwrap();
    assert!(idc.contains("// No kernel symbols were available"), "{idc}");
    assert!(!idc.contains("set_name("), "{idc}");
    let record = read_json(&folder.join("region.json"));
    assert_eq!(record["symbols"]["count"], 0);
    assert!(record["symbols"]["note"]
        .as_str()
        .unwrap()
        .contains("virtual"));
}

fn write_kallsyms(dir: &Path) -> PathBuf {
    let path = dir.join("kallsyms");
    std::fs::write(
        &path,
        "ffffffc008010000 T _stext\n\
         ffffffc0080101f0 d some_data\n\
         ffffffc008010100 T do_thing\n\
         ffffffc008010180 t mod_fn\t[mymod]\n\
         ffffffc008010300 T after_end\n",
    )
    .unwrap();
    path
}

fn virtual_request(image: &Path, out: &Path, start: u64, length: u64) -> Request {
    let mut req = request(image, out, AddressKind::Virtual, start, length);
    req.translation = Some(Translation {
        virtual_page: 0xffff_ffc0_0801_0000,
        physical_page: 0x1000,
        source: "finding #7".into(),
    });
    req.kallsyms = Some(write_kallsyms(out));
    req
}

#[test]
fn a_virtual_export_names_the_kallsyms_symbols_in_its_range() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let req = virtual_request(&image, dir.path(), 0xffff_ffc0_0801_0100, 0x200);
    let folder = export(&img, &req).unwrap();
    let bin = std::fs::read(folder.join("region.bin")).unwrap();
    let expected: Vec<u8> = (0x1100..0x1300).map(byte_at).collect();
    assert_eq!(bin, expected);
    assert_eq!(
        std::fs::read_to_string(folder.join("ghidra-symbols.txt")).unwrap(),
        "do_thing 0xffffffc008010100 f\n\
         mod_fn 0xffffffc008010180 f\n\
         some_data 0xffffffc0080101f0 l\n"
    );
    let idc = std::fs::read_to_string(folder.join("ida-symbols.idc")).unwrap();
    assert!(idc.contains("#include <idc.idc>"), "{idc}");
    assert!(idc.contains("static main()"), "{idc}");
    assert!(
        idc.contains("set_name(0xffffffc008010100, \"do_thing\", SN_CHECK);"),
        "{idc}"
    );
    assert!(
        idc.contains("set_name(0xffffffc0080101f0, \"some_data\", SN_CHECK);"),
        "{idc}"
    );
    assert!(
        !idc.contains("_stext") && !idc.contains("after_end"),
        "{idc}"
    );
    let record = read_json(&folder.join("region.json"));
    assert_eq!(record["address_kind"], "virtual");
    assert_eq!(record["start_address"], "0xffffffc008010100");
    assert_eq!(record["physical_start"], "0x1100");
    assert_eq!(record["translation"]["source"], "finding #7");
    assert_eq!(record["symbols"]["count"], 3);
    assert_eq!(record["symbols"]["file_name"], "kallsyms");
    assert_eq!(
        record["symbols"]["sha256"],
        sha_of(&dir.path().join("kallsyms"))
    );
}

#[test]
fn a_virtual_range_beyond_the_recorded_page_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let req = virtual_request(&image, dir.path(), 0xffff_ffc0_0801_0f00, 0x200);
    let error = export(&img, &req).unwrap_err();
    assert!(error.contains("page"), "{error}");
    assert!(!dir.path().join("region-a").exists());
}

#[test]
fn a_virtual_export_without_a_translation_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let mut req = virtual_request(&image, dir.path(), 0xffff_ffc0_0801_0100, 0x20);
    req.translation = None;
    let error = export(&img, &req).unwrap_err();
    assert!(error.contains("translation"), "{error}");
    assert!(!dir.path().join("region-a").exists());
}

#[test]
fn kallsyms_with_every_address_zero_gives_no_symbols() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let mut req = virtual_request(&image, dir.path(), 0xffff_ffc0_0801_0100, 0x20);
    std::fs::write(
        dir.path().join("kallsyms"),
        "0000000000000000 T _stext\n0000000000000000 T do_thing\n",
    )
    .unwrap();
    req.kallsyms = Some(dir.path().join("kallsyms"));
    let folder = export(&img, &req).unwrap();
    assert_eq!(
        std::fs::read_to_string(folder.join("ghidra-symbols.txt")).unwrap(),
        ""
    );
    let record = read_json(&folder.join("region.json"));
    assert_eq!(record["symbols"]["count"], 0);
    assert!(record["symbols"]["note"]
        .as_str()
        .unwrap()
        .contains("kptr_restrict"));
}

#[test]
fn a_raw_image_has_no_physical_addresses_to_export() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("plain.raw");
    std::fs::write(&image, vec![1u8; 0x2000]).unwrap();
    let img = Image::open(&image).unwrap();
    let req = request(&image, dir.path(), AddressKind::Physical, 0x100, 0x10);
    let error = export(&img, &req).unwrap_err();
    assert!(error.contains("no physical addresses"), "{error}");
    assert!(!dir.path().join("region-a").exists());
}

#[test]
fn an_export_waits_for_the_image_hash() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let mut req = request(&image, dir.path(), AddressKind::Physical, 0x1100, 0x80);
    req.image_sha256 = String::new();
    let error = export(&img, &req).unwrap_err();
    assert!(error.contains("SHA-256"), "{error}");
    assert!(!dir.path().join("region-a").exists());
}

#[test]
fn an_empty_or_oversized_length_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    let img = Image::open(&image).unwrap();
    let empty = request(&image, dir.path(), AddressKind::Physical, 0x1100, 0);
    assert!(export(&img, &empty).unwrap_err().contains("length"));
    let huge = request(
        &image,
        dir.path(),
        AddressKind::Physical,
        0x1100,
        MAX_LENGTH + 1,
    );
    assert!(export(&img, &huge).unwrap_err().contains("length"));
    let wraps = request(&image, dir.path(), AddressKind::Physical, u64::MAX, 2);
    assert!(export(&img, &wraps).unwrap_err().contains("length"));
    assert!(!dir.path().join("region-a").exists());
}

#[test]
fn the_kallsyms_file_beside_the_image_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let image = write_image(dir.path());
    assert_eq!(kallsyms_beside(&image), None);
    write_kallsyms(dir.path());
    assert_eq!(kallsyms_beside(&image), Some(dir.path().join("kallsyms")));
}

#[test]
fn the_suggested_folder_name_says_kind_start_and_length() {
    assert_eq!(
        folder_name(AddressKind::Physical, 0x1100, 0x80),
        "region-physical-0x1100-0x80"
    );
    assert_eq!(
        folder_name(AddressKind::Virtual, 0xffff_ffc0_0801_0100, 0x200),
        "region-virtual-0xffffffc008010100-0x200"
    );
}
