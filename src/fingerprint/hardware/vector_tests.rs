//! The shared `tamga-hw-v1` vectors, run against the real parsers, readers and
//! detector.
//!
//! The vectors are the frozen cross-SDK contract (`tests/fixtures/hardware-
//! fingerprint/`, copied byte for byte; see its `PROVENANCE.md`). Every file is
//! iterated, never named case by case, so a case added to the vectors is picked
//! up here. Cases this crate's types cannot express are skipped, and each skip is
//! counted and printed (run with `--nocapture` to see them).

use std::cell::Cell;
use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::Value as Json;
use zeroize::Zeroizing;

use super::macos_reader::MACOS_ORDER;
use super::windows_reader::{smbios_serial_chain, WINDOWS_ORDER};
use super::{
    hash, normalise, placeholder, smbios, windows_buffers, DetectError, Detector,
    HardwareFingerprint, Reader, Reading, Source, Strength, Unavailable,
};
use crate::error::FingerprintError;
use crate::fingerprint::FingerprintInput;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hardware-fingerprint")
}

fn load(file: &str) -> Json {
    let path = fixtures().join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn cases<'a>(doc: &'a Json, key: &str) -> &'a [Json] {
    let list = doc[key]
        .as_array()
        .unwrap_or_else(|| panic!("no `{key}` array"));
    assert!(!list.is_empty(), "`{key}` is empty");
    list
}

fn name(case: &Json) -> &str {
    case["name"].as_str().expect("case name")
}

fn hex_bytes(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// `{"value": ...}` or `{"reason": ...}` against a finished result.
fn assert_reading(actual: &Reading, expect: &Json, context: &str) {
    match (actual, expect.get("value"), expect.get("reason")) {
        (Ok(value), Some(want), None) => {
            assert_eq!(Some(value.as_str()), want.as_str(), "{context}")
        }
        (Err(reason), None, Some(want)) => {
            assert_eq!(Some(reason.code()), want.as_str(), "{context}")
        }
        _ => panic!(
            "{context}: got {:?}, want {expect}",
            actual.as_ref().map(|v| v.as_str())
        ),
    }
}

fn reason_from_wire(code: &str) -> Unavailable {
    match code {
        "not-on-this-platform" => Unavailable::NotOnThisPlatform,
        "permission-denied" => Unavailable::PermissionDenied,
        "missing" => Unavailable::Missing,
        "placeholder" => Unavailable::Placeholder,
        "io-error" => Unavailable::IoError { os_code: None },
        other => panic!("unknown reason {other:?}"),
    }
}

fn reading_from_json(result: &Json) -> Reading {
    match (result.get("value"), result.get("reason")) {
        (Some(value), None) => Ok(Zeroizing::new(value.as_str().expect("value").to_owned())),
        (None, Some(reason)) => Err(reason_from_wire(reason.as_str().expect("reason"))),
        _ => panic!("malformed result {result}"),
    }
}

// ── smbios.json, smbios-raw.json ─────────────────────────────────────────

fn assert_fields(fields: &smbios::Fields, expect: &Json, context: &str) {
    assert_reading(
        &fields.system_uuid,
        &expect["system_uuid"],
        &format!("{context} system_uuid"),
    );
    assert_reading(
        &fields.system_serial,
        &expect["system_serial"],
        &format!("{context} system_serial"),
    );
    assert_reading(
        &fields.board_serial,
        &expect["board_serial"],
        &format!("{context} board_serial"),
    );
}

#[test]
fn smbios_vectors() {
    let doc = load("smbios.json");
    for case in cases(&doc, "cases") {
        let version = (
            u8::try_from(case["version"][0].as_u64().unwrap()).unwrap(),
            u8::try_from(case["version"][1].as_u64().unwrap()).unwrap(),
        );
        let table = hex_bytes(case["table_hex"].as_str().unwrap());
        assert_fields(
            &smbios::from_table(version, &table),
            &case["expect"],
            name(case),
        );
    }
}

#[test]
fn smbios_raw_vectors() {
    let doc = load("smbios-raw.json");
    for case in cases(&doc, "cases") {
        let raw = hex_bytes(case["raw_hex"].as_str().unwrap());
        assert_fields(&smbios::from_raw(&raw), &case["expect"], name(case));
    }
}

// ── placeholders.json ────────────────────────────────────────────────────

#[test]
fn placeholder_vectors() {
    let doc = load("placeholders.json");
    for case in cases(&doc, "cases") {
        let verdict = placeholder::is_placeholder(case["value"].as_str().unwrap());
        let want = match case["expect"].as_str().unwrap() {
            "placeholder" => true,
            "ok" => false,
            other => panic!("{}: expect {other}", name(case)),
        };
        assert_eq!(verdict, want, "{}", name(case));
    }
}

/// The crate's own tables are the canonical lists: the file's `lists` are only
/// a cross-check, never read by the implementation.
#[test]
fn placeholder_tables_match_the_canonical_lists() {
    let doc = load("placeholders.json");
    let strings = |key: &str| -> Vec<String> {
        doc["lists"][key]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    };
    let mut want_uuids = strings("uuids");
    let mut have_uuids: Vec<String> = placeholder::PLACEHOLDER_UUIDS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    want_uuids.sort();
    have_uuids.sort();
    assert_eq!(have_uuids, want_uuids);

    let mut want_strings: Vec<String> = strings("strings")
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut have_strings: Vec<String> = placeholder::PLACEHOLDER_STRINGS
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    want_strings.sort();
    have_strings.sort();
    assert_eq!(have_strings, want_strings);
}

// ── normalise.json ───────────────────────────────────────────────────────

#[test]
fn normalise_vectors() {
    let doc = load("normalise.json");
    for case in cases(&doc, "cases") {
        let text = |key: &str| {
            case[key]
                .as_str()
                .unwrap_or_else(|| panic!("{}: {key}", name(case)))
        };
        let actual: Reading = match case["kind"].as_str().unwrap() {
            "uuid-bytes" => {
                let version = (
                    u8::try_from(case["version"][0].as_u64().unwrap()).unwrap(),
                    u8::try_from(case["version"][1].as_u64().unwrap()).unwrap(),
                );
                normalise::uuid_from_smbios(&hex_bytes(text("input")), version)
            }
            "serial-bytes" => normalise::serial(&hex_bytes(text("input_hex"))),
            "machine-id-bytes" => normalise::machine_id(&hex_bytes(text("input_hex"))),
            "uuid-text" => normalise::uuid_text(text("input").as_bytes()),
            "serial" => normalise::serial(text("input").as_bytes()),
            "mac-text" => normalise::mac_text(text("input").as_bytes()),
            "mac-bytes" => normalise::mac_bytes(&hex_bytes(text("input"))),
            "machine-id" => normalise::machine_id(text("input").as_bytes()),
            other => panic!("{}: unknown kind {other}", name(case)),
        };
        assert_reading(&actual, &case["expect"], name(case));
    }
}

// ── hardware-fingerprint.json ────────────────────────────────────────────

#[test]
fn hardware_fingerprint_vectors() {
    let doc = load("hardware-fingerprint.json");
    for case in cases(&doc, "vectors") {
        let source = Source::from_label(case["source"].as_str().unwrap())
            .unwrap_or_else(|| panic!("{}: unknown source", name(case)));
        assert_eq!(
            source.strength().label(),
            case["strength"].as_str().unwrap(),
            "{}",
            name(case)
        );
        let namespace = case["namespace"].as_str().unwrap();
        let value = case["value"].as_str().unwrap();

        let canonical = crate::fingerprint::canonical([
            ("scheme", super::SCHEME),
            ("ns", namespace),
            ("source", source.label()),
            ("value", value),
        ])
        .unwrap();
        assert_eq!(
            canonical.replace('\u{1f}', "<US>"),
            case["canonical"].as_str().unwrap(),
            "{}",
            name(case)
        );
        assert_eq!(
            hash(namespace, source, value).unwrap(),
            case["fingerprint"].as_str().unwrap(),
            "{}",
            name(case)
        );
        assert!(Detector::new(namespace).is_ok(), "{}", name(case));
    }

    for case in cases(&doc, "invalid_namespaces") {
        assert_eq!(case["expect"], "invalid-namespace", "{}", name(case));
        assert_eq!(
            Detector::new(case["namespace"].as_str().unwrap()).unwrap_err(),
            DetectError::InvalidNamespace,
            "{}",
            name(case)
        );
    }
}

// ── metadata.json ────────────────────────────────────────────────────────

#[test]
fn metadata_vectors() {
    let doc = load("metadata.json");
    for case in cases(&doc, "cases") {
        let input = &case["input"];
        let input = match input["kind"].as_str().unwrap() {
            "detected" => FingerprintInput::from(HardwareFingerprint {
                value: "0".repeat(64),
                source: Source::from_label(input["source"].as_str().unwrap()).unwrap(),
                strength: match input["strength"].as_str().unwrap() {
                    "hardware" => Strength::Hardware,
                    "hardware-weak" => Strength::HardwareWeak,
                    "os-install" => Strength::OsInstall,
                    other => panic!("{}: strength {other}", name(case)),
                },
            }),
            "custom" => FingerprintInput::from(input["value"].as_str().unwrap()),
            other => panic!("{}: input kind {other}", name(case)),
        };
        let caller = match &case["caller_metadata"] {
            Json::Null => None,
            other => Some(other.clone()),
        };
        let merged = input.merge_metadata(caller);
        match (&case["expect"]["metadata"], case["expect"].get("error")) {
            (want, None) => assert_eq!(merged.as_ref(), Ok(want), "{}", name(case)),
            (_, Some(tag)) => {
                assert_eq!(tag, "reserved-key", "{}", name(case));
                assert_eq!(
                    merged,
                    Err(FingerprintError::ReservedMetadataKey),
                    "{}",
                    name(case)
                );
            }
        }
        // The custom string never reaches the metadata.
        if let (Ok(merged), Some(value)) = (&merged, case["input"].get("value")) {
            assert!(!merged.to_string().contains(value.as_str().unwrap()) || value == "custom");
        }
    }
}

// ── windows-buffers.json ─────────────────────────────────────────────────

#[test]
fn windows_buffer_vectors() {
    let doc = load("windows-buffers.json");

    for case in cases(&doc, "storage_descriptors") {
        let buffer = hex_bytes(case["buffer_hex"].as_str().unwrap());
        assert_reading(
            &windows_buffers::descriptor_serial(&buffer),
            &case["expect"],
            name(case),
        );
    }

    for case in cases(&doc, "disk_extents") {
        let buffer = hex_bytes(case["buffer_hex"].as_str().unwrap());
        let actual = windows_buffers::lowest_disk_number(&buffer);
        match (
            case["expect"].get("disk_number"),
            case["expect"].get("reason"),
        ) {
            (Some(want), None) => {
                assert_eq!(
                    actual.map(u64::from),
                    Ok(want.as_u64().unwrap()),
                    "{}",
                    name(case)
                )
            }
            (None, Some(reason)) => assert_eq!(
                actual.map_err(Unavailable::code),
                Err(reason.as_str().unwrap()),
                "{}",
                name(case)
            ),
            _ => panic!("{}: malformed expect", name(case)),
        }
    }

    for case in cases(&doc, "adapters") {
        let adapters: Vec<windows_buffers::AdapterInfo> = case["adapters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| windows_buffers::AdapterInfo {
                name: a["adapter_name"].as_str().unwrap().as_bytes().to_vec(),
                if_type: u32::try_from(a["if_type"].as_u64().unwrap()).unwrap(),
                address: Zeroizing::new(hex_bytes(a["physical_address_hex"].as_str().unwrap())),
            })
            .collect();
        assert_reading(
            &windows_buffers::select_mac(&adapters),
            &case["expect"],
            name(case),
        );
    }
}

// ── detector.json ────────────────────────────────────────────────────────

/// A reader that serves the vector's finished results and counts its reads.
struct Mock {
    platform: String,
    readers: HashMap<String, Json>,
    reads: Cell<usize>,
}

impl Mock {
    fn implements(&self, source: Source) -> bool {
        match self.platform.as_str() {
            "windows" | "linux" => source != Source::PlatformUuid,
            "macos" => matches!(source, Source::PlatformUuid | Source::SmbiosSerial),
            _ => false,
        }
    }

    fn serve(&self, key: &str) -> Reading {
        self.reads.set(self.reads.get() + 1);
        let result = self
            .readers
            .get(key)
            .unwrap_or_else(|| panic!("the reader `{key}` must never be read here"));
        reading_from_json(result)
    }
}

impl Reader for Mock {
    fn default_order(&self) -> &'static [Source] {
        match self.platform.as_str() {
            "windows" => WINDOWS_ORDER,
            "macos" => MACOS_ORDER,
            "linux" => &[
                Source::BootDiskSerial,
                Source::PermanentMac,
                Source::OsMachineId,
            ],
            _ => &[],
        }
    }

    fn read(&self, source: Source) -> Reading {
        if !self.implements(source) {
            return Err(Unavailable::NotOnThisPlatform);
        }
        if self.platform == "windows" && source == Source::SmbiosSerial {
            return smbios_serial_chain(
                || self.serve("smbios-system-serial"),
                || self.serve("smbios-board-serial"),
            );
        }
        self.serve(source.label())
    }
}

/// Builds the detector for a case's namespace, pin and opt-in. `None` when the
/// pin names a label this crate's `Source` enum cannot express.
fn build_detector(case: &Json) -> Option<Result<Detector, DetectError>> {
    let detector = match Detector::new(case["namespace"].as_str().unwrap()) {
        Ok(detector) => detector,
        Err(error) => return Some(Err(error)),
    };
    let detector = detector.allow_os_install_ids(case["allow_os_install_ids"].as_bool().unwrap());
    Some(Ok(match case["sources"].as_array() {
        None => detector,
        Some(labels) => {
            let sources: Option<Vec<Source>> = labels
                .iter()
                .map(|label| Source::from_label(label.as_str().unwrap()))
                .collect();
            detector.sources(sources?)
        }
    }))
}

fn assert_detect(result: &Result<HardwareFingerprint, DetectError>, expect: &Json, context: &str) {
    match (result, expect.get("fingerprint"), expect["error"].as_str()) {
        (Ok(found), Some(want), None) => {
            assert_eq!(Some(found.value()), want.as_str(), "{context}");
            assert_eq!(
                found.source().label(),
                expect["source"].as_str().unwrap(),
                "{context}"
            );
            assert_eq!(
                found.strength().label(),
                expect["strength"].as_str().unwrap(),
                "{context}"
            );
        }
        (Err(DetectError::InvalidNamespace), None, Some("invalid-namespace"))
        | (Err(DetectError::InvalidOptions), None, Some("invalid-options")) => {}
        (Err(error @ DetectError::NoUsableSource { tried }), None, Some("no-usable-source")) => {
            let want: Vec<(&str, &str)> = expect["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| (r["source"].as_str().unwrap(), r["reason"].as_str().unwrap()))
                .collect();
            let have: Vec<(&str, &str)> = tried
                .iter()
                .map(|(source, reason)| (source.label(), reason.code()))
                .collect();
            assert_eq!(have, want, "{context}");
            assert_eq!(
                error.reason().map(Unavailable::code),
                expect["reason"].as_str(),
                "{context}: the error's own reason"
            );
        }
        other => panic!("{context}: got {other:?}, want {expect}"),
    }
}

#[test]
fn detector_vectors() {
    let doc = load("detector.json");
    let mut skipped = Vec::new();
    for case in cases(&doc, "cases") {
        let platform = case["platform"].as_str().unwrap();
        if platform == "ios" || platform == "android" {
            skipped.push(format!(
                "{} (no {platform} reader in this crate)",
                name(case)
            ));
            continue;
        }
        let Some(built) = build_detector(case) else {
            skipped.push(format!("{} (pin label not expressible)", name(case)));
            continue;
        };
        let mock = Mock {
            platform: platform.to_owned(),
            readers: case["readers"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            reads: Cell::new(0),
        };
        let result = built.and_then(|detector| detector.detect_with(&mock));
        assert_detect(&result, &case["expect"], name(case));
        if let Some(reads) = case["expect"].get("reads") {
            assert_eq!(
                Some(mock.reads.get() as u64),
                reads.as_u64(),
                "{}: reads",
                name(case)
            );
        }
    }
    println!(
        "detector.json: skipped {} case(s): {skipped:#?}",
        skipped.len()
    );
}

// ── linux-tree/*.json ────────────────────────────────────────────────────

#[cfg(unix)]
mod trees {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::fallback::first_usable;
    use super::super::linux::LinuxReader;
    use super::*;

    /// A fake root that is removed when dropped.
    struct Root(PathBuf);

    impl Root {
        fn materialise(manifest: &Json) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "tamga-hw-tree-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&root).unwrap();
            let root = Self(root);

            let path = |relative: &str| {
                assert!(
                    Path::new(relative)
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                    "unsafe path {relative:?}"
                );
                root.0.join(relative)
            };
            let parent_of = |path: &Path| std::fs::create_dir_all(path.parent().unwrap()).unwrap();

            for dir in manifest["dirs"].as_array().unwrap() {
                std::fs::create_dir_all(path(dir.as_str().unwrap())).unwrap();
            }
            for (file, text) in manifest["files"].as_object().unwrap() {
                let target = path(file);
                parent_of(&target);
                std::fs::write(target, text.as_str().unwrap().as_bytes()).unwrap();
            }
            if let Some(files) = manifest.get("files_hex").and_then(Json::as_object) {
                for (file, hex) in files {
                    let target = path(file);
                    parent_of(&target);
                    std::fs::write(target, hex_bytes(hex.as_str().unwrap())).unwrap();
                }
            }
            for (link, target) in manifest["symlinks"].as_object().unwrap() {
                let link = path(link);
                parent_of(&link);
                std::os::unix::fs::symlink(target.as_str().unwrap(), link).unwrap();
            }
            root
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn linux_udev_vectors() {
        let doc = load("linux-udev.json");
        for case in cases(&doc, "cases") {
            let data = match (case.get("text"), case.get("text_hex")) {
                (Some(text), None) => text.as_str().unwrap().as_bytes().to_vec(),
                (None, Some(hex)) => hex_bytes(hex.as_str().unwrap()),
                _ => panic!("{}: exactly one of text, text_hex", name(case)),
            };
            let udev = Some(Ok(Zeroizing::new(data)));
            let short = || super::super::linux::udev_candidate(udev.as_ref(), "ID_SERIAL_SHORT");
            let scsi = || super::super::linux::udev_candidate(udev.as_ref(), "ID_SCSI_SERIAL");
            let actual = first_usable([&short as &dyn Fn() -> Option<Reading>, &scsi]);
            assert_reading(&actual, &case["expect"], name(case));
        }
    }

    #[test]
    fn linux_tree_vectors() {
        let mut manifests: Vec<PathBuf> = std::fs::read_dir(fixtures().join("linux-tree"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect();
        manifests.sort();
        assert!(manifests.len() > 100, "linux-tree vectors went missing");

        let mut detect_cases = 0usize;
        let mut skipped = Vec::new();
        for manifest_path in &manifests {
            let manifest: Json =
                serde_json::from_str(&std::fs::read_to_string(manifest_path).unwrap()).unwrap();
            let tree = name(&manifest).to_owned();
            let root = Root::materialise(&manifest);
            let reader = LinuxReader::at(&root.0);

            for (label, expect) in manifest["expect"].as_object().unwrap() {
                let source = Source::from_label(label).unwrap();
                assert_reading(&reader.read(source), expect, &format!("{tree} / {label}"));
            }

            for case in manifest
                .get("detect")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
            {
                let context = format!("{tree} / {}", name(case));
                let Some(built) = build_detector(case) else {
                    skipped.push(context);
                    continue;
                };
                let result = built.and_then(|detector| detector.detect_with(&reader));
                assert_detect(&result, &case["expect"], &context);
                detect_cases += 1;
            }
        }
        println!(
            "linux-tree: {} manifests, {detect_cases} detect cases, skipped {}: {skipped:#?}",
            manifests.len(),
            skipped.len()
        );
    }
}

#[cfg(not(unix))]
#[test]
fn linux_tree_vectors_are_skipped_off_unix() {
    // The trees need symlinks and `:` in file names; the Linux reader is not
    // used on Windows. Said here so the skip is visible in the log.
    println!("linux-tree vectors skipped: this host is not Unix");
}
