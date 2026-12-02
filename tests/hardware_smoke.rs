//! Smoke test for the real readers, run on the Linux, macOS and Windows CI
//! runners.
//!
//! What a runner has to offer differs (an unprivileged Linux runner may have a
//! disk without a serial and no permanent NIC), so the assertion is not "it
//! detects" but "it never crashes, and it either returns the same value twice
//! or says why each source failed". The runner log shows which it was.

#![cfg(feature = "hardware-fingerprint")]

use tamga::fingerprint::hardware::{DetectError, Detector, Source, Strength, Unavailable};

const ACCOUNT: &str = "0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40";

fn detector() -> Detector {
    Detector::new(ACCOUNT).unwrap()
}

#[test]
fn detection_is_stable_or_explains_every_source() {
    let first = detector().detect();
    let second = detector().detect();

    match (&first, &second) {
        (Ok(a), Ok(b)) => {
            assert_eq!(a.value(), b.value(), "two reads on one machine must agree");
            assert_eq!(a.source(), b.source());
            assert_eq!(a.value().len(), 64);
            assert!(a
                .value()
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            assert_eq!(a.strength(), a.source().strength());
            assert_ne!(
                a.strength(),
                Strength::OsInstall,
                "an OS-install id must not be used without opting in"
            );
            println!("detected via {} ({})", a.source(), a.strength());
        }
        (
            Err(DetectError::NoUsableSource { tried: a }),
            Err(DetectError::NoUsableSource { tried: b }),
        ) => {
            assert!(
                !a.is_empty() || !cfg!(any(target_os = "linux", target_os = "macos", windows)),
                "a failure on a supported OS must list the sources it tried"
            );
            assert_eq!(a, b, "two failed reads must fail the same way");
            assert!(a.iter().all(|(source, _)| *source != Source::OsMachineId));
            for (source, reason) in a {
                println!("not usable: {source} = {reason}");
            }
        }
        other => panic!("two reads on one machine disagreed: {other:?}"),
    }
}

#[test]
fn opting_in_to_os_install_ids_never_crashes_and_labels_the_result() {
    match detector().allow_os_install_ids(true).detect() {
        Ok(found) => assert_eq!(found.strength(), found.source().strength()),
        Err(DetectError::NoUsableSource { tried }) => {
            // Every platform's default order ends in `os-machine-id`, so once
            // it is allowed it has been tried and has a reason.
            assert!(tried
                .iter()
                .any(|(source, _)| *source == Source::OsMachineId));
        }
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_pinned_source_from_another_platform_is_not_on_this_platform() {
    // `platform-uuid` exists only on macOS; everywhere else it must say so
    // instead of failing in some other way. On macOS the same pin must not crash.
    let result = detector().sources([Source::PlatformUuid]).detect();
    if cfg!(target_os = "macos") {
        let _ = result;
    } else {
        assert_eq!(
            result.unwrap_err(),
            DetectError::NoUsableSource {
                tried: vec![(Source::PlatformUuid, Unavailable::NotOnThisPlatform)]
            }
        );
    }
}

/// Reads each source on its own, twice, and prints what it returned so the CI
/// log shows which sources this runner can actually read. A source that reads
/// must read identically both times; one that does not must say why.
#[test]
fn every_source_reports_a_stable_result() {
    for source in [
        Source::SmbiosSystemUuid,
        Source::SmbiosSerial,
        Source::PlatformUuid,
        Source::BootDiskSerial,
        Source::PermanentMac,
        Source::OsMachineId,
    ] {
        let read = || {
            detector()
                .sources([source])
                .allow_os_install_ids(true)
                .detect()
        };
        let (first, second) = (read(), read());
        match (&first, &second) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a.value(), b.value(), "{source}");
                println!("SOURCE {source}: read");
            }
            (
                Err(DetectError::NoUsableSource { tried: a }),
                Err(DetectError::NoUsableSource { tried: b }),
            ) => {
                assert_eq!(a, b, "{source}");
                assert_eq!(a.len(), 1, "{source}");
                println!("SOURCE {source}: {}", a[0].1);
            }
            other => panic!("{source}: two reads disagreed: {other:?}"),
        }
    }
}

/// What the hosted GitHub runners were seen to read (the CI logs of this test
/// list every source's result per OS). On those runners a source in this list
/// must read: "some reasoned failure" would pass even if a reader were broken.
/// A developer's own machine can differ (a Linux laptop without udev data, a VM
/// without a disk serial), so the strict check runs only under GitHub Actions.
fn expected_to_read() -> &'static [Source] {
    if cfg!(target_os = "macos") {
        &[Source::PlatformUuid, Source::SmbiosSerial]
    } else if cfg!(windows) {
        // Not `boot-disk-serial`: hosted Windows VMs vary, and some disks report
        // no serial. The unit test in `windows.rs` checks that source against
        // the disk descriptor instead of expecting it to read.
        &[
            Source::SmbiosSystemUuid,
            Source::SmbiosSerial,
            Source::PermanentMac,
            Source::OsMachineId,
        ]
    } else if cfg!(target_os = "linux") {
        // Not `smbios-*`: `product_uuid` is root-only on most machines.
        &[
            Source::BootDiskSerial,
            Source::PermanentMac,
            Source::OsMachineId,
        ]
    } else {
        &[]
    }
}

#[test]
fn the_sources_a_hosted_runner_offers_actually_read() {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        println!("not on GitHub Actions: strict per-source assertions skipped");
        return;
    }
    for source in expected_to_read() {
        let found = detector()
            .sources([*source])
            .allow_os_install_ids(true)
            .detect()
            .unwrap_or_else(|err| panic!("{source} should read on this runner: {err}"));
        assert_eq!(found.source(), *source);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn every_mac_reads_its_platform_uuid() {
    let found = detector()
        .sources([Source::PlatformUuid])
        .detect()
        .expect("IOPlatformUUID should be readable on a Mac");
    assert_eq!(found.source(), Source::PlatformUuid);
}
