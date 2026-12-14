//! Tests of the offline module.

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;

use uuid::Uuid;

use super::*;
use crate::checkout::key_set::SigningKeySet;
use crate::offline::state::StateBackend;
use crate::testing::{build_offline_bundle, MachinePayload, OfflineBundleParams, TestKey};

#[test]
fn a_modified_state_record_is_tampered_everywhere() {
    let fx = fixture();
    fx.activate();
    let mut bytes = fx.backend.snapshot().unwrap();
    bytes[20] ^= 1;
    fx.backend.set(Some(bytes));
    for result in [
        fx.act.verify_installed().map(|_| ()),
        fx.act.status().map(|_| ()),
        fx.act.trusted_now().map(|_| ()),
        fx.act.create_deactivation_receipt().map(|_| ()),
        fx.act
            .create_request(RequestKind::Renew, MachineInfo::default())
            .map(|_| ()),
        fx.act.pending_request().map(|_| ()),
        fx.act.pending_receipts().map(|_| ()),
        fx.act.discard_pending(),
        fx.act.clear_deactivation_receipt(Uuid::from_u128(1)),
    ] {
        let err = result.unwrap_err();
        assert_eq!(code(&err), "STATE_TAMPERED");
    }
}

#[test]
fn no_state_is_missing_not_tampered() {
    let fx = fixture();
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::None);
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "STATE_MISSING"
    );
    assert_eq!(
        code(&fx.act.create_deactivation_receipt().unwrap_err()),
        "STATE_MISSING"
    );
    // Only a pending request, nothing installed.
    fx.request(RequestKind::Activate);
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "STATE_MISSING"
    );
    assert_eq!(
        code(&fx.act.create_deactivation_receipt().unwrap_err()),
        "STATE_MISSING"
    );
}

#[test]
fn state_sealed_for_another_licence_key_is_tampered() {
    let fx = fixture();
    fx.activate();
    let other =
        OfflineActivator::new(config(&fx.key, fx.backend.clone(), fx.clock.clone())).unwrap();
    other.verify_installed().unwrap();
    let key2 = TestKey::generate();
    let cfg = OfflineConfig::new(
        ACCOUNT,
        license().product_id,
        "ANOTHER-LICENSE-KEY",
        FINGERPRINT,
        SigningKeySet::from_public_keys([key2.public_b64()]).unwrap(),
    )
    .state_backend(fx.backend.clone())
    .clock(Arc::new(|| NOW));
    let err = OfflineActivator::new(cfg)
        .unwrap()
        .verify_installed()
        .unwrap_err();
    assert!(matches!(err, OfflineError::StateTampered));
}

struct FailingBackend {
    inner: MemoryStateBackend,
    fail_stores: AtomicUsize,
}

impl StateBackend for FailingBackend {
    fn lock(&self) -> std::io::Result<StateGuard<'_>> {
        Ok(StateGuard::none())
    }

    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        if self.fail_stores.load(Ordering::SeqCst) > 0 {
            return Err(std::io::Error::other("disk full"));
        }
        self.inner.store(bytes)
    }
}

#[test]
fn a_failed_write_is_reported_and_the_old_state_stays() {
    let key = TestKey::generate();
    let backend = Arc::new(FailingBackend {
        inner: MemoryStateBackend::new(),
        fail_stores: AtomicUsize::new(0),
    });
    let clock = Arc::new(AtomicI64::new(NOW));
    let act = OfflineActivator::new(config(&key, backend.clone(), clock.clone())).unwrap();
    let req = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let bundle = build_offline_bundle(
        &key,
        &OfflineBundleParams::answering(&req.text, license(), MachinePayload::issued_at(NOW), NOW),
    );
    backend.fail_stores.store(1, Ordering::SeqCst);
    let err = act.import_bundle(&bundle).unwrap_err();
    assert!(matches!(err, OfflineError::Backend(_)), "{err}");
    assert_eq!(
        act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    backend.fail_stores.store(0, Ordering::SeqCst);
    act.import_bundle(&bundle).unwrap();
    // A failed receipt write leaves the licence installed.
    backend.fail_stores.store(1, Ordering::SeqCst);
    assert!(act.create_deactivation_receipt().is_err());
    assert!(matches!(
        act.status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
    act.verify_installed().unwrap();
}

#[test]
fn state_survives_a_restart_through_the_file_backend() {
    let dir = Scratch::new("restart");
    let key = TestKey::generate();
    let make = || {
        OfflineActivator::new(config(
            &key,
            Arc::new(FileStateBackend::in_dir(&dir)),
            Arc::new(AtomicI64::new(NOW)),
        ))
        .unwrap()
    };
    let first = make();
    let req = first
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let bundle = build_offline_bundle(
        &key,
        &OfflineBundleParams::answering(&req.text, license(), MachinePayload::issued_at(NOW), NOW),
    );
    // A second process start finds the pending request.
    make().import_bundle(&bundle).unwrap();
    make().verify_installed().unwrap();
    assert!(matches!(
        make().status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn start_up_fails_closed_when_the_high_water_mark_cannot_be_saved() {
    let key = TestKey::generate();
    let backend = Arc::new(FailingBackend {
        inner: MemoryStateBackend::new(),
        fail_stores: AtomicUsize::new(0),
    });
    let clock = Arc::new(AtomicI64::new(NOW));
    let act = OfflineActivator::new(config(&key, backend.clone(), clock.clone())).unwrap();
    let req = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let bundle = build_offline_bundle(
        &key,
        &OfflineBundleParams::answering(&req.text, license(), MachinePayload::issued_at(NOW), NOW),
    );
    act.import_bundle(&bundle).unwrap();
    // A start that has to move the mark but cannot persist it is refused, so a
    // read-only state directory cannot switch rollback protection off.
    clock.store(NOW + 120, Ordering::SeqCst);
    backend.fail_stores.store(1, Ordering::SeqCst);
    let err = act.verify_installed().unwrap_err();
    assert!(matches!(err, OfflineError::Backend(_)), "{err}");
    backend.fail_stores.store(0, Ordering::SeqCst);
    act.verify_installed().unwrap();
}

#[test]
fn an_oversized_state_file_is_tampered_and_an_activation_recovers_from_it() {
    let dir = Scratch::new("big");
    std::fs::create_dir_all(&dir).unwrap();
    let key = TestKey::generate();
    let backend = FileStateBackend::in_dir(&dir);
    std::fs::write(backend.path(), vec![1u8; 3 * 1024 * 1024]).unwrap();
    let act = OfflineActivator::new(config(
        &key,
        Arc::new(backend),
        Arc::new(AtomicI64::new(NOW)),
    ))
    .unwrap();
    assert_eq!(code(&act.status().unwrap_err()), "STATE_TAMPERED");
    act.create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    assert!(matches!(
        act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn invalid_data_from_a_backend_is_tampered_state_and_other_errors_are_not() {
    struct Unreadable(std::io::ErrorKind);
    impl StateBackend for Unreadable {
        fn lock(&self) -> std::io::Result<StateGuard<'_>> {
            Ok(StateGuard::none())
        }

        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            Err(std::io::Error::new(self.0, "unreadable"))
        }
        fn store(&self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
    }
    let tampered =
        fixture_with(|c| c.state_backend(Arc::new(Unreadable(std::io::ErrorKind::InvalidData))));
    assert_eq!(code(&tampered.act.status().unwrap_err()), "STATE_TAMPERED");
    // ...which an activation request recovers from.
    tampered
        .act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let denied = fixture_with(|c| {
        c.state_backend(Arc::new(Unreadable(std::io::ErrorKind::PermissionDenied)))
    });
    assert!(matches!(
        denied.act.status().unwrap_err(),
        OfflineError::Backend(_)
    ));
}

#[cfg(unix)]
#[test]
fn a_symlinked_state_file_is_tampered_state() {
    let dir = Scratch::new("link");
    std::fs::create_dir_all(&dir).unwrap();
    let backend = FileStateBackend::in_dir(&dir);
    let target = dir.join("target");
    std::fs::write(&target, b"x").unwrap();
    std::os::unix::fs::symlink(&target, backend.path()).unwrap();
    let key = TestKey::generate();
    let act = OfflineActivator::new(config(
        &key,
        Arc::new(backend),
        Arc::new(AtomicI64::new(NOW)),
    ))
    .unwrap();
    assert_eq!(code(&act.status().unwrap_err()), "STATE_TAMPERED");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn recovery_over_a_directory_fails_loudly_and_deletes_nothing() {
    let dir = Scratch::new("dirrec");
    let backend = FileStateBackend::in_dir(&dir);
    std::fs::create_dir_all(backend.path()).unwrap();
    std::fs::write(backend.path().join("precious"), b"keep").unwrap();
    let state_path = backend.path().to_path_buf();
    let key = TestKey::generate();
    let act = OfflineActivator::new(config(
        &key,
        Arc::new(backend),
        Arc::new(AtomicI64::new(NOW)),
    ))
    .unwrap();
    assert_eq!(code(&act.status().unwrap_err()), "STATE_TAMPERED");
    // The A1 recovery attempt cannot replace it.
    let err = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap_err();
    let OfflineError::Backend(io) = &err else {
        panic!("expected a backend error, got {err}");
    };
    let text = io.to_string();
    assert!(text.contains(&state_path.display().to_string()), "{text}");
    assert!(text.contains("remove it by hand"), "{text}");
    assert_eq!(std::fs::read(state_path.join("precious")).unwrap(), b"keep");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn recovery_over_a_symlink_replaces_the_link_and_leaves_its_target_alone() {
    let dir = Scratch::new("linkrec");
    std::fs::create_dir_all(&dir).unwrap();
    let backend = FileStateBackend::in_dir(&dir);
    let target = dir.join("target");
    std::fs::write(&target, b"precious").unwrap();
    std::os::unix::fs::symlink(&target, backend.path()).unwrap();
    let state_path = backend.path().to_path_buf();
    let key = TestKey::generate();
    let act = OfflineActivator::new(config(
        &key,
        Arc::new(backend),
        Arc::new(AtomicI64::new(NOW)),
    ))
    .unwrap();
    assert_eq!(code(&act.status().unwrap_err()), "STATE_TAMPERED");
    // A30: the A1 recovery works; the link goes, what it pointed at stays.
    act.create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    assert!(std::fs::symlink_metadata(&state_path).unwrap().is_file());
    assert_eq!(std::fs::read(&target).unwrap(), b"precious");
    assert!(matches!(act.status().unwrap(), OfflineStatus::Pending(_)));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn recovery_over_a_fifo_is_refused_and_leaves_it_in_place() {
    let dir = Scratch::new("fiforec");
    std::fs::create_dir_all(&dir).unwrap();
    let backend = FileStateBackend::in_dir(&dir);
    let made = std::process::Command::new("mkfifo")
        .arg(backend.path())
        .status();
    if !made.is_ok_and(|status| status.success()) {
        std::fs::remove_dir_all(&dir).unwrap();
        return; // no mkfifo on this machine
    }
    let state_path = backend.path().to_path_buf();
    let key = TestKey::generate();
    let act = OfflineActivator::new(config(
        &key,
        Arc::new(backend),
        Arc::new(AtomicI64::new(NOW)),
    ))
    .unwrap();
    assert_eq!(code(&act.status().unwrap_err()), "STATE_TAMPERED");
    let err = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap_err();
    let OfflineError::Backend(io) = &err else {
        panic!("expected a backend error, got {err}");
    };
    assert!(io.to_string().contains(&state_path.display().to_string()));
    use std::os::unix::fs::FileTypeExt as _;
    assert!(std::fs::symlink_metadata(&state_path)
        .unwrap()
        .file_type()
        .is_fifo());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_relative_state_directory_is_made_absolute_at_construction() {
    let backend = FileStateBackend::in_dir("relative-state-dir");
    assert!(backend.path().is_absolute(), "{:?}", backend.path());
    assert!(backend
        .path()
        .ends_with("relative-state-dir/offline-state-rust-v1.bin"));
}

#[test]
fn the_default_state_file_name_is_rust_specific() {
    // A43: two SDKs on one host for the same account and product must not
    // share a file name, or one authenticates and then misparses the other's.
    let in_dir = FileStateBackend::in_dir("some-dir");
    assert_eq!(
        in_dir.path().file_name().unwrap(),
        "offline-state-rust-v1.bin"
    );
    let default =
        FileStateBackend::with_default_dir(ACCOUNT, license().product_id).expect("a home");
    assert_eq!(
        default.path().file_name().unwrap(),
        "offline-state-rust-v1.bin"
    );
}

#[test]
fn calls_that_change_nothing_never_create_the_state_directory_or_its_lock() {
    // A35: only a write makes the directory.
    let dir = Scratch::new("noread");
    let key = TestKey::generate();
    let act = OfflineActivator::new(config(
        &key,
        Arc::new(FileStateBackend::in_dir(&dir)),
        Arc::new(AtomicI64::new(NOW)),
    ))
    .unwrap();
    assert_eq!(act.status().unwrap(), OfflineStatus::None);
    assert!(act.pending_request().unwrap().is_none());
    assert!(act.pending_receipts().unwrap().is_empty());
    assert!(!act.receipt_outstanding().unwrap());
    assert_eq!(act.trusted_now().unwrap(), NOW);
    act.discard_pending().unwrap();
    act.clear_deactivation_receipt(Uuid::from_u128(1)).unwrap();
    assert_eq!(code(&act.verify_installed().unwrap_err()), "STATE_MISSING");
    // A refused request makes nothing either (RSEC-L1).
    assert_eq!(
        code(
            &act.create_request(RequestKind::Renew, MachineInfo::default())
                .unwrap_err()
        ),
        "STATE_MISSING"
    );
    assert_eq!(
        code(&act.import_bundle("garbage").unwrap_err()),
        "OFFLINE_BUNDLE_INVALID"
    );
    assert_eq!(
        code(&act.create_deactivation_receipt().unwrap_err()),
        "STATE_MISSING"
    );
    assert!(!dir.exists(), "a call that writes nothing made {dir:?}");
    // A write makes it, with the lock file beside the record.
    act.create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    assert!(dir.join("offline-state-rust-v1.bin").is_file());
    assert!(dir.join("offline-state-rust-v1.bin.lock").is_file());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn a_scratch_directory_is_removed_after_a_panic_even_with_permissions_taken_away() {
    use std::os::unix::fs::PermissionsExt as _;
    let seen = Arc::new(std::sync::Mutex::new(None));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe({
        let seen = seen.clone();
        move || {
            let dir = Scratch::new("guard");
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            std::fs::write(dir.join("sub").join("file"), b"x").unwrap();
            std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o000))
                .unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            *seen.lock().unwrap() = Some(dir.to_path_buf());
            panic!("a failing assertion");
        }
    }));
    assert!(outcome.is_err());
    let path = seen.lock().unwrap().clone().unwrap();
    assert!(!path.exists(), "left behind: {}", path.display());
}

#[cfg(unix)]
#[test]
fn a_flaky_open_of_a_regular_state_file_never_lets_the_recovery_overwrite_it() {
    // A30b: ENXIO / ENODEV / EOPNOTSUPP / EIO from a regular file is a backend
    // error. "Tampered" would let create_request(activate) replace the
    // installed bundle and its receipts.
    struct Flaky {
        file: FileStateBackend,
        errno: std::sync::atomic::AtomicI32,
    }
    impl StateBackend for Flaky {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            match self.errno.load(Ordering::SeqCst) {
                0 => self.file.load(),
                errno => self
                    .file
                    .load_with(|_| Err(std::io::Error::from_raw_os_error(errno)), || {}),
            }
        }
        fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.file.store(bytes)
        }
        fn lock(&self) -> std::io::Result<StateGuard<'_>> {
            self.file.lock()
        }
    }
    let dir = Scratch::new("flaky");
    let key = TestKey::generate();
    let backend = Arc::new(Flaky {
        file: FileStateBackend::in_dir(&dir),
        errno: std::sync::atomic::AtomicI32::new(0),
    });
    let act = OfflineActivator::new(config(&key, backend.clone(), Arc::new(AtomicI64::new(NOW))))
        .unwrap();
    let req = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let params = OfflineBundleParams::answering(
        &req.text,
        LicensePayload::issued_at(NOW),
        MachinePayload::issued_at(NOW),
        NOW,
    );
    act.import_bundle(&build_offline_bundle(&key, &params))
        .unwrap();
    act.create_deactivation_receipt().unwrap();
    let before = std::fs::read(backend.file.path()).unwrap();

    for errno in [libc::ENXIO, libc::ENODEV, libc::EOPNOTSUPP, libc::EIO] {
        backend.errno.store(errno, Ordering::SeqCst);
        for err in [
            act.status().unwrap_err(),
            act.verify_installed().unwrap_err(),
            act.create_request(RequestKind::Activate, MachineInfo::default())
                .unwrap_err(),
            act.create_deactivation_receipt().unwrap_err(),
        ] {
            assert!(
                matches!(err, OfflineError::Backend(_)),
                "errno {errno}: {err}"
            );
        }
        assert_eq!(
            std::fs::read(backend.file.path()).unwrap(),
            before,
            "the record was overwritten (errno {errno})"
        );
    }
    // The mount recovers: everything is still there.
    backend.errno.store(0, Ordering::SeqCst);
    assert_eq!(act.pending_receipts().unwrap().len(), 1);
}
