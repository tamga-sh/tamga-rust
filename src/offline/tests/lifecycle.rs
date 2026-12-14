//! Tests of the request lifecycle: idempotent requests, the separate
//! deactivation receipt and recovery from unreadable state.

use super::*;
use crate::testing::build_offline_bundle;

// --- A2: pending request ---------------------------------------------------

#[test]
fn asking_again_returns_the_same_pending_request() {
    let fx = fixture();
    let first = fx.request(RequestKind::Activate);
    let writes = fx.record().writes;
    let again = fx
        .act
        .create_request(
            RequestKind::Activate,
            MachineInfo {
                name: Some("ignored".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(first, again);
    assert_eq!(again.file_bytes, first.file_bytes);
    assert_eq!(
        fx.record().writes,
        writes,
        "an idempotent call writes nothing"
    );
    // And the original still answers it.
    fx.act
        .import_bundle(&fx.bundle_for(&first, NOW))
        .expect("the first request is still the live one");
}

#[test]
fn a_request_of_the_other_kind_replaces_the_pending_one() {
    let fx = fixture();
    fx.activate();
    let renew = fx.request(RequestKind::Renew);
    assert_eq!(
        fx.act.pending_request().unwrap().unwrap().kind,
        RequestKind::Renew
    );
    assert_eq!(fx.act.pending_request().unwrap().unwrap(), renew);
    // An activate request replaces the renewal.
    let activate = fx.request(RequestKind::Activate);
    assert_ne!(activate.nonce, renew.nonce);
    assert_eq!(
        fx.act.pending_request().unwrap().unwrap().nonce,
        activate.nonce
    );
}

#[test]
fn a_pending_request_survives_a_restart_and_can_be_shown_for_any_kind() {
    let fx = fixture();
    let (verified, _) = fx.activate();
    let renew = fx.request(RequestKind::Renew);
    let shown = fx.act.pending_request().unwrap().unwrap();
    assert_eq!(shown, renew);
    assert_eq!(shown.digest, request_digest(&shown.text));
    assert_eq!(shown.file_name, renew.file_name);
    let pending = fx.record().pending.unwrap();
    assert_eq!(pending.license_id, Some(verified.bundle.license_id));
    assert_eq!(pending.machine_id, Some(verified.bundle.machine_id));
    assert_eq!(pending.text, renew.text);
}

#[test]
fn no_pending_request_shows_nothing() {
    let fx = fixture();
    assert!(fx.act.pending_request().unwrap().is_none());
    fx.request(RequestKind::Activate);
    fx.act.discard_pending().unwrap();
    assert!(fx.act.pending_request().unwrap().is_none());
}

#[test]
fn discarding_the_pending_request_refuses_its_bundle() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    fx.act.discard_pending().unwrap();
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::None);
    let err = fx.act.import_bundle(&fx.bundle_for(&req, NOW)).unwrap_err();
    assert!(matches!(err, OfflineError::NoPendingRequest), "{err}");
    // A new request after a discard is a fresh one.
    assert_ne!(fx.request(RequestKind::Activate).nonce, req.nonce);
    // Discarding with no state at all is a no-op, and writes nothing.
    let empty = fixture();
    empty.act.discard_pending().unwrap();
    assert!(empty.backend.snapshot().is_none());
}

// --- A3: the receipt is its own thing --------------------------------------

#[test]
fn an_activation_request_never_overwrites_the_receipt() {
    let fx = fixture();
    fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    let activate = fx.request(RequestKind::Activate);
    assert_ne!(activate.nonce, receipt.nonce);
    // Both are available, independently.
    assert_eq!(fx.act.pending_receipt().unwrap().unwrap(), receipt);
    assert_eq!(fx.act.pending_request().unwrap().unwrap(), activate);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    // Importing the activation bundle leaves the receipt outstanding.
    fx.act
        .import_bundle(&fx.bundle_for(&activate, NOW))
        .unwrap();
    assert_eq!(fx.act.pending_receipt().unwrap().unwrap(), receipt);
    assert!(matches!(
        fx.act.status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
}

#[test]
fn the_receipt_stays_until_it_is_cleared() {
    let fx = fixture();
    fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(fx.act.pending_receipt().unwrap().unwrap(), receipt);
    assert_eq!(fx.act.create_deactivation_receipt().unwrap(), receipt);
    fx.act.clear_deactivation_receipt().unwrap();
    assert!(fx.act.pending_receipt().unwrap().is_none());
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::None);
    assert_eq!(
        code(&fx.act.create_deactivation_receipt().unwrap_err()),
        "STATE_MISSING"
    );
    // Clearing twice, or with no state at all, is fine.
    fx.act.clear_deactivation_receipt().unwrap();
    fixture().act.clear_deactivation_receipt().unwrap();
}

#[test]
fn the_receipt_carries_the_ids_and_the_tombstone_outlives_the_clear() {
    let fx = fixture();
    let (verified, bundle) = fx.activate();
    fx.act.create_deactivation_receipt().unwrap();
    let stored = fx.record().receipt.unwrap();
    assert_eq!(stored.license_id, verified.bundle.license_id);
    assert_eq!(stored.machine_id, verified.bundle.machine_id);
    fx.act.clear_deactivation_receipt().unwrap();
    // Clearing the receipt does not un-revoke the handed-back bundle.
    fx.request(RequestKind::Activate);
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert_eq!(code(&err), "OFFLINE_BUNDLE_REVOKED");
}

#[test]
fn a_second_deactivation_does_not_overwrite_an_outstanding_receipt() {
    let fx = fixture();
    fx.activate();
    let first = fx.act.create_deactivation_receipt().unwrap();
    // A new activation is installed while the first receipt is still unsent.
    let req = fx.request(RequestKind::Activate);
    fx.set_now(NOW + 10);
    let second = build_offline_bundle(&fx.key, &fx.params(&req, NOW + 10));
    fx.act.import_bundle(&second).unwrap();
    let err = fx.act.create_deactivation_receipt().unwrap_err();
    assert!(matches!(err, OfflineError::InvalidRequest(_)), "{err}");
    // The first receipt is intact and the second bundle still installed.
    assert_eq!(fx.act.pending_receipt().unwrap().unwrap(), first);
    assert!(matches!(
        fx.act.status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
}

// --- A1: unreadable state --------------------------------------------------

#[test]
fn an_activation_over_tampered_state_starts_from_an_empty_record() {
    let fx = fixture();
    let (_, old_bundle) = fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    assert!(!fx.record().tombstones.is_empty());
    assert!(fx.record().high_water > 0);
    let mut bytes = fx.backend.snapshot().unwrap();
    bytes[20] ^= 1;
    fx.backend.set(Some(bytes));
    assert_eq!(
        code(&fx.act.status().unwrap_err()),
        "STATE_TAMPERED",
        "reads still report the damage"
    );

    let req = fx.request(RequestKind::Activate);
    let record = fx.record();
    assert!(record.tombstones.is_empty(), "the reset forgets tombstones");
    assert!(record.receipt.is_none());
    assert_eq!(record.high_water, 0);
    assert_eq!(record.pending.unwrap().nonce, req.nonce);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    fx.act
        .import_bundle(&fx.bundle_for(&req, NOW))
        .expect("the fresh request completes normally");
    // The documented cost: what the old record remembered is gone.
    assert!(fx.act.pending_receipt().unwrap().is_none());
    let _ = (old_bundle, receipt);
}

#[test]
fn only_an_activation_request_resets_tampered_state() {
    let fx = fixture();
    fx.activate();
    let mut bytes = fx.backend.snapshot().unwrap();
    bytes[20] ^= 1;
    fx.backend.set(Some(bytes.clone()));
    let err = fx
        .act
        .create_request(RequestKind::Renew, MachineInfo::default())
        .unwrap_err();
    assert_eq!(code(&err), "STATE_TAMPERED");
    assert_eq!(
        fx.backend.snapshot().unwrap(),
        bytes,
        "a refused call leaves the damaged bytes alone"
    );
    for result in [
        fx.act.verify_installed().map(|_| ()),
        fx.act.import_bundle("x").map(|_| ()),
        fx.act.create_deactivation_receipt().map(|_| ()),
    ] {
        assert!(result.is_err());
        assert_eq!(fx.backend.snapshot().unwrap(), bytes);
    }
}

#[test]
fn a_backend_failure_is_never_treated_as_tampering() {
    struct Broken;
    impl StateBackend for Broken {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            Err(std::io::Error::other("disk on fire"))
        }
        fn store(&self, _: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::other("disk on fire"))
        }
    }
    let fx = fixture_with(|c| c.state_backend(Arc::new(Broken)));
    let err = fx
        .act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap_err();
    assert!(matches!(err, OfflineError::Backend(_)), "{err}");
}
