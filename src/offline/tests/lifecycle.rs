//! Tests of the request lifecycle: idempotent requests, the separate
//! deactivation receipt and recovery from unreadable state.

use super::*;
use crate::checkout::key_set::SigningKeySet;
use crate::error::CheckoutError;
use crate::testing::{build_offline_bundle, TestKey};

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
fn an_activation_request_over_an_installed_bundle_leaves_the_pending_renewal_alone() {
    let fx = fixture();
    fx.activate();
    let renew = fx.request(RequestKind::Renew);
    assert_eq!(
        fx.act.pending_request().unwrap().unwrap().kind,
        RequestKind::Renew
    );
    assert_eq!(fx.act.pending_request().unwrap().unwrap(), renew);
    // A19: an activation would strand the installed seat, and it must not
    // disturb the pending renewal on its way out.
    let err = fx
        .act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap_err();
    assert!(matches!(err, OfflineError::AlreadyInstalled), "{err}");
    assert_eq!(code(&err), "OFFLINE_ALREADY_INSTALLED");
    assert_eq!(fx.act.pending_request().unwrap().unwrap(), renew);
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

// --- A3: the receipts are their own thing ----------------------------------

#[test]
fn an_activation_request_never_overwrites_a_receipt() {
    let fx = fixture();
    fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    let activate = fx.request(RequestKind::Activate);
    assert_ne!(activate.nonce, receipt.request.nonce);
    // Both are available, independently.
    assert_eq!(fx.act.pending_receipts().unwrap(), vec![receipt.clone()]);
    assert_eq!(fx.act.pending_request().unwrap().unwrap(), activate);
    assert!(fx.act.receipt_outstanding().unwrap());
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    // Importing an activation bundle for another machine leaves the receipt
    // outstanding (one for the same machine voids it: A40).
    fx.act
        .import_bundle(&fx.bundle_for_machine(&activate, NOW, 1))
        .unwrap();
    assert_eq!(fx.act.pending_receipts().unwrap(), vec![receipt]);
    assert!(matches!(
        fx.act.status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
    assert!(fx.act.receipt_outstanding().unwrap());
}

#[test]
fn a_receipt_stays_until_it_is_cleared_by_its_id() {
    let fx = fixture();
    fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(fx.act.pending_receipts().unwrap(), vec![receipt.clone()]);
    // With nothing installed, asking again shows the same receipt.
    assert_eq!(fx.act.create_deactivation_receipt().unwrap(), receipt);
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::Tombstoned);
    // Clearing another id does nothing.
    fx.act
        .clear_deactivation_receipt(uuid::Uuid::from_u128(1))
        .unwrap();
    assert_eq!(fx.act.pending_receipts().unwrap().len(), 1);
    fx.act.clear_deactivation_receipt(receipt.jti).unwrap();
    assert!(fx.act.pending_receipts().unwrap().is_empty());
    assert!(!fx.act.receipt_outstanding().unwrap());
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::None);
    assert_eq!(
        code(&fx.act.create_deactivation_receipt().unwrap_err()),
        "STATE_MISSING"
    );
    // Clearing twice, or with no state at all, is fine.
    fx.act.clear_deactivation_receipt(receipt.jti).unwrap();
    fixture()
        .act
        .clear_deactivation_receipt(receipt.jti)
        .unwrap();
    assert!(fixture().act.pending_receipts().unwrap().is_empty());
}

#[test]
fn the_receipt_carries_the_ids_and_the_tombstone_outlives_the_clear() {
    let fx = fixture();
    let (verified, bundle) = fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    let stored = fx.record().receipts.remove(0);
    assert_eq!(stored.jti, verified.bundle.jti);
    assert_eq!(stored.license_id, verified.bundle.license_id);
    assert_eq!(stored.machine_id, verified.bundle.machine_id);
    fx.act.clear_deactivation_receipt(receipt.jti).unwrap();
    // Clearing the receipt does not un-revoke the handed-back bundle.
    fx.request(RequestKind::Activate);
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert_eq!(code(&err), "OFFLINE_BUNDLE_REVOKED");
}

#[test]
fn deactivate_reactivate_deactivate_gives_two_receipts() {
    let fx = fixture();
    let (first_verified, _) = fx.activate();
    let first = fx.act.create_deactivation_receipt().unwrap();
    // Activate again while the first receipt is still undelivered.
    let req = fx.request(RequestKind::Activate);
    fx.set_now(NOW + 10);
    let second_bundle = fx.bundle_for_machine(&req, NOW + 10, 1);
    let second_verified = fx.act.import_bundle(&second_bundle).unwrap();
    assert_ne!(second_verified.bundle.jti, first_verified.bundle.jti);
    let second = fx.act.create_deactivation_receipt().unwrap();
    assert_ne!(second.jti, first.jti);
    assert_ne!(second.request.nonce, first.request.nonce);
    assert_eq!(
        fx.act.pending_receipts().unwrap(),
        vec![first.clone(), second.clone()]
    );
    // Nothing is installed any more.
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "STATE_MISSING"
    );
    // With nothing installed, the latest one is what comes back.
    assert_eq!(fx.act.create_deactivation_receipt().unwrap(), second);
    // Clearing one leaves the other.
    fx.act.clear_deactivation_receipt(first.jti).unwrap();
    assert_eq!(fx.act.pending_receipts().unwrap(), vec![second]);
}

#[test]
fn the_seventeenth_outstanding_receipt_is_refused_and_leaves_the_bundle_alone() {
    let fx = fixture();
    for i in 0..MAX_OUTSTANDING_RECEIPTS {
        fx.set_now(NOW + 100 * i as i64);
        let req = fx.request(RequestKind::Activate);
        // Each seat is a different machine: a same-machine activation would
        // void the earlier receipt (A40).
        let bundle = fx.bundle_for_machine(&req, NOW + 100 * i as i64, i as u128 + 1);
        fx.act.import_bundle(&bundle).unwrap();
        fx.act.create_deactivation_receipt().unwrap();
    }
    assert_eq!(
        fx.act.pending_receipts().unwrap().len(),
        MAX_OUTSTANDING_RECEIPTS
    );
    fx.set_now(NOW + 100_000);
    let req = fx.request(RequestKind::Activate);
    let bundle = fx.bundle_for_machine(&req, NOW + 100_000, 1000);
    fx.act.import_bundle(&bundle).unwrap();
    let err = fx.act.create_deactivation_receipt().unwrap_err();
    assert!(matches!(err, OfflineError::ReceiptLimit), "{err}");
    assert_eq!(code(&err), "OFFLINE_RECEIPT_LIMIT");
    assert!(matches!(
        fx.act.status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
    fx.act.verify_installed().unwrap();
    // Clearing one makes room.
    let oldest = fx.act.pending_receipts().unwrap().remove(0);
    fx.act.clear_deactivation_receipt(oldest.jti).unwrap();
    fx.act.create_deactivation_receipt().unwrap();
}

#[test]
fn a_receipt_drops_a_pending_renewal_but_not_a_pending_activation() {
    let fx = fixture();
    fx.activate();
    fx.request(RequestKind::Renew);
    fx.act.create_deactivation_receipt().unwrap();
    assert!(fx.act.pending_request().unwrap().is_none());

    // The seat is handed back first; the activation that follows is pending
    // and survives asking for the receipt again.
    let fx = fixture();
    fx.activate();
    fx.act.create_deactivation_receipt().unwrap();
    let activate = fx.request(RequestKind::Activate);
    fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(fx.act.pending_request().unwrap().unwrap(), activate);
}

// --- A5b: pending requests age ---------------------------------------------

const THIRTY_DAYS: i64 = 30 * 24 * 60 * 60;

#[test]
fn a_pending_request_expires_after_thirty_days() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let bundle = fx.bundle_for(&req, NOW);
    fx.set_now(NOW + THIRTY_DAYS);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate),
        "exactly thirty days is still inside the window"
    );
    fx.set_now(NOW + THIRTY_DAYS + 1);
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::None);
    assert!(fx.act.pending_request().unwrap().is_none());
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert!(matches!(err, OfflineError::NoPendingRequest), "{err}");
    // A new request is a fresh one, not the stale one again.
    let fresh = fx.request(RequestKind::Activate);
    assert_ne!(fresh.nonce, req.nonce);
}

#[test]
fn a_bundle_issued_before_its_request_cannot_answer_it() {
    let fx = fixture();
    fx.set_now(NOW + 1_000);
    let req = fx.request(RequestKind::Activate);
    let early = build_offline_bundle(&fx.key, &fx.params(&req, NOW + 1_000 - 301));
    let err = fx.act.import_bundle(&early).unwrap_err();
    assert!(matches!(err, OfflineError::NonceMismatch), "{err}");
    // Inside the five minute slack it is accepted.
    let ok = build_offline_bundle(&fx.key, &fx.params(&req, NOW + 1_000 - 300));
    fx.act.import_bundle(&ok).unwrap();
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
    assert!(record.receipts.is_empty());
    assert_eq!(record.high_water, 0);
    assert_eq!(
        fx.act.trusted_now().unwrap(),
        NOW,
        "the mark is reset in this process too"
    );
    assert_eq!(record.pending.unwrap().nonce, req.nonce);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    fx.act
        .import_bundle(&fx.bundle_for(&req, NOW))
        .expect("the fresh request completes normally");
    // The documented cost: what the old record remembered is gone.
    assert!(fx.act.pending_receipts().unwrap().is_empty());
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
        fn lock(&self) -> std::io::Result<StateGuard<'_>> {
            Ok(StateGuard::none())
        }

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

// --- A19: never strand an installed seat -----------------------------------

#[test]
fn an_activation_request_is_refused_while_a_bundle_is_installed() {
    let fx = fixture();
    fx.activate();
    let before = fx.backend.snapshot();
    let err = fx
        .act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap_err();
    assert_eq!(code(&err), "OFFLINE_ALREADY_INSTALLED");
    assert_eq!(fx.backend.snapshot(), before, "nothing was written");
    fx.act.verify_installed().unwrap();
    // After handing the seat back it works again.
    fx.act.create_deactivation_receipt().unwrap();
    fx.request(RequestKind::Activate);
}

#[test]
fn importing_an_activation_bundle_over_an_installed_one_is_refused() {
    let fx = fixture();
    let (first, _) = fx.activate();
    // A pending activation next to an installed bundle can only come from a
    // state written by something else (the SDK itself refuses to create it):
    // seal one by hand.
    let req = {
        let other = fixture();
        other.request(RequestKind::Activate)
    };
    let mut record = fx.record();
    record.pending = Some(crate::offline::state::Pending {
        kind: RequestKind::Activate,
        nonce: req.nonce.clone(),
        digest: req.digest.clone(),
        created: NOW,
        text: req.text.clone(),
        license_id: None,
        machine_id: None,
    });
    fx.backend
        .store(&fx.sealer().seal(&record).unwrap())
        .unwrap();
    let err = fx.act.import_bundle(&fx.bundle_for(&req, NOW)).unwrap_err();
    assert_eq!(code(&err), "OFFLINE_ALREADY_INSTALLED");
    assert_eq!(fx.record().installed.unwrap().jti, first.bundle.jti);
    assert_eq!(
        fx.act.verify_installed().unwrap().bundle.jti,
        first.bundle.jti
    );
}

const SEVEN_DAYS: i64 = 7 * 24 * 60 * 60;

#[test]
fn a_future_dated_pending_request_is_not_live() {
    // A request made while the clock ran ahead must not block every later
    // import with a nonce mismatch once the clock is right again.
    let fx = fixture();
    fx.set_now(NOW + 10_000);
    let ahead = fx.request(RequestKind::Activate);
    let bundle = fx.bundle_for(&ahead, NOW);
    fx.set_now(NOW);
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::None);
    assert!(fx.act.pending_request().unwrap().is_none());
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert!(matches!(err, OfflineError::NoPendingRequest), "{err}");
    let fresh = fx.request(RequestKind::Activate);
    assert_ne!(fresh.nonce, ahead.nonce);
    assert_eq!(
        request_json(&fresh)["iat"],
        NOW,
        "replaced by a request of the right time"
    );
}

#[test]
fn a_pending_request_up_to_five_minutes_ahead_is_still_live() {
    let fx = fixture();
    fx.set_now(NOW + 300);
    let req = fx.request(RequestKind::Activate);
    fx.set_now(NOW);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    assert_eq!(fx.act.pending_request().unwrap().unwrap().nonce, req.nonce);
    fx.set_now(NOW - 1);
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::None);
}

#[test]
fn a_stale_receipt_is_reminted_when_it_is_shown_again() {
    let fx = fixture();
    fx.activate();
    let first = fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(first.created, NOW);

    // Exactly seven days old: still the same request.
    fx.set_now(NOW + SEVEN_DAYS);
    assert_eq!(fx.act.pending_receipts().unwrap(), vec![first.clone()]);

    // Older: same bundle, fresh nonce and time, stored.
    fx.set_now(NOW + SEVEN_DAYS + 1);
    let shown = fx.act.pending_receipts().unwrap();
    assert_eq!(shown.len(), 1);
    let fresh = &shown[0];
    assert_eq!(fresh.jti, first.jti);
    assert_eq!(fresh.created, NOW + SEVEN_DAYS + 1);
    assert_ne!(fresh.request.nonce, first.request.nonce);
    assert_ne!(fresh.request.digest, first.request.digest);
    let (old, new) = (request_json(&first.request), request_json(&fresh.request));
    assert_eq!(new["iat"], NOW + SEVEN_DAYS + 1);
    for member in [
        "kind",
        "license_id",
        "machine_id",
        "account_id",
        "fingerprint",
    ] {
        assert_eq!(old[member], new[member], "{member}");
    }
    let stored = fx.record().receipts;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].nonce, fresh.request.nonce);
    assert_eq!(stored[0].created, NOW + SEVEN_DAYS + 1);
    // Showing it again changes nothing more.
    assert_eq!(fx.act.pending_receipts().unwrap(), shown);
}

#[test]
fn asking_for_a_stale_receipt_with_nothing_installed_remints_it_too() {
    let fx = fixture();
    fx.activate();
    let first = fx.act.create_deactivation_receipt().unwrap();
    fx.set_now(NOW + 20 * 24 * 60 * 60);
    let again = fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(again.jti, first.jti);
    assert_ne!(again.request.nonce, first.request.nonce);
    assert_eq!(again.created, NOW + 20 * 24 * 60 * 60);
    assert_eq!(fx.act.create_deactivation_receipt().unwrap(), again);
}

#[test]
fn a_pending_activation_is_never_reminted() {
    // A bundle for its nonce may be in flight.
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    fx.set_now(NOW + 10 * 24 * 60 * 60);
    assert_eq!(fx.act.pending_request().unwrap().unwrap().nonce, req.nonce);
}

#[test]
fn an_activator_without_a_backend_uses_the_default_directory_or_says_why_not() {
    // Construction touches no disk; the default directory exists on desktop
    // platforms and is a named configuration error where it cannot.
    let key = TestKey::generate();
    let lic = license();
    let cfg = OfflineConfig::new(
        ACCOUNT,
        lic.product_id,
        lic.key,
        FINGERPRINT,
        SigningKeySet::from_public_keys([key.public_b64()]).unwrap(),
    );
    match OfflineActivator::new(cfg) {
        Ok(_) => {}
        Err(err) => assert!(matches!(err, OfflineError::Config(_)), "{err}"),
    }
}

#[test]
fn discarding_with_a_record_but_nothing_pending_changes_nothing() {
    let fx = fixture();
    fx.activate();
    let before = fx.backend.snapshot();
    fx.act.discard_pending().unwrap();
    assert_eq!(fx.backend.snapshot(), before);
    // And with no record at all.
    let empty = fixture();
    empty.act.discard_pending().unwrap();
    assert!(empty.backend.snapshot().is_none());
}

#[test]
fn nothing_installed_and_no_state_answer_the_same_three_ways() {
    // A25: no record and no pending request is OFFLINE_NO_PENDING_REQUEST for
    // an import of either kind; renewing nothing and verifying nothing are
    // STATE_MISSING.
    let fx = fixture();
    let request = fx.request(RequestKind::Activate);
    let activate_bundle = fx.bundle_for(&request, NOW);
    let mut renewal = fx.params(&request, NOW);
    renewal.kind = RequestKind::Renew;
    let renew_bundle = build_offline_bundle(&fx.key, &renewal);

    for state in ["no record", "a record with nothing pending"] {
        if state == "no record" {
            fx.backend.set(None);
        } else {
            fx.request(RequestKind::Activate);
            fx.act.discard_pending().unwrap();
            assert!(fx.backend.snapshot().is_some());
        }
        for bundle in [&activate_bundle, &renew_bundle] {
            let err = fx.act.import_bundle(bundle).unwrap_err();
            assert_eq!(code(&err), "OFFLINE_NO_PENDING_REQUEST", "{state}: {err}");
        }
        let err = fx
            .act
            .create_request(RequestKind::Renew, MachineInfo::default())
            .unwrap_err();
        assert_eq!(code(&err), "STATE_MISSING", "{state}");
        let err = fx.act.verify_installed().unwrap_err();
        assert_eq!(code(&err), "STATE_MISSING", "{state}");
    }
}

#[test]
#[should_panic(expected = "no bundle answers a deactivate request")]
fn the_test_builder_refuses_to_answer_a_deactivation() {
    let fx = fixture();
    fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    let _ = OfflineBundleParams::answering(
        &receipt.request.text,
        LicensePayload::issued_at(NOW),
        MachinePayload::issued_at(NOW),
        NOW,
    );
}

#[test]
fn a_bundle_without_an_exp_has_no_exp_member() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.bundle_exp = Some(None);
    let text = build_offline_bundle(&fx.key, &params);
    // A bundle that omits `exp` while its machine file has one disagrees.
    assert_eq!(
        code(&fx.act.import_bundle(&text).unwrap_err()),
        "OFFLINE_BUNDLE_INVALID"
    );
}

#[test]
fn a_changed_licence_id_makes_a_new_request_instead_of_the_old_one() {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let backend = Arc::new(MemoryStateBackend::new());
    let first = OfflineActivator::new(config(&key, backend.clone(), clock.clone())).unwrap();
    let a = first
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let second =
        OfflineActivator::new(config(&key, backend, clock).license_id(Uuid::from_u128(0xfeed)))
            .unwrap();
    let b = second
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    assert_ne!(a.nonce, b.nonce, "the licence id is part of the request");
}

#[test]
fn a_bundle_for_another_licence_than_the_configured_one_is_refused() {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let backend = Arc::new(MemoryStateBackend::new());
    let act =
        OfflineActivator::new(config(&key, backend, clock).license_id(Uuid::from_u128(0xfeed)))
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
    let err = act
        .import_bundle(&build_offline_bundle(&key, &params))
        .unwrap_err();
    assert!(
        matches!(err, OfflineError::Checkout(CheckoutError::LicenseMismatch)),
        "{err}"
    );
}

#[test]
fn a_bundle_for_the_configured_licence_imports() {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let lic = license();
    let act = OfflineActivator::new(
        config(&key, Arc::new(MemoryStateBackend::new()), clock).license_id(lic.id),
    )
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
}
