//! Which keys vouch for a bundle, and how import and start-up treat time.

use super::*;
use crate::error::CheckoutError;
use crate::testing::{key_set, offline_bundle_from_json, offline_payload_json, TestKey};

/// An activator over `backend` whose key set has `active` and `retired` keys.
fn activator(
    backend: &Arc<MemoryStateBackend>,
    clock: &Arc<AtomicI64>,
    active: &[&TestKey],
    retired: &[&TestKey],
) -> OfflineActivator {
    let lic = license();
    let clock = clock.clone();
    OfflineActivator::new(
        OfflineConfig::new(
            ACCOUNT,
            lic.product_id,
            lic.key,
            FINGERPRINT,
            key_set(active, retired),
        )
        .state_backend(backend.clone())
        .clock(Arc::new(move || clock.load(Ordering::SeqCst))),
    )
    .unwrap()
}

fn bundle(key: &TestKey, act: &OfflineActivator, kind: RequestKind, iat: i64) -> String {
    let req = act.create_request(kind, MachineInfo::default()).unwrap();
    let params = OfflineBundleParams::answering(
        &req.text,
        LicensePayload::issued_at(iat),
        MachinePayload::issued_at(iat),
        iat,
    );
    build_offline_bundle(key, &params)
}

// --- A4 / A15: live keys ---------------------------------------------------

#[test]
fn import_refuses_a_bundle_signed_by_a_retired_key() {
    let (old, current) = (TestKey::generate(), TestKey::generate());
    let backend = Arc::new(MemoryStateBackend::new());
    let clock = Arc::new(AtomicI64::new(NOW));
    let act = activator(&backend, &clock, &[&current], &[&old]);
    let text = bundle(&old, &act, RequestKind::Activate, NOW);
    let err = act.import_bundle(&text).unwrap_err();
    assert_eq!(code(&err), "OFFLINE_BUNDLE_INVALID");
    assert_eq!(
        err.to_string(),
        OfflineError::BundleInvalid.to_string(),
        "the same opaque error as any other forgery"
    );
    assert!(act.pending_request().unwrap().is_some(), "still pending");
    // The same bundle signed by the live key imports.
    let req = act.pending_request().unwrap().unwrap();
    let params = OfflineBundleParams::answering(
        &req.text,
        LicensePayload::issued_at(NOW),
        MachinePayload::issued_at(NOW),
        NOW,
    );
    act.import_bundle(&build_offline_bundle(&current, &params))
        .unwrap();
}

#[test]
fn an_installed_bundle_still_verifies_once_its_key_is_retired() {
    let (old, current) = (TestKey::generate(), TestKey::generate());
    let backend = Arc::new(MemoryStateBackend::new());
    let clock = Arc::new(AtomicI64::new(NOW));
    let first = activator(&backend, &clock, &[&old], &[]);
    let text = bundle(&old, &first, RequestKind::Activate, NOW);
    first.import_bundle(&text).unwrap();
    // A later release of the application ships the rotated set.
    let later = activator(&backend, &clock, &[&current], &[&old]);
    later
        .verify_installed()
        .expect("rotation must not brick it");
    // A key that left the set entirely does fail.
    let gone = activator(&backend, &clock, &[&current], &[]);
    assert_eq!(
        code(&gone.verify_installed().unwrap_err()),
        "OFFLINE_BUNDLE_INVALID"
    );
}

#[test]
fn a_renewal_signed_by_a_retired_key_is_refused_too() {
    let (old, current) = (TestKey::generate(), TestKey::generate());
    let backend = Arc::new(MemoryStateBackend::new());
    let clock = Arc::new(AtomicI64::new(NOW));
    let first = activator(&backend, &clock, &[&old], &[]);
    let text = bundle(&old, &first, RequestKind::Activate, NOW);
    first.import_bundle(&text).unwrap();
    clock.store(NOW + 100, Ordering::SeqCst);
    let later = activator(&backend, &clock, &[&current], &[&old]);
    let renewal = bundle(&old, &later, RequestKind::Renew, NOW + 100);
    assert_eq!(
        code(&later.import_bundle(&renewal).unwrap_err()),
        "OFFLINE_BUNDLE_INVALID"
    );
}

// --- A5: import and the clock ----------------------------------------------

#[test]
fn importing_a_renewal_recovers_from_a_stuck_clock_rollback() {
    let fx = fixture();
    fx.activate();
    // A forward clock jump left a mark far ahead of the real time.
    let mut record = fx.record();
    record.high_water = NOW + 500_000;
    fx.backend.set(Some(fx.sealer().seal(&record).unwrap()));
    fx.set_now(NOW + 10);
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "CLOCK_ROLLBACK"
    );
    // A fresh renewal is the evidence of the real time.
    let renew = fx.request(RequestKind::Renew);
    let bundle = fx.bundle_for(&renew, NOW + 10);
    fx.act.import_bundle(&bundle).unwrap();
    assert_eq!(fx.record().high_water, NOW + 10, "the mark went down");
    fx.act.verify_installed().unwrap();
}

#[test]
fn an_import_is_not_blocked_by_the_stored_mark() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut record = fx.record();
    record.high_water = NOW + 500_000;
    fx.backend.set(Some(fx.sealer().seal(&record).unwrap()));
    fx.act
        .import_bundle(&fx.bundle_for(&req, NOW))
        .expect("an import does not apply the rollback check");
    assert_eq!(fx.record().high_water, NOW);
}

#[test]
fn a_bundle_ahead_of_the_device_clock_is_not_yet_valid_beyond_one_minute() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    // The device is behind the issuer: the user has to fix the clock.
    let err = fx
        .act
        .import_bundle(&fx.bundle_for(&req, NOW + 61))
        .unwrap_err();
    assert!(
        matches!(
            err,
            OfflineError::Checkout(CheckoutError::FileNotYetValid { iat }) if iat == NOW + 61
        ),
        "{err}"
    );
    assert!(fx.act.pending_request().unwrap().is_some(), "still pending");
    // Inside the skew it installs, checked at max(system, iat).
    let verified = fx
        .act
        .import_bundle(&fx.bundle_for(&req, NOW + 60))
        .unwrap();
    assert_eq!(verified.trusted_now, NOW + 60);
    assert_eq!(fx.record().high_water, NOW + 60);
}

#[test]
fn the_rollback_check_still_applies_at_start_up() {
    let fx = fixture();
    fx.activate();
    fx.set_now(NOW + 4_000);
    fx.act.verify_installed().unwrap();
    fx.set_now(NOW + 100);
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "CLOCK_ROLLBACK"
    );
}

// --- A12: step 6 at start-up -----------------------------------------------

#[test]
fn start_up_refuses_a_bundle_issued_ahead_of_the_trusted_time() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    // The envelope is issued 500 s ahead of its files, so only the envelope's
    // `iat` can object.
    let mut params = fx.params(&req, NOW);
    params.iat = NOW + 500;
    fx.set_now(NOW + 500);
    fx.act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap();
    // The mark is lost (a forged record), the clock reads the files' time.
    let mut record = fx.record();
    record.high_water = 0;
    fx.backend.set(Some(fx.sealer().seal(&record).unwrap()));
    fx.set_now(NOW);
    let err = fx.act.verify_installed().unwrap_err();
    assert!(
        matches!(
            err,
            OfflineError::Checkout(CheckoutError::FileNotYetValid { iat }) if iat == NOW + 500
        ),
        "{err}"
    );
    // Within the 60 s skew it passes.
    fx.set_now(NOW + 440);
    fx.act.verify_installed().unwrap();
}

// --- A16: the payload's fingerprint ----------------------------------------

#[test]
fn a_payload_fingerprint_that_disagrees_with_the_config_is_a_fingerprint_mismatch() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let params = fx.params(&req, NOW);
    // Files for this machine, envelope naming another one.
    let mut payload: Value = serde_json::from_str(&offline_payload_json(&fx.key, &params)).unwrap();
    payload["data"]["attributes"]["fingerprint"] = "another-machine".into();
    let err = fx
        .act
        .import_bundle(&offline_bundle_from_json(&fx.key, &payload.to_string()))
        .unwrap_err();
    assert_eq!(code(&err), "FINGERPRINT_MISMATCH");
    assert!(fx.act.pending_request().unwrap().is_some());
}
