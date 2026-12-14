//! Tests of the offline module.

use uuid::Uuid;

use super::*;
use crate::testing::build_offline_bundle;

#[test]
fn a_renewal_replaces_the_installed_bundle() {
    let fx = fixture();
    let (first, _) = fx.activate();
    fx.set_now(NOW + 3_600);
    let req = fx.request(RequestKind::Renew);
    let json = request_json(&req);
    assert_eq!(json["kind"], "renew");
    assert_eq!(json["license_id"], first.bundle.license_id.to_string());
    assert_eq!(json["machine_id"], first.bundle.machine_id.to_string());
    // The installed bundle keeps governing while the renewal is pending.
    assert!(matches!(
        fx.act.status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
    fx.act.verify_installed().unwrap();
    let renewed = fx
        .act
        .import_bundle(&fx.bundle_for(&req, NOW + 3_600))
        .unwrap();
    assert_eq!(renewed.bundle.kind, RequestKind::Renew);
    assert_ne!(renewed.bundle.jti, first.bundle.jti);
    assert_eq!(fx.record().installed.unwrap().jti, renewed.bundle.jti);
}

#[test]
fn a_renewal_that_is_not_newer_is_outdated() {
    let fx = fixture();
    fx.activate();
    for iat in [NOW, NOW - 10] {
        let req = fx.request(RequestKind::Renew);
        let err = fx.act.import_bundle(&fx.bundle_for(&req, iat)).unwrap_err();
        assert_eq!(code(&err), "OFFLINE_BUNDLE_OUTDATED", "iat {iat}");
    }
}

#[test]
fn a_renewal_for_another_licence_or_machine_is_outdated() {
    let fx = fixture();
    fx.activate();
    fx.set_now(NOW + 100);
    let req = fx.request(RequestKind::Renew);
    let mut params = fx.params(&req, NOW + 100);
    params.machine.id = Uuid::from_u128(4242);
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert!(matches!(err, OfflineError::BundleOutdated));
}

#[test]
fn a_renewal_with_nothing_installed_is_state_missing() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.kind = RequestKind::Renew;
    // Pending says activate, so this is also a kind mismatch; build the pending
    // renew state directly to reach the continuity check.
    let mut record = fx.record();
    record.pending.as_mut().unwrap().kind = RequestKind::Renew;
    fx.backend.set(Some(fx.sealer().seal(&record).unwrap()));
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert!(matches!(err, OfflineError::StateMissing), "{err}");
}
