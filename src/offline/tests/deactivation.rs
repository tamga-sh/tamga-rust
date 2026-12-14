//! Tests of the offline module.

use super::*;
use crate::testing::build_offline_bundle;

#[test]
fn the_receipt_disables_the_licence_before_it_is_returned() {
    let fx = fixture();
    let (verified, bundle) = fx.activate();
    let made = fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(made.jti, verified.bundle.jti);
    let receipt = made.request;
    let json = request_json(&receipt);
    assert_eq!(json["kind"], "deactivate");
    assert_eq!(json["license_id"], verified.bundle.license_id.to_string());
    assert_eq!(json["machine_id"], verified.bundle.machine_id.to_string());
    assert_eq!(json["machine"], serde_json::json!({}));
    assert_eq!(
        receipt.file_bytes,
        format!("{}\n", receipt.text).into_bytes()
    );
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::Tombstoned);
    let record = fx.record();
    assert!(record.installed.is_none());
    assert_eq!(record.tombstones, vec![verified.bundle.jti]);
    assert!(record.pending.is_none());
    assert_eq!(record.receipts.len(), 1);
    let stored = &record.receipts[0];
    assert_eq!(stored.jti, verified.bundle.jti);
    assert_eq!(
        (&stored.nonce, &stored.digest),
        (&receipt.nonce, &receipt.digest)
    );
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "STATE_MISSING"
    );
    // The handed-back bundle can never be installed again.
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert_eq!(code(&err), "OFFLINE_BUNDLE_REVOKED");
}

#[test]
fn asking_for_the_receipt_again_shows_the_same_one() {
    let fx = fixture();
    fx.activate();
    let first = fx.act.create_deactivation_receipt().unwrap();
    let again = fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(first, again);
}

#[test]
fn recovery_after_a_receipt_is_a_fresh_activation() {
    let fx = fixture();
    let (first, _) = fx.activate();
    fx.act.create_deactivation_receipt().unwrap();
    let req = fx.request(RequestKind::Activate);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    let mut params = fx.params(&req, NOW);
    params.machine.id = first.bundle.machine_id; // the server adopts the same machine
    let again = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap();
    assert_eq!(again.bundle.machine_id, first.bundle.machine_id);
    assert_eq!(fx.record().tombstones, vec![first.bundle.jti]);
}

#[test]
fn importing_an_activation_for_the_machine_voids_its_pending_receipts() {
    // A40: a receipt says "this device disabled itself"; an activation that
    // adopts the same machine makes that statement false.
    let fx = fixture();
    let (first, _) = fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(fx.act.pending_receipts().unwrap(), vec![receipt.clone()]);
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.machine.id = first.bundle.machine_id; // the server adopts the same machine
    fx.act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap();
    assert!(fx.act.pending_receipts().unwrap().is_empty());
    assert!(!fx.act.receipt_outstanding().unwrap());
    assert!(fx.record().receipts.is_empty());
    // The handed-back bundle stays revoked.
    assert_eq!(fx.record().tombstones, vec![first.bundle.jti]);
}

#[test]
fn importing_an_activation_keeps_the_receipts_of_other_machines() {
    let fx = fixture();
    let (first, _) = fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    let other = Uuid::from_u128(0x01936f2a_0000_7000_8000_0000000000ee);
    assert_ne!(other, first.bundle.machine_id);
    params.machine.id = other;
    fx.act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap();
    assert_eq!(fx.act.pending_receipts().unwrap(), vec![receipt]);
}
