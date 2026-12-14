//! Tests of the offline module.

use std::sync::Arc;

use serde_json::Value;
use uuid::Uuid;

use super::*;
use crate::checkout::key_set::SigningKeySet;
use crate::testing::TestKey;

#[test]
fn an_activation_request_names_this_account_product_and_machine() {
    let fx = fixture();
    let req = fx
        .act
        .create_request(
            RequestKind::Activate,
            MachineInfo {
                hostname: Some("edge-1".into()),
                cores: Some(4),
                ..Default::default()
            },
        )
        .unwrap();
    let json = request_json(&req);
    assert_eq!(json["v"], 1);
    assert_eq!(json["kind"], "activate");
    assert_eq!(json["account_id"], ACCOUNT.to_string());
    assert_eq!(json["license_id"], Value::Null);
    assert_eq!(json["machine_id"], Value::Null);
    assert_eq!(json["fingerprint"], FINGERPRINT);
    assert_eq!(
        json["fingerprint_meta"],
        serde_json::json!({"scheme": "custom"})
    );
    assert_eq!(
        json["machine"],
        serde_json::json!({"hostname": "edge-1", "cores": 4})
    );
    assert_eq!(json["iat"], NOW);
    assert!(json["sdk"].as_str().unwrap().starts_with("tamga-rust/"));
    assert_eq!(req.digest, request_digest(&req.text));
    assert!(req.text.len() <= MAX_REQUEST_BYTES);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    let pending = fx.record().pending.unwrap();
    assert_eq!((pending.nonce, pending.digest), (req.nonce, req.digest));
}

#[test]
fn a_new_request_replaces_the_pending_one() {
    let fx = fixture();
    let first = fx.request(RequestKind::Activate);
    let second = fx.request(RequestKind::Activate);
    assert_ne!(first.nonce, second.nonce);
    assert_eq!(fx.record().pending.unwrap().nonce, second.nonce);
    let err = fx
        .act
        .import_bundle(&fx.bundle_for(&first, NOW))
        .unwrap_err();
    assert!(matches!(err, OfflineError::NonceMismatch), "{err}");
}

#[test]
fn the_configured_licence_id_and_page_url_appear_in_the_request() {
    let lic_id = Uuid::from_u128(77);
    let fx = fixture_with(|c| {
        c.license_id(lic_id)
            .page_base_url("https://console.example.com/")
    });
    let req = fx.request(RequestKind::Activate);
    assert_eq!(request_json(&req)["license_id"], lic_id.to_string());
    assert_eq!(
        req.url.as_deref(),
        Some(
            format!(
                "https://console.example.com/{ACCOUNT}/activate#r={}",
                req.text
            )
            .as_str()
        )
    );
}

#[test]
fn a_deactivation_goes_through_the_receipt_not_create_request() {
    let fx = fixture();
    let err = fx
        .act
        .create_request(RequestKind::Deactivate, MachineInfo::default())
        .unwrap_err();
    assert!(matches!(err, OfflineError::InvalidRequest(_)));
}

#[test]
fn an_oversized_request_is_refused_and_changes_nothing() {
    let key = TestKey::generate();
    let backend = Arc::new(MemoryStateBackend::new());
    let lic = license();
    let cfg = OfflineConfig::new(
        ACCOUNT,
        lic.product_id,
        lic.key,
        "f".repeat(255),
        SigningKeySet::from_public_keys([key.public_b64()]).unwrap(),
    )
    .state_backend(backend.clone());
    let act = OfflineActivator::new(cfg).unwrap();
    let big = MachineInfo {
        name: Some("n".repeat(255)),
        hostname: Some("h".repeat(255)),
        platform: Some("p".repeat(255)),
        ..Default::default()
    };
    let err = act.create_request(RequestKind::Activate, big).unwrap_err();
    assert!(matches!(err, OfflineError::InvalidRequest(_)), "{err}");
    assert!(backend.snapshot().is_none());
}

#[test]
fn a_renewal_needs_an_installed_bundle() {
    let fx = fixture();
    let err = fx
        .act
        .create_request(RequestKind::Renew, MachineInfo::default())
        .unwrap_err();
    assert_eq!(code(&err), "STATE_MISSING");
}
