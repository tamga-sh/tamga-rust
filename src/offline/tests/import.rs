//! Tests of the offline module.

use base64::engine::general_purpose::STANDARD as B64;
use serde_json::Value;
use uuid::Uuid;

use super::*;
use crate::checkout::options::LicenseVerifyOptions;
use crate::crypto::ml_dsa::Context;
use crate::error::CheckoutError;
use crate::testing::{
    build_offline_bundle, offline_bundle_armour, offline_bundle_from_json, TestKey,
};

#[test]
fn a_matching_bundle_installs_and_verifies() {
    let fx = fixture();
    let (verified, _) = fx.activate();
    assert_eq!(verified.bundle.kind, RequestKind::Activate);
    assert_eq!(verified.trusted_now, NOW);
    assert_eq!(verified.license.license.id, license().id);
    assert_eq!(verified.machine.machine.attributes.fingerprint, FINGERPRINT);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Installed {
            expiry: verified.bundle.exp
        }
    );
    let record = fx.record();
    assert!(record.pending.is_none());
    assert_eq!(record.high_water, NOW);
    assert_eq!(record.installed.unwrap().jti, verified.bundle.jti);
    assert!(record.writes >= 2);
}

#[test]
fn importing_the_same_bundle_twice_is_refused() {
    let fx = fixture();
    let (_, bundle) = fx.activate();
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert_eq!(code(&err), "OFFLINE_NO_PENDING_REQUEST");
}

#[test]
fn importing_with_no_state_at_all_has_no_pending_request() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let bundle = fx.bundle_for(&req, NOW);
    fx.backend.set(None);
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert!(matches!(err, OfflineError::NoPendingRequest));
}

#[test]
fn a_bundle_for_another_request_is_a_nonce_mismatch() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.request_nonce = "A".repeat(43);
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert_eq!(code(&err), "OFFLINE_NONCE_MISMATCH");
}

#[test]
fn a_matching_nonce_with_another_digest_is_a_nonce_mismatch() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.request_digest = "0".repeat(64);
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert!(matches!(err, OfflineError::NonceMismatch));
}

#[test]
fn a_bundle_of_another_kind_than_the_pending_request_is_a_nonce_mismatch() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.kind = RequestKind::Renew;
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert!(matches!(err, OfflineError::NonceMismatch));
}

/// The one message every refusal up to and including the signature carries.
const FIXED_MESSAGE: &str = "offline bundle is invalid (OFFLINE_BUNDLE_INVALID)";

#[test]
fn every_forgery_is_the_same_single_error() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let good = fx.bundle_for(&req, NOW);
    let params = fx.params(&req, NOW);
    let payload = crate::testing::offline_payload_json(&fx.key, &params);
    let enc = B64.encode(payload.as_bytes());
    let other = TestKey::generate();

    let mut tampered_lines: Vec<String> = good.lines().map(str::to_owned).collect();
    let mid = tampered_lines.len() / 2;
    let mut chars: Vec<char> = tampered_lines[mid].chars().collect();
    chars[3] = if chars[3] == 'A' { 'B' } else { 'A' };
    tampered_lines[mid] = chars.into_iter().collect();

    let cases: Vec<(&str, String)> = vec![
        (
            "signed by an unknown key",
            build_offline_bundle(&other, &params),
        ),
        (
            "licence-file context",
            offline_bundle_armour(&fx.key, Context::LicenseFile, &enc, "base64+ml-dsa-87"),
        ),
        (
            "machine-file context",
            offline_bundle_armour(&fx.key, Context::MachineFile, &enc, "base64+ml-dsa-87"),
        ),
        (
            "offline-proof context",
            offline_bundle_armour(&fx.key, Context::OfflineProof, &enc, "base64+ml-dsa-87"),
        ),
        (
            "encrypted alg",
            offline_bundle_armour(
                &fx.key,
                Context::OfflineBundle,
                &enc,
                "aes-256-gcm+ml-dsa-87",
            ),
        ),
        (
            "legacy alg",
            offline_bundle_armour(&fx.key, Context::OfflineBundle, &enc, "base64+ml-dsa-87+v2"),
        ),
        ("flipped byte", tampered_lines.join("\n")),
        ("empty", String::new()),
        ("garbage", "not a bundle".into()),
        (
            "wrong label",
            good.replace("TAMGA OFFLINE BUNDLE", "LICENSE FILE"),
        ),
        ("truncated", good[..good.len() / 2].to_owned()),
        ("oversized", format!("{good}{}", " ".repeat(1024 * 1024))),
        (
            "not base64",
            format!("{}\n!!!\n{}", bundle::PEM_HEADER, bundle::PEM_FOOTER),
        ),
        ("array envelope", wrap_body(br#"["a","b","c"]"#)),
        (
            "unknown envelope member",
            wrap_body(br#"{"enc":"","sig":"","alg":"base64+ml-dsa-87","x":1}"#),
        ),
        (
            "short signature",
            wrap_body(br#"{"enc":"AAAA","sig":"AAAA","alg":"base64+ml-dsa-87"}"#),
        ),
        (
            "signature not base64",
            wrap_body(br#"{"enc":"AAAA","sig":"!!","alg":"base64+ml-dsa-87"}"#),
        ),
    ];
    for (name, text) in cases {
        let err = fx.act.import_bundle(&text).unwrap_err();
        assert!(matches!(err, OfflineError::BundleInvalid), "{name}: {err}");
        assert_eq!(err.to_string(), FIXED_MESSAGE, "{name}");
    }
    // The pending request survives every refused bundle.
    fx.act.import_bundle(&good).unwrap();
}

type Mutation = Box<dyn Fn(&mut Value)>;

pub(super) fn wrap_body(json: &[u8]) -> String {
    format!(
        "{}\n{}\n{}",
        bundle::PEM_HEADER,
        B64.encode(json),
        bundle::PEM_FOOTER
    )
}

#[test]
fn a_correctly_signed_but_malformed_payload_is_invalid() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let good: Value = serde_json::from_str(&crate::testing::offline_payload_json(
        &fx.key,
        &fx.params(&req, NOW),
    ))
    .unwrap();
    let mutations: Vec<(&str, Mutation)> = vec![
        ("not json", Box::new(|_| {})),
        (
            "wrong type",
            Box::new(|v| v["data"]["type"] = "licenses".into()),
        ),
        (
            "id is not the jti",
            Box::new(|v| v["data"]["id"] = Uuid::from_u128(1).to_string().into()),
        ),
        (
            "deactivate kind",
            Box::new(|v| v["data"]["attributes"]["kind"] = "deactivate".into()),
        ),
        (
            "unknown kind",
            Box::new(|v| v["data"]["attributes"]["kind"] = "rotate".into()),
        ),
        (
            "missing member",
            Box::new(|v| {
                v["data"]["attributes"]
                    .as_object_mut()
                    .unwrap()
                    .remove("machine_id");
            }),
        ),
        (
            "other account",
            Box::new(|v| {
                v["data"]["attributes"]["account_id"] = Uuid::from_u128(9).to_string().into()
            }),
        ),
        (
            "exp the files do not have",
            Box::new(|v| v["meta"]["exp"] = (NOW + 5).into()),
        ),
        (
            "licence id the files do not have",
            Box::new(|v| {
                v["data"]["attributes"]["license_id"] = Uuid::from_u128(9).to_string().into()
            }),
        ),
        (
            "machine id the files do not have",
            Box::new(|v| {
                v["data"]["attributes"]["machine_id"] = Uuid::from_u128(9).to_string().into()
            }),
        ),
    ];
    for (name, mutate) in mutations {
        let mut v = good.clone();
        mutate(&mut v);
        let text = if name == "not json" {
            offline_bundle_from_json(&fx.key, "{")
        } else {
            offline_bundle_from_json(&fx.key, &v.to_string())
        };
        let err = fx.act.import_bundle(&text).unwrap_err();
        assert!(matches!(err, OfflineError::BundleInvalid), "{name}: {err}");
        assert_eq!(err.to_string(), FIXED_MESSAGE, "{name}");
    }
}

#[test]
fn members_the_sdk_does_not_know_are_tolerated() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let good = fx.bundle_for(&req, NOW);

    // An extra member of the envelope; the signature covers only `enc`.
    let body: String = good
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let mut envelope: Value = serde_json::from_slice(&B64.decode(body).unwrap()).unwrap();
    envelope["next_year"] = serde_json::json!({"anything": [1, 2]});
    let widened = wrap_body(envelope.to_string().as_bytes());
    fx.act.import_bundle(&widened).unwrap();
    // A fresh activator for the payload case.
    let second = fixture();
    let req = second.request(RequestKind::Activate);
    let mut payload: Value = serde_json::from_str(&crate::testing::offline_payload_json(
        &second.key,
        &second.params(&req, NOW),
    ))
    .unwrap();
    payload["links"] = serde_json::json!({"self": "x"});
    payload["data"]["future"] = 1.into();
    payload["data"]["attributes"]["future"] = "x".into();
    payload["meta"]["future"] = true.into();
    second
        .act
        .import_bundle(&offline_bundle_from_json(&second.key, &payload.to_string()))
        .unwrap();
}

#[test]
fn a_bundle_for_another_product_is_invalid_and_for_another_machine_is_named() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.product_id = Uuid::from_u128(5);
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    // A37: a bundle made for another product is not this build's bundle.
    assert_eq!(code(&err), "OFFLINE_BUNDLE_INVALID");

    let mut params = fx.params(&req, NOW);
    params.machine.fingerprint = "another-machine".into();
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert_eq!(code(&err), "FINGERPRINT_MISMATCH");
}

#[test]
fn a_machine_file_encrypted_for_another_machine_does_not_open() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let params = fx.params(&req, NOW);
    let mut payload: Value =
        serde_json::from_str(&crate::testing::offline_payload_json(&fx.key, &params)).unwrap();
    let mut other = params.machine.clone();
    other.fingerprint = "another-machine".into();
    payload["data"]["attributes"]["machine_file"] =
        crate::testing::encrypted_machine_file(&fx.key, &other, &params.license.key).into();
    let err = fx
        .act
        .import_bundle(&offline_bundle_from_json(&fx.key, &payload.to_string()))
        .unwrap_err();
    assert!(
        matches!(err, OfflineError::Checkout(CheckoutError::Crypto(_))),
        "{err}"
    );
}

#[test]
fn plain_files_inside_a_bundle_are_refused() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let params = fx.params(&req, NOW);
    let mut payload: Value =
        serde_json::from_str(&crate::testing::offline_payload_json(&fx.key, &params)).unwrap();
    payload["data"]["attributes"]["license_file"] =
        crate::testing::license_file(&fx.key, &params.license).into();
    let err = fx
        .act
        .import_bundle(&offline_bundle_from_json(&fx.key, &payload.to_string()))
        .unwrap_err();
    assert_eq!(code(&err), "ENCRYPTION_REQUIRED");
}

#[test]
fn a_licence_id_configured_for_another_licence_is_refused() {
    let fx = fixture_with(|c| c.license_id(Uuid::from_u128(77)));
    let req = fx.request(RequestKind::Activate);
    let err = fx.act.import_bundle(&fx.bundle_for(&req, NOW)).unwrap_err();
    assert_eq!(code(&err), "LICENSE_MISMATCH");
}

#[test]
fn an_expired_bundle_is_refused_and_leaves_the_request_pending() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let bundle = fx.bundle_for(&req, NOW);
    fx.set_now(NOW + 86_400 + 3_600);
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert!(
        matches!(err, OfflineError::Checkout(CheckoutError::Expired { .. })),
        "{err}"
    );
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
}

#[test]
fn the_licence_state_and_extra_options_are_enforced() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.license.suspended = true;
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert_eq!(code(&err), "LICENSE_SUSPENDED");

    let fx = fixture_with(|c| {
        c.verify_options(LicenseVerifyOptions {
            expected_policy_ids: Some(vec![Uuid::from_u128(123)]),
            ..Default::default()
        })
    });
    let req = fx.request(RequestKind::Activate);
    let err = fx.act.import_bundle(&fx.bundle_for(&req, NOW)).unwrap_err();
    assert_eq!(code(&err), "POLICY_MISMATCH");
}

#[test]
fn a_signed_payload_of_an_unknown_kind_or_another_product_is_the_bundle_invalid_code() {
    // A37: both are post-signature refusals with the one code.
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let params = fx.params(&req, NOW);
    let base: Value =
        serde_json::from_str(&crate::testing::offline_payload_json(&fx.key, &params)).unwrap();
    type Edit = Box<dyn Fn(&mut Value)>;
    let edits: [(&str, Edit); 3] = [
        (
            "unknown kind",
            Box::new(|v| v["data"]["attributes"]["kind"] = "transfer".into()),
        ),
        (
            "another product",
            Box::new(|v| {
                v["data"]["attributes"]["product_id"] = Uuid::from_u128(5).to_string().into()
            }),
        ),
        (
            "another account",
            Box::new(|v| {
                v["data"]["attributes"]["account_id"] = Uuid::from_u128(9).to_string().into()
            }),
        ),
    ];
    for (name, edit) in edits {
        let mut payload = base.clone();
        edit(&mut payload);
        let err = fx
            .act
            .import_bundle(&offline_bundle_from_json(&fx.key, &payload.to_string()))
            .unwrap_err();
        assert_eq!(code(&err), "OFFLINE_BUNDLE_INVALID", "{name}");
    }
}
