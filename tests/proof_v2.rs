//! Contract A6: offline proof v2, against the shared golden vectors.

use tamga::checkout::key_set::SigningKeySet;
use tamga::error::{CryptoError, ProofError};
use tamga::proof_v2::{verify_offline_proof_v2, ExpectedProofV2, MaxAge};

const CREATED: i64 = 1_764_460_800;
const DAY: u64 = 86_400;

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "fixtures/security-hardening/offline-proof-v2.json"
    ))
    .unwrap()
}

fn keys(v: &serde_json::Value) -> SigningKeySet {
    SigningKeySet::from_public_keys([v["public_key_b64"].as_str().unwrap()]).unwrap()
}

fn expected(v: &serde_json::Value) -> ExpectedProofV2 {
    let e = &v["expected"];
    let id = |key: &str| e[key].as_str().unwrap().parse().unwrap();
    ExpectedProofV2 {
        account_id: id("account_id"),
        machine_id: id("machine_id"),
        fingerprint: e["fingerprint"].as_str().unwrap().to_string(),
        license_id: Some(id("license_id")),
        product_id: Some(id("product_id")),
        dataset: Some(e["dataset"].clone()),
    }
}

fn proof<'a>(v: &'a serde_json::Value, name: &str) -> &'a str {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no vector {name}"))["proof"]
        .as_str()
        .unwrap()
}

#[test]
fn there_are_seven_vector_cases() {
    assert_eq!(vectors()["cases"].as_array().unwrap().len(), 7);
}

#[test]
fn valid() {
    let v = vectors();
    let verified = verify_offline_proof_v2(
        proof(&v, "valid"),
        &keys(&v),
        &expected(&v),
        MaxAge::Seconds(DAY),
        CREATED + 3600,
    )
    .unwrap();
    assert_eq!(verified.iat, CREATED);
    assert_eq!(
        verified.license.product_id.to_string(),
        v["expected"]["product_id"]
    );
    assert!(!verified.license.suspended);
    assert_eq!(verified.dataset, v["expected"]["dataset"]);
    assert_eq!(verified.kid, v["kid"].as_str().unwrap());
}

#[test]
fn too_old() {
    let v = vectors();
    let err = verify_offline_proof_v2(
        proof(&v, "too_old"),
        &keys(&v),
        &expected(&v),
        MaxAge::Seconds(DAY),
        CREATED,
    )
    .unwrap_err();
    assert!(matches!(err, ProofError::TooOld));
    assert_eq!(err.code(), Some("PROOF_TOO_OLD"));
    // "unlimited" has to be written down, and then accepts it.
    verify_offline_proof_v2(
        proof(&v, "too_old"),
        &keys(&v),
        &expected(&v),
        MaxAge::Unlimited,
        CREATED,
    )
    .unwrap();
}

#[test]
fn issued_in_the_future() {
    let v = vectors();
    let err = verify_offline_proof_v2(
        proof(&v, "issued_in_future"),
        &keys(&v),
        &expected(&v),
        MaxAge::Seconds(DAY),
        CREATED,
    )
    .unwrap_err();
    assert!(matches!(err, ProofError::NotYetValid));
    assert_eq!(err.code(), Some("PROOF_NOT_YET_VALID"));
    // Within the 60 s tolerance it passes.
    verify_offline_proof_v2(
        proof(&v, "issued_in_future"),
        &keys(&v),
        &expected(&v),
        MaxAge::Seconds(DAY),
        CREATED + 600 - 60,
    )
    .unwrap();
}

#[test]
fn other_product() {
    let v = vectors();
    let err = verify_offline_proof_v2(
        proof(&v, "other_product"),
        &keys(&v),
        &expected(&v),
        MaxAge::Unlimited,
        CREATED,
    )
    .unwrap_err();
    assert!(matches!(err, ProofError::ProductMismatch));
    assert_eq!(err.code(), Some("PRODUCT_MISMATCH"));
    // Without a product expectation the same proof verifies.
    let mut open = expected(&v);
    open.product_id = None;
    verify_offline_proof_v2(
        proof(&v, "other_product"),
        &keys(&v),
        &open,
        MaxAge::Unlimited,
        CREATED,
    )
    .unwrap();
}

#[test]
fn suspended_licence() {
    let v = vectors();
    let err = verify_offline_proof_v2(
        proof(&v, "suspended_licence"),
        &keys(&v),
        &expected(&v),
        MaxAge::Unlimited,
        CREATED,
    )
    .unwrap_err();
    assert!(matches!(err, ProofError::LicenseSuspended));
    assert_eq!(err.code(), Some("LICENSE_SUSPENDED"));
}

#[test]
fn signed_by_unknown_key() {
    let v = vectors();
    let err = verify_offline_proof_v2(
        proof(&v, "signed_by_unknown_key"),
        &keys(&v),
        &expected(&v),
        MaxAge::Unlimited,
        CREATED,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ProofError::Crypto(CryptoError::VerificationFailed)
    ));
}

#[test]
fn payload_swapped_signature_kept() {
    let v = vectors();
    let err = verify_offline_proof_v2(
        proof(&v, "payload_swapped_signature_kept"),
        &keys(&v),
        &expected(&v),
        MaxAge::Unlimited,
        CREATED,
    )
    .unwrap_err();
    // Verified before decoding: a swapped payload is a signature failure, not a
    // dataset mismatch.
    assert!(matches!(
        err,
        ProofError::Crypto(CryptoError::VerificationFailed)
    ));
}

#[test]
fn the_other_bindings_are_enforced() {
    let v = vectors();
    let valid = proof(&v, "valid");
    let check = |edit: &dyn Fn(&mut ExpectedProofV2)| {
        let mut e = expected(&v);
        edit(&mut e);
        verify_offline_proof_v2(valid, &keys(&v), &e, MaxAge::Unlimited, CREATED).unwrap_err()
    };
    assert!(matches!(
        check(&|e| e.account_id = uuid::Uuid::nil()),
        ProofError::ProofMismatch { field: "account" }
    ));
    assert!(matches!(
        check(&|e| e.machine_id = uuid::Uuid::nil()),
        ProofError::ProofMismatch { field: "machine" }
    ));
    assert!(matches!(
        check(&|e| e.fingerprint = "another".into()),
        ProofError::ProofMismatch {
            field: "fingerprint"
        }
    ));
    assert!(matches!(
        check(&|e| e.license_id = Some(uuid::Uuid::nil())),
        ProofError::LicenseMismatch
    ));
    // Every mismatch in the expected values carries the contract code, and a
    // wrong product stays PRODUCT_MISMATCH.
    assert_eq!(
        check(&|e| e.account_id = uuid::Uuid::nil()).code(),
        Some("PROOF_MISMATCH")
    );
    assert!(matches!(
        check(&|e| e.dataset = Some(serde_json::json!({"nonce": "attacker"}))),
        ProofError::ProofMismatch { field: "dataset" }
    ));
}

#[test]
fn malformed_proofs_are_refused() {
    let v = vectors();
    let run = |p: &str| {
        verify_offline_proof_v2(p, &keys(&v), &expected(&v), MaxAge::Unlimited, CREATED)
            .unwrap_err()
    };
    assert!(matches!(run("v1x0.AAAA"), ProofError::MalformedProof));
    assert!(matches!(
        run("v2.onlyonesegment"),
        ProofError::MalformedProof
    ));
    assert!(matches!(run("v2.a.b.c"), ProofError::MalformedProof));
    assert!(matches!(run("v2.abc.***"), ProofError::InvalidBase64));
    assert!(matches!(
        run("v2.abc.AAAA"),
        ProofError::Crypto(CryptoError::InvalidSignature)
    ));
}
