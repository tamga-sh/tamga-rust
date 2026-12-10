//! Offline proof v3, against the shared ML-DSA-87 vectors.

mod common;

use base64::Engine as _;
use tamga::checkout::key_set::SigningKeySet;
use tamga::error::{CryptoError, ProofError};
use tamga::proof_v3::{verify_offline_proof_v3, ExpectedProofV3, MaxAge};

const CREATED: i64 = 1_764_460_800;
const DAY: u64 = 86_400;

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/ml-dsa/offline-proof-v3.json")).unwrap()
}

fn keys(v: &serde_json::Value) -> SigningKeySet {
    SigningKeySet::from_public_keys([v["public_key_b64"].as_str().unwrap()]).unwrap()
}

fn expected(v: &serde_json::Value) -> ExpectedProofV3 {
    let e = &v["expected"];
    let id = |key: &str| e[key].as_str().unwrap().parse().unwrap();
    ExpectedProofV3 {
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
    let verified = verify_offline_proof_v3(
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
    let err = verify_offline_proof_v3(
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
    verify_offline_proof_v3(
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
    let err = verify_offline_proof_v3(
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
    verify_offline_proof_v3(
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
    let err = verify_offline_proof_v3(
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
    verify_offline_proof_v3(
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
    let err = verify_offline_proof_v3(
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
    let err = verify_offline_proof_v3(
        proof(&v, "signed_by_unknown_key"),
        &keys(&v),
        &expected(&v),
        MaxAge::Unlimited,
        CREATED,
    )
    .unwrap_err();
    assert_no_key_verified(&err, &keys(&v));
}

#[test]
fn payload_swapped_signature_kept() {
    let v = vectors();
    let err = verify_offline_proof_v3(
        proof(&v, "payload_swapped_signature_kept"),
        &keys(&v),
        &expected(&v),
        MaxAge::Unlimited,
        CREATED,
    )
    .unwrap_err();
    // Verified before decoding: a swapped payload is a signature failure, not a
    // dataset mismatch.
    assert_no_key_verified(&err, &keys(&v));
}

#[test]
fn the_other_bindings_are_enforced() {
    let v = vectors();
    let valid = proof(&v, "valid");
    let check = |edit: &dyn Fn(&mut ExpectedProofV3)| {
        let mut e = expected(&v);
        edit(&mut e);
        verify_offline_proof_v3(valid, &keys(&v), &e, MaxAge::Unlimited, CREATED).unwrap_err()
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
        verify_offline_proof_v3(p, &keys(&v), &expected(&v), MaxAge::Unlimited, CREATED)
            .unwrap_err()
    };
    assert!(matches!(run("v1x0.AAAA"), ProofError::MalformedProof));
    assert!(matches!(
        run("v3.onlyonesegment"),
        ProofError::MalformedProof
    ));
    assert!(matches!(run("v3.a.b.c"), ProofError::MalformedProof));
    assert!(matches!(run("v3.abc.***"), ProofError::InvalidBase64));
    // A signature that is not 4627 bytes is refused before any key work.
    assert!(matches!(
        run("v3.abc.AAAA"),
        ProofError::Crypto(CryptoError::InvalidSignature)
    ));
}

/// The retired proofs are refused by their prefix, never verified.
#[test]
fn a_v2_proof_is_refused() {
    let v = vectors();
    // Same shape as an Ed25519 v2 proof: a 64-byte signature.
    let v2 = format!("v2.{}.{}", "eyJ2IjoyfQ", "A".repeat(86));
    let err = verify_offline_proof_v3(&v2, &keys(&v), &expected(&v), MaxAge::Unlimited, CREATED)
        .unwrap_err();
    assert!(matches!(err, ProofError::MalformedProof), "{err:?}");
    // Re-labelling a valid v3 proof as v2 does not get it verified either.
    let relabelled = proof(&v, "valid").replacen("v3.", "v2.", 1);
    let err = verify_offline_proof_v3(
        &relabelled,
        &keys(&v),
        &expected(&v),
        MaxAge::Unlimited,
        CREATED,
    )
    .unwrap_err();
    assert!(matches!(err, ProofError::MalformedProof), "{err:?}");
}

/// The proof's signature is only valid under `tamga/offline-proof/v3`: the
/// same payload signed by the same key under another format's context string
/// (or none) is refused.
#[test]
fn a_proof_signed_under_another_context_is_refused() {
    let v = vectors();
    let signer = common::Signer1::from_pkcs8_b64(v["private_key_pkcs8_b64"].as_str().unwrap());
    assert_eq!(signer.pubkey_b64, v["public_key_b64"].as_str().unwrap());
    let payload = proof(&v, "valid")
        .strip_prefix("v3.")
        .unwrap()
        .split_once('.')
        .unwrap()
        .0;
    let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let run = |ctx: &[u8]| {
        let sig = b64url.encode(signer.sign_with_context_bytes(ctx, payload.as_bytes()));
        verify_offline_proof_v3(
            &format!("v3.{payload}.{sig}"),
            &keys(&v),
            &expected(&v),
            MaxAge::Unlimited,
            CREATED,
        )
    };
    run(b"tamga/offline-proof/v3").expect("the right context verifies");
    for ctx in [
        b"".as_slice(),
        b"tamga/license-file/v1",
        b"tamga/machine-file/v1",
        b"tamga/validation-response/v1",
        b"tamga/offline-proof/v2",
    ] {
        assert_no_key_verified(&run(ctx).unwrap_err(), &keys(&v));
    }
}

/// No key of `keys` verified the proof: the error names the set's own kids.
fn assert_no_key_verified(err: &ProofError, keys: &SigningKeySet) {
    assert!(
        matches!(
            err,
            ProofError::VerificationFailed { trusted_kids }
                if trusted_kids.iter().map(String::as_str).eq(keys.kids())
        ),
        "{err:?}"
    );
}
