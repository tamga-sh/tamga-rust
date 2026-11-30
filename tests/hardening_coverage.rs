//! The clock-reading entry points, the remaining error classifications and the
//! failure branches of the hardened paths.

mod common;

use base64::Engine as _;
use common::*;
use ed25519_dalek::Signer;
use tamga::checkout::license_file::{
    verify_license_file_with_key_set_options, verify_license_file_with_options,
};
use tamga::checkout::machine_file::{
    verify_machine_file_with_key_set_options, verify_machine_file_with_options,
};
use tamga::checkout::options::{LicenseVerifyOptions, MachineVerifyOptions};
use tamga::checkout::pair::verify_license_and_machine;
use tamga::error::{CheckoutError, CryptoError, ProofError};
use tamga::models::policy::LicenseScheme;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig, TamgaError};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn real_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Payloads dated against the real clock, for the entry points that read it.
fn lic_payload_now(signer: &Signer1) -> serde_json::Value {
    let mut payload = license_payload(&signer.kid());
    payload["meta"]["iat"] = (real_now() - 60).into();
    payload["meta"]["exp"] = (real_now() + 3600).into();
    payload["data"]["attributes"]["expiry"] = serde_json::Value::Null;
    payload
}

fn mach_payload_now(signer: &Signer1) -> serde_json::Value {
    let mut payload = machine_payload(&signer.kid());
    payload["meta"]["iat"] = (real_now() - 60).into();
    payload["meta"]["exp"] = (real_now() + 3600).into();
    payload
}

#[test]
fn the_license_entry_points_that_read_the_system_clock_apply_the_options() {
    let signer = Signer1::new();
    let pem = build_lic(&signer, &lic_payload_now(&signer), true);
    let pubkey = signer.signing.verifying_key().to_bytes();
    let options = LicenseVerifyOptions {
        require_encrypted: true,
        require_expiry: true,
        ..Default::default()
    };
    verify_license_file_with_options(&pem, &pubkey, Some(LICENSE_KEY), &options).unwrap();
    verify_license_file_with_key_set_options(&pem, &signer.key_set(), Some(LICENSE_KEY), &options)
        .unwrap();

    let plain = build_lic(&signer, &lic_payload_now(&signer), false);
    assert!(matches!(
        verify_license_file_with_key_set_options(
            &plain,
            &signer.key_set(),
            Some(LICENSE_KEY),
            &options
        )
        .unwrap_err(),
        CheckoutError::EncryptionRequired
    ));
}

#[test]
fn the_machine_entry_points_that_read_the_system_clock_apply_the_options() {
    let signer = Signer1::new();
    let pem = build_mach(&signer, &mach_payload_now(&signer), true);
    let pubkey = signer.signing.verifying_key().to_bytes();
    let options = MachineVerifyOptions {
        require_encrypted: true,
        require_expiry: true,
        expected_license_id: Some(LICENSE_ID.parse().unwrap()),
        ..Default::default()
    };
    let verified = verify_machine_file_with_options(
        &pem,
        LicenseScheme::Ed25519Sign,
        &pubkey,
        Some(LICENSE_KEY),
        Some(FINGERPRINT),
        &options,
    )
    .unwrap();
    verify_machine_file_with_key_set_options(
        &pem,
        &signer.key_set(),
        Some(LICENSE_KEY),
        Some(FINGERPRINT),
        &options,
    )
    .unwrap();
    // Debug names the raw payload as omitted instead of printing it.
    let printed = format!("{verified:?}");
    assert!(printed.contains("<verified payload omitted>"), "{printed}");
    assert!(!printed.contains("\"data\""), "{printed}");
}

#[test]
fn the_pair_helper_reading_the_system_clock_verifies_both_files() {
    let signer = Signer1::new();
    let options = LicenseVerifyOptions {
        expected_product_id: Some(PRODUCT_ID.parse().unwrap()),
        require_encrypted: true,
        require_expiry: true,
        ..Default::default()
    };
    let pair = verify_license_and_machine(
        &build_lic(&signer, &lic_payload_now(&signer), true),
        &build_mach(&signer, &mach_payload_now(&signer), true),
        LICENSE_KEY,
        FINGERPRINT,
        &signer.key_set(),
        &options,
    )
    .unwrap();
    assert_eq!(pair.license.license.id.to_string(), LICENSE_ID);
}

#[test]
fn an_empty_entitlement_requirement_asks_for_nothing() {
    let signer = Signer1::new();
    let mut payload = license_payload(&signer.kid());
    payload["data"]["attributes"]
        .as_object_mut()
        .unwrap()
        .remove("entitlements");
    let pem = build_lic(&signer, &payload, true);
    let options = LicenseVerifyOptions {
        required_entitlements: Some(Vec::new()),
        ..Default::default()
    };
    tamga::checkout::license_file::verify_license_file_with_key_set_options_at(
        &pem,
        &signer.key_set(),
        Some(LICENSE_KEY),
        &options,
        NOW,
    )
    .unwrap();
}

// ── error classification ─────────────────────────────────────────────────────

#[test]
fn codes_exist_only_for_the_variants_the_contract_names() {
    assert_eq!(CheckoutError::MalformedPem.code(), None);
    assert_eq!(CheckoutError::Crypto(CryptoError::InvalidKey).code(), None);
    assert_eq!(ProofError::MalformedProof.code(), None);
    assert_eq!(ProofError::LicenseMismatch.code(), Some("LICENSE_MISMATCH"));
    assert_eq!(ProofError::ProductMismatch.code(), Some("PRODUCT_MISMATCH"));
    assert_eq!(ProofError::NotYetValid.code(), Some("PROOF_NOT_YET_VALID"));
    assert_eq!(ProofError::TooOld.code(), Some("PROOF_TOO_OLD"));
    assert_eq!(
        ProofError::LicenseSuspended.code(),
        Some("LICENSE_SUSPENDED")
    );
    assert_eq!(
        ProofError::ProofMismatch { field: "dataset" }.code(),
        Some("PROOF_MISMATCH")
    );
}

#[test]
fn an_activation_error_shows_both_failures_and_exposes_the_delete_as_its_source() {
    let rollback = TamgaError::NotFound(Box::new(
        serde_json::from_value(serde_json::json!({
            "id": "e", "status": "404", "code": "NOT_FOUND", "title": "t", "detail": "gone"
        }))
        .unwrap(),
    ));
    let error = tamga::error::ActivationError {
        code: tamga::models::validation::ValidationCode::Expired,
        detail: "expired".to_string(),
        machine_id: Some(uuid::Uuid::nil()),
        rollback_error: Some(Box::new(rollback)),
    };
    let shown = error.to_string();
    assert!(
        shown.contains("Expired") && shown.contains("expired"),
        "{shown}"
    );
    assert!(
        shown.contains("rolling back") && shown.contains("gone"),
        "{shown}"
    );
    assert!(std::error::Error::source(&error).is_some());

    let alone = tamga::error::ActivationError {
        rollback_error: None,
        ..error
    };
    assert!(std::error::Error::source(&alone).is_none());
    assert!(!alone.to_string().contains("rolling back"));
}

#[test]
fn signature_headers_know_when_none_are_present() {
    use tamga::response_signature::SignatureHeaders;
    assert!(SignatureHeaders::default().is_absent());
    assert!(!SignatureHeaders {
        signature: Some("sig1=:AA==:"),
        ..Default::default()
    }
    .is_absent());
}

// ── proof v2: a signed payload with another version ──────────────────────────

#[test]
fn a_signed_proof_with_an_unsupported_payload_version_is_refused() {
    use tamga::proof_v2::{verify_offline_proof_v2, ExpectedProofV2, MaxAge};
    let seed: Vec<u8> = (1u8..=32).collect();
    let key = ed25519_dalek::SigningKey::from_bytes(&seed.try_into().unwrap());
    let b64 = B64.encode(key.verifying_key().to_bytes());
    let keys = tamga::checkout::key_set::SigningKeySet::from_public_keys([b64]).unwrap();

    let payload = serde_json::json!({
        "v": 3, "iat": 0, "kid": "k", "account": {"id": LICENSE_ID},
        "license": {"id": LICENSE_ID, "policy_id": POLICY_ID, "product_id": PRODUCT_ID,
                     "status": "ACTIVE", "expiry": null, "suspended": false},
        "machine": {"id": MACHINE_ID, "fingerprint": FINGERPRINT}, "dataset": {}
    });
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let segment = url.encode(payload.to_string());
    let proof = format!(
        "v2.{segment}.{}",
        url.encode(key.sign(segment.as_bytes()).to_bytes())
    );
    let err = verify_offline_proof_v2(
        &proof,
        &keys,
        &ExpectedProofV2 {
            account_id: uuid::Uuid::nil(),
            machine_id: uuid::Uuid::nil(),
            fingerprint: String::new(),
            license_id: None,
            product_id: None,
            dataset: None,
        },
        MaxAge::Unlimited,
        0,
    )
    .unwrap_err();
    assert!(matches!(err, ProofError::UnsupportedVersion(3)), "{err:?}");

    // A signed payload that is not the proof shape at all.
    let segment = url.encode(b"{\"v\":2}");
    let proof = format!(
        "v2.{segment}.{}",
        url.encode(key.sign(segment.as_bytes()).to_bytes())
    );
    let err = verify_offline_proof_v2(
        &proof,
        &keys,
        &ExpectedProofV2 {
            account_id: uuid::Uuid::nil(),
            machine_id: uuid::Uuid::nil(),
            fingerprint: String::new(),
            license_id: None,
            product_id: None,
            dataset: None,
        },
        MaxAge::Unlimited,
        0,
    )
    .unwrap_err();
    assert!(matches!(err, ProofError::InvalidPayload(_)), "{err:?}");
}

// ── client edges ─────────────────────────────────────────────────────────────

fn client(server: &MockServer) -> Client {
    Client::new(
        ClientConfig::builder("acc-123", server.uri())
            .auth(AuthTransport::License("lic-abc123".to_string()))
            .max_retries(0)
            .build(),
    )
    .unwrap()
}

#[tokio::test]
async fn an_error_reply_with_an_empty_errors_array_still_surfaces() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/accounts/acc-123/machines/01936f3e-0000-7000-8000-00000000e001",
        ))
        .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({ "errors": [] })))
        .mount(&server)
        .await;
    let err = client(&server)
        .get_machine(MACHINE_ID.parse().unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("UNKNOWN"));
}

#[tokio::test]
async fn an_unusable_url_fails_signature_setup_before_anything_is_sent() {
    let keys = tamga::checkout::key_set::SigningKeySet::default();
    let config = ClientConfig::builder("acc-123", "http://exa mple.invalid")
        .auth(AuthTransport::License("lic-abc123".to_string()))
        .response_signing(tamga::response_signature::ResponseSigning::new(keys, true))
        .max_retries(0)
        .build();
    let err = Client::new(config)
        .unwrap()
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap_err();
    assert!(matches!(err, TamgaError::ResponseSignature(_)), "{err:?}");
}

#[tokio::test]
async fn an_injected_nonce_source_is_what_the_client_sends() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/accounts/acc-123/licenses/actions/validate-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    let keys = tamga::checkout::key_set::SigningKeySet::default();
    let signing = tamga::response_signature::ResponseSigning::new(keys, false)
        .with_nonce_source_for_test(|| "N".repeat(32));
    let config = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License("lic-abc123".to_string()))
        .response_signing(signing)
        .max_retries(0)
        .build();
    let _ = Client::new(config)
        .unwrap()
        .validate_by_key("lic-abc123", None)
        .await;
    let sent = server.received_requests().await.unwrap();
    let header = sent[0].headers.get("tamga-accept-signature").unwrap();
    assert_eq!(
        header.to_str().unwrap(),
        format!("algorithm=\"ed25519\"; nonce=\"{}\"", "N".repeat(32))
    );
}

#[tokio::test]
async fn an_unsigned_reply_for_an_adopted_machine_does_not_delete_it() {
    // The machine pre-existed, so an untrusted validate reply must not roll it back.
    let server = MockServer::start().await;
    let machine = serde_json::json!({
        "type": "machines", "id": MACHINE_ID,
        "attributes": {
            "license_id": LICENSE_ID, "fingerprint": "fp-abc123", "cores": null,
            "memory": null, "disk": null, "ip": null, "hostname": null, "platform": null,
            "name": null, "heartbeat_status": "ALIVE", "last_heartbeat_at": null,
            "next_heartbeat_at": null, "last_check_out_at": null, "metadata": {},
            "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
        }
    });
    Mock::given(method("POST"))
        .and(path("/v1/accounts/acc-123/machines"))
        .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
            "errors": [{"id": "e", "status": "409", "code": "FINGERPRINT_TAKEN",
                         "title": "t", "detail": "d"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts/acc-123/machines"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [machine],
            "meta": {"page": {"number": 1, "size": 100, "total": 1, "totalPages": 1}}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/accounts/acc-123/licenses/{LICENSE_ID}/actions/validate"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    let keys = tamga::checkout::key_set::SigningKeySet::default();
    let config = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License("lic-abc123".to_string()))
        .response_signing(tamga::response_signature::ResponseSigning::new(keys, true))
        .max_retries(0)
        .build();
    let err = Client::new(config)
        .unwrap()
        .activate_machine_idempotent(
            LICENSE_ID.parse().unwrap(),
            "fp-abc123",
            Default::default(),
            None,
            true,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, TamgaError::ResponseSignature(_)), "{err:?}");
    let deletes = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method == wiremock::http::Method::DELETE)
        .count();
    assert_eq!(deletes, 0);
}
