//! The `testing` feature as an integrating application sees it: only the public
//! `tamga::testing` surface, a mocked server, and the SDK's public verifiers.
//! Run with `cargo test --features testing`.

use tamga::checkout::license_file::verify_license_file_with_key_set_options_at;
use tamga::checkout::options::LicenseVerifyOptions;
use tamga::checkout::pair::verify_license_and_machine_at;
use tamga::proof_v3::{verify_offline_proof_v3, MaxAge};
use tamga::response_signature::ResponseSigning;
use tamga::testing::{
    encrypted_license_file, encrypted_machine_file, key_set, offline_proof_v3,
    signed_validation_response, signing_keys_document, validation_body, LicensePayload,
    MachinePayload, ProofPayload, SignedResponse, TestKey,
};
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const NOW: i64 = 1_800_000_000;

/// Answers a validate call with a reply signed for the nonce it carries.
struct SigningResponder {
    key: TestKey,
    license: LicensePayload,
}

impl Respond for SigningResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let accept = request
            .headers
            .get("tamga-accept-signature")
            .expect("the client asks for a signed reply")
            .to_str()
            .unwrap();
        let nonce = accept
            .split("nonce=\"")
            .nth(1)
            .unwrap()
            .trim_end_matches('"');
        let mut reply = SignedResponse::new(
            validation_body(&self.license, true, "VALID", unix_now()),
            nonce,
        );
        reply.method = request.method.as_str().to_string();
        reply.path = request.url.path().to_string();
        reply.request_body = Some(request.body.clone());
        reply.created = unix_now();
        ResponseTemplate::new(200).set_body_raw(
            signed_validation_response(&self.key, &reply).into_bytes(),
            "application/vnd.api+json",
        )
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn an_application_can_test_its_offline_licence_check_end_to_end() {
    let key = TestKey::from_seed(&[42u8; tamga::testing::SEED_LEN]);
    let keys = key_set(&[&key], &[]);
    let licence = LicensePayload::issued_at(NOW);
    let machine = MachinePayload::issued_at(NOW);
    let lic = encrypted_license_file(&key, &licence);
    let mach = encrypted_machine_file(&key, &machine, &licence.key);

    let options = LicenseVerifyOptions {
        expected_product_id: Some(licence.product_id),
        require_encrypted: true,
        require_expiry: true,
        ..Default::default()
    };
    let pair = verify_license_and_machine_at(
        &lic,
        &mach,
        &licence.key,
        &machine.fingerprint,
        &keys,
        &options,
        NOW,
    )
    .unwrap();
    assert_eq!(pair.license.license.id, licence.id);
    assert_eq!(pair.machine.machine.id, machine.id);

    // The application's gating on entitlements works on the signed payload.
    let gated = LicenseVerifyOptions {
        required_entitlements: Some(vec!["enterprise".to_string()]),
        ..Default::default()
    };
    assert!(verify_license_file_with_key_set_options_at(
        &lic,
        &keys,
        Some(&licence.key),
        &gated,
        NOW
    )
    .is_err());

    // A seed is a fixture: the same key, the same pinned public key.
    assert_eq!(
        TestKey::from_seed(&[42u8; tamga::testing::SEED_LEN]).public_b64(),
        key.public_b64()
    );

    let proof_payload = ProofPayload::issued_at(NOW);
    let proof = offline_proof_v3(&key, &proof_payload);
    assert!(verify_offline_proof_v3(
        &proof,
        &keys,
        &proof_payload.expected(),
        MaxAge::Seconds(60),
        NOW
    )
    .is_ok());
}

#[tokio::test]
async fn the_client_verifies_a_signed_reply_and_fetches_a_key_set_with_a_retired_key() {
    let server = MockServer::start().await;
    let active = TestKey::generate();
    let retired = TestKey::generate();
    let licence = LicensePayload::now();

    Mock::given(method("POST"))
        .and(path("/v1/accounts/acc-123/licenses/actions/validate-key"))
        .respond_with(SigningResponder {
            key: TestKey::from_seed(&[1u8; 32]),
            license: licence.clone(),
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts/acc-123/signing-keys"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(signing_keys_document(&[&active], &[&retired])),
        )
        .mount(&server)
        .await;

    // The signer behind the mocked server is the pinned key of the client.
    let signer = TestKey::from_seed(&[1u8; 32]);
    let config = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License(licence.key.clone()))
        .response_signing(ResponseSigning::new(key_set(&[&signer], &[]), true))
        .build();
    let client = Client::new(config).unwrap();
    let validation = client.validate_by_key(&licence.key, None).await.unwrap();
    assert!(validation.meta.valid);

    // A client that pins a key the server does not sign with refuses the reply.
    let config = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License(licence.key.clone()))
        .response_signing(ResponseSigning::new(key_set(&[&active], &[]), true))
        .build();
    assert!(Client::new(config)
        .unwrap()
        .validate_by_key(&licence.key, None)
        .await
        .is_err());

    // The fetched set holds both keys; the retired one still verifies files.
    let keys = Client::new(
        ClientConfig::builder("acc-123", server.uri())
            .auth(AuthTransport::Bearer("tok".to_string()))
            .build(),
    )
    .unwrap()
    .signing_key_set()
    .await
    .unwrap();
    assert_eq!(keys.len(), 2);
    let old_file = tamga::testing::license_file(&retired, &LicensePayload::issued_at(NOW));
    assert!(
        tamga::checkout::license_file::verify_license_file_with_key_set_at(
            &old_file, &keys, None, NOW
        )
        .is_ok()
    );
}
