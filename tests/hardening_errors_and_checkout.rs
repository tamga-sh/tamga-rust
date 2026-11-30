//! Server codes modelled as typed errors, the checkout `encrypt` default,
//! `proof_v2` on the generate response, and the 422/401 classification.

use tamga::transport::{AuthTransport, BasicAuth};
use tamga::{Client, ClientConfig, TamgaError};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const LICENSE: &str = "01936f3e-0000-7000-8000-00000000b001";
const MACHINE: &str = "01936f3e-0000-7000-8000-00000000e001";

fn client(server: &MockServer, auth: AuthTransport) -> Client {
    Client::new(
        ClientConfig::builder("acc-123", server.uri())
            .auth(auth)
            .max_retries(0)
            .build(),
    )
    .unwrap()
}

fn error_body(status: &str, code: &str) -> serde_json::Value {
    serde_json::json!({ "errors": [{
        "id": "e1", "status": status, "code": code, "title": "t", "detail": "d"
    }]})
}

#[tokio::test]
async fn the_three_new_server_codes_parse_into_typed_errors() {
    for (code, status) in [
        ("ENCRYPTION_REQUIRED", 422u16),
        ("LICENSE_SUSPENDED", 422),
        ("LICENSE_EXPIRED", 422),
        ("LICENSE_SUSPENDED", 401),
        ("LICENSE_EXPIRED", 401),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/accounts/acc-123/licenses/{LICENSE}/actions/check-out"
            )))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(error_body(&status.to_string(), code)),
            )
            .mount(&server)
            .await;
        let err = client(&server, AuthTransport::License("k".into()))
            .check_out_license(LICENSE.parse().unwrap(), true, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some(code));
        match (code, &err) {
            ("ENCRYPTION_REQUIRED", TamgaError::EncryptionRequired(_))
            | ("LICENSE_SUSPENDED", TamgaError::LicenseSuspended(_))
            | ("LICENSE_EXPIRED", TamgaError::LicenseExpired(_)) => {}
            _ => panic!("{code} {status}: wrong variant {err:?}"),
        }
        // The auth-gate classifier keeps working for the 401 forms.
        if status == 401 {
            assert!(err.license_auth_failure().is_some());
        }
    }
}

#[tokio::test]
async fn licence_key_auth_checks_out_encrypted_by_default() {
    for auth in [
        AuthTransport::License("k".into()),
        AuthTransport::Basic(BasicAuth::LicenseKey("k".into())),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/accounts/acc-123/licenses/{LICENSE}/actions/check-out"
            )))
            .and(query_param("encrypt", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_string("pem"))
            .expect(1)
            .mount(&server)
            .await;
        client(&server, auth)
            .check_out_license(LICENSE.parse().unwrap(), None, None)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn other_credentials_default_to_plain_and_an_explicit_choice_is_honoured() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v1/accounts/acc-123/machines/{MACHINE}/actions/check-out"
        )))
        .and(query_param("encrypt", "false"))
        .respond_with(ResponseTemplate::new(200).set_body_string("pem"))
        .expect(2)
        .mount(&server)
        .await;
    let vendor = client(&server, AuthTransport::Bearer("t".into()));
    vendor
        .check_out_machine(MACHINE.parse().unwrap(), None, None)
        .await
        .unwrap();
    vendor
        .check_out_machine(MACHINE.parse().unwrap(), false, None)
        .await
        .unwrap();

    // An explicit `false` under licence-key auth is sent as asked and the
    // server's 422 is what the caller sees.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v1/accounts/acc-123/licenses/{LICENSE}/actions/check-out"
        )))
        .and(query_param("encrypt", "false"))
        .respond_with(
            ResponseTemplate::new(422).set_body_json(error_body("422", "ENCRYPTION_REQUIRED")),
        )
        .expect(1)
        .mount(&server)
        .await;
    let err = client(&server, AuthTransport::License("k".into()))
        .check_out_license(LICENSE.parse().unwrap(), false, None)
        .await
        .unwrap_err();
    assert!(matches!(err, TamgaError::EncryptionRequired(_)));
}

#[tokio::test]
async fn json_checkout_helpers_default_to_encrypted_under_licence_key_auth() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/accounts/acc-123/licenses/{LICENSE}/actions/check-out"
        )))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "meta": { "encrypt": true, "ttl": 3600 }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "id": LICENSE, "type": "license-files",
                "attributes": {
                    "certificate": "pem", "algorithm": "aes-256-gcm+ed25519+v2",
                    "includes": [], "ttl": 3600, "expiry": null,
                    "issued": "2026-01-01T00:00:00Z"
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    client(&server, AuthTransport::License("k".into()))
        .check_out_license_json(LICENSE.parse().unwrap(), None, Some(3600))
        .await
        .unwrap();
}

#[tokio::test]
async fn generate_offline_proofs_returns_proof_v2_and_tolerates_its_absence() {
    let machine = serde_json::json!({
        "type": "machines", "id": MACHINE,
        "attributes": {
            "fingerprint": "fp", "cores": null, "memory": null, "disk": null, "ip": null,
            "hostname": null, "platform": null, "name": null,
            "heartbeat_status": "ALIVE", "last_heartbeat_at": null,
            "next_heartbeat_at": null, "last_check_out_at": null, "metadata": {},
            "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
        }
    });
    for (meta, expected_v2) in [
        (
            serde_json::json!({"proof": "v1x0.AAAA", "proof_v2": "v2.a.b"}),
            Some("v2.a.b"),
        ),
        (serde_json::json!({"proof": "v1x0.AAAA"}), None),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/accounts/acc-123/machines/{MACHINE}/actions/generate-offline-proof"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "data": machine, "meta": meta })),
            )
            .mount(&server)
            .await;
        let c = client(&server, AuthTransport::Bearer("t".into()));
        let proofs = c
            .generate_offline_proofs(MACHINE.parse().unwrap(), None)
            .await
            .unwrap();
        assert_eq!(proofs.proof, "v1x0.AAAA");
        assert_eq!(proofs.proof_v2.as_deref(), expected_v2);
        // The old method still returns the v1 pair.
        let (_, v1) = c
            .generate_offline_proof(MACHINE.parse().unwrap(), None)
            .await
            .unwrap();
        assert_eq!(v1, "v1x0.AAAA");
    }
}
