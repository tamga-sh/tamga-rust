//! Contract B5.3: `activate_machine` must not fail open.

use tamga::client::CreateMachineOptions;
use tamga::models::validation::ValidationCode;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig, TamgaError};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const LICENSE: &str = "01936f3e-0000-7000-8000-00000000b001";
const PRODUCT: &str = "01936f3e-0000-7000-8000-00000000d001";
const OTHER_PRODUCT: &str = "01936f3e-0000-7000-8000-00000000d999";
const MACHINE: &str = "01936f3e-0000-7000-8000-00000000e001";

fn machine_json() -> serde_json::Value {
    serde_json::json!({
        "type": "machines", "id": MACHINE,
        "attributes": {
            "license_id": LICENSE, "fingerprint": "fp-abc123",
            "cores": null, "memory": null, "disk": null, "ip": null, "hostname": null,
            "platform": null, "name": null, "heartbeat_status": "NOT_STARTED",
            "last_heartbeat_at": null, "next_heartbeat_at": null, "last_check_out_at": null,
            "metadata": {},
            "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
        }
    })
}

fn validation(product: &str, valid: bool, code: &str) -> serde_json::Value {
    serde_json::json!({
        "data": {
            "type": "licenses", "id": LICENSE,
            "attributes": {
                "policy_id": "01936f3e-0000-7000-8000-00000000c001", "product_id": product,
                "name": null, "key": "lic-abc123", "status": "ACTIVE", "expiry": null,
                "suspended": false, "protected": false, "scheme": null,
                "encrypted": false, "strict": false, "floating": false,
                "max_machines": 1, "max_users": null,
                "last_validated_at": null, "last_check_in_at": null, "last_check_out_at": null,
                "machines_count": 1, "metadata": {},
                "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
            }
        },
        "meta": { "ts": "2026-01-01T00:00:00Z", "valid": valid, "detail": "server detail", "code": code }
    })
}

async fn mount_create(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/accounts/acc-123/machines"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "data": machine_json()
        })))
        .mount(server)
        .await;
}

async fn mount_validate(server: &MockServer, template: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/accounts/acc-123/licenses/{LICENSE}/actions/validate"
        )))
        .respond_with(template)
        .mount(server)
        .await;
}

async fn mount_delete(server: &MockServer, template: ResponseTemplate) {
    Mock::given(method("DELETE"))
        .and(path(format!("/v1/accounts/acc-123/machines/{MACHINE}")))
        .respond_with(template)
        .mount(server)
        .await;
}

async fn deletes(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method == wiremock::http::Method::DELETE)
        .count()
}

fn client(server: &MockServer, pin: Option<&str>) -> Client {
    let mut builder = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License("lic-abc123".to_string()))
        .max_retries(0);
    if let Some(pin) = pin {
        builder = builder.product_id(pin.parse().unwrap());
    }
    Client::new(builder.build()).unwrap()
}

async fn activate(
    client: &Client,
) -> Result<tamga::models::validation::ValidationResult, TamgaError> {
    client
        .activate_machine(
            LICENSE.parse().unwrap(),
            "fp-abc123",
            CreateMachineOptions::default(),
            None,
            // Ignored: rollback is unconditional.
            false,
        )
        .await
}

fn refusal(err: TamgaError) -> Box<tamga::error::ActivationError> {
    match err {
        TamgaError::ActivationRefused(refusal) => refusal,
        other => panic!("expected ActivationRefused, got {other:?}"),
    }
}

#[tokio::test]
async fn a_valid_verdict_keeps_the_machine() {
    let server = MockServer::start().await;
    mount_create(&server).await;
    mount_validate(
        &server,
        ResponseTemplate::new(200).set_body_json(validation(PRODUCT, true, "VALID")),
    )
    .await;
    let result = activate(&client(&server, Some(PRODUCT))).await.unwrap();
    assert!(result.meta.valid);
    assert_eq!(deletes(&server).await, 0);
}

#[tokio::test]
async fn a_product_scope_mismatch_rolls_the_machine_back() {
    // The server (an old one) says VALID; the client-side assertion overrides.
    let server = MockServer::start().await;
    mount_create(&server).await;
    mount_validate(
        &server,
        ResponseTemplate::new(200).set_body_json(validation(OTHER_PRODUCT, true, "VALID")),
    )
    .await;
    mount_delete(&server, ResponseTemplate::new(204)).await;

    let refused = refusal(activate(&client(&server, Some(PRODUCT))).await.unwrap_err());
    assert_eq!(refused.code, ValidationCode::ProductScopeMismatch);
    assert_eq!(refused.machine_id, Some(MACHINE.parse().unwrap()));
    assert!(refused.rollback_error.is_none());
    assert_eq!(deletes(&server).await, 1);
}

#[tokio::test]
async fn suspended_and_expired_verdicts_roll_the_machine_back() {
    for (code, expected) in [
        ("SUSPENDED", ValidationCode::Suspended),
        ("EXPIRED", ValidationCode::Expired),
        ("OVERDUE", ValidationCode::Overdue),
        (
            "A_CODE_FROM_THE_FUTURE",
            ValidationCode::Unknown("A_CODE_FROM_THE_FUTURE".into()),
        ),
    ] {
        let server = MockServer::start().await;
        mount_create(&server).await;
        mount_validate(
            &server,
            ResponseTemplate::new(200).set_body_json(validation(PRODUCT, false, code)),
        )
        .await;
        mount_delete(&server, ResponseTemplate::new(204)).await;

        let refused = refusal(activate(&client(&server, None)).await.unwrap_err());
        assert_eq!(refused.code, expected);
        assert_eq!(refused.detail, "server detail");
        assert_eq!(deletes(&server).await, 1, "{code}");
    }
}

#[tokio::test]
async fn a_failed_rollback_is_reported_with_the_original_refusal() {
    let server = MockServer::start().await;
    mount_create(&server).await;
    mount_validate(
        &server,
        ResponseTemplate::new(200).set_body_json(validation(PRODUCT, false, "EXPIRED")),
    )
    .await;
    mount_delete(
        &server,
        ResponseTemplate::new(500).set_body_json(serde_json::json!({
            "errors": [{
                "id": "e1", "status": "500", "code": "INTERNAL_SERVER_ERROR",
                "title": "Internal Server Error", "detail": "delete failed"
            }]
        })),
    )
    .await;

    let err = activate(&client(&server, None)).await.unwrap_err();
    assert!(
        matches!(err, TamgaError::ActivationRollbackFailed(_)),
        "{err:?}"
    );
    let TamgaError::ActivationRollbackFailed(refused) = err else {
        unreachable!()
    };
    assert_eq!(refused.code, ValidationCode::Expired);
    let rollback = refused
        .rollback_error
        .as_deref()
        .expect("the delete failure is carried");
    assert!(matches!(rollback, TamgaError::InternalServerError(_)));
    let shown = refused.to_string();
    assert!(
        shown.contains("Expired") && shown.contains("rolling back"),
        "{shown}"
    );
}

#[tokio::test]
async fn a_failed_validate_call_surfaces_the_error_and_leaves_the_machine() {
    // The verdict is unknown, so nothing is deleted; the error is not hidden.
    let server = MockServer::start().await;
    mount_create(&server).await;
    mount_validate(
        &server,
        ResponseTemplate::new(500).set_body_json(serde_json::json!({
            "errors": [{
                "id": "e1", "status": "500", "code": "INTERNAL_SERVER_ERROR",
                "title": "Internal Server Error", "detail": "boom"
            }]
        })),
    )
    .await;
    let err = activate(&client(&server, None)).await.unwrap_err();
    assert!(matches!(err, TamgaError::InternalServerError(_)), "{err:?}");
    assert_eq!(deletes(&server).await, 0);
}

#[tokio::test]
async fn a_non_limit_create_failure_propagates_unchanged() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/accounts/acc-123/machines"))
        .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
            "errors": [{
                "id": "e1", "status": "409", "code": "FINGERPRINT_TAKEN",
                "title": "Conflict", "detail": "taken"
            }]
        })))
        .mount(&server)
        .await;
    let err = activate(&client(&server, None)).await.unwrap_err();
    assert!(matches!(err, TamgaError::FingerprintTaken(_)));
}

// ── an untrusted validate reply ──────────────────────────────────────────────

fn signing_client(server: &MockServer) -> Client {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/ml-dsa/response-signature.json")).unwrap();
    let keys = tamga::checkout::key_set::SigningKeySet::from_public_keys([vectors
        ["public_key_b64"]
        .as_str()
        .unwrap()])
    .unwrap();
    Client::new(
        ClientConfig::builder("acc-123", server.uri())
            .auth(AuthTransport::License("lic-abc123".to_string()))
            .response_signing(tamga::response_signature::ResponseSigning::new(keys, true))
            .max_retries(0)
            .build(),
    )
    .unwrap()
}

#[tokio::test]
async fn an_unsigned_reply_under_required_signing_rolls_the_machine_back() {
    let server = MockServer::start().await;
    mount_create(&server).await;
    mount_validate(
        &server,
        ResponseTemplate::new(200).set_body_json(validation(PRODUCT, true, "VALID")),
    )
    .await;
    mount_delete(&server, ResponseTemplate::new(204)).await;
    let err = activate(&signing_client(&server)).await.unwrap_err();
    assert!(matches!(err, TamgaError::ResponseSignature(_)), "{err:?}");
    assert_eq!(
        deletes(&server).await,
        1,
        "the seat must not be left behind"
    );
}

#[tokio::test]
async fn a_failed_rollback_after_an_untrusted_reply_is_reported_with_the_machine_id() {
    let server = MockServer::start().await;
    mount_create(&server).await;
    mount_validate(
        &server,
        ResponseTemplate::new(200).set_body_json(validation(PRODUCT, true, "VALID")),
    )
    .await;
    mount_delete(&server, ResponseTemplate::new(500)).await;
    let err = activate(&signing_client(&server)).await.unwrap_err();
    let TamgaError::ActivationRollbackFailed(refused) = err else {
        panic!("expected ActivationRollbackFailed, got {err:?}");
    };
    assert_eq!(
        refused.code,
        ValidationCode::Unknown("RESPONSE_SIGNATURE_MISSING".to_string())
    );
    assert_eq!(refused.machine_id, Some(MACHINE.parse().unwrap()));
    assert!(refused.rollback_error.is_some());
}

#[tokio::test]
async fn heartbeat_not_started_keeps_the_machine() {
    // A machine created a moment ago cannot have pinged yet, so a policy that
    // requires heartbeats says this on every fresh activation.
    let server = MockServer::start().await;
    mount_create(&server).await;
    mount_validate(
        &server,
        ResponseTemplate::new(200).set_body_json(validation(
            PRODUCT,
            false,
            "HEARTBEAT_NOT_STARTED",
        )),
    )
    .await;
    mount_delete(&server, ResponseTemplate::new(204)).await;
    let result = activate(&client(&server, None)).await.unwrap();
    assert_eq!(result.meta.code, ValidationCode::HeartbeatNotStarted);
    assert_eq!(deletes(&server).await, 0, "the machine is kept");
}

#[tokio::test]
async fn heartbeat_dead_still_rolls_back() {
    let server = MockServer::start().await;
    mount_create(&server).await;
    mount_validate(
        &server,
        ResponseTemplate::new(200).set_body_json(validation(PRODUCT, false, "HEARTBEAT_DEAD")),
    )
    .await;
    mount_delete(&server, ResponseTemplate::new(204)).await;
    let refused = refusal(activate(&client(&server, None)).await.unwrap_err());
    assert_eq!(refused.code, ValidationCode::HeartbeatDead);
    assert_eq!(deletes(&server).await, 1);
}

#[tokio::test]
async fn a_reply_without_a_product_id_under_a_product_pin_rolls_back() {
    // Fail-closed scope assertion: the id is absent, so nothing proves a match.
    let server = MockServer::start().await;
    mount_create(&server).await;
    let mut body = validation(PRODUCT, true, "VALID");
    body["data"]["attributes"]
        .as_object_mut()
        .unwrap()
        .remove("product_id");
    mount_validate(&server, ResponseTemplate::new(200).set_body_json(body)).await;
    mount_delete(&server, ResponseTemplate::new(204)).await;
    let refused = refusal(activate(&client(&server, Some(PRODUCT))).await.unwrap_err());
    assert_eq!(refused.code, ValidationCode::ProductScopeMismatch);
    assert_eq!(deletes(&server).await, 1);
}

#[tokio::test]
async fn idempotent_activation_also_keeps_a_machine_on_heartbeat_not_started() {
    let server = MockServer::start().await;
    mount_create(&server).await;
    mount_validate(
        &server,
        ResponseTemplate::new(200).set_body_json(validation(
            PRODUCT,
            false,
            "HEARTBEAT_NOT_STARTED",
        )),
    )
    .await;
    mount_delete(&server, ResponseTemplate::new(204)).await;
    let activation = client(&server, None)
        .activate_machine_idempotent(
            LICENSE.parse().unwrap(),
            "fp-abc123",
            CreateMachineOptions::default(),
            None,
            true,
        )
        .await
        .unwrap();
    assert!(activation.machine.is_some());
    assert_eq!(deletes(&server).await, 0);
}
