//! `activate_machine` writes the fingerprint descriptor to
//! `metadata.fingerprint` and refuses a caller who already uses that key.

use serde_json::{json, Value};
use tamga::client::CreateMachineOptions;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig, TamgaError};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const LICENSE: &str = "01936f3e-0000-7000-8000-00000000b001";
const PRODUCT: &str = "01936f3e-0000-7000-8000-00000000d001";
const MACHINE: &str = "01936f3e-0000-7000-8000-00000000e001";

fn machine_json() -> Value {
    json!({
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

fn valid_verdict() -> Value {
    json!({
        "data": {
            "type": "licenses", "id": LICENSE,
            "attributes": {
                "policy_id": "01936f3e-0000-7000-8000-00000000c001", "product_id": PRODUCT,
                "name": null, "key": "lic-abc123", "status": "ACTIVE", "expiry": null,
                "suspended": false, "protected": false, "scheme": null,
                "encrypted": false, "strict": false, "floating": false,
                "max_machines": 1, "max_users": null,
                "last_validated_at": null, "last_check_in_at": null, "last_check_out_at": null,
                "machines_count": 1, "metadata": {},
                "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
            }
        },
        "meta": { "ts": "2026-01-01T00:00:00Z", "valid": true, "detail": "ok", "code": "VALID" }
    })
}

async fn server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/accounts/acc-123/machines"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "data": machine_json() })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/accounts/acc-123/licenses/{LICENSE}/actions/validate"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(valid_verdict()))
        .mount(&server)
        .await;
    server
}

fn client(server: &MockServer) -> Client {
    Client::new(
        ClientConfig::builder("acc-123", server.uri())
            .auth(AuthTransport::License("lic-abc123".to_string()))
            .max_retries(0)
            .build(),
    )
    .unwrap()
}

/// The `metadata` of the one `POST /machines` the server saw.
async fn sent_metadata(server: &MockServer) -> Value {
    let requests = server.received_requests().await.unwrap();
    let create = requests
        .iter()
        .find(|r| r.url.path().ends_with("/machines"))
        .expect("a create request");
    let body: Value = serde_json::from_slice(&create.body).unwrap();
    body["data"]["attributes"]["metadata"].clone()
}

fn options_with(metadata: Value) -> CreateMachineOptions {
    CreateMachineOptions {
        metadata: Some(metadata),
        ..CreateMachineOptions::default()
    }
}

#[tokio::test]
async fn a_string_fingerprint_is_described_as_custom_next_to_the_callers_metadata() {
    let server = server().await;
    client(&server)
        .activate_machine(
            LICENSE.parse().unwrap(),
            "fp-abc123",
            options_with(json!({ "team": "core" })),
            None,
            false,
        )
        .await
        .unwrap();

    assert_eq!(
        sent_metadata(&server).await,
        json!({ "team": "core", "fingerprint": { "scheme": "custom" } })
    );
}

#[tokio::test]
async fn a_computed_string_passed_by_reference_still_compiles_and_activates() {
    let server = server().await;
    let fingerprint = tamga::fingerprint::compute([("machine-id", "abc123")]).unwrap();
    client(&server)
        .activate_machine(
            LICENSE.parse().unwrap(),
            &fingerprint,
            CreateMachineOptions::default(),
            None,
            false,
        )
        .await
        .unwrap();

    assert_eq!(
        sent_metadata(&server).await,
        json!({ "fingerprint": { "scheme": "custom" } })
    );
}

#[tokio::test]
async fn a_caller_owned_fingerprint_key_is_refused_before_anything_is_sent() {
    let server = server().await;
    let err = client(&server)
        .activate_machine(
            LICENSE.parse().unwrap(),
            "fp-abc123",
            options_with(json!({ "fingerprint": "mine" })),
            None,
            false,
        )
        .await
        .unwrap_err();

    let TamgaError::Api(api) = err else {
        panic!("expected a client-side Api refusal, got {err:?}");
    };
    assert_eq!(api.code, "FINGERPRINT_METADATA_RESERVED");
    assert_eq!(api.id, "client");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn the_idempotent_variant_writes_and_guards_the_same_key() {
    let server = server().await;
    let client = client(&server);

    let refused = client
        .activate_machine_idempotent(
            LICENSE.parse().unwrap(),
            "fp-abc123",
            options_with(json!({ "fingerprint": null })),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, TamgaError::Api(ref api) if api.code == "FINGERPRINT_METADATA_RESERVED")
    );
    assert!(server.received_requests().await.unwrap().is_empty());

    client
        .activate_machine_idempotent(
            LICENSE.parse().unwrap(),
            "fp-abc123",
            CreateMachineOptions::default(),
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        sent_metadata(&server).await,
        json!({ "fingerprint": { "scheme": "custom" } })
    );
}

#[tokio::test]
async fn non_object_metadata_is_refused_with_its_own_code_before_any_request() {
    let server = server().await;
    for bad in [
        json!(["x"]),
        json!([]),
        json!("fingerprint"),
        json!(""),
        json!(7),
        json!(0),
        json!(true),
    ] {
        let err = client(&server)
            .activate_machine(
                LICENSE.parse().unwrap(),
                "fp-abc123",
                options_with(bad.clone()),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, TamgaError::Api(ref api) if api.code == "METADATA_NOT_AN_OBJECT"),
            "{bad}: {err:?}"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[cfg(feature = "hardware-fingerprint")]
#[test]
fn the_client_namespaces_detection_by_its_account_id_and_refuses_a_slug() {
    use tamga::fingerprint::hardware::DetectError;

    let slug = Client::new(
        ClientConfig::builder("acc-123", "api.tamga.sh")
            .auth(AuthTransport::License("lic-abc123".to_string()))
            .build(),
    )
    .unwrap();
    assert_eq!(slug.detector().unwrap_err(), DetectError::InvalidNamespace);
    assert_eq!(
        slug.detect_fingerprint().unwrap_err(),
        DetectError::InvalidNamespace
    );

    let uuid = Client::new(
        ClientConfig::builder("0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40", "api.tamga.sh")
            .auth(AuthTransport::License("lic-abc123".to_string()))
            .build(),
    )
    .unwrap();
    assert!(uuid.detector().is_ok());
}

/// Every shape of text argument that reached the old `&str` parameter by deref
/// coercion still compiles and sends the same fingerprint, for both activation
/// methods. A generic `impl Into<..>` parameter coerces nothing, so each shape
/// needs an impl; this is the compile-time proof that none was lost.
macro_rules! every_text_form_activates {
    ($method:ident) => {{
        use std::borrow::Cow;
        use std::rc::Rc;
        use std::sync::Arc;

        const FP: &str = "fp-form";
        let server = server().await;
        let client = client(&server);
        let license: uuid::Uuid = LICENSE.parse().unwrap();
        let opts = CreateMachineOptions::default;

        let owned = String::from(FP);
        let mut owned_mut = String::from(FP);
        let cow: Cow<'static, str> = Cow::Borrowed(FP);
        let boxed: Box<str> = Box::from(FP);
        let arc: Arc<str> = Arc::from(FP);
        let rc: Rc<str> = Rc::from(FP);
        let strs = [FP];

        client.$method(license, FP, opts(), None, false).await.unwrap();
        client.$method(license, owned.clone(), opts(), None, false).await.unwrap();
        client.$method(license, &owned, opts(), None, false).await.unwrap();
        client.$method(license, &owned[..], opts(), None, false).await.unwrap();
        client.$method(license, &mut owned_mut, opts(), None, false).await.unwrap();
        client.$method(license, &cow, opts(), None, false).await.unwrap();
        client.$method(license, &boxed, opts(), None, false).await.unwrap();
        client.$method(license, &arc, opts(), None, false).await.unwrap();
        client.$method(license, &rc, opts(), None, false).await.unwrap();
        for text in strs.iter() {
            // `text` is a `&&str`.
            client.$method(license, text, opts(), None, false).await.unwrap();
        }
        client.$method(license, &&FP, opts(), None, false).await.unwrap();

        let creates: Vec<Value> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with("/machines"))
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(creates.len(), 11);
        for body in creates {
            assert_eq!(body["data"]["attributes"]["fingerprint"], FP);
            assert_eq!(
                body["data"]["attributes"]["metadata"],
                json!({ "fingerprint": { "scheme": "custom" } })
            );
        }
    }};
}

#[tokio::test]
async fn every_text_form_that_compiled_before_still_activates() {
    every_text_form_activates!(activate_machine);
}

#[tokio::test]
async fn every_text_form_still_activates_idempotently() {
    every_text_form_activates!(activate_machine_idempotent);
}
