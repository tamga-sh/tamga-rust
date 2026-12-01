//! Errors are classified by the response `code`, never by a hard-coded HTTP
//! status (contract notes of 2026-12-01), and signed requests ask for an
//! unencoded body so the digest covers the bytes the SDK receives.

use tamga::checkout::key_set::SigningKeySet;
use tamga::response_signature::ResponseSigning;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig, TamgaError};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const VALIDATE_KEY: &str = "/v1/accounts/acc-123/licenses/actions/validate-key";

fn error_body(status: u16, code: &str) -> serde_json::Value {
    serde_json::json!({ "errors": [{
        "id": "e1", "status": status.to_string(), "code": code,
        "title": "t", "detail": "a fixed detail that never quotes the body"
    }]})
}

fn client(server: &MockServer, signing: Option<ResponseSigning>) -> Client {
    let mut builder = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License("lic-abc123".to_string()))
        .max_retries(0);
    if let Some(signing) = signing {
        builder = builder.response_signing(signing);
    }
    Client::new(builder.build()).unwrap()
}

async fn answer_validate_key(server: &MockServer, status: u16, code: &str) {
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(ResponseTemplate::new(status).set_body_json(error_body(status, code)))
        .mount(server)
        .await;
}

#[tokio::test]
async fn licence_state_codes_map_to_the_same_typed_error_at_401_and_422() {
    for status in [401u16, 422] {
        for (code, expect_suspended) in [("LICENSE_SUSPENDED", true), ("LICENSE_EXPIRED", false)] {
            let server = MockServer::start().await;
            answer_validate_key(&server, status, code).await;
            let err = client(&server, None)
                .validate_by_key("lic-abc123", None)
                .await
                .unwrap_err();
            let typed = matches!(
                (&err, expect_suspended),
                (TamgaError::LicenseSuspended(_), true) | (TamgaError::LicenseExpired(_), false)
            );
            assert!(typed, "{code} at {status}: {err:?}");
            assert_eq!(err.code(), Some(code));
            assert!(err.license_auth_failure().is_some(), "{code} at {status}");
        }
    }
}

#[tokio::test]
async fn a_rejected_validate_key_body_is_body_invalid_whatever_the_status() {
    // The server answers 422 BODY_INVALID; nothing here may assume 400, and the
    // classification must not depend on the number.
    for status in [422u16, 400] {
        let server = MockServer::start().await;
        answer_validate_key(&server, status, "BODY_INVALID").await;
        let err = client(&server, None)
            .validate_by_key("lic-abc123", None)
            .await
            .unwrap_err();
        assert!(matches!(err, TamgaError::Api(_)), "{err:?}");
        assert_eq!(err.code(), Some("BODY_INVALID"), "status {status}");
        assert!(err.is_body_invalid(), "status {status}");
        // The fixed detail is passed through; the SDK adds nothing from the request.
        assert!(!err.to_string().contains("lic-abc123"));
    }
}

#[tokio::test]
async fn a_missing_signing_key_is_a_clear_error_even_when_signing_is_not_required() {
    // The account cannot sign: the server answers 422 and never an unsigned 200.
    // With `require = false` that must still be an error, not a silent downgrade
    // and not a signature failure.
    for require in [false, true] {
        let server = MockServer::start().await;
        answer_validate_key(&server, 422, "SIGNING_KEY_MISSING").await;
        let signing = ResponseSigning::new(SigningKeySet::default(), require);
        let err = client(&server, Some(signing))
            .validate_by_key("lic-abc123", None)
            .await
            .unwrap_err();
        assert!(
            !matches!(err, TamgaError::ResponseSignature(_)),
            "require={require}: {err:?}"
        );
        assert!(err.is_signing_key_missing(), "require={require}: {err:?}");
        assert_eq!(err.code(), Some("SIGNING_KEY_MISSING"));
    }
}

#[test]
fn the_classifiers_are_false_for_other_errors() {
    let other = TamgaError::Api(Box::new(
        serde_json::from_value(error_body(422, "SOMETHING_ELSE")["errors"][0].clone()).unwrap(),
    ));
    assert!(!other.is_signing_key_missing() && !other.is_body_invalid());
    let none = TamgaError::Json(serde_json::from_str::<u8>("x").unwrap_err());
    assert!(!none.is_signing_key_missing() && !none.is_body_invalid());
}

#[tokio::test]
async fn signed_requests_ask_for_an_unencoded_body() {
    // Signed replies carry no content-coding, so the digest covers exactly the
    // received bytes. Say so explicitly, so a build in which another crate has
    // enabled reqwest's gzip/brotli/deflate does not advertise them.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    let signing = ResponseSigning::new(SigningKeySet::default(), false);
    let _ = client(&server, Some(signing))
        .validate_by_key("lic-abc123", None)
        .await;
    let requests = server.received_requests().await.unwrap();
    let encoding = requests[0].headers.get("accept-encoding");
    assert_eq!(encoding.map(|v| v.to_str().unwrap()), Some("identity"));
}

#[tokio::test]
async fn the_http_stack_has_no_transparent_decompression() {
    // A body the server labelled gzip is handed over as is: the build enables none
    // of reqwest's decoders, so a signature is checked over the received bytes.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/health"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
                .set_body_raw(b"not-actually-gzip".to_vec(), "text/plain"),
        )
        .mount(&server)
        .await;
    let response = reqwest::Client::new()
        .get(format!("{}/v1/health", server.uri()))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        b"not-actually-gzip"
    );
}
