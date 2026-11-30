//! Contract A5/B5: signed validation replies, verified against the shared
//! golden vectors and against replies this file signs with the vector key.

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use tamga::checkout::key_set::SigningKeySet;
use tamga::error::TamgaError;
use tamga::models::validation::ValidationCode;
use tamga::response_signature::{
    verify_response_signature, ResponseSignatureError, ResponseSigning, SignatureHeaders,
};
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const ACCOUNT: &str = "01936f3e-0000-7000-8000-00000000a001";
const LICENSE: &str = "01936f3e-0000-7000-8000-00000000b001";
const POLICY: &str = "01936f3e-0000-7000-8000-00000000c001";
const PRODUCT: &str = "01936f3e-0000-7000-8000-00000000d001";
const OTHER_PRODUCT: &str = "01936f3e-0000-7000-8000-00000000d999";
const CREATED: i64 = 1_764_460_800;
const TS: &str = "2025-11-30T00:00:00.000Z";

fn vectors() -> serde_json::Value {
    let raw = include_str!("fixtures/security-hardening/response-signature.json");
    serde_json::from_str(raw).unwrap()
}

fn vector_keys(v: &serde_json::Value) -> SigningKeySet {
    SigningKeySet::from_public_keys([v["public_key_b64"].as_str().unwrap()]).unwrap()
}

fn vector_signing_key() -> SigningKey {
    let seed: Vec<u8> = (1u8..=32).collect();
    SigningKey::from_bytes(&seed.try_into().unwrap())
}

fn nonce_of_request(accept: &str) -> String {
    accept
        .split("nonce=\"")
        .nth(1)
        .unwrap()
        .trim_end_matches('"')
        .to_string()
}

// ── A5 vectors, straight through the verifier ────────────────────────────────

#[test]
fn the_vector_key_is_the_documented_seed() {
    let v = vectors();
    let derived = B64.encode(vector_signing_key().verifying_key().to_bytes());
    assert_eq!(derived, v["public_key_b64"].as_str().unwrap());
}

fn run_case(v: &serde_json::Value, case: &serde_json::Value) -> Result<(), ResponseSignatureError> {
    let headers = &case["response"]["headers"];
    verify_response_signature(
        &vector_keys(v),
        &nonce_of_request(case["request"]["tamga_accept_signature"].as_str().unwrap()),
        case["request"]["method"].as_str().unwrap(),
        case["request"]["path"].as_str().unwrap(),
        case["response"]["status"].as_u64().unwrap() as u16,
        SignatureHeaders {
            content_digest: headers["Content-Digest"].as_str(),
            signature_input: headers["Signature-Input"].as_str(),
            signature: headers["Signature"].as_str(),
        },
        case["response"]["body"].as_str().unwrap().as_bytes(),
    )
    .map(|_| ())
}

#[test]
fn all_six_vector_cases_give_the_documented_verdicts() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let mut seen = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let outcome = run_case(&v, case);
        seen.push(name.to_string());
        match name {
            // The wrong-product reply is authentic; the SDK's product
            // assertion, not the signature, rejects it (client test below).
            "valid" | "valid_but_other_product" => {
                outcome.unwrap_or_else(|e| panic!("{name}: {e}"));
            }
            "tampered_body_valid_flipped"
            | "replayed_with_other_request_nonce"
            | "replayed_on_other_path"
            | "created_far_from_meta_ts" => {
                let err = outcome.expect_err(name);
                assert_eq!(err.code(), "RESPONSE_SIGNATURE_INVALID", "{name}");
            }
            other => panic!("unexpected vector case {other}"),
        }
    }
    assert_eq!(seen.len(), 6);
}

#[test]
fn a_reply_signed_by_another_key_is_refused() {
    let v = vectors();
    let other =
        SigningKeySet::from_public_keys([v["other_public_key_b64"].as_str().unwrap()]).unwrap();
    let case = &v["cases"][0];
    let headers = &case["response"]["headers"];
    let err = verify_response_signature(
        &other,
        &nonce_of_request(case["request"]["tamga_accept_signature"].as_str().unwrap()),
        "POST",
        case["request"]["path"].as_str().unwrap(),
        200,
        SignatureHeaders {
            content_digest: headers["Content-Digest"].as_str(),
            signature_input: headers["Signature-Input"].as_str(),
            signature: headers["Signature"].as_str(),
        },
        case["response"]["body"].as_str().unwrap().as_bytes(),
    )
    .unwrap_err();
    assert_eq!(err.code(), "RESPONSE_SIGNATURE_INVALID");
}

#[test]
fn a_changed_status_or_method_breaks_the_signature() {
    let v = vectors();
    let case = &v["cases"][0];
    let headers = &case["response"]["headers"];
    let verify = |method: &str, status: u16| {
        verify_response_signature(
            &vector_keys(&v),
            &nonce_of_request(case["request"]["tamga_accept_signature"].as_str().unwrap()),
            method,
            case["request"]["path"].as_str().unwrap(),
            status,
            SignatureHeaders {
                content_digest: headers["Content-Digest"].as_str(),
                signature_input: headers["Signature-Input"].as_str(),
                signature: headers["Signature"].as_str(),
            },
            case["response"]["body"].as_str().unwrap().as_bytes(),
        )
    };
    assert!(verify("POST", 200).is_ok());
    assert!(verify("post", 200).is_ok(), "the method is uppercased");
    assert!(verify("GET", 200).is_err());
    assert!(verify("POST", 201).is_err());
}

#[test]
fn a_gateway_prefix_before_v1_still_matches() {
    let v = vectors();
    let case = &v["cases"][0];
    let headers = &case["response"]["headers"];
    let prefixed = format!("/gateway{}", case["request"]["path"].as_str().unwrap());
    verify_response_signature(
        &vector_keys(&v),
        &nonce_of_request(case["request"]["tamga_accept_signature"].as_str().unwrap()),
        "POST",
        &prefixed,
        200,
        SignatureHeaders {
            content_digest: headers["Content-Digest"].as_str(),
            signature_input: headers["Signature-Input"].as_str(),
            signature: headers["Signature"].as_str(),
        },
        case["response"]["body"].as_str().unwrap().as_bytes(),
    )
    .unwrap();
}

// ── a signing responder, so client calls can be verified end to end ─────────

#[derive(Clone)]
struct SignedReply {
    body: serde_json::Value,
    created: i64,
    tamper_after_signing: bool,
}

impl SignedReply {
    fn new(body: serde_json::Value) -> Self {
        SignedReply {
            body,
            created: CREATED,
            tamper_after_signing: false,
        }
    }
}

impl Respond for SignedReply {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let accept = request
            .headers
            .get("tamga-accept-signature")
            .map(|v| v.to_str().unwrap().to_string())
            .expect("the client must send Tamga-Accept-Signature");
        let nonce = nonce_of_request(&accept);
        let body = serde_json::to_string(&self.body).unwrap();
        let digest = format!("sha-256=:{}:", B64.encode(Sha256::digest(body.as_bytes())));
        let params = format!(
            "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req);created={};keyid=\"{}\";alg=\"ed25519\";nonce=\"{nonce}\"",
            self.created,
            tamga::crypto::ed25519::key_id(&B64.encode(vector_signing_key().verifying_key().to_bytes())),
        );
        let base = format!(
            "\"@status\": 200\n\"content-digest\": {digest}\n\"@method\";req: {}\n\"@path\";req: {}\n\"@signature-params\": {params}",
            request.method.as_str().to_uppercase(),
            request.url.path(),
        );
        let signature = B64.encode(vector_signing_key().sign(base.as_bytes()).to_bytes());
        let sent_body = if self.tamper_after_signing {
            body.replace("\"valid\":true", "\"valid\":false")
        } else {
            body
        };
        ResponseTemplate::new(200)
            .insert_header("Content-Digest", digest.as_str())
            .insert_header("Signature-Input", format!("sig1={params}").as_str())
            .insert_header("Signature", format!("sig1=:{signature}:").as_str())
            .set_body_raw(sent_body.into_bytes(), "application/vnd.api+json")
    }
}

fn license_json(product: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "licenses", "id": LICENSE,
        "attributes": {
            "policy_id": POLICY, "product_id": product,
            "name": null, "key": "lic-abc123", "status": "ACTIVE", "expiry": null,
            "suspended": false, "protected": false, "scheme": null,
            "encrypted": false, "strict": false, "floating": false,
            "max_machines": 1, "max_users": null,
            "last_validated_at": null, "last_check_in_at": null, "last_check_out_at": null,
            "machines_count": 0, "metadata": {},
            "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
        }
    })
}

fn validation_body(product: &str, valid: bool, code: &str) -> serde_json::Value {
    serde_json::json!({
        "data": license_json(product),
        "meta": { "ts": TS, "valid": valid, "detail": "detail", "code": code }
    })
}

fn client(server: &MockServer, signing: Option<ResponseSigning>, pin: Option<&str>) -> Client {
    let mut builder = ClientConfig::builder(ACCOUNT, server.uri())
        .auth(AuthTransport::License("lic-abc123".to_string()));
    if let Some(signing) = signing {
        builder = builder.response_signing(signing);
    }
    if let Some(pin) = pin {
        builder = builder.product_id(pin.parse().unwrap());
    }
    Client::new(builder.build()).unwrap()
}

fn signing(require: bool) -> ResponseSigning {
    ResponseSigning::new(vector_keys(&vectors()), require)
}

const VALIDATE_KEY: &str =
    "/v1/accounts/01936f3e-0000-7000-8000-00000000a001/licenses/actions/validate-key";

async fn mount_signed(server: &MockServer, reply: SignedReply) {
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(reply)
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_signed_reply_verifies_and_the_nonce_is_fresh_per_request() {
    let server = MockServer::start().await;
    mount_signed(
        &server,
        SignedReply::new(validation_body(PRODUCT, true, "VALID")),
    )
    .await;
    let client = client(&server, Some(signing(true)), None);

    let first = client.validate_by_key("lic-abc123", None).await.unwrap();
    assert!(first.meta.valid);
    client.validate_by_key("lic-abc123", None).await.unwrap();

    let nonces: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| {
            nonce_of_request(
                r.headers
                    .get("tamga-accept-signature")
                    .unwrap()
                    .to_str()
                    .unwrap(),
            )
        })
        .collect();
    assert_eq!(nonces.len(), 2);
    assert_ne!(nonces[0], nonces[1]);
    for nonce in &nonces {
        assert_eq!(nonce.len(), 32);
        assert!(nonce
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    }
    let header = server.received_requests().await.unwrap()[0]
        .headers
        .get("tamga-accept-signature")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        header.starts_with("algorithm=\"ed25519\"; nonce=\""),
        "{header}"
    );
}

#[tokio::test]
async fn without_response_signing_no_header_is_sent() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(validation_body(PRODUCT, true, "VALID")),
        )
        .mount(&server)
        .await;
    client(&server, None, None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    assert!(requests[0].headers.get("tamga-accept-signature").is_none());
}

#[tokio::test]
async fn the_vector_negatives_fail_through_the_client_with_the_injected_nonce() {
    let v = vectors();
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let nonce = nonce_of_request(case["request"]["tamga_accept_signature"].as_str().unwrap());
        if name == "replayed_on_other_path" {
            // The client always signs for the path it requests; replaying
            // this reply on the validate-key route is the same attack.
            continue;
        }
        let server = MockServer::start().await;
        let headers = &case["response"]["headers"];
        Mock::given(method("POST"))
            .and(path(VALIDATE_KEY))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "Content-Digest",
                        headers["Content-Digest"].as_str().unwrap(),
                    )
                    .insert_header(
                        "Signature-Input",
                        headers["Signature-Input"].as_str().unwrap(),
                    )
                    .insert_header("Signature", headers["Signature"].as_str().unwrap())
                    .set_body_raw(
                        case["response"]["body"]
                            .as_str()
                            .unwrap()
                            .as_bytes()
                            .to_vec(),
                        "application/vnd.api+json",
                    ),
            )
            .mount(&server)
            .await;
        let injected = signing(true).with_nonce_source_for_test(move || nonce.clone());
        let outcome = client(&server, Some(injected), None)
            .validate_by_key("lic-abc123", None)
            .await;
        match name {
            "valid" | "valid_but_other_product" => {
                // Authentic. The vector body is a minimal licence, so it
                // fails to parse as a full resource — but not as a signature.
                assert!(
                    !matches!(outcome, Err(TamgaError::ResponseSignature(_))),
                    "{name}: {outcome:?}"
                );
            }
            _ => {
                let err = outcome.expect_err(name);
                let TamgaError::ResponseSignature(sig) = err else {
                    panic!("{name}: expected a signature error, got {err:?}");
                };
                assert_eq!(sig.code(), "RESPONSE_SIGNATURE_INVALID", "{name}");
            }
        }
    }
}

#[tokio::test]
async fn a_body_altered_after_signing_is_refused_and_no_verdict_is_returned() {
    let server = MockServer::start().await;
    let mut reply = SignedReply::new(validation_body(PRODUCT, true, "VALID"));
    reply.tamper_after_signing = true;
    mount_signed(&server, reply).await;
    let err = client(&server, Some(signing(true)), None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TamgaError::ResponseSignature(ResponseSignatureError::Invalid { .. })
    ));
}

#[tokio::test]
async fn a_reply_far_from_its_signed_timestamp_is_refused() {
    let server = MockServer::start().await;
    let mut reply = SignedReply::new(validation_body(PRODUCT, true, "VALID"));
    reply.created = CREATED + 3600;
    mount_signed(&server, reply).await;
    let err = client(&server, Some(signing(true)), None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap_err();
    assert!(matches!(err, TamgaError::ResponseSignature(_)));
}

#[tokio::test]
async fn an_unsigned_reply_is_missing_when_required_and_passes_otherwise() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(validation_body(PRODUCT, true, "VALID")),
        )
        .mount(&server)
        .await;

    let err = client(&server, Some(signing(true)), None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TamgaError::ResponseSignature(ResponseSignatureError::Missing)
    ));
    assert_eq!(
        ResponseSignatureError::Missing.code(),
        "RESPONSE_SIGNATURE_MISSING"
    );

    let lenient = client(&server, Some(signing(false)), None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap();
    assert!(lenient.meta.valid);
}

#[tokio::test]
async fn a_partly_signed_reply_is_invalid_even_when_not_required() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Signature", "sig1=:AAAA:")
                .set_body_json(validation_body(PRODUCT, true, "VALID")),
        )
        .mount(&server)
        .await;
    let err = client(&server, Some(signing(false)), None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TamgaError::ResponseSignature(ResponseSignatureError::Invalid { .. })
    ));
}

#[tokio::test]
async fn validate_by_id_and_quick_validate_are_signed_and_verified_too() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/accounts/{ACCOUNT}/licenses/{LICENSE}/actions/validate"
        )))
        .respond_with(SignedReply::new(validation_body(PRODUCT, true, "VALID")))
        .mount(&server)
        .await;
    // The flat quick-validate body carries `ts` at the top level.
    Mock::given(method("GET"))
        .and(path(format!(
            "/v1/accounts/{ACCOUNT}/licenses/{LICENSE}/actions/validate"
        )))
        .respond_with(SignedReply::new(serde_json::json!({
            "ts": TS, "valid": true, "detail": "is valid", "code": "VALID"
        })))
        .mount(&server)
        .await;

    let client = client(&server, Some(signing(true)), None);
    let id = LICENSE.parse().unwrap();
    assert!(
        client
            .validate_by_id(id, None, false, None)
            .await
            .unwrap()
            .meta
            .valid
    );
    assert!(client.quick_validate(id, None).await.unwrap().valid);

    let requests = server.received_requests().await.unwrap();
    assert!(requests
        .iter()
        .all(|r| r.headers.get("tamga-accept-signature").is_some()));
}

#[tokio::test]
async fn a_tampered_quick_validate_reply_is_refused() {
    let server = MockServer::start().await;
    let mut reply = SignedReply::new(serde_json::json!({
        "ts": TS, "valid": true, "detail": "is valid", "code": "VALID"
    }));
    reply.tamper_after_signing = true;
    Mock::given(method("GET"))
        .and(path(format!(
            "/v1/accounts/{ACCOUNT}/licenses/{LICENSE}/actions/validate"
        )))
        .respond_with(reply)
        .mount(&server)
        .await;
    let err = client(&server, Some(signing(true)), None)
        .quick_validate(LICENSE.parse().unwrap(), None)
        .await
        .unwrap_err();
    assert!(matches!(err, TamgaError::ResponseSignature(_)));
}

// ── B5: scope on validate-key and the client-side assertion ──────────────────

fn plain_reply(product: &str, valid: bool, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(validation_body(product, valid, code))
}

#[tokio::test]
async fn validate_by_key_sends_the_top_level_scope() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .and(body_json(serde_json::json!({
            "key": "lic-abc123",
            "scope": { "product": PRODUCT, "entitlements": ["pro"] }
        })))
        .respond_with(plain_reply(PRODUCT, true, "VALID"))
        .expect(1)
        .mount(&server)
        .await;
    let scope = tamga::models::validation::ScopeObject {
        product: Some(PRODUCT.parse().unwrap()),
        entitlements: Some(vec!["pro".to_string()]),
        ..Default::default()
    };
    let result = client(&server, None, None)
        .validate_by_key_scoped("lic-abc123", Some(scope), None)
        .await
        .unwrap();
    assert!(result.meta.valid);
}

#[tokio::test]
async fn a_pinned_client_merges_its_product_into_every_validation_request() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .and(body_json(serde_json::json!({
            "key": "lic-abc123", "scope": { "product": PRODUCT }
        })))
        .respond_with(plain_reply(PRODUCT, true, "VALID"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/accounts/{ACCOUNT}/licenses/{LICENSE}/actions/validate"
        )))
        .and(body_json(serde_json::json!({
            "meta": { "skip_touch": false, "scope": { "product": PRODUCT, "fingerprint": "fp" } }
        })))
        .respond_with(plain_reply(PRODUCT, true, "VALID"))
        .expect(1)
        .mount(&server)
        .await;

    let pinned = client(&server, None, Some(PRODUCT));
    // `validate_by_key` has no scope argument and still carries the pin.
    pinned.validate_by_key("lic-abc123", None).await.unwrap();
    let scope = tamga::models::validation::ScopeObject {
        fingerprint: Some("fp".to_string()),
        ..Default::default()
    };
    pinned
        .validate_by_id(LICENSE.parse().unwrap(), Some(scope), false, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_explicit_scope_product_wins_over_the_pin() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .and(body_json(serde_json::json!({
            "key": "lic-abc123", "scope": { "product": OTHER_PRODUCT }
        })))
        .respond_with(plain_reply(OTHER_PRODUCT, true, "VALID"))
        .expect(1)
        .mount(&server)
        .await;
    let scope = tamga::models::validation::ScopeObject {
        product: Some(OTHER_PRODUCT.parse().unwrap()),
        ..Default::default()
    };
    let result = client(&server, None, Some(PRODUCT))
        .validate_by_key_scoped("lic-abc123", Some(scope), None)
        .await
        .unwrap();
    assert!(result.meta.valid, "the effective scope is the explicit one");
}

#[tokio::test]
async fn the_client_side_assertion_flips_a_valid_reply_for_another_product() {
    // An old server drops `scope` and answers VALID for any product's key.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(plain_reply(OTHER_PRODUCT, true, "VALID"))
        .mount(&server)
        .await;
    let result = client(&server, None, Some(PRODUCT))
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap();
    assert!(!result.meta.valid);
    assert_eq!(result.meta.code, ValidationCode::ProductScopeMismatch);
}

#[tokio::test]
async fn the_client_side_assertion_covers_the_policy_scope_too() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(plain_reply(PRODUCT, true, "VALID"))
        .mount(&server)
        .await;
    let scope = tamga::models::validation::ScopeObject {
        policy: Some(OTHER_PRODUCT.parse().unwrap()),
        ..Default::default()
    };
    let result = client(&server, None, None)
        .validate_by_key_scoped("lic-abc123", Some(scope), None)
        .await
        .unwrap();
    assert!(!result.meta.valid);
    assert_eq!(result.meta.code, ValidationCode::PolicyScopeMismatch);
}

#[tokio::test]
async fn a_matching_product_is_left_alone() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(plain_reply(PRODUCT, true, "VALID"))
        .mount(&server)
        .await;
    let result = client(&server, None, Some(PRODUCT))
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap();
    assert!(result.meta.valid);
    assert_eq!(result.meta.code, ValidationCode::Valid);
}

// ── non-2xx replies ──────────────────────────────────────────────────────────

fn error_body() -> serde_json::Value {
    serde_json::json!({ "errors": [{
        "id": "e1", "status": "422", "code": "LICENSE_EXPIRED", "title": "t", "detail": "d"
    }]})
}

#[tokio::test]
async fn an_unsigned_error_reply_is_a_normal_error_even_when_signing_is_required() {
    // The server guarantees a signature on 2xx only; `require` does not apply.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(ResponseTemplate::new(422).set_body_json(error_body()))
        .mount(&server)
        .await;
    let err = client(&server, Some(signing(true)), None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap_err();
    assert!(matches!(err, TamgaError::LicenseExpired(_)), "{err:?}");
}

#[tokio::test]
async fn an_error_reply_that_carries_a_bad_signature_is_refused_as_forged() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(
            ResponseTemplate::new(422)
                .insert_header("Content-Digest", "sha-256=:AAAA:")
                .insert_header("Signature-Input", "sig1=(garbage)")
                .insert_header("Signature", "sig1=:AAAA:")
                .set_body_json(error_body()),
        )
        .mount(&server)
        .await;
    let err = client(&server, Some(signing(false)), None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            TamgaError::ResponseSignature(ResponseSignatureError::Invalid { .. })
        ),
        "{err:?}"
    );
}
