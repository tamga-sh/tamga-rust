//! Signed validation replies, verified against the shared golden vectors
//! (version 4, the `meta.signed` body envelope) and against replies this file
//! signs with the vector key.

use base64::Engine as _;
use sha2::{Digest, Sha512};
mod common;
use common::Signer1;
use tamga::checkout::key_set::SigningKeySet;
use tamga::crypto::ml_dsa::Context;
use tamga::error::TamgaError;
use tamga::models::validation::ValidationCode;
use tamga::response_signature::{
    is_signed_envelope, verify_response_signature, ResponseSignatureError, ResponseSigning,
    VerifiedResponse,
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
const NO_BODY_COMPONENTS: &str = "\"@status\" \"content-digest\" \"@method\";req \"@path\";req";
const BODY_COMPONENTS: &str =
    "\"@status\" \"content-digest\" \"@method\";req \"@path\";req \"content-digest\";req";

fn vectors() -> serde_json::Value {
    let raw = include_str!("fixtures/ml-dsa/response-signature.json");
    serde_json::from_str(raw).unwrap()
}

fn vector_keys(v: &serde_json::Value) -> SigningKeySet {
    SigningKeySet::from_public_keys([v["public_key_b64"].as_str().unwrap()]).unwrap()
}

/// The signer behind the vectors: the PKCS#8 key the vector file publishes.
fn vector_signing_key() -> Signer1 {
    Signer1::from_pkcs8_b64(vectors()["private_key_pkcs8_b64"].as_str().unwrap())
}

fn nonce_of_request(accept: &str) -> String {
    accept
        .split("nonce=\"")
        .nth(1)
        .unwrap()
        .trim_end_matches('"')
        .to_string()
}

fn kid_of(public_b64: &str) -> String {
    tamga::crypto::ml_dsa::PublicKey::from_base64(public_b64)
        .unwrap()
        .kid()
}

fn digest_of(bytes: &[u8]) -> String {
    format!("sha-512=:{}:", B64.encode(Sha512::digest(bytes)))
}

/// What a signed reply is built from, as the server builds it.
struct Envelope<'a> {
    signer: &'a Signer1,
    kid: String,
    context: Context,
    status: u16,
    method: &'a str,
    path: &'a str,
    /// `Some` binds the request body (the 5-component form).
    bound_request_body: Option<&'a [u8]>,
    body: &'a str,
    created: i64,
    nonce: &'a str,
}

impl Envelope<'_> {
    fn build(&self) -> String {
        let digest = digest_of(self.body.as_bytes());
        let components = if self.bound_request_body.is_some() {
            BODY_COMPONENTS
        } else {
            NO_BODY_COMPONENTS
        };
        let params = format!(
            "({components});created={};keyid=\"{}\";alg=\"ml-dsa-87\";nonce=\"{}\"",
            self.created, self.kid, self.nonce
        );
        let request_line = self
            .bound_request_body
            .map(|bytes| format!("\n\"content-digest\";req: {}", digest_of(bytes)))
            .unwrap_or_default();
        let base = format!(
            "\"@status\": {}\n\"content-digest\": {digest}\n\"@method\";req: {}\n\"@path\";req: {}{request_line}\n\"@signature-params\": {params}",
            self.status, self.method, self.path,
        );
        let signature = B64.encode(self.signer.sign(self.context, base.as_bytes()));
        serde_json::json!({"meta": {"signed": {
            "body": B64.encode(self.body),
            "content_digest": digest,
            "signature_input": format!("sig1={params}"),
            "signature": format!("sig1=:{signature}:"),
        }}})
        .to_string()
    }
}

// ── shared vectors (version 4), straight through the verifier ───────────────

#[test]
fn the_vector_key_is_the_one_the_file_publishes() {
    let v = vectors();
    assert_eq!(v["version"], 4);
    assert_eq!(v["algorithm"], "ml-dsa-87");
    let signer = vector_signing_key();
    assert_eq!(signer.pubkey_b64, v["public_key_b64"].as_str().unwrap());
    assert_eq!(signer.kid(), v["kid"].as_str().unwrap());
}

fn status_of(case: &serde_json::Value) -> u16 {
    let status = &case["response"]["status"];
    status
        .as_u64()
        .map(|n| n as u16)
        .or_else(|| status.as_str().and_then(|s| s.parse().ok()))
        .unwrap()
}

/// Verifies a vector case as the SDK would after sending `request.body`
/// (never `signed_request_body`, which is what the server claims it got),
/// with the method, path and status optionally changed.
fn verify_case(
    keys: &SigningKeySet,
    case: &serde_json::Value,
    method: Option<&str>,
    path: Option<&str>,
    request_body: Option<Option<&[u8]>>,
    status: Option<u16>,
    envelope: Option<&[u8]>,
) -> Result<VerifiedResponse, ResponseSignatureError> {
    let request = &case["request"];
    verify_response_signature(
        keys,
        &nonce_of_request(
            request["headers"]["Tamga-Accept-Signature"]
                .as_str()
                .unwrap(),
        ),
        method.unwrap_or_else(|| request["method"].as_str().unwrap()),
        path.unwrap_or_else(|| request["path"].as_str().unwrap()),
        request_body.unwrap_or_else(|| request["body"].as_str().map(str::as_bytes)),
        status.unwrap_or_else(|| status_of(case)),
        envelope.unwrap_or_else(|| case["response"]["envelope"].as_str().unwrap().as_bytes()),
    )
}

fn run_case(
    v: &serde_json::Value,
    case: &serde_json::Value,
) -> Result<VerifiedResponse, ResponseSignatureError> {
    verify_case(&vector_keys(v), case, None, None, None, None, None)
}

#[test]
fn all_eleven_vector_cases_give_the_documented_verdicts() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    let mut names = std::collections::BTreeSet::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(names.insert(name.to_string()), "duplicate case {name}");
        let envelope = case["response"]["envelope"].as_str().unwrap();
        assert!(is_signed_envelope(envelope.as_bytes()), "{name}");
        let outcome = run_case(&v, case);
        match case["outcome"]["verification"].as_str().unwrap() {
            "OK" => {
                let verified = outcome.unwrap_or_else(|e| panic!("{name}: {e}"));
                // What the caller gets is the original body, not the envelope.
                assert_eq!(
                    verified.body,
                    case["response"]["body"].as_str().unwrap().as_bytes(),
                    "{name}"
                );
                assert_eq!(verified.kid, v["kid"].as_str().unwrap(), "{name}");
                assert_eq!(verified.created, CREATED, "{name}");
            }
            "RESPONSE_SIGNATURE_INVALID" => {
                let err = outcome.expect_err(name);
                assert_eq!(err.code(), "RESPONSE_SIGNATURE_INVALID", "{name}");
            }
            other => panic!("{name}: unknown verdict {other}"),
        }
    }
    assert_eq!(names.len(), 11);
}

#[test]
fn each_negative_vector_fails_at_the_step_it_names() {
    // `failed_step` is the first failing step of the verification order. A
    // verifier that checks the steps in another order can reach the right
    // verdict for the wrong reason, so the reason is pinned too.
    let v = vectors();
    for case in v["cases"].as_array().unwrap() {
        let step = case["outcome"]["failed_step"].as_str();
        let name = case["name"].as_str().unwrap();
        let err = run_case(&v, case);
        let reason = match &err {
            Err(ResponseSignatureError::Invalid { reason }) => *reason,
            _ => "",
        };
        match step {
            None => assert!(err.is_ok(), "{name}"),
            Some("form") => assert!(reason.contains("form"), "{name}: {err:?}"),
            Some("nonce") => assert!(reason.contains("nonce"), "{name}: {err:?}"),
            Some("content_digest") => {
                assert!(reason.contains("content_digest"), "{name}: {err:?}")
            }
            Some("signature") => assert!(
                reason.contains("signature does not verify"),
                "{name}: {err:?}"
            ),
            Some("skew") => assert!(reason.contains("created"), "{name}: {err:?}"),
            Some(other) => panic!("{name}: unknown step {other}"),
        }
    }
}

fn license_with_vector_ids(body: &serde_json::Value) -> tamga::models::license::LicenseResource {
    // The vector bodies carry only the ids a verdict needs; fill in the rest
    // of the resource so it parses.
    let mut data = body["data"].clone();
    let attrs = data["attributes"].as_object_mut().unwrap();
    for (key, value) in [
        ("name", serde_json::Value::Null),
        ("key", serde_json::Value::Null),
        ("expiry", serde_json::Value::Null),
        ("suspended", false.into()),
        ("protected", false.into()),
        ("scheme", serde_json::Value::Null),
        ("encrypted", false.into()),
        ("strict", false.into()),
        ("floating", false.into()),
        ("max_machines", serde_json::Value::Null),
        ("max_users", serde_json::Value::Null),
        ("last_validated_at", serde_json::Value::Null),
        ("last_check_in_at", serde_json::Value::Null),
        ("last_check_out_at", serde_json::Value::Null),
        ("machines_count", 0.into()),
        ("metadata", serde_json::json!({})),
        ("created", "2026-01-01T00:00:00Z".into()),
        ("updated", "2026-01-01T00:00:00Z".into()),
    ] {
        attrs.entry(key).or_insert(value);
    }
    serde_json::from_value(data).unwrap()
}

#[test]
fn the_client_scope_assertion_outcome_of_every_vector_case() {
    let v = vectors();
    let expected = tamga::models::validation::ScopeObject {
        product: Some(v["expected_product_id"].as_str().unwrap().parse().unwrap()),
        ..Default::default()
    };
    let mut flipped = 0;
    for case in v["cases"].as_array().unwrap() {
        let body: serde_json::Value =
            serde_json::from_str(case["response"]["body"].as_str().unwrap()).unwrap();
        if body.get("data").is_none() {
            continue; // the flat quick-validate reply has no licence to assert on
        }
        let mut result = tamga::models::validation::ValidationResult {
            license: license_with_vector_ids(&body),
            meta: serde_json::from_value(body["meta"].clone()).unwrap(),
        };
        result.assert_scope(&expected);
        let want = case["outcome"]["client_scope_assertion"].as_str();
        let name = case["name"].as_str().unwrap();
        match want {
            Some("PRODUCT_SCOPE_MISMATCH") => {
                flipped += 1;
                assert!(!result.meta.valid, "{name}");
                assert_eq!(
                    result.meta.code,
                    ValidationCode::ProductScopeMismatch,
                    "{name}"
                );
            }
            None => assert_ne!(
                result.meta.code,
                ValidationCode::ProductScopeMismatch,
                "{name}"
            ),
            other => panic!("{name}: unknown assertion {other:?}"),
        }
    }
    assert_eq!(flipped, 1, "only valid_but_other_product is flipped");
}

#[test]
fn a_reply_signed_by_another_key_is_refused() {
    let v = vectors();
    let other =
        SigningKeySet::from_public_keys([v["other_public_key_b64"].as_str().unwrap()]).unwrap();
    let case = &v["cases"][0];
    let err = verify_case(&other, case, None, None, None, None, None).unwrap_err();
    assert!(
        matches!(
            err,
            ResponseSignatureError::Invalid {
                reason: "keyid names no active key in the configured key set"
            }
        ),
        "{err:?}"
    );
    assert_eq!(err.code(), "RESPONSE_SIGNATURE_INVALID");
    // And an empty key set verifies nothing.
    let err = verify_case(
        &SigningKeySet::default(),
        case,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ResponseSignatureError::Invalid {
                reason: "keyid names no active key in the configured key set"
            }
        ),
        "{err:?}"
    );
}

#[test]
fn only_the_key_the_keyid_names_is_tried() {
    // A reply signed by a key that *is* in the set, but whose `keyid` names
    // another key of the set, is refused: there is no fallback to the rest.
    let v = vectors();
    let case = &v["cases"][0];
    let request = &case["request"];
    let second = Signer1::new();
    let keys = SigningKeySet::from_public_keys([
        v["public_key_b64"].as_str().unwrap(),
        &second.pubkey_b64,
    ])
    .unwrap();
    let nonce = nonce_of_request(
        request["headers"]["Tamga-Accept-Signature"]
            .as_str()
            .unwrap(),
    );
    let sent = request["body"].as_str().unwrap().as_bytes();
    let envelope = |kid: String| {
        Envelope {
            signer: &second,
            kid,
            context: Context::ValidationResponse,
            status: 200,
            method: "POST",
            path: request["path"].as_str().unwrap(),
            bound_request_body: Some(sent),
            body: case["response"]["body"].as_str().unwrap(),
            created: CREATED,
            nonce: &nonce,
        }
        .build()
    };
    let honest = envelope(second.kid());
    verify_case(&keys, case, None, None, None, None, Some(honest.as_bytes()))
        .expect("signed by the key its keyid names");
    let mislabelled = envelope(v["kid"].as_str().unwrap().to_string());
    let err = verify_case(
        &keys,
        case,
        None,
        None,
        None,
        None,
        Some(mislabelled.as_bytes()),
    )
    .unwrap_err();
    assert!(
        matches!(err, ResponseSignatureError::Invalid { reason } if reason.contains("signature does not verify")),
        "{err:?}"
    );
    let unknown = envelope("0123456789abcdef".to_string());
    let err = verify_case(
        &keys,
        case,
        None,
        None,
        None,
        None,
        Some(unknown.as_bytes()),
    )
    .unwrap_err();
    assert!(
        matches!(err, ResponseSignatureError::Invalid { reason } if reason.contains("keyid")),
        "{err:?}"
    );
}

#[test]
fn a_reply_signed_under_another_context_is_refused() {
    let v = vectors();
    let case = &v["cases"][0];
    let request = &case["request"];
    let signer = vector_signing_key();
    let nonce = nonce_of_request(
        request["headers"]["Tamga-Accept-Signature"]
            .as_str()
            .unwrap(),
    );
    for (context, ok) in [
        (Context::ValidationResponse, true),
        (Context::LicenseFile, false),
        (Context::MachineFile, false),
        (Context::OfflineProof, false),
    ] {
        let envelope = Envelope {
            signer: &signer,
            kid: signer.kid(),
            context,
            status: 200,
            method: "POST",
            path: request["path"].as_str().unwrap(),
            bound_request_body: Some(request["body"].as_str().unwrap().as_bytes()),
            body: case["response"]["body"].as_str().unwrap(),
            created: CREATED,
            nonce: &nonce,
        }
        .build();
        let outcome = verify_case(
            &vector_keys(&v),
            case,
            None,
            None,
            None,
            None,
            Some(envelope.as_bytes()),
        );
        assert_eq!(outcome.is_ok(), ok, "{context:?}: {outcome:?}");
    }
}

#[test]
fn anything_beside_the_envelope_is_refused_and_never_read() {
    let v = vectors();
    let case = &v["cases"][0];
    let genuine: serde_json::Value =
        serde_json::from_str(case["response"]["envelope"].as_str().unwrap()).unwrap();
    let forged_body: serde_json::Value =
        serde_json::from_str(case["response"]["body"].as_str().unwrap()).unwrap();
    let mut with_data = genuine.clone();
    with_data["data"] = forged_body["data"].clone();
    let mut with_meta_member = genuine.clone();
    with_meta_member["meta"]["valid"] = true.into();
    let mut with_signed_member = genuine.clone();
    with_signed_member["meta"]["signed"]["keyid"] = "x".into();
    let mut missing_member = genuine.clone();
    missing_member["meta"]["signed"]
        .as_object_mut()
        .unwrap()
        .remove("content_digest");
    let mut wrapped_body = genuine.clone();
    wrapped_body["meta"]["signed"]["body"] = format!(
        "{}\n",
        B64.encode(case["response"]["body"].as_str().unwrap())
    )
    .into();
    let text = genuine.to_string();
    let duplicated = text.replacen(
        "{\"meta\":",
        &format!("{{\"meta\":{},\"meta\":", genuine["meta"]),
        1,
    );
    for (what, envelope) in [
        ("data beside meta", with_data.to_string()),
        ("a member beside meta.signed", with_meta_member.to_string()),
        ("an extra signed member", with_signed_member.to_string()),
        ("a missing signed member", missing_member.to_string()),
        ("a body that is not strict base64", wrapped_body.to_string()),
        ("a duplicated meta", duplicated),
    ] {
        let err = verify_case(
            &vector_keys(&v),
            case,
            None,
            None,
            None,
            None,
            Some(envelope.as_bytes()),
        )
        .unwrap_err();
        assert_eq!(err.code(), "RESPONSE_SIGNATURE_INVALID", "{what}");
    }
    // The unsigned body itself is not an envelope at all.
    let err = verify_case(
        &vector_keys(&v),
        case,
        None,
        None,
        None,
        None,
        Some(case["response"]["body"].as_str().unwrap().as_bytes()),
    )
    .unwrap_err();
    assert_eq!(err.code(), "RESPONSE_SIGNATURE_INVALID");
}

#[test]
fn a_reply_signed_by_a_retired_key_is_refused() {
    // Replies are live and always signed by the active key, so a key the set
    // marks retired never verifies one, though it still verifies files.
    let v = vectors();
    let case = &v["cases"][0];
    let key_b64 = v["public_key_b64"].as_str().unwrap();
    let other_b64 = v["other_public_key_b64"].as_str().unwrap();
    let no_active_key = |err: ResponseSignatureError| {
        matches!(
            err,
            ResponseSignatureError::Invalid {
                reason: "keyid names no active key in the configured key set"
            }
        )
    };

    let embedded = SigningKeySet::from_public_keys([other_b64])
        .unwrap()
        .with_retired_public_keys([key_b64])
        .unwrap();
    assert!(embedded.find(&kid_of(key_b64)).is_some());
    let err = verify_case(&embedded, case, None, None, None, None, None).unwrap_err();
    assert!(no_active_key(err));

    let resource = |status: &str| -> tamga::models::signing_key::SigningKeyResource {
        serde_json::from_value(serde_json::json!({
            "type": "signing-keys",
            "id": kid_of(key_b64),
            "attributes": {
                "algorithm": "ml_dsa_87",
                "publicKey": key_b64,
                "status": status,
                "created": "2026-01-01T00:00:00Z",
            }
        }))
        .unwrap()
    };
    // Only exactly "active" is live; any other status is not.
    for status in ["retired", "Active", "unknown", ""] {
        let fetched = SigningKeySet::from_resources(&[resource(status)]);
        assert_eq!(fetched.len(), 1, "{status:?}");
        let err = verify_case(&fetched, case, None, None, None, None, None).unwrap_err();
        assert!(no_active_key(err), "{status:?}");
    }

    // The same key, active, verifies the same reply.
    let fetched_active = SigningKeySet::from_resources(&[resource("active")]);
    verify_case(&fetched_active, case, None, None, None, None, None).unwrap();
    verify_case(&vector_keys(&v), case, None, None, None, None, None).unwrap();
}

#[test]
fn a_changed_status_or_method_breaks_the_signature() {
    let v = vectors();
    let case = &v["cases"][0];
    let keys = vector_keys(&v);
    let verify = |method: &str, status: u16| {
        verify_case(&keys, case, Some(method), None, None, Some(status), None)
    };
    assert!(verify("POST", 200).is_ok());
    assert!(verify("post", 200).is_ok(), "the method is uppercased");
    for (method, status) in [("GET", 200), ("POST", 201)] {
        let err = verify(method, status).unwrap_err();
        assert!(
            matches!(
                err,
                ResponseSignatureError::Invalid {
                    reason: "signature does not verify"
                }
            ),
            "{method} {status}: {err:?}"
        );
    }
}

#[test]
fn a_gateway_prefix_before_v1_still_matches() {
    let v = vectors();
    let case = &v["cases"][0];
    let prefixed = format!("/gateway{}", case["request"]["path"].as_str().unwrap());
    verify_case(
        &vector_keys(&v),
        case,
        None,
        Some(&prefixed),
        None,
        None,
        None,
    )
    .unwrap();
    let with_query = format!("{}?x=1", case["request"]["path"].as_str().unwrap());
    verify_case(
        &vector_keys(&v),
        case,
        None,
        Some(&with_query),
        None,
        None,
        None,
    )
    .unwrap();
}

#[test]
fn an_empty_request_body_counts_as_no_body() {
    // The server picks the form from "non-empty body"; so does the SDK.
    let v = vectors();
    let case = &v["cases"][2]; // quick-validate: no body, 4-component
    assert_eq!(case["name"], "valid_quick_validate_no_body_flat_reply");
    verify_case(
        &vector_keys(&v),
        case,
        None,
        None,
        Some(Some(b"")),
        None,
        None,
    )
    .unwrap();
}

// ── a signing responder, so client calls can be verified end to end ─────────

#[derive(Clone)]
struct SignedReply {
    body: serde_json::Value,
    created: i64,
    tamper_after_signing: bool,
    /// What the server claims to have received, when a relay changed it.
    signed_request_body: Option<Vec<u8>>,
    /// Answer a request that had a body with the 4-component form.
    downgrade: bool,
}

impl SignedReply {
    fn new(body: serde_json::Value) -> Self {
        SignedReply {
            body,
            created: CREATED,
            tamper_after_signing: false,
            signed_request_body: None,
            downgrade: false,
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
        let received = self.signed_request_body.as_ref().unwrap_or(&request.body);
        let bound = (!received.is_empty() && !self.downgrade).then_some(received.as_slice());
        let signer = vector_signing_key();
        let envelope = Envelope {
            signer: &signer,
            kid: signer.kid(),
            context: Context::ValidationResponse,
            status: 200,
            method: &request.method.as_str().to_uppercase(),
            path: request.url.path(),
            bound_request_body: bound,
            body: &body,
            created: self.created,
            nonce: &nonce,
        }
        .build();
        let sent = if self.tamper_after_signing {
            // Swap the carried body for a tampered one; the digest and
            // signature stay the genuine ones.
            let mut parsed: serde_json::Value = serde_json::from_str(&envelope).unwrap();
            parsed["meta"]["signed"]["body"] = B64
                .encode(body.replace("\"valid\":true", "\"valid\":false"))
                .into();
            parsed.to_string()
        } else {
            envelope
        };
        ResponseTemplate::new(200).set_body_raw(sent.into_bytes(), "application/vnd.api+json")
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
        header.starts_with("algorithm=\"ml-dsa-87\"; nonce=\""),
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
async fn a_relay_that_changed_the_request_cannot_pass_the_reply_on() {
    // The server signed the request it actually received. A relay that strips
    // `scope.fingerprint` before forwarding makes the digest differ from the
    // bytes this client sent.
    let server = MockServer::start().await;
    let mut reply = SignedReply::new(validation_body(PRODUCT, true, "VALID"));
    reply.signed_request_body = Some(br#"{"key":"lic-abc123"}"#.to_vec());
    mount_signed(&server, reply).await;
    let scope = tamga::models::validation::ScopeObject {
        fingerprint: Some("fp".to_string()),
        ..Default::default()
    };
    let err = client(&server, Some(signing(true)), None)
        .validate_by_key_scoped("lic-abc123", Some(scope), None)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TamgaError::ResponseSignature(ResponseSignatureError::Invalid { .. })
    ));
}

#[tokio::test]
async fn a_four_component_reply_to_a_request_with_a_body_is_a_downgrade() {
    let server = MockServer::start().await;
    let mut reply = SignedReply::new(validation_body(PRODUCT, true, "VALID"));
    reply.downgrade = true;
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
async fn the_bytes_that_are_hashed_are_the_bytes_that_are_sent() {
    // Signed over exactly the wire bytes: a reply bound to them verifies, and
    // the request carried no re-encoding (no content-encoding header).
    let server = MockServer::start().await;
    mount_signed(
        &server,
        SignedReply::new(validation_body(PRODUCT, true, "VALID")),
    )
    .await;
    client(&server, Some(signing(true)), None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    assert!(requests[0].headers.get("content-encoding").is_none());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&requests[0].body).unwrap(),
        serde_json::json!({ "key": "lic-abc123" })
    );
}

#[tokio::test]
async fn a_five_component_reply_to_a_body_less_request_is_refused() {
    // Quick-validate sends no body; the server never signs it in the 5-component
    // form, so one is a forgery.
    let server = MockServer::start().await;
    let reply = ForcedForm::five_component_for_get();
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
    assert!(matches!(
        err,
        TamgaError::ResponseSignature(ResponseSignatureError::Invalid { .. })
    ));
}

/// Signs a body-less request in the 5-component form, which no honest server does.
struct ForcedForm;

impl ForcedForm {
    fn five_component_for_get() -> impl Respond {
        ForcedForm
    }
}

impl Respond for ForcedForm {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = nonce_of_request(
            request
                .headers
                .get("tamga-accept-signature")
                .unwrap()
                .to_str()
                .unwrap(),
        );
        let body = r#"{"ts":"2025-11-30T00:00:00.000Z","valid":true,"detail":"d","code":"VALID"}"#;
        let signer = vector_signing_key();
        let envelope = Envelope {
            signer: &signer,
            kid: signer.kid(),
            context: Context::ValidationResponse,
            status: 200,
            method: "GET",
            path: request.url.path(),
            bound_request_body: Some(b""),
            body,
            created: CREATED,
            nonce: &nonce,
        }
        .build();
        ResponseTemplate::new(200).set_body_raw(envelope.into_bytes(), "application/json")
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
async fn a_reply_that_claims_to_be_signed_is_verified_even_when_not_required() {
    // Anything with a `meta.signed` member is held to the envelope rules, so a
    // half-built or padded envelope cannot slip through as "unsigned".
    let server = MockServer::start().await;
    let mut body = validation_body(PRODUCT, true, "VALID");
    body["meta"]["signed"] = serde_json::json!({"signature": "sig1=:AAAA:"});
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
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
async fn old_style_signature_headers_are_not_a_signature() {
    // Signatures travel in the body now. A reply with the RFC 9421 headers but
    // a plain body is unsigned: Missing when required.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Signature", "sig1=:AAAA:")
                .insert_header("Signature-Input", "sig1=()")
                .insert_header("Content-Digest", "sha-512=:AAAA:")
                .set_body_json(validation_body(PRODUCT, true, "VALID")),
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
async fn a_non_2xx_reply_is_an_error_whatever_its_body_carries() {
    // Only a 2xx is ever signed, so only a 2xx is ever unwrapped: a non-2xx
    // whose body is a genuine envelope is still an error, never a verdict.
    let server = MockServer::start().await;
    let v = vectors();
    let envelope = v["cases"][0]["response"]["envelope"]
        .as_str()
        .unwrap()
        .to_string();
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(ResponseTemplate::new(422).set_body_raw(envelope, "application/vnd.api+json"))
        .mount(&server)
        .await;
    let err = client(&server, Some(signing(true)), None)
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap_err();
    assert!(!matches!(err, TamgaError::ResponseSignature(_)), "{err:?}");
    assert!(
        err.json_api_error().is_some_and(|e| e.status == "422"),
        "{err:?}"
    );
}

#[tokio::test]
async fn the_assertion_is_fail_closed_when_the_reply_omits_the_ids() {
    for (omit, scope, code) in [
        (
            "product_id",
            tamga::models::validation::ScopeObject {
                product: Some(PRODUCT.parse().unwrap()),
                ..Default::default()
            },
            ValidationCode::ProductScopeMismatch,
        ),
        (
            "policy_id",
            tamga::models::validation::ScopeObject {
                policy: Some(POLICY.parse().unwrap()),
                ..Default::default()
            },
            ValidationCode::PolicyScopeMismatch,
        ),
    ] {
        let server = MockServer::start().await;
        let mut body = validation_body(PRODUCT, true, "VALID");
        body["data"]["attributes"]
            .as_object_mut()
            .unwrap()
            .remove(omit);
        Mock::given(method("POST"))
            .and(path(VALIDATE_KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        let result = client(&server, None, None)
            .validate_by_key_scoped("lic-abc123", Some(scope), None)
            .await
            .unwrap();
        assert!(!result.meta.valid, "{omit}");
        assert_eq!(result.meta.code, code, "{omit}");
    }
}

#[tokio::test]
async fn a_non_2xx_reply_is_not_relabelled_by_the_assertion() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VALIDATE_KEY))
        .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
            "errors": [{"id": "e", "status": "404", "code": "NOT_FOUND", "title": "t", "detail": "d"}]
        })))
        .mount(&server)
        .await;
    let err = client(&server, None, Some(PRODUCT))
        .validate_by_key("lic-abc123", None)
        .await
        .unwrap_err();
    assert!(matches!(err, TamgaError::NotFound(_)), "{err:?}");
}
