//! The signed validation reply builder: the server's `sign_validation_response`
//! and `signed_envelope`, an RFC 9421 subset carried in the body.

use base64::Engine as _;
use sha2::{Digest, Sha512};

use super::{LicensePayload, TestKey};
use crate::crypto::ml_dsa::Context;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// The path of the default [`SignedResponse`]: the validate-by-key endpoint of
/// the default test account.
pub const DEFAULT_VALIDATE_PATH: &str =
    "/v1/accounts/01936f3e-0000-7000-8000-00000000a001/licenses/actions/validate-key";

/// What a signed validation reply is made of: the request it answers and the
/// original body it carries.
#[derive(Debug, Clone)]
pub struct SignedResponse {
    /// The reply's HTTP status (signed, so a verifier checks it too).
    pub status: u16,
    /// The request's HTTP method, upper-case.
    pub method: String,
    /// The request path from `/v1/` on, without a query string.
    pub path: String,
    /// The exact bytes the request carried. `Some` and non-empty selects the
    /// five-component form that binds the request body.
    pub request_body: Option<Vec<u8>>,
    /// The endpoint's original response body, which the envelope wraps; see
    /// [`validation_body`].
    pub body: Vec<u8>,
    /// The nonce the request sent in `Tamga-Accept-Signature`.
    pub nonce: String,
    /// The signature's `created` parameter, Unix seconds.
    pub created: i64,
    /// The `keyid` parameter; `None` names the signing key.
    pub kid: Option<String>,
}

impl SignedResponse {
    /// A reply to a body-less `POST` of [`DEFAULT_VALIDATE_PATH`], created now,
    /// carrying `body` and answering `nonce`.
    pub fn new(body: impl Into<Vec<u8>>, nonce: impl Into<String>) -> Self {
        SignedResponse {
            status: 200,
            method: "POST".to_string(),
            path: DEFAULT_VALIDATE_PATH.to_string(),
            request_body: None,
            body: body.into(),
            nonce: nonce.into(),
            created: crate::checkout::license_file::unix_now(),
            kid: None,
        }
    }
}

/// The body of a validation endpoint's reply, `{"data": <licence>, "meta":
/// {"ts", "valid", "detail", "code"}}`, with `ts` at `ts_unix`.
///
/// A verifier requires `|created - ts| <= 60 s`, so pass the `created` of the
/// [`SignedResponse`] this goes into.
pub fn validation_body(license: &LicensePayload, valid: bool, code: &str, ts_unix: i64) -> Vec<u8> {
    let ts = jiff::Timestamp::from_second(ts_unix).expect("a representable timestamp");
    serde_json::json!({
        "data": license.resource(),
        "meta": { "ts": ts.to_string(), "valid": valid, "detail": "test", "code": code },
    })
    .to_string()
    .into_bytes()
}

fn content_digest(bytes: &[u8]) -> String {
    format!("sha-512=:{}:", B64.encode(Sha512::digest(bytes)))
}

/// The `{"meta":{"signed":{...}}}` envelope the server sends for a signed
/// reply, signed by `key` under the validation-response context.
///
/// Verify it with [`crate::response_signature::verify_response_signature`]
/// (or through a [`crate::Client`] configured with
/// [`crate::response_signature::ResponseSigning`]) against a key set holding
/// `key` as an active key: a retired key never verifies a reply.
pub fn signed_validation_response(key: &TestKey, response: &SignedResponse) -> String {
    let kid = response.kid.clone().unwrap_or_else(|| key.kid());
    let digest = content_digest(&response.body);
    let request_body = response.request_body.as_deref().filter(|b| !b.is_empty());
    let bound = if request_body.is_some() {
        " \"content-digest\";req"
    } else {
        ""
    };
    let params = format!(
        "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req{bound});created={};keyid=\"{kid}\";alg=\"ml-dsa-87\";nonce=\"{}\"",
        response.created, response.nonce
    );
    let request_line = request_body
        .map(|bytes| format!("\"content-digest\";req: {}\n", content_digest(bytes)))
        .unwrap_or_default();
    let base = format!(
        "\"@status\": {}\n\"content-digest\": {digest}\n\"@method\";req: {}\n\"@path\";req: {}\n{request_line}\"@signature-params\": {params}",
        response.status, response.method, response.path,
    );
    let signature = key.sign(Context::ValidationResponse, base.as_bytes());
    serde_json::json!({ "meta": { "signed": {
        "body": B64.encode(&response.body),
        "content_digest": digest,
        "signature_input": format!("sig1={params}"),
        "signature": format!("sig1=:{}:", B64.encode(signature)),
    }}})
    .to_string()
}
