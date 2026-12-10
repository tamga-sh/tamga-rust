//! Signed validation responses: an RFC 9421 subset, ML-DSA-87 only, carried
//! in the response body.
//!
//! The server signs the reply to the three validation endpoints when the
//! request carries `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="<n>"`.
//! A signed `2xx` reply keeps its status but its body becomes an envelope that
//! has nothing but `meta.signed`:
//!
//! ```json
//! {"meta":{"signed":{"body":"<std-base64 of the original body>",
//!   "content_digest":"sha-512=:...:","signature_input":"sig1=(...);...","signature":"sig1=:...:"}}}
//! ```
//!
//! The last three values are the RFC 9421 `Content-Digest`, `Signature-Input`
//! and `Signature` field values; they travel in the body because a 4627-byte
//! signature does not fit a reverse proxy's default response-header buffer.
//! No signature headers exist. The signature is ML-DSA-87 with the FIPS 204
//! context string `tamga/validation-response/v1`.
//!
//! Configure it with [`ResponseSigning`] on [`crate::ClientConfig`]; the client
//! then sends the header with a fresh nonce on every validation call, verifies
//! the envelope, and hands the endpoint's original body (decoded from
//! `meta.signed.body`) to the rest of the program. [`verify_response_signature`]
//! is the same check as a standalone function.
//!
//! A reply that fails is an error ([`ResponseSignatureError`]); neither its
//! verdict nor the unverified inner body is ever returned. The local clock
//! plays no part: freshness is the distance between the signed `created`
//! parameter and the signed body's `ts`.

use base64::Engine as _;
use sha2::{Digest, Sha512};
use std::sync::Arc;

use crate::checkout::key_set::SigningKeySet;
use crate::crypto::ml_dsa::Context;

/// Largest accepted distance between the signature's `created` and the signed
/// body's `ts` (`meta.ts`, or the top-level `ts` of quick-validate), in
/// seconds.
pub const MAX_CREATED_TS_SKEW_SECS: i64 = 60;

/// A replaceable nonce generator. `RefUnwindSafe` keeps [`ResponseSigning`] (and
/// so `ClientConfig`) as unwind-safe as it was before it held one.
type NonceSource = dyn Fn() -> String + Send + Sync + std::panic::RefUnwindSafe;

const NONCE_BYTES: usize = 24;
const NONCE_MIN_LEN: usize = 16;
const NONCE_MAX_LEN: usize = 64;
const KID_LEN: usize = 16;
const CREATED_MAX_DIGITS: usize = 12;

/// `signature_input` up to `created=`, for a request that had no body.
const INPUT_PREFIX_NO_BODY: &str =
    "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req);created=";
/// The same for a request that had a body: it adds `"content-digest";req`.
const INPUT_PREFIX_WITH_BODY: &str = "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req \"content-digest\";req);created=";
const KEYID_MARKER: &str = ";keyid=\"";
const ALG_AND_NONCE_MARKER: &str = "\";alg=\"ml-dsa-87\";nonce=\"";

/// Request header that asks the server to sign a validation reply.
pub(crate) const ACCEPT_SIGNATURE_HEADER: &str = "Tamga-Accept-Signature";

/// Why a signed validation reply was refused.
///
/// The wire names are `RESPONSE_SIGNATURE_INVALID` and
/// `RESPONSE_SIGNATURE_MISSING`; see [`ResponseSignatureError::code`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResponseSignatureError {
    /// The `2xx` reply was not a signed envelope and `require` was set.
    #[error("the server did not sign the validation response (RESPONSE_SIGNATURE_MISSING)")]
    Missing,
    /// The reply is (or claims to be) a signed envelope but does not verify.
    /// `reason` names the failed step and never contains response data.
    #[error("validation response signature is invalid: {reason} (RESPONSE_SIGNATURE_INVALID)")]
    Invalid {
        /// The step that failed.
        reason: &'static str,
    },
}

impl ResponseSignatureError {
    /// The cross-SDK error code: `RESPONSE_SIGNATURE_MISSING` or
    /// `RESPONSE_SIGNATURE_INVALID`.
    pub fn code(&self) -> &'static str {
        match self {
            ResponseSignatureError::Missing => "RESPONSE_SIGNATURE_MISSING",
            ResponseSignatureError::Invalid { .. } => "RESPONSE_SIGNATURE_INVALID",
        }
    }
}

fn invalid(reason: &'static str) -> ResponseSignatureError {
    ResponseSignatureError::Invalid { reason }
}

/// Response-signature settings for a [`crate::Client`].
///
/// With this set, every validation call (`validate_by_key`, `validate_by_id`,
/// `quick_validate`, and so the validate step of `activate_machine`) sends
/// `Tamga-Accept-Signature` and verifies the reply against `key_set`.
///
/// `key_set` must be the account's ML-DSA-87 key set, compiled into your build
/// (see [`SigningKeySet::from_public_keys`]); a key set fetched at runtime
/// from the server being verified proves nothing.
#[derive(Clone)]
pub struct ResponseSigning {
    /// Keys a reply may be signed by.
    pub key_set: SigningKeySet,
    /// Fail with [`ResponseSignatureError::Missing`] when a `2xx` reply is not
    /// a signed envelope. When `false`, an unsigned reply passes through
    /// unverified (a server that predates response signing), while a reply
    /// that claims to be signed ([`is_signed_envelope`]) is always verified.
    /// Set it to `true` once the server is upgraded: with `false`, anyone who
    /// can rewrite the body can downgrade verification away.
    pub require: bool,
    nonce_source: Option<Arc<NonceSource>>,
}

impl std::fmt::Debug for ResponseSigning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseSigning")
            .field("key_set", &self.key_set)
            .field("require", &self.require)
            .finish_non_exhaustive()
    }
}

impl ResponseSigning {
    /// Verify validation replies against `key_set`; `require` refuses
    /// unsigned replies.
    pub fn new(key_set: SigningKeySet, require: bool) -> Self {
        ResponseSigning {
            key_set,
            require,
            nonce_source: None,
        }
    }

    /// Replaces the nonce generator. For tests that replay a fixed vector;
    /// a constant nonce defeats replay protection, so never use it otherwise.
    #[doc(hidden)]
    pub fn with_nonce_source_for_test(
        mut self,
        source: impl Fn() -> String + Send + Sync + std::panic::RefUnwindSafe + 'static,
    ) -> Self {
        self.nonce_source = Some(Arc::new(source));
        self
    }

    /// A fresh nonce: 24 CSPRNG bytes, base64url without padding.
    pub(crate) fn next_nonce(&self) -> Result<String, ResponseSignatureError> {
        match &self.nonce_source {
            Some(source) => Ok(source()),
            None => generate_nonce(),
        }
    }
}

fn generate_nonce() -> Result<String, ResponseSignatureError> {
    let mut bytes = [0u8; NONCE_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| ResponseSignatureError::Invalid {
        reason: "the operating system random number generator failed",
    })?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// The `Tamga-Accept-Signature` header value for `nonce`.
pub(crate) fn accept_signature_value(nonce: &str) -> String {
    format!("algorithm=\"ml-dsa-87\"; nonce=\"{nonce}\"")
}

/// The result of a successful [`verify_response_signature`].
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedResponse {
    /// The endpoint's original response body, decoded from `meta.signed.body`.
    /// This, not the envelope, is what the caller reads.
    pub body: Vec<u8>,
    /// The signature's `created` parameter, Unix seconds.
    pub created: i64,
    /// The `kid` of the key that signed the reply.
    pub kid: String,
}

impl std::fmt::Debug for VerifiedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The body is a licence resource, licence key included.
        f.debug_struct("VerifiedResponse")
            .field("body_len", &self.body.len())
            .field("created", &self.created)
            .field("kid", &self.kid)
            .finish()
    }
}

/// `{"meta":{"signed":{...}}}` and nothing else. `deny_unknown_fields` refuses
/// any extra member at every level, and serde's derived visitor refuses a
/// duplicated key, so a relay cannot put an unsigned `data` or `meta.valid`
/// beside a genuine envelope.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    meta: EnvelopeMeta,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeMeta {
    signed: SignedParts,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedParts {
    body: String,
    content_digest: String,
    signature_input: String,
    signature: String,
}

/// Whether a reply body is (or claims to be) a signed envelope: a JSON object
/// whose `meta` member is an object with a `signed` member.
///
/// A body that claims it is held to the strict envelope rules by
/// [`verify_response_signature`]; a body that does not is an unsigned reply,
/// which [`ResponseSigning::require`] decides about. The client uses exactly
/// this test.
pub fn is_signed_envelope(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("meta")?.get("signed").map(|_| ()))
        .is_some()
}

struct SignatureParams<'a> {
    created: i64,
    kid: &'a str,
    nonce: &'a str,
    /// Everything after `sig1=`, byte for byte.
    raw: &'a str,
}

/// Strict, whole-string parse of `signature_input`; anything else is refused.
///
/// Equivalent to a full match of the contract's regular expression (ASCII
/// digits only, lower-case hex `kid`, nonce `[A-Za-z0-9_-]{16,64}`, nothing
/// after the closing quote). The form is chosen by what the SDK sent, never by
/// what the reply claims: a request with a body gets the 5-component form, a
/// request without one the 4-component form, and the other form is refused.
fn parse_signature_input(input: &str, request_had_body: bool) -> Option<SignatureParams<'_>> {
    let prefix = if request_had_body {
        INPUT_PREFIX_WITH_BODY
    } else {
        INPUT_PREFIX_NO_BODY
    };
    let rest = input.strip_prefix(prefix)?;
    let (created_text, rest) = rest.split_once(KEYID_MARKER)?;
    if created_text.is_empty()
        || created_text.len() > CREATED_MAX_DIGITS
        || !created_text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let created: i64 = created_text.parse().ok()?;
    let (kid, rest) = rest.split_once(ALG_AND_NONCE_MARKER)?;
    if kid.len() != KID_LEN || !kid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let nonce = rest.strip_suffix('"')?;
    if !(NONCE_MIN_LEN..=NONCE_MAX_LEN).contains(&nonce.len())
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(SignatureParams {
        created,
        kid,
        nonce,
        raw: input.strip_prefix("sig1=")?,
    })
}

/// `sig1=:<std-base64>:` to the 4627 raw signature bytes.
fn parse_signature_value(value: &str) -> Option<Vec<u8>> {
    let encoded = value.strip_prefix("sig1=:")?.strip_suffix(':')?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    (bytes.len() == crate::crypto::ml_dsa::SIGNATURE_LEN).then_some(bytes)
}

/// `sha-512=:<std-base64(SHA-512(bytes))>:`, the `Content-Digest` field value.
pub fn content_digest_of(body: &[u8]) -> String {
    let digest = Sha512::digest(body);
    format!(
        "sha-512=:{}:",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

/// The request path from the first `/v1/` on, without a query string.
fn signed_path(requested_path: &str) -> Option<&str> {
    let start = requested_path.find("/v1/")?;
    let path = &requested_path[start..];
    Some(path.split(['?', '#']).next().unwrap_or(path))
}

/// The signed body's `meta.ts` (enveloped replies) or top-level `ts` (the flat
/// quick-validate reply), as Unix seconds.
fn body_timestamp(body: &[u8]) -> Option<i64> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let ts = value
        .get("meta")
        .and_then(|meta| meta.get("ts"))
        .or_else(|| value.get("ts"))?
        .as_str()?;
    ts.parse::<jiff::Timestamp>().ok().map(|t| t.as_second())
}

/// Verifies a signed validation reply and returns the original body it
/// carries.
///
/// `expected_nonce` is the nonce this request sent, `method` its HTTP method
/// and `requested_path` the path it actually requested (raw, as put on the
/// wire). `request_body` is the exact byte string the request carried (`None`
/// or empty when it had none): the reply must be bound to it, and its digest is
/// recomputed here, never read from the reply. `status` is the reply's status
/// and `response_body` its (decompressed) body, the envelope.
///
/// Steps, in the contract's order: strict envelope parse and base64 decode of
/// `body`; the `signature_input` form this request calls for; nonce;
/// `content_digest`; the signature base, built from this request; a 4627-byte
/// signature verified with **the key whose `kid` equals `keyid` only** (no
/// fallback to the other keys of the set); and `|created − ts| ≤ 60 s`. The
/// inner body is parsed only after the signature has verified.
pub fn verify_response_signature(
    keys: &SigningKeySet,
    expected_nonce: &str,
    method: &str,
    requested_path: &str,
    request_body: Option<&[u8]>,
    status: u16,
    response_body: &[u8],
) -> Result<VerifiedResponse, ResponseSignatureError> {
    let signed = serde_json::from_slice::<Envelope>(response_body)
        .map_err(|_| invalid("the body is not exactly a meta.signed envelope"))?
        .meta
        .signed;
    let body = base64::engine::general_purpose::STANDARD
        .decode(&signed.body)
        .map_err(|_| invalid("meta.signed.body is not standard base64"))?;

    let request_body = request_body.filter(|bytes| !bytes.is_empty());
    let params = parse_signature_input(&signed.signature_input, request_body.is_some())
        .ok_or_else(|| invalid("signature_input is not the form this request calls for"))?;
    if params.nonce != expected_nonce {
        return Err(invalid("nonce does not match the request"));
    }
    if signed.content_digest != content_digest_of(&body) {
        return Err(invalid("content_digest does not match the body"));
    }
    let path = signed_path(requested_path).ok_or_else(|| invalid("request path has no /v1/"))?;

    // Built from this SDK's own request, never from the reply: the request
    // digest is recomputed from the bytes that were sent.
    let request_line = request_body
        .map(|bytes| format!("\n\"content-digest\";req: {}", content_digest_of(bytes)))
        .unwrap_or_default();
    let base = format!(
        "\"@status\": {status}\n\"content-digest\": {}\n\"@method\";req: {}\n\"@path\";req: {path}{request_line}\n\"@signature-params\": {}",
        signed.content_digest,
        method.to_ascii_uppercase(),
        params.raw,
    );
    let signature = parse_signature_value(&signed.signature)
        .ok_or_else(|| invalid("signature is not sig1=:<4627 bytes>:"))?;
    let key = keys
        .find(params.kid)
        .ok_or_else(|| invalid("keyid names no key in the configured key set"))?;
    if crate::crypto::ml_dsa::verify(
        key,
        Context::ValidationResponse,
        base.as_bytes(),
        &signature,
    )
    .is_err()
    {
        return Err(invalid("signature does not verify"));
    }

    let ts = body_timestamp(&body).ok_or_else(|| invalid("body carries no ts"))?;
    if params.created.saturating_sub(ts).abs() > MAX_CREATED_TS_SKEW_SECS {
        return Err(invalid("created is too far from ts"));
    }
    Ok(VerifiedResponse {
        body,
        created: params.created,
        kid: params.kid.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonces_are_32_unpadded_base64url_characters_and_fresh() {
        let signing = ResponseSigning::new(SigningKeySet::default(), true);
        let a = signing.next_nonce().unwrap();
        let b = signing.next_nonce().unwrap();
        assert_eq!(a.len(), 32);
        assert!(a
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_ne!(a, b);
    }

    #[test]
    fn the_accept_header_is_the_contract_form() {
        assert_eq!(
            accept_signature_value("abc"),
            "algorithm=\"ml-dsa-87\"; nonce=\"abc\""
        );
    }

    #[test]
    fn signature_input_rejects_every_deviation() {
        let good = "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@path\";req);created=1764460800;keyid=\"0123456789abcdef\";alg=\"ml-dsa-87\";nonce=\"q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d\"";
        assert!(parse_signature_input(good, false).is_some());
        // The other form is refused, in both directions.
        assert!(parse_signature_input(good, true).is_none());
        let with_body = good.replace("\"@path\";req)", "\"@path\";req \"content-digest\";req)");
        assert!(parse_signature_input(&with_body, true).is_some());
        assert!(parse_signature_input(&with_body, false).is_none());
        for bad in [
            good.replace("created=1764460800", "created=-1"),
            good.replace("created=1764460800", "created=1764460800123456"),
            good.replace("0123456789abcdef", "0123456789ABCDEF"),
            good.replace("0123456789abcdef", "0123456789abcde"),
            good.replace("alg=\"ml-dsa-87\"", "alg=\"ed25519\""),
            good.replace("alg=\"ml-dsa-87\"", "alg=\"ecdsa-p384-sha384\""),
            good.replace("alg=\"ml-dsa-87\"", "alg=\"ML-DSA-87\""),
            good.replace("created=1764460800", "created=\u{0661}764460800"),
            format!("{good}\n"),
            good.replace(
                "nonce=\"q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d\"",
                "nonce=\"short\"",
            ),
            format!("{good};extra=1"),
            good.replace("\"@path\";req", "\"@query\";req"),
        ] {
            assert!(parse_signature_input(&bad, false).is_none(), "{bad}");
        }
    }

    #[test]
    fn envelope_detection_and_strict_parse() {
        assert!(is_signed_envelope(br#"{"meta":{"signed":{}}}"#));
        assert!(is_signed_envelope(br#"{"data":1,"meta":{"signed":1}}"#));
        assert!(!is_signed_envelope(br#"{"meta":{"ts":"x"}}"#));
        assert!(!is_signed_envelope(br#"{"ts":"x","valid":true}"#));
        assert!(!is_signed_envelope(b"not json"));

        let parts = r#""body":"e30=","content_digest":"d","signature_input":"i","signature":"s""#;
        let ok = format!(r#"{{"meta":{{"signed":{{{parts}}}}}}}"#);
        assert!(serde_json::from_str::<Envelope>(&ok).is_ok());
        for bad in [
            format!(r#"{{"data":{{}},"meta":{{"signed":{{{parts}}}}}}}"#),
            format!(r#"{{"meta":{{"valid":true,"signed":{{{parts}}}}}}}"#),
            format!(r#"{{"meta":{{"signed":{{{parts},"extra":"x"}}}}}}"#),
            format!(r#"{{"meta":{{"signed":{{{parts},"body":"e30="}}}}}}"#),
            format!(r#"{{"meta":{{"signed":{{{parts}}}}},"meta":{{"signed":{{{parts}}}}}}}"#),
            r#"{"meta":{"signed":{"body":"e30=","content_digest":"d","signature_input":"i"}}}"#
                .to_string(),
            r#"{"meta":{"signed":{"body":1,"content_digest":"d","signature_input":"i","signature":"s"}}}"#
                .to_string(),
        ] {
            assert!(serde_json::from_str::<Envelope>(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_signed_path_is_cut_at_the_first_v1_and_drops_the_query() {
        assert_eq!(
            signed_path("/gateway/v1/accounts/a/licenses?x=1"),
            Some("/v1/accounts/a/licenses")
        );
        assert_eq!(signed_path("/no-version"), None);
    }
}
