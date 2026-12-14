//! The offline bundle (`.tamga`): a signed envelope around an encrypted
//! licence file and machine file (plan §3.2).
//!
//! The envelope is `{enc, sig, alg}` like a `.lic`, but signed under its own
//! FIPS 204 context (`tamga/offline-bundle/v1`) so a licence file, machine file
//! or offline proof can never be replayed as a bundle. The signature covers the
//! base64 **string** `enc` and is checked against the compiled-in key set before
//! a byte of `enc` is decoded.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Deserialize;
use uuid::Uuid;

use super::error::OfflineError;
use super::request::{is_canonical_nonce, RequestKind};
use crate::checkout::key_set::SigningKeySet;
use crate::crypto::ml_dsa::Context;

pub(crate) const PEM_HEADER: &str = "-----BEGIN TAMGA OFFLINE BUNDLE-----";
pub(crate) const PEM_FOOTER: &str = "-----END TAMGA OFFLINE BUNDLE-----";
const ALG: &str = "base64+ml-dsa-87";
const RESOURCE_TYPE: &str = "offline-bundles";
/// A bundle is ~25-30 KB; anything near this is not one.
const MAX_BUNDLE_BYTES: usize = 1024 * 1024;
const SHA256_HEX_LEN: usize = 64;

/// Unknown members are tolerated here and in the payload: the signature covers
/// `enc` as a string, so a member the server adds later cannot be smuggled in,
/// and a deployed SDK must keep working when one appears.
#[derive(Deserialize, serde::Serialize)]
struct Envelope {
    enc: String,
    sig: String,
    alg: String,
}

/// Columns of the armoured body, as the server wraps it.
const PEM_COLUMNS: usize = 64;

impl Envelope {
    /// The bundle re-armoured from the three signed members alone: unknown
    /// members, whitespace and anything around the armour are dropped, so what
    /// is stored is never larger than what the issuer signed.
    fn armoured(&self) -> Result<String, OfflineError> {
        let json = serde_json::to_vec(self).map_err(|_| OfflineError::BundleInvalid)?;
        let body = B64.encode(json);
        let mut text = String::from(PEM_HEADER);
        for line in body.as_bytes().chunks(PEM_COLUMNS) {
            text.push('\n');
            text.push_str(std::str::from_utf8(line).map_err(|_| OfflineError::BundleInvalid)?);
        }
        text.push('\n');
        text.push_str(PEM_FOOTER);
        Ok(text)
    }
}

#[derive(Deserialize)]
struct Payload {
    data: Data,
    meta: Meta,
}

#[derive(Deserialize)]
struct Data {
    #[serde(rename = "type")]
    resource_type: String,
    id: Uuid,
    attributes: Attributes,
}

#[derive(Deserialize)]
struct Attributes {
    kind: RequestKind,
    account_id: Uuid,
    product_id: Uuid,
    license_id: Uuid,
    machine_id: Uuid,
    fingerprint: String,
    request_nonce: String,
    request_digest: String,
    license_file: String,
    machine_file: String,
}

#[derive(Deserialize)]
struct Meta {
    iat: i64,
    #[serde(default)]
    exp: Option<i64>,
    jti: Uuid,
    kid: String,
}

/// What a verified bundle says about itself. Non-exhaustive: it is only
/// produced by the verifier.
///
/// ```compile_fail,E0639
/// fn forge(id: uuid::Uuid) -> tamga::offline::BundleInfo {
///     tamga::offline::BundleInfo {
///         kind: tamga::offline::RequestKind::Activate,
///         jti: id, iat: 0, exp: None, kid: String::new(), license_id: id, machine_id: id,
///         request_nonce: String::new(), request_digest: String::new(),
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BundleInfo {
    /// `activate` or `renew`.
    pub kind: RequestKind,
    /// The bundle's unique id.
    pub jti: Uuid,
    /// When the server issued it, Unix seconds.
    pub iat: i64,
    /// When its files expire, Unix seconds; `None` for a file that never does.
    pub exp: Option<i64>,
    /// The `kid` the server says signed it (informational: the signature was
    /// checked against the keys in the set).
    pub kid: String,
    /// The licence the bundle is for.
    pub license_id: Uuid,
    /// The machine the bundle is for.
    pub machine_id: Uuid,
    /// The request nonce it answers, verbatim.
    pub request_nonce: String,
    /// Lower-case hex SHA-256 of the request text it answers.
    pub request_digest: String,
}

/// A bundle whose signature verified and whose payload decoded.
pub(crate) struct OpenedBundle {
    pub info: BundleInfo,
    pub account_id: Uuid,
    pub product_id: Uuid,
    pub fingerprint: String,
    pub license_file: String,
    pub machine_file: String,
    /// The bundle in its canonical armour: what is stored (A29).
    pub canonical: String,
}

/// Which keys of the compiled-in set may vouch for a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyUse {
    /// A fresh bundle being imported: only keys whose status is `active`.
    Import,
    /// A bundle already installed: any key in the set, so rotating a key in a
    /// later release cannot brick it.
    Installed,
}

/// Steps 1-3 of the import order: envelope, signature, then payload shape.
/// Every failure is [`OfflineError::BundleInvalid`].
pub(crate) fn open(
    text: &str,
    keys: &SigningKeySet,
    key_use: KeyUse,
) -> Result<OpenedBundle, OfflineError> {
    if text.len() > MAX_BUNDLE_BYTES {
        return Err(OfflineError::BundleInvalid);
    }
    let body = text
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .strip_prefix(PEM_HEADER)
        .and_then(|rest| rest.strip_suffix(PEM_FOOTER))
        .ok_or(OfflineError::BundleInvalid)?;
    // Any wrapping is accepted: 64 columns, or a single line like a `.lic`.
    let body: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let envelope_json = B64.decode(body).map_err(|_| OfflineError::BundleInvalid)?;
    // A derived deserialiser would also take a JSON array positionally.
    if envelope_json.first() != Some(&b'{') {
        return Err(OfflineError::BundleInvalid);
    }
    let envelope: Envelope =
        serde_json::from_slice(&envelope_json).map_err(|_| OfflineError::BundleInvalid)?;
    if envelope.alg != ALG {
        return Err(OfflineError::BundleInvalid);
    }
    let sig = B64
        .decode(&envelope.sig)
        .map_err(|_| OfflineError::BundleInvalid)?;
    // The standard engine decodes strictly (A33): no whitespace, canonical
    // padding, zero trailing bits, so no other spelling of `sig` or `enc`
    // reaches the stored copy, which is re-armoured from these exact values.
    // Nothing of `enc` is decoded unless a trusted key vouched for its bytes.
    let found = match key_use {
        KeyUse::Import => {
            keys.find_active_verifying_key(Context::OfflineBundle, envelope.enc.as_bytes(), &sig)
        }
        KeyUse::Installed => {
            keys.find_verifying_key(Context::OfflineBundle, envelope.enc.as_bytes(), &sig)
        }
    };
    match found {
        Ok(Some(_)) => {}
        Ok(None) | Err(_) => return Err(OfflineError::BundleInvalid),
    }
    let payload_json = B64
        .decode(&envelope.enc)
        .map_err(|_| OfflineError::BundleInvalid)?;
    let payload: Payload =
        serde_json::from_slice(&payload_json).map_err(|_| OfflineError::BundleInvalid)?;
    let canonical = envelope.armoured()?;
    shape(payload, canonical)
}

fn shape(payload: Payload, canonical: String) -> Result<OpenedBundle, OfflineError> {
    let Payload { data, meta } = payload;
    let attrs = data.attributes;
    if data.resource_type != RESOURCE_TYPE
        || data.id != meta.jti
        || attrs.kind == RequestKind::Deactivate
    {
        return Err(OfflineError::BundleInvalid);
    }
    // The shape rules the server holds a bundle to when it issues one: checked
    // again here, behind the signature, so a malformed payload is the same one
    // opaque error.
    let lower_hex = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c);
    if meta.iat < 0
        || meta.exp.is_some_and(|exp| exp <= meta.iat)
        || !is_canonical_nonce(&attrs.request_nonce)
        || attrs.request_digest.len() != SHA256_HEX_LEN
        || !attrs.request_digest.chars().all(lower_hex)
    {
        return Err(OfflineError::BundleInvalid);
    }
    Ok(OpenedBundle {
        info: BundleInfo {
            kind: attrs.kind,
            jti: meta.jti,
            iat: meta.iat,
            exp: meta.exp,
            kid: meta.kid,
            license_id: attrs.license_id,
            machine_id: attrs.machine_id,
            request_nonce: attrs.request_nonce,
            request_digest: attrs.request_digest,
        },
        account_id: attrs.account_id,
        product_id: attrs.product_id,
        fingerprint: attrs.fingerprint,
        license_file: attrs.license_file,
        machine_file: attrs.machine_file,
        canonical,
    })
}
