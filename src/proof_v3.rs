//! Offline proof v3: an ML-DSA-87-signed, time-stamped statement about a
//! licence and a machine.
//!
//! ```text
//! proof = "v3." + b64url_nopad(payload_json) + "." + b64url_nopad(4627-byte signature)
//! ```
//!
//! The signature is ML-DSA-87 (pure, FIPS 204 context string
//! `tamga/offline-proof/v3`) over the ASCII bytes of the middle segment, so it
//! is verified **before** anything is decoded. The payload
//! carries an issue time and the licence's product, policy and state, so a
//! verifier can bound the proof's age and bind it to a product. It is the only
//! offline proof the server issues: the `v1x0.` RSA proof and the `v2.`
//! Ed25519 proof (`meta.proof_v2`) are gone, and a proof with either prefix is
//! [`crate::error::ProofError::MalformedProof`].
//!
//! A verified proof says the licence was not suspended when it was issued. It
//! does not judge `license.expiry` or `license.status`: both are on
//! [`VerifiedProofV3::license`] for the caller to check against a trusted clock
//! if the application cares.
//!
//! The age bound comes from the proof's own `iat` and the `now` you pass, so
//! supply a clock you trust. Put a fresh verifier nonce in `dataset` and
//! require it back through [`ExpectedProofV3::dataset`]; otherwise a proof is
//! replayable until `max_age` runs out.

use base64::Engine as _;

use crate::checkout::key_set::SigningKeySet;
use crate::crypto::ml_dsa::Context;
use crate::error::{CryptoError, ProofError};

const PROOF_PREFIX: &str = "v3.";
const PAYLOAD_VERSION: u64 = 3;
/// An ML-DSA-87 signature is exactly 4627 bytes.
const SIGNATURE_LEN: usize = crate::crypto::ml_dsa::SIGNATURE_LEN;

/// Tolerance for an `iat` ahead of the verifier's clock, in seconds.
pub const IAT_FUTURE_TOLERANCE_SECS: i64 = 60;

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// How old a proof may be. There is no default: choosing "unlimited" has to be
/// written down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxAge {
    /// Refuse a proof older than this many seconds.
    Seconds(u64),
    /// Accept a proof of any age.
    Unlimited,
}

/// What the verifier already knows and requires.
#[derive(Debug, Clone)]
pub struct ExpectedProofV3 {
    /// The account the proof must belong to.
    pub account_id: uuid::Uuid,
    /// The machine the proof must be about.
    pub machine_id: uuid::Uuid,
    /// The fingerprint that machine must carry.
    pub fingerprint: String,
    /// When set, the proof's licence must be this one.
    pub license_id: Option<uuid::Uuid>,
    /// When set, the proof's licence must belong to this product.
    pub product_id: Option<uuid::Uuid>,
    /// When set, the proof's `dataset` must equal this value exactly (the
    /// verifier nonce).
    pub dataset: Option<serde_json::Value>,
}

/// The licence block of a verified proof.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ProofLicense {
    /// Licence id.
    pub id: uuid::Uuid,
    /// Policy id.
    pub policy_id: uuid::Uuid,
    /// Product id.
    pub product_id: uuid::Uuid,
    /// Licence status string.
    pub status: String,
    /// Licence expiry, RFC 3339, if it expires.
    pub expiry: Option<String>,
    /// Whether the licence is suspended.
    pub suspended: bool,
}

/// A verified v3 proof.
#[derive(Debug, Clone)]
pub struct VerifiedProofV3 {
    /// Issue time, Unix seconds.
    pub iat: i64,
    /// Key id the proof names.
    pub kid: String,
    /// The account.
    pub account_id: uuid::Uuid,
    /// The licence.
    pub license: ProofLicense,
    /// The machine.
    pub machine_id: uuid::Uuid,
    /// The machine's fingerprint.
    pub fingerprint: String,
    /// The caller dataset the proof was generated with.
    pub dataset: serde_json::Value,
}

#[derive(serde::Deserialize)]
struct Payload {
    v: u64,
    iat: i64,
    kid: String,
    account: IdBlock,
    license: ProofLicense,
    machine: MachineBlock,
    dataset: serde_json::Value,
}

#[derive(serde::Deserialize)]
struct IdBlock {
    id: uuid::Uuid,
}

#[derive(serde::Deserialize)]
struct MachineBlock {
    id: uuid::Uuid,
    fingerprint: String,
}

/// Verifies a `v3.` offline proof.
///
/// Steps, in order: format, signature over the payload segment, decode,
/// `v == 3`, account / machine / fingerprint, optional licence and product,
/// suspension, `iat` not in the future, `max_age`, optional dataset equality.
///
/// `now_unix` is the verifier's clock in Unix seconds.
pub fn verify_offline_proof_v3(
    proof: &str,
    keys: &SigningKeySet,
    expected: &ExpectedProofV3,
    max_age: MaxAge,
    now_unix: i64,
) -> Result<VerifiedProofV3, ProofError> {
    let rest = proof
        .strip_prefix(PROOF_PREFIX)
        .ok_or(ProofError::MalformedProof)?;
    let (payload_segment, signature_segment) =
        rest.split_once('.').ok_or(ProofError::MalformedProof)?;
    if payload_segment.is_empty() || signature_segment.contains('.') {
        return Err(ProofError::MalformedProof);
    }

    let signature = B64URL
        .decode(signature_segment)
        .map_err(|_| ProofError::InvalidBase64)?;
    if signature.len() != SIGNATURE_LEN {
        return Err(CryptoError::InvalidSignature.into());
    }
    if keys
        .find_verifying_key(
            Context::OfflineProof,
            payload_segment.as_bytes(),
            &signature,
        )?
        .is_none()
    {
        return Err(ProofError::VerificationFailed {
            trusted_kids: keys.kids().map(str::to_owned).collect(),
        });
    }

    let payload_bytes = B64URL
        .decode(payload_segment)
        .map_err(|_| ProofError::InvalidBase64)?;
    let payload: Payload = serde_json::from_slice(&payload_bytes)
        .map_err(|err| ProofError::InvalidPayload(err.to_string()))?;
    if payload.v != PAYLOAD_VERSION {
        return Err(ProofError::UnsupportedVersion(payload.v));
    }

    check_binding(&payload, expected)?;
    check_time(&payload, max_age, now_unix)?;
    if let Some(dataset) = &expected.dataset {
        if &payload.dataset != dataset {
            return Err(ProofError::ProofMismatch { field: "dataset" });
        }
    }

    Ok(VerifiedProofV3 {
        iat: payload.iat,
        kid: payload.kid,
        account_id: payload.account.id,
        license: payload.license,
        machine_id: payload.machine.id,
        fingerprint: payload.machine.fingerprint,
        dataset: payload.dataset,
    })
}

fn check_binding(payload: &Payload, expected: &ExpectedProofV3) -> Result<(), ProofError> {
    if payload.account.id != expected.account_id {
        return Err(ProofError::ProofMismatch { field: "account" });
    }
    if payload.machine.id != expected.machine_id {
        return Err(ProofError::ProofMismatch { field: "machine" });
    }
    if payload.machine.fingerprint != expected.fingerprint {
        return Err(ProofError::ProofMismatch {
            field: "fingerprint",
        });
    }
    if expected
        .license_id
        .is_some_and(|id| id != payload.license.id)
    {
        return Err(ProofError::LicenseMismatch);
    }
    if expected
        .product_id
        .is_some_and(|id| id != payload.license.product_id)
    {
        return Err(ProofError::ProductMismatch);
    }
    if payload.license.suspended {
        return Err(ProofError::LicenseSuspended);
    }
    Ok(())
}

fn check_time(payload: &Payload, max_age: MaxAge, now_unix: i64) -> Result<(), ProofError> {
    if payload.iat > now_unix.saturating_add(IAT_FUTURE_TOLERANCE_SECS) {
        return Err(ProofError::NotYetValid);
    }
    if let MaxAge::Seconds(limit) = max_age {
        let age = now_unix.saturating_sub(payload.iat);
        if age > 0 && age.unsigned_abs() > limit {
            return Err(ProofError::TooOld);
        }
    }
    Ok(())
}
