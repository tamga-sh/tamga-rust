//! The `v3.` offline proof builder: the server's `encode_proof`.

use base64::Engine as _;
use serde_json::{json, Value};
use uuid::Uuid;

use super::payload::{ACCOUNT_ID, LICENSE_ID, MACHINE_ID, POLICY_ID, PRODUCT_ID};
use super::{TestKey, DEFAULT_FINGERPRINT};
use crate::crypto::ml_dsa::Context;
use crate::proof_v3::ExpectedProofV3;

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The signed statement of a `v3.` proof about a licence and a machine.
///
/// [`ProofPayload::issued_at`] is a valid one for the default
/// [`LicensePayload`](super::LicensePayload) and
/// [`MachinePayload`](super::MachinePayload); [`ProofPayload::expected`] gives
/// the matching [`ExpectedProofV3`].
#[derive(Debug, Clone)]
pub struct ProofPayload {
    /// The payload version `v`; the verifier accepts exactly 3.
    pub version: u64,
    /// Issue time, Unix seconds.
    pub iat: i64,
    /// The `kid` claim; `None` names the signing key.
    pub kid: Option<String>,
    /// The account.
    pub account_id: Uuid,
    /// The licence id.
    pub license_id: Uuid,
    /// The licence's policy.
    pub policy_id: Uuid,
    /// The licence's product.
    pub product_id: Uuid,
    /// The licence's status string.
    pub status: String,
    /// The licence's own expiry, RFC 3339; `None` for one that never expires.
    pub license_expiry: Option<String>,
    /// Whether the licence is suspended (a verifier refuses such a proof).
    pub suspended: bool,
    /// The machine id.
    pub machine_id: Uuid,
    /// The machine's fingerprint.
    pub fingerprint: String,
    /// The caller dataset (the verifier nonce), any JSON value.
    pub dataset: Value,
}

impl ProofPayload {
    /// A valid payload issued at `iat` (Unix seconds).
    pub fn issued_at(iat: i64) -> Self {
        ProofPayload {
            version: 3,
            iat,
            kid: None,
            account_id: ACCOUNT_ID,
            license_id: LICENSE_ID,
            policy_id: POLICY_ID,
            product_id: PRODUCT_ID,
            status: "ACTIVE".to_string(),
            license_expiry: None,
            suspended: false,
            machine_id: MACHINE_ID,
            fingerprint: DEFAULT_FINGERPRINT.to_string(),
            dataset: json!({ "nonce": "test-nonce" }),
        }
    }

    /// A valid payload issued now.
    pub fn now() -> Self {
        Self::issued_at(crate::checkout::license_file::unix_now())
    }

    /// What a verifier that knows exactly this proof's subject would require,
    /// dataset included.
    pub fn expected(&self) -> ExpectedProofV3 {
        ExpectedProofV3 {
            account_id: self.account_id,
            machine_id: self.machine_id,
            fingerprint: self.fingerprint.clone(),
            license_id: Some(self.license_id),
            product_id: Some(self.product_id),
            dataset: Some(self.dataset.clone()),
        }
    }

    /// The payload JSON. Member order is not the server's (the signature covers the
    /// encoded segment, so no verifier depends on it).
    pub fn to_value(&self, signer_kid: &str) -> Value {
        json!({
            "v": self.version,
            "iat": self.iat,
            "kid": self.kid.as_deref().unwrap_or(signer_kid),
            "account": { "id": self.account_id },
            "license": {
                "id": self.license_id, "policy_id": self.policy_id,
                "product_id": self.product_id, "status": self.status,
                "expiry": self.license_expiry, "suspended": self.suspended,
            },
            "machine": { "id": self.machine_id, "fingerprint": self.fingerprint },
            "dataset": self.dataset,
        })
    }
}

/// A `v3.<payload>.<signature>` proof over `payload`, signed by `key`.
pub fn offline_proof_v3(key: &TestKey, payload: &ProofPayload) -> String {
    offline_proof_v3_from_json(key, &payload.to_value(&key.kid()))
}

/// A `v3.` proof over `payload` as given, valid or not: the signature covers
/// the ASCII bytes of the base64url payload segment, as the server signs it.
pub fn offline_proof_v3_from_json(key: &TestKey, payload: &Value) -> String {
    let segment = B64URL.encode(payload.to_string().as_bytes());
    let signature = key.sign(Context::OfflineProof, segment.as_bytes());
    format!("v3.{segment}.{}", B64URL.encode(signature))
}
