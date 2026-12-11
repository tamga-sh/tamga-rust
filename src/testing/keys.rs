//! Key sets built from test keys.

use serde_json::{json, Value};

use super::TestKey;
use crate::checkout::key_set::SigningKeySet;

const CREATED: &str = "2026-01-01T00:00:00Z";
const RETIRED: &str = "2026-06-01T00:00:00Z";

/// A [`SigningKeySet`] holding `active` (live for signed replies) and
/// `retired` keys (they verify files and proofs, never a reply), the way an
/// application pins keys compiled into its build.
pub fn key_set(active: &[&TestKey], retired: &[&TestKey]) -> SigningKeySet {
    SigningKeySet::from_public_keys(active.iter().map(|key| key.public_b64()))
        .and_then(|set| set.with_retired_public_keys(retired.iter().map(|key| key.public_b64())))
        .expect("a test key always publishes a valid ML-DSA-87 SPKI")
}

/// The `GET /signing-keys` response body listing `active` and `retired` keys,
/// for a mock server: `{"data": [{"id": <kid>, "type": "signing-keys", ...}]}`.
///
/// Feed it to [`SigningKeySet::from_resources`] by way of
/// [`crate::Client::signing_key_set`], or parse it yourself.
pub fn signing_keys_document(active: &[&TestKey], retired: &[&TestKey]) -> Value {
    let resource = |key: &TestKey, is_active: bool| {
        let mut attributes = json!({
            "algorithm": "ml_dsa_87",
            "publicKey": key.public_b64(),
            "status": if is_active { "active" } else { "retired" },
            "created": CREATED,
        });
        if !is_active {
            // Absent, not null, while the key is still current.
            attributes["retired"] = json!(RETIRED);
        }
        json!({ "id": key.kid(), "type": "signing-keys", "attributes": attributes })
    };
    let data: Vec<Value> = active
        .iter()
        .map(|key| resource(key, true))
        .chain(retired.iter().map(|key| resource(key, false)))
        .collect();
    json!({ "data": data })
}
