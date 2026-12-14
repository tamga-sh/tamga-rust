//! Offline activation bundle builder: the wire format of the server's
//! `encode_bundle`, signed with a test key under `tamga/offline-bundle/v1`.
//!
//! A bundle wraps an **encrypted** licence file and machine file (the licence
//! key, and licence key plus fingerprint, as a check-out would deliver them).
//! Pair it with a request built by [`crate::offline::OfflineActivator`] through
//! [`OfflineBundleParams::answering`].

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};
use uuid::Uuid;

use super::files::{encrypted_license_file, encrypted_machine_file};
use super::payload::{LicensePayload, MachinePayload};
use super::TestKey;
use crate::crypto::ml_dsa::Context;
use crate::offline::{request_digest, RequestKind, REQUEST_PREFIX};

const PEM_COLUMNS: usize = 64;
const ALG: &str = "base64+ml-dsa-87";

/// Everything a bundle carries. Every field is public: change one to build a
/// bundle that is wrong in exactly that way.
#[derive(Debug, Clone)]
pub struct OfflineBundleParams {
    /// `activate` or `renew` (a `deactivate` bundle does not exist).
    pub kind: RequestKind,
    /// The account id.
    pub account_id: Uuid,
    /// The product id.
    pub product_id: Uuid,
    /// The licence file's payload; encrypted under `license.key`.
    pub license: LicensePayload,
    /// The machine file's payload; encrypted under `license.key` and
    /// `machine.fingerprint`.
    pub machine: MachinePayload,
    /// The request's nonce, echoed verbatim.
    pub request_nonce: String,
    /// The request's digest (lower-case hex SHA-256 of its text).
    pub request_digest: String,
    /// Issue time (`meta.iat`), Unix seconds.
    pub iat: i64,
    /// `meta.exp`. [`build_offline_bundle`] always writes the machine file's
    /// `exp` here, as the server does; override it with
    /// [`OfflineBundleParams::bundle_exp`] to test a disagreeing bundle.
    pub bundle_exp: Option<Option<i64>>,
    /// The bundle id (`data.id` and `meta.jti`).
    pub jti: Uuid,
}

impl OfflineBundleParams {
    /// Parameters that answer `request_text`: kind, account, product, nonce,
    /// digest and fingerprint come from the request, the licence and machine
    /// payloads are re-pointed at each other and at the request, and both files
    /// are issued at `iat`.
    ///
    /// # Panics
    ///
    /// If `request_text` is not a `tor1.` request, or is a `deactivate` one.
    pub fn answering(
        request_text: &str,
        mut license: LicensePayload,
        mut machine: MachinePayload,
        iat: i64,
    ) -> Self {
        let body = request_text
            .strip_prefix(REQUEST_PREFIX)
            .expect("a tor1 request");
        let payload: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).expect("base64url")).unwrap();
        let text = |key: &str| payload[key].as_str().expect(key).to_owned();
        let uuid = |key: &str| text(key).parse::<Uuid>().expect(key);
        let kind = match text("kind").as_str() {
            "activate" => RequestKind::Activate,
            "renew" => RequestKind::Renew,
            other => panic!("no bundle answers a {other} request"),
        };
        license.product_id = uuid("product_id");
        license.claims.iat = iat;
        machine.license_id = license.id;
        machine.policy_id = license.policy_id;
        machine.fingerprint = text("fingerprint");
        machine.claims.iat = iat;
        OfflineBundleParams {
            kind,
            account_id: uuid("account_id"),
            product_id: license.product_id,
            license,
            machine,
            request_nonce: text("nonce"),
            request_digest: request_digest(request_text),
            iat,
            bundle_exp: None,
            jti: Uuid::now_v7(),
        }
    }

    /// The `meta.exp` that will be written.
    fn meta_exp(&self) -> Option<i64> {
        self.bundle_exp.unwrap_or(self.machine.claims.exp)
    }
}

/// The `{data, meta}` payload JSON of a bundle, files signed by `key`.
pub(crate) fn payload_json(key: &TestKey, params: &OfflineBundleParams) -> String {
    let license_file = encrypted_license_file(key, &params.license);
    let machine_file = encrypted_machine_file(key, &params.machine, &params.license.key);
    let kind = params.kind.as_str();
    let mut meta = serde_json::Map::new();
    meta.insert("iat".into(), json!(params.iat));
    if let Some(exp) = params.meta_exp() {
        meta.insert("exp".into(), json!(exp));
    }
    meta.insert("jti".into(), json!(params.jti));
    meta.insert("kid".into(), json!(key.kid()));
    json!({
        "data": {
            "type": "offline-bundles",
            "id": params.jti,
            "attributes": {
                "kind": kind,
                "account_id": params.account_id,
                "product_id": params.product_id,
                "license_id": params.license.id,
                "machine_id": params.machine.id,
                "fingerprint": params.machine.fingerprint,
                "request_nonce": params.request_nonce,
                "request_digest": params.request_digest,
                "license_file": license_file,
                "machine_file": machine_file,
            }
        },
        "meta": Value::Object(meta),
    })
    .to_string()
}

/// A `.tamga` text for `params`, signed by `key`, 64-column wrapped like the
/// server's.
pub fn build_offline_bundle(key: &TestKey, params: &OfflineBundleParams) -> String {
    offline_bundle_from_json(key, &payload_json(key, params))
}

/// A `.tamga` text over `payload_json`, signed exactly as given (valid or not).
/// Use it to reach a payload [`OfflineBundleParams`] cannot express.
pub fn offline_bundle_from_json(key: &TestKey, payload_json: &str) -> String {
    let enc = B64.encode(payload_json.as_bytes());
    armour(key, Context::OfflineBundle, &enc, ALG)
}

/// Signs `enc` under `context` and wraps it with `alg`. **Negative tests**:
/// a context other than [`Context::OfflineBundle`] or an unexpected `alg`
/// produces a bundle no verifier accepts.
pub fn armour(key: &TestKey, context: Context, enc: &str, alg: &str) -> String {
    let sig = B64.encode(key.sign(context, enc.as_bytes()));
    let envelope = json!({ "enc": enc, "sig": sig, "alg": alg }).to_string();
    let body = B64.encode(envelope.as_bytes());
    let mut text = String::from("-----BEGIN TAMGA OFFLINE BUNDLE-----");
    for line in body.as_bytes().chunks(PEM_COLUMNS) {
        text.push('\n');
        text.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
    }
    text.push_str("\n-----END TAMGA OFFLINE BUNDLE-----");
    text
}
