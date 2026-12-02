//! Self-signed `.lic` / `.mach` builders for the hardening tests.
//!
//! These exist to exercise the verifier's *new checks* (identifiers, options,
//! cross-checks), which a captured server fixture cannot reach. Interop with
//! the bytes the server really emits stays pinned by
//! `machine_file_v2_fixtures.rs`; nothing here replaces it.
#![allow(dead_code)]

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::SysRng;
use rand::TryRng;
use tamga::checkout::key_set::SigningKeySet;

pub const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

pub const NOW: i64 = 1_800_000_000;
pub const LICENSE_KEY: &str = "TAMGA-TEST-LICENSE-KEY-0001";
pub const FINGERPRINT: &str = "fp-test-0001";

pub const LICENSE_ID: &str = "01936f3e-0000-7000-8000-00000000b001";
pub const POLICY_ID: &str = "01936f3e-0000-7000-8000-00000000c001";
pub const PRODUCT_ID: &str = "01936f3e-0000-7000-8000-00000000d001";
pub const OTHER_ID: &str = "01936f3e-0000-7000-8000-00000000d999";
pub const MACHINE_ID: &str = "01936f3e-0000-7000-8000-00000000e001";

pub struct Signer1 {
    pub signing: SigningKey,
    pub pubkey_b64: String,
}

impl Signer1 {
    pub fn new() -> Self {
        let mut secret = [0u8; 32];
        SysRng.try_fill_bytes(&mut secret).expect("OS entropy");
        let signing = SigningKey::from_bytes(&secret);
        let pubkey_b64 = B64.encode(signing.verifying_key().to_bytes());
        Signer1 {
            signing,
            pubkey_b64,
        }
    }

    pub fn key_set(&self) -> SigningKeySet {
        SigningKeySet::from_public_keys([&self.pubkey_b64]).unwrap()
    }

    pub fn kid(&self) -> String {
        tamga::crypto::ed25519::key_id(&self.pubkey_b64)
    }
}

pub fn license_payload(kid: &str) -> serde_json::Value {
    serde_json::json!({
        "data": {
            "type": "licenses",
            "id": LICENSE_ID,
            "attributes": {
                "policy_id": POLICY_ID, "product_id": PRODUCT_ID,
                "owner_id": null, "group_id": null, "environment_id": null,
                "name": "Acme", "key": LICENSE_KEY, "status": "ACTIVE",
                "expiry": "2030-01-01T00:00:00Z", "suspended": false, "protected": false,
                "scheme": "ED25519_SIGN", "encrypted": true, "strict": false, "floating": false,
                "max_machines": 3, "max_users": null, "max_cores": 8, "max_memory": 16384,
                "max_disk": 512000, "max_processes": 4,
                "entitlements": ["pro", "sso"],
                "last_validated_at": null, "last_check_in_at": null, "last_check_out_at": null,
                "machines_count": 1, "metadata": {"tier": "gold"},
                "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
            }
        },
        "meta": { "iat": NOW - 60, "exp": NOW + 86_400, "jti": "jti-1", "kid": kid }
    })
}

pub fn machine_payload(kid: &str) -> serde_json::Value {
    serde_json::json!({
        "data": {
            "type": "machines",
            "id": MACHINE_ID,
            "attributes": {
                "license_id": LICENSE_ID, "policy_id": POLICY_ID,
                "owner_id": null, "group_id": null, "environment_id": null,
                "fingerprint": FINGERPRINT, "cores": 4, "memory": null, "disk": null,
                "ip": null, "hostname": "host1", "platform": "linux", "name": null,
                "heartbeat_status": "ALIVE", "last_heartbeat_at": null,
                "next_heartbeat_at": null, "last_check_out_at": null, "metadata": {},
                "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
            }
        },
        "meta": { "iat": NOW - 60, "exp": NOW + 86_400, "jti": "jti-2", "kid": kid }
    })
}

fn seal(plaintext: &[u8], key: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let mut nonce = [0u8; 12];
    SysRng.try_fill_bytes(&mut nonce).expect("OS entropy");
    let sealed = cipher.encrypt(&Nonce::from(nonce), plaintext).unwrap();
    (nonce.to_vec(), sealed)
}

fn wrap(header: &str, footer: &str, signer: &Signer1, enc: String, alg: &str) -> String {
    let sig = B64.encode(signer.signing.sign(enc.as_bytes()).to_bytes());
    let cert = serde_json::json!({ "enc": enc, "sig": sig, "alg": alg });
    let body = B64.encode(serde_json::to_string(&cert).unwrap().as_bytes());
    format!("{header}\n{body}\n{footer}")
}

/// A `.lic`: encrypted under `LICENSE_KEY` when `encrypted`, plain otherwise.
pub fn build_lic(signer: &Signer1, payload: &serde_json::Value, encrypted: bool) -> String {
    let json = payload.to_string();
    let (enc, alg) = if encrypted {
        let key = tamga::crypto::hkdf::derive_license_file_key(LICENSE_KEY);
        let (nonce, sealed) = seal(json.as_bytes(), &key);
        let mut blob = nonce;
        blob.extend_from_slice(&sealed);
        (B64.encode(blob), "aes-256-gcm+ed25519+v2")
    } else {
        (B64.encode(json.as_bytes()), "base64+ed25519+v2")
    };
    wrap(
        "-----BEGIN LICENSE FILE-----",
        "-----END LICENSE FILE-----",
        signer,
        enc,
        alg,
    )
}

/// A `.mach`: encrypted under `LICENSE_KEY` and `FINGERPRINT` when `encrypted`.
pub fn build_mach(signer: &Signer1, payload: &serde_json::Value, encrypted: bool) -> String {
    let json = payload.to_string();
    let (enc, alg) = if encrypted {
        let key = tamga::crypto::hkdf::derive_machine_file_key(LICENSE_KEY, FINGERPRINT);
        let (nonce, sealed) = seal(json.as_bytes(), &key);
        (
            format!("{}.{}", B64.encode(nonce), B64.encode(sealed)),
            "aes-256-gcm+ed25519+v2",
        )
    } else {
        (B64.encode(json.as_bytes()), "base64+ed25519+v2")
    };
    wrap(
        "-----BEGIN MACHINE FILE-----",
        "-----END MACHINE FILE-----",
        signer,
        enc,
        alg,
    )
}
