//! Licence and machine file builders: the wire format of the server's
//! `encode_license_file` and `encode_machine_file`, signed with a test key.
//! JSON member order may differ from the server's, which no verifier depends on.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use base64::Engine as _;

use super::payload::{LicensePayload, MachinePayload};
use super::TestKey;
use crate::crypto::ml_dsa::Context;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const ALG_PLAIN: &str = "base64+ml-dsa-87";
const ALG_AES: &str = "aes-256-gcm+ml-dsa-87";
const NONCE_LEN: usize = 12;

/// AES-256-GCM under a random nonce: `(nonce, ciphertext ‖ tag)`.
fn seal(plaintext: &[u8], key: &[u8; 32]) -> ([u8; NONCE_LEN], Vec<u8>) {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).expect("the operating system random number generator failed");
    let sealed = cipher
        .encrypt(&Nonce::from(nonce), plaintext)
        .expect("AES-256-GCM encryption of an in-memory buffer cannot fail");
    (nonce, sealed)
}

/// `{ enc, sig, alg }`, the signature over the `enc` string's bytes, wrapped
/// in the PEM envelope of the format.
fn wrap(label: &str, key: &TestKey, context: Context, enc: String, alg: &str) -> String {
    let sig = B64.encode(key.sign(context, enc.as_bytes()));
    let cert = serde_json::json!({ "enc": enc, "sig": sig, "alg": alg });
    let body = B64.encode(cert.to_string().as_bytes());
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----")
}

/// A plain (`base64+ml-dsa-87`) `.lic` over `payload_json`, which is signed
/// exactly as given, valid or not.
///
/// Use it to reach a payload a [`LicensePayload`] cannot express (a missing
/// field, a wrong type). The licence key is readable by anyone holding a plain
/// file; that is how the server's plain files are.
pub fn license_file_from_json(key: &TestKey, payload_json: &str) -> String {
    let enc = B64.encode(payload_json.as_bytes());
    wrap("LICENSE FILE", key, Context::LicenseFile, enc, ALG_PLAIN)
}

/// An encrypted (`aes-256-gcm+ml-dsa-87`) `.lic` over `payload_json`,
/// encrypted under the key derived from `license_key` and signed as given.
///
/// `enc` is one base64 blob of `nonce ‖ ciphertext ‖ tag`.
pub fn encrypted_license_file_from_json(
    key: &TestKey,
    payload_json: &str,
    license_key: &str,
) -> String {
    let aes_key = crate::crypto::hkdf::derive_license_file_key(license_key);
    let (nonce, sealed) = seal(payload_json.as_bytes(), &aes_key);
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&sealed);
    wrap(
        "LICENSE FILE",
        key,
        Context::LicenseFile,
        B64.encode(blob),
        ALG_AES,
    )
}

/// A plain `.lic` for `payload`, signed by `key`.
///
/// Verify it with [`crate::checkout::license_file`] and the public key of
/// `key`; pass the licence key if you want it compared.
pub fn license_file(key: &TestKey, payload: &LicensePayload) -> String {
    license_file_from_json(key, &payload.to_value(&key.kid()).to_string())
}

/// An encrypted `.lic` for `payload`, signed by `key` and encrypted under a
/// key derived from `payload.key`; verify it with `Some(&payload.key)`.
pub fn encrypted_license_file(key: &TestKey, payload: &LicensePayload) -> String {
    encrypted_license_file_from_json(key, &payload.to_value(&key.kid()).to_string(), &payload.key)
}

/// A plain `.mach` over `payload_json`, signed exactly as given.
pub fn machine_file_from_json(key: &TestKey, payload_json: &str) -> String {
    let enc = B64.encode(payload_json.as_bytes());
    wrap("MACHINE FILE", key, Context::MachineFile, enc, ALG_PLAIN)
}

/// An encrypted `.mach` over `payload_json`, encrypted under the key derived
/// from `license_key` and `fingerprint` and signed as given.
///
/// Unlike a licence file, `enc` is `"<nonce_b64>.<ciphertext_b64>"`: two
/// separately base64-encoded halves, the second carrying the GCM tag.
pub fn encrypted_machine_file_from_json(
    key: &TestKey,
    payload_json: &str,
    license_key: &str,
    fingerprint: &str,
) -> String {
    let aes_key = crate::crypto::hkdf::derive_machine_file_key(license_key, fingerprint);
    let (nonce, sealed) = seal(payload_json.as_bytes(), &aes_key);
    let enc = format!("{}.{}", B64.encode(nonce), B64.encode(sealed));
    wrap("MACHINE FILE", key, Context::MachineFile, enc, ALG_AES)
}

/// A plain `.mach` for `payload`, signed by `key`.
pub fn machine_file(key: &TestKey, payload: &MachinePayload) -> String {
    machine_file_from_json(key, &payload.to_value(&key.kid()).to_string())
}

/// An encrypted `.mach` for `payload`, signed by `key` and encrypted under a
/// key derived from `license_key` and `payload.fingerprint`; verify it with
/// both.
pub fn encrypted_machine_file(
    key: &TestKey,
    payload: &MachinePayload,
    license_key: &str,
) -> String {
    encrypted_machine_file_from_json(
        key,
        &payload.to_value(&key.kid()).to_string(),
        license_key,
        &payload.fingerprint,
    )
}
