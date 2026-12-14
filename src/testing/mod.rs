//! A **test-only** ML-DSA-87 signer and builders for signed Tamga artefacts.
//!
//! Every Tamga signature is ML-DSA-87 under a FIPS 204 context string, so an
//! application's own tests can no longer sign a throwaway licence file with a
//! few lines of crypto. This module (cargo feature `testing`) generates a
//! throwaway key and builds licence files, machine files, offline proofs and
//! signed validation replies in the exact format the Tamga API produces, so
//! that this crate's public verifiers accept them.
//!
//! ```toml
//! [dev-dependencies]
//! tamga = { version = "0.9", features = ["testing"] }
//! ```
//!
//! ```
//! use tamga::checkout::key_set::SigningKeySet;
//! use tamga::checkout::license_file::verify_license_file_with_key_set;
//! use tamga::testing::{encrypted_license_file, LicensePayload, TestKey};
//!
//! let key = TestKey::generate();
//! let payload = LicensePayload::now();
//! let pem = encrypted_license_file(&key, &payload);
//!
//! let keys = SigningKeySet::from_public_keys([key.public_b64()]).unwrap();
//! let verified =
//!     verify_license_file_with_key_set(&pem, &keys, Some(&payload.key)).unwrap();
//! assert_eq!(verified.license.id, payload.id);
//! ```
//!
//! # Warning: test-only
//!
//! A [`TestKey`] is a signing key nobody protects. **Never embed the public
//! key of a test key in a shipped build, and never use one with real data**:
//! anything that trusts it will accept every licence its holder cares to
//! forge. Enable the `testing` feature in `[dev-dependencies]` only, so that
//! a release build cannot link any of this.
//!
//! # What is here
//!
//! | Need | Item |
//! |---|---|
//! | a signing key | [`TestKey::generate`], [`TestKey::from_seed`] |
//! | licence file, plain / encrypted | [`license_file`], [`encrypted_license_file`] |
//! | machine file, plain / encrypted | [`machine_file`], [`encrypted_machine_file`] |
//! | a payload to put in them | [`LicensePayload`], [`MachinePayload`] (every field public) |
//! | a raw JSON payload as is | [`license_file_from_json`], [`machine_file_from_json`] and the `encrypted_` twins |
//! | offline proof `v3.` | [`offline_proof_v3`], [`ProofPayload`] |
//! | signed validation reply | [`signed_validation_response`], [`SignedResponse`] |
//! | a key set, current and retired | [`key_set`], [`signing_keys_document`] |
//! | offline activation bundle `.tamga` | [`build_offline_bundle`], [`OfflineBundleParams`] |
//!
//! Signing is randomised, so two builds of the same payload differ; assert on
//! what a verifier returns, never on the bytes. The production verifiers are
//! untouched by this module: it only produces input for them.

mod files;
mod keys;
mod offline;
mod payload;
mod proof;
mod response;

#[cfg(test)]
mod tests;

pub use crate::crypto::ml_dsa::testing::{TestKey, SEED_LEN};
pub use files::{
    encrypted_license_file, encrypted_license_file_from_json, encrypted_machine_file,
    encrypted_machine_file_from_json, license_file, license_file_from_json, machine_file,
    machine_file_from_json,
};
pub use keys::{key_set, signing_keys_document};
#[cfg(test)]
pub(crate) use offline::payload_json as offline_payload_json;
pub use offline::{
    armour as offline_bundle_armour, build_offline_bundle, offline_bundle_from_json,
    OfflineBundleParams,
};
pub use payload::{
    FileClaims, LicensePayload, MachinePayload, DEFAULT_FINGERPRINT, DEFAULT_LICENSE_KEY,
    DEFAULT_TTL_SECS,
};
pub use proof::{offline_proof_v3, offline_proof_v3_from_json, ProofPayload};
pub use response::{
    signed_validation_response, validation_body, SignedResponse, DEFAULT_VALIDATE_PATH,
};
