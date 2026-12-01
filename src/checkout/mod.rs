//! PEM-envelope parsing and verification orchestration for offline checkout
//! files. Owns the file format; delegates actual cryptography to
//! `src/crypto/`.
//!
//! Module layout:
//!
//! - [`license_file`] — `.lic` parse + verify (format v2 only). Ed25519-only
//!   signature (independent of the license's own `scheme`), HKDF-SHA256 key
//!   derivation when encrypted, and enforcement of the signed `exp` claim.
//! - [`key_set`] — [`key_set::SigningKeySet`], the trusted Ed25519 keys a
//!   file may have been signed by, indexed by `kid`. Verifying through one
//!   separates "signed by a key I do not have" (a key set that predates a
//!   rotation) from "signature does not verify" (a forgery); verifying
//!   against a single embedded key cannot tell the two apart. An application
//!   on a customer's machine builds it from keys compiled into the binary and
//!   never from keys fetched at runtime — see its trust-anchor rule.
//! - [`options`] — [`options::LicenseVerifyOptions`] and
//!   [`options::MachineVerifyOptions`]: product, policy, encryption, expiry,
//!   licence-state and entitlement requirements.
//! - [`pair`] — [`pair::verify_license_and_machine`], the recommended single
//!   entry point: both files, cross-checked against each other.
//! - [`machine_file`] — `.mach` parse + verify (format v2 only). Signature
//!   scheme taken from the license's `scheme` field
//!   (Ed25519/RSA-PKCS1/RSA-PSS/ECDSA-P256; `RSA_2048_JWT_RS256` explicitly
//!   rejected), HKDF-SHA256 key derivation when encrypted, and enforcement of
//!   the same signed `exp` claim against the same
//!   `CLOCK_SKEW_TOLERANCE_SECS`.
//!
//! Both formats share the same inner JSON shape once the PEM markers are
//! stripped: `{ enc: String, sig: String, alg: String }`, base64-encoded as
//! the PEM body, and both require the `+v2` marker on `alg`.
//!
//! They differ in how `enc` is laid out when encrypted. A `.lic` file's is a
//! single base64 blob of `nonce ‖ ciphertext ‖ tag`; a `.mach` file's is
//! `"<nonce_b64>.<cipher_b64>"`, two separately base64-encoded halves, because
//! the machine path runs through the server's `FieldEncryption` rather than
//! sealing the bytes inline. Do not "unify" the two readers.

pub mod key_set;
pub mod license_file;
pub mod machine_file;
pub mod options;
pub mod pair;

#[cfg(test)]
mod legacy_fixtures_tests;
