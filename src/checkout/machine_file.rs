//! `.mach` file parsing and verification.
//!
//! Same shape as `.lic` (see [`crate::checkout::license_file`]) with these
//! machine-specific differences:
//!
//! - Wrapper: `-----BEGIN MACHINE FILE-----`/`-----END MACHINE FILE-----`,
//!   same inner `{ enc, sig, alg }` JSON structure.
//! - `ttl` is **validated server-side**: must be `> 0` and `<= 31536000`
//!   (365 days) or `422 TTL_INVALID`. The client should pre-check this range
//!   before the round-trip, in addition to handling the server error.
//! - Signed exactly like a licence file: ML-DSA-87 with the
//!   account's active key, whatever the licence's own `scheme` says. There is
//!   no per-licence scheme to pass, and so no scheme argument to the verifiers.
//! - The FIPS 204 context string is `tamga/machine-file/v1`
//!   ([`crate::crypto::ml_dsa::Context::MachineFile`]), fixed by these
//!   functions and never read from the file. The `BEGIN` label is outside the
//!   signed bytes, so it is only required to say `MACHINE FILE` (anything else
//!   is [`crate::error::CheckoutError::MalformedPem`]); a genuine licence file
//!   handed to a machine-file verifier is refused whatever its label says.
//! - Encryption key (when encrypted) is **HKDF-SHA256** derived (see
//!   [`crate::crypto::hkdf::derive_machine_file_key`]):
//!   `salt="tamga:machine-file-key-v1"`, `ikm=<license key>`,
//!   `info=<machine fingerprint>` → 32-byte AES key. A verifier needs both
//!   the license key and the target machine's fingerprint to decrypt.
//!
//! # The `alg` string
//!
//! Exactly `base64+ml-dsa-87` (plain) or
//! `aes-256-gcm+ml-dsa-87` (encrypted), matched whole — the same two
//! strings a licence file carries. Anything else is
//! [`crate::error::CheckoutError::UnsupportedAlgorithm`], including every
//! `ed25519` / `ecdsa-*` / `rsa-*` suffix and the retired `+v2` marker: such
//! a file was issued by an older Tamga API and is refused, never
//! verified under a fallback. `alg` is not covered by the signature, so it is
//! read only to choose plain versus encrypted; the signature scheme is pinned.
//!
//! # The encrypted `enc` field
//!
//! `"<nonce_b64>.<cipher_b64>"` — two **separately** base64-encoded halves, not
//! one base64 blob of `nonce ‖ ciphertext ‖ tag`. The ciphertext half already
//! includes the 16-byte GCM tag. The plain (`base64+…`) variant is a single
//! blob with no dot; branch on the encoding prefix from `alg`, not on whether a
//! dot happens to be present.
//!
//! # Order of operations
//!
//! Verify the signature over `enc`'s **string** bytes first, then split, then
//! decode, then decrypt. Attacker-controlled bytes are never decoded before
//! they are authenticated.
//!
//! # The signed claims
//!
//! The payload is `{"data": <MachineResource>, "meta": <claims>}`, the same
//! [`MachineFileClaims`] the licence-file format carries. `exp` is **optional
//! by design** — a checkout requested without a `ttl` produces a file that
//! genuinely never expires, so its absence is legitimate rather than an error.
//! When present it is enforced against a 60-second clock-skew tolerance, using
//! the same constant as the licence-file path so the two formats cannot drift
//! into different grace periods.
//!
//! Public API: [`verify_machine_file`] verifies against one public key,
//! [`verify_machine_file_with_claims`] additionally returns the signed claims,
//! and [`verify_machine_file_at`] takes the current time from the caller.
//! [`verify_machine_file_with_key_set`] and its variants verify against a
//! [`crate::checkout::key_set::SigningKeySet`] and survive a key rotation.

use crate::checkout::options::MachineVerifyOptions;
use crate::crypto::ml_dsa::{Context, PublicKey};

const PEM_HEADER: &str = "-----BEGIN MACHINE FILE-----";
const PEM_FOOTER: &str = "-----END MACHINE FILE-----";

/// AES-256-GCM nonce length, in bytes.
const NONCE_LEN: usize = 12;

/// AES-GCM authentication tag length, in bytes. The server appends it to the
/// ciphertext, so a ciphertext half shorter than this cannot be genuine.
const GCM_TAG_LEN: usize = 16;

/// The `machine-files` JSON:API resource returned by
/// `POST .../machines/{id}/actions/check-out`: `{ id, type, attributes }`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct MachineFileResource {
    /// Fresh UUIDv7 per call — not idempotent, same as license files.
    pub id: uuid::Uuid,
    /// Always `"machine-files"`.
    #[serde(rename = "type")]
    pub resource_type: String,
    /// The resource's attribute bag — see [`MachineFile`].
    pub attributes: MachineFile,
}

/// `{ certificate, algorithm, includes, ttl, expiry, issued }` — the
/// checkout response attributes. Same shape as
/// [`crate::checkout::license_file::LicenseFile`].
#[derive(Debug, Clone, serde::Deserialize)]
pub struct MachineFile {
    /// The PEM-wrapped `.mach` certificate string — pass to
    /// [`verify_machine_file`].
    pub certificate: String,
    /// `"base64+ml-dsa-87"` or `"aes-256-gcm+ml-dsa-87"`,
    /// matching `certificate`'s inner `alg` field.
    pub algorithm: String,
    /// **Always `[]`** — same caveat as license files.
    pub includes: Vec<String>,
    /// TTL in seconds, if requested. **Metadata only** — the authoritative
    /// expiry is the signed `meta.exp` claim inside the certificate, which
    /// [`verify_machine_file`] enforces. Same caveat as license files.
    pub ttl: Option<i64>,
    /// Absolute expiry timestamp, if `ttl` was set. Same "metadata only"
    /// caveat as `ttl`.
    pub expiry: Option<jiff::Timestamp>,
    /// When this checkout call was issued.
    pub issued: jiff::Timestamp,
}

/// Maximum `ttl` seconds the server accepts (365 days) — see
/// [`check_ttl`].
pub const MAX_TTL_SECS: u64 = 365 * 24 * 3600;

/// Client-side pre-check mirroring the server's validated `ttl` range
/// (`> 0 && <= 31536000`), so a caller gets a typed error before the round
/// trip instead of only discovering the problem via a `422 TTL_INVALID` API
/// error.
pub fn check_ttl(ttl: u64) -> Result<(), crate::error::CheckoutError> {
    if ttl == 0 || ttl > MAX_TTL_SECS {
        return Err(crate::error::CheckoutError::TtlOutOfRange(format!(
            "must be > 0 and <= {MAX_TTL_SECS}, got {ttl}"
        )));
    }
    Ok(())
}

/// The claims carried *inside* a machine file's signed bytes.
///
/// Byte-identical to the licence file's, because the server builds both from
/// the same `LicenseFileClaims` struct (`check_out_machine.rs` serialises it
/// straight into the machine payload's `meta`). Aliased rather than duplicated
/// so the two cannot drift.
///
/// An alias of convenience, not a promise that the two claim sets stay
/// field-identical forever: if the server ever gives machine files a claim of
/// their own this becomes a distinct type, which would break anyone who had
/// relied on the two being the same type (a trait impl, say). Treat it as the
/// name for "a machine file's claims", not as a synonym you can substitute
/// either way.
pub type MachineFileClaims = crate::checkout::license_file::LicenseFileClaims;

/// A verified machine file: the resource plus the claims that were signed
/// alongside it.
#[derive(Clone)]
pub struct VerifiedMachineFile {
    /// The machine the file describes.
    pub machine: crate::models::machine::MachineResource,
    /// The claims that were covered by the signature.
    pub claims: MachineFileClaims,
    /// The complete verified payload, `{"data": ..., "meta": ...}`, so a field
    /// the server signs later is never lost to a typed model.
    pub raw: serde_json::Value,
}

impl std::fmt::Debug for VerifiedMachineFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedMachineFile")
            .field("machine", &self.machine)
            .field("claims", &self.claims)
            .field("raw", &"<verified payload omitted>")
            .finish()
    }
}

#[derive(Debug, serde::Deserialize)]
struct CertPayload {
    enc: String,
    sig: String,
    alg: String,
}

/// `{"data": <MachineResource>, "meta": <claims>}` — what `enc`
/// decodes/decrypts to. `meta` is **not** optional: every file the server
/// issues carries it, so a payload without one is refused rather
/// than treated as a file that never expires.
#[derive(Debug, serde::Deserialize)]
struct DataPayload {
    data: crate::models::machine::MachineResource,
    meta: MachineFileClaims,
}

/// How `enc` is encoded, as declared by the first field of `alg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncEncoding {
    /// `base64` — `enc` is one base64 blob of the payload JSON.
    Plain,
    /// `aes-256-gcm` — `enc` is `"<nonce_b64>.<cipher_b64>"`.
    Aes256Gcm,
}

/// The `alg` gate: exactly two strings are legal, matched whole.
///
/// The signing scheme is pinned to ML-DSA-87, so `alg` only says
/// whether `enc` is plain or encrypted. Anything else — an older scheme's
/// suffix, the retired `+v2` marker, different casing or trailing space — is
/// [`crate::error::CheckoutError::UnsupportedAlgorithm`]. Runs before any key
/// or signature work on every entry point.
fn parse_alg(alg: &str) -> Result<EncEncoding, crate::error::CheckoutError> {
    match alg {
        "base64+ml-dsa-87" => Ok(EncEncoding::Plain),
        "aes-256-gcm+ml-dsa-87" => Ok(EncEncoding::Aes256Gcm),
        other => Err(crate::error::CheckoutError::UnsupportedAlgorithm(
            other.to_string(),
        )),
    }
}

/// **Required on every verified file: `license_id` and `policy_id`.** A
/// payload without them (absent, null or not a uuid) is
/// [`crate::error::CheckoutError::InvalidJson`], at every entry point. The
/// server has signed both since 2026-09-06; a file issued earlier is refused
/// and has to be checked out again.
///
/// Parses and fully verifies a `.mach` file, returning the embedded
/// [`crate::models::machine::MachineResource`] once the signature (and
/// decryption, if encrypted) has checked out and the signed `exp` claim has
/// been found to be in the future.
///
/// The embedded resource is a **read** of the machine row taken at checkout
/// time, not the echo of a write, and the server resolves it through a
/// policy-joined query. Two consequences worth knowing: its
/// `heartbeat_status` is a genuine staleness verdict and **can be
/// [`crate::models::machine::HeartbeatStatus::Dead`]** — the ping, reset and
/// create responses never can — and its `next_heartbeat_at` reflects the
/// policy's real window rather than the 600s fallback those responses carry.
///
/// `pubkey` is the account's ML-DSA-87 public key, built from the
/// base64 SPKI the server publishes with
/// [`crate::crypto::ml_dsa::PublicKey::from_base64`]. There is no scheme to
/// choose: every machine file is signed with it.
///
/// `license_key`/`fingerprint` are required only for an encrypted
/// (`aes-256-gcm+...`) file — both are needed to re-derive the HKDF key
/// (see `src/crypto/hkdf.rs`).
///
/// A file whose `alg` is not one of the two ML-DSA-87 strings is rejected as
/// [`crate::error::CheckoutError::UnsupportedAlgorithm`] — there is no
/// fallback to an older algorithm. The signed `exp` claim, when the file carries one, is enforced
/// against the system clock with a 60 second skew tolerance and surfaces as
/// [`crate::error::CheckoutError::Expired`], the same distinct outcome the
/// licence-file path uses; use [`verify_machine_file_at`] to supply the time
/// yourself.
pub fn verify_machine_file(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
) -> Result<crate::models::machine::MachineResource, crate::error::CheckoutError> {
    verify_machine_file_with_claims(pem, pubkey, license_key, fingerprint).map(|v| v.machine)
}

/// As [`verify_machine_file`], also returning the signed claims.
///
/// Use this when you want `jti` for replay detection or `kid` for key-rotation
/// bookkeeping. Expiry is enforced either way — it is not opt-in.
pub fn verify_machine_file_with_claims(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
) -> Result<VerifiedMachineFile, crate::error::CheckoutError> {
    verify_machine_file_at(
        pem,
        pubkey,
        license_key,
        fingerprint,
        crate::checkout::license_file::unix_now(),
    )
}

/// As [`verify_machine_file_with_claims`], with the current time supplied by
/// the caller.
///
/// Two uses, the same two as
/// [`crate::checkout::license_file::verify_license_file_at`]. Tests get
/// determinism. And an application that keeps a server-supplied timestamp —
/// the recommended defence against a user winding the system clock back to
/// revive an expired file — can pass that instead of trusting the local clock,
/// which on an offline-verification path belongs to the attacker.
pub fn verify_machine_file_at(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
    now_unix: i64,
) -> Result<VerifiedMachineFile, crate::error::CheckoutError> {
    verify_machine_file_with_options_at(
        pem,
        pubkey,
        license_key,
        fingerprint,
        &MachineVerifyOptions::default(),
        now_unix,
    )
}

/// As [`verify_machine_file_with_claims`], applying `options` against the
/// system clock.
pub fn verify_machine_file_with_options(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
    options: &MachineVerifyOptions,
) -> Result<VerifiedMachineFile, crate::error::CheckoutError> {
    verify_machine_file_with_options_at(
        pem,
        pubkey,
        license_key,
        fingerprint,
        options,
        crate::checkout::license_file::unix_now(),
    )
}

/// As [`verify_machine_file_at`], applying `options` (see
/// [`MachineVerifyOptions`]).
///
/// When `fingerprint` is supplied it is compared with the file's signed
/// `fingerprint` whether the file is encrypted or not
/// ([`crate::error::CheckoutError::FingerprintMismatch`]); a plain `.mach`
/// would otherwise verify on every machine it is copied to.
pub fn verify_machine_file_with_options_at(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
    options: &MachineVerifyOptions,
    now_unix: i64,
) -> Result<VerifiedMachineFile, crate::error::CheckoutError> {
    let cert = parse_envelope(pem)?;
    // The `alg` gate runs before any key or signature work, so an old-scheme
    // file gets the same answer whichever key it meets.
    let encoding = parse_alg(&cert.alg)?;

    // ⚠️ Same gotcha as license files: signature covers `enc`'s ASCII/UTF-8
    // STRING bytes, never its decoded bytes. Nothing below this point runs
    // until it has passed.
    let sig_bytes = decode_signature(&cert)?;
    crate::crypto::ml_dsa::verify(
        pubkey,
        Context::MachineFile,
        cert.enc.as_bytes(),
        &sig_bytes,
    )?;

    let plaintext = open_verified(&cert, encoding, license_key, fingerprint, options)?;
    finish(&plaintext, fingerprint, now_unix, options)
}

/// As [`verify_machine_file`], verifying against a set of keys the caller
/// trusts rather than one, and labelling a failure by the file's own `kid`
/// claim.
///
/// Same rotation problem, same two distinct outcomes as
/// [`crate::checkout::license_file::verify_license_file_with_key_set`]: no
/// held key verifies and the `kid` is unknown →
/// [`crate::error::CheckoutError::UnknownSigningKey`] (a key set that predates the rotation); no
/// held key verifies and the `kid` is held →
/// [`crate::error::CryptoError::VerificationFailed`] (a forgery). Every held
/// key is tried before either half of `enc` is decoded; after a verified
/// signature, [`crate::error::CryptoError::DecryptionFailed`] can only mean
/// the wrong licence key or fingerprint.
pub fn verify_machine_file_with_key_set(
    pem: &str,
    keys: &crate::checkout::key_set::SigningKeySet,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
) -> Result<VerifiedMachineFile, crate::error::CheckoutError> {
    verify_machine_file_with_key_set_at(
        pem,
        keys,
        license_key,
        fingerprint,
        crate::checkout::license_file::unix_now(),
    )
}

/// As [`verify_machine_file_with_key_set`], with the current time supplied by
/// the caller — see [`verify_machine_file_at`] for why that matters.
pub fn verify_machine_file_with_key_set_at(
    pem: &str,
    keys: &crate::checkout::key_set::SigningKeySet,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
    now_unix: i64,
) -> Result<VerifiedMachineFile, crate::error::CheckoutError> {
    verify_machine_file_with_key_set_options_at(
        pem,
        keys,
        license_key,
        fingerprint,
        &MachineVerifyOptions::default(),
        now_unix,
    )
}

/// As [`verify_machine_file_with_key_set`], applying `options` against the
/// system clock.
pub fn verify_machine_file_with_key_set_options(
    pem: &str,
    keys: &crate::checkout::key_set::SigningKeySet,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
    options: &MachineVerifyOptions,
) -> Result<VerifiedMachineFile, crate::error::CheckoutError> {
    verify_machine_file_with_key_set_options_at(
        pem,
        keys,
        license_key,
        fingerprint,
        options,
        crate::checkout::license_file::unix_now(),
    )
}

/// As [`verify_machine_file_with_key_set_at`], applying `options`.
pub fn verify_machine_file_with_key_set_options_at(
    pem: &str,
    keys: &crate::checkout::key_set::SigningKeySet,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
    options: &MachineVerifyOptions,
    now_unix: i64,
) -> Result<VerifiedMachineFile, crate::error::CheckoutError> {
    let cert = parse_envelope(pem)?;
    let encoding = parse_alg(&cert.alg)?;
    let sig_bytes = decode_signature(&cert)?;

    // ⚠️ Every held key against `enc`'s base64 STRING bytes, before either
    // half of the payload is decoded — same order as `verify_machine_file_at`.
    match keys.find_verifying_key(Context::MachineFile, cert.enc.as_bytes(), &sig_bytes)? {
        Some(_verified_key) => {
            let plaintext = open_verified(&cert, encoding, license_key, fingerprint, options)?;
            finish(&plaintext, fingerprint, now_unix, options)
        }
        // No held key signed this: opened only so the `kid` can label it.
        None => {
            Err(keys.label_failure(decode_plaintext(&cert, encoding, license_key, fingerprint)))
        }
    }
}

/// Base64-decodes `sig`. Shared by both entry points.
fn decode_signature(cert: &CertPayload) -> Result<Vec<u8>, crate::error::CheckoutError> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(&cert.sig)
        .map_err(|_| crate::error::CheckoutError::InvalidBase64)
}

/// Strips the PEM markers and parses the inner `{ enc, sig, alg }` JSON.
fn parse_envelope(pem: &str) -> Result<CertPayload, crate::error::CheckoutError> {
    use base64::Engine as _;
    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    let body = pem
        .trim()
        .strip_prefix(PEM_HEADER)
        .and_then(|rest| rest.strip_suffix(PEM_FOOTER))
        .ok_or(crate::error::CheckoutError::MalformedPem)?
        .trim();

    let cert_json = B64
        .decode(body)
        .map_err(|_| crate::error::CheckoutError::InvalidBase64)?;
    let cert: CertPayload = serde_json::from_slice(&cert_json)?;
    Ok(cert)
}

/// Decodes `enc`, decrypting it first when `encoding` says it is encrypted.
fn decode_plaintext(
    cert: &CertPayload,
    encoding: EncEncoding,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
) -> Result<Vec<u8>, crate::error::CheckoutError> {
    use base64::Engine as _;
    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    let plaintext = match encoding {
        EncEncoding::Plain => B64
            .decode(&cert.enc)
            .map_err(|_| crate::error::CheckoutError::InvalidBase64)?,
        EncEncoding::Aes256Gcm => {
            let key_str = license_key.ok_or(crate::error::CheckoutError::LicenseKeyMissing)?;
            let fp = fingerprint.ok_or(crate::error::CheckoutError::FingerprintMissing)?;
            let key = crate::crypto::hkdf::derive_machine_file_key(key_str, fp);

            // `"<nonce_b64>.<cipher_b64>"` — two SEPARATELY base64-encoded
            // halves (the server's `FieldEncryption::encrypt` returns
            // `format!("{nonce_b64}.{cipher_b64}")`), not one base64 blob of
            // `nonce ‖ ciphertext ‖ tag`. Decoding the whole string as one
            // fails outright: `.` is not in the base64 alphabet.
            let (nonce_b64, cipher_b64) = cert
                .enc
                .split_once('.')
                .ok_or(crate::error::CryptoError::DecryptionFailed)?;

            let nonce: [u8; NONCE_LEN] = B64
                .decode(nonce_b64)
                .map_err(|_| crate::error::CheckoutError::InvalidBase64)?
                .as_slice()
                .try_into()
                .map_err(|_| crate::error::CryptoError::DecryptionFailed)?;

            // The ciphertext half already carries the 16-byte GCM tag.
            let ciphertext_and_tag = B64
                .decode(cipher_b64)
                .map_err(|_| crate::error::CheckoutError::InvalidBase64)?;
            if ciphertext_and_tag.len() < GCM_TAG_LEN {
                return Err(crate::error::CryptoError::DecryptionFailed.into());
            }

            crate::crypto::aes_gcm::decrypt(&key, &nonce, &ciphertext_and_tag)?
        }
    };
    Ok(plaintext)
}

/// Applies the encryption requirement, then decodes/decrypts `enc`. Runs only
/// after the signature has verified.
fn open_verified(
    cert: &CertPayload,
    encoding: EncEncoding,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
    options: &MachineVerifyOptions,
) -> Result<Vec<u8>, crate::error::CheckoutError> {
    if options.require_encrypted && encoding == EncEncoding::Plain {
        return Err(crate::error::CheckoutError::EncryptionRequired);
    }
    decode_plaintext(cert, encoding, license_key, fingerprint)
}

/// Parses the verified payload, then: signed identifiers present, fingerprint
/// compare, `iat`/`exp`, licence and policy.
///
/// `license_id` and `policy_id` are required: the server signs
/// both on every machine file it has issued since 2026-09-06, so a payload
/// without them is a payload error, never a pass. Files issued before that date
/// are refused; they have to be checked out again.
fn finish(
    plaintext: &[u8],
    fingerprint: Option<&str>,
    now_unix: i64,
    options: &MachineVerifyOptions,
) -> Result<VerifiedMachineFile, crate::error::CheckoutError> {
    use crate::checkout::options::{check_claims, check_policy, require_signed};
    use crate::error::CheckoutError;

    let raw: serde_json::Value = serde_json::from_slice(plaintext)?;
    let payload: DataPayload = serde_json::from_value(raw.clone())?;
    let attrs = &payload.data.attributes;
    let license_id = require_signed(attrs.license_id, "license_id")?;
    let policy_id = require_signed(attrs.policy_id, "policy_id")?;

    if fingerprint.is_some_and(|supplied| supplied != attrs.fingerprint) {
        return Err(CheckoutError::FingerprintMismatch);
    }
    // `exp` is absent for a checkout made without a `ttl`, which genuinely
    // never expires, so absence is not an error unless the caller says so.
    check_claims(&payload.meta, now_unix, options.require_expiry)?;
    if options
        .expected_license_id
        .is_some_and(|expected| expected != license_id)
    {
        return Err(CheckoutError::LicenseMismatch);
    }
    check_policy(policy_id, options.expected_policy_ids.as_deref())?;

    Ok(VerifiedMachineFile {
        machine: payload.data,
        claims: payload.meta,
        raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkout::key_set::SigningKeySet;
    use crate::crypto::ml_dsa::testing::TestKey;
    use crate::error::{CheckoutError, CryptoError};
    use base64::Engine as _;
    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    const ALG_PLAIN: &str = "base64+ml-dsa-87";
    const ALG_AES: &str = "aes-256-gcm+ml-dsa-87";

    /// Fixed instant used as `iat` throughout, so nothing here reads a clock.
    const ISSUED_AT: i64 = 1_767_225_600;
    const LICENSE_ID: &str = "01936f3e-0000-7000-8000-00000000b001";
    const POLICY_ID: &str = "01936f3e-0000-7000-8000-00000000c001";
    const LICENSE_KEY: &str = "lic-abc123";
    const FINGERPRINT: &str = "fp-abc123";

    /// These build their own certificates, which is only sound for coverage of
    /// branches a captured artefact cannot reach (missing key, malformed PEM,
    /// a payload with no `exp`). Interop with the bytes the server actually
    /// emits is pinned by `tests/ml_dsa_vectors.rs` and
    /// `tests/machine_file_fixtures.rs`, which run the server's own files — a self-built fixture only ever proves the
    /// verifier agrees with itself.
    fn payload_json(exp: Option<i64>, kid: &str) -> String {
        let mut meta = serde_json::json!({
            "iat": ISSUED_AT, "jti": "test-jti", "kid": kid
        });
        if let Some(exp) = exp {
            meta["exp"] = serde_json::json!(exp);
        }
        serde_json::json!({
            "data": {
                "type": "machines",
                "id": "01926b3e-2222-7000-8000-000000000000",
                "attributes": {
                    "license_id": LICENSE_ID, "policy_id": POLICY_ID,
                    "fingerprint": FINGERPRINT, "cores": 4, "memory": null, "disk": null,
                    "ip": null, "hostname": "host1", "platform": "linux", "name": null,
                    "heartbeat_status": "NOT_STARTED", "last_heartbeat_at": null,
                    "next_heartbeat_at": null, "last_check_out_at": null, "metadata": {},
                    "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
                }
            },
            "meta": meta
        })
        .to_string()
    }

    /// Reproduces the server's `encode_machine_file`: the dot-separated
    /// encrypted `enc`, signed over the `enc` string.
    fn build_pem(
        signer: &TestKey,
        payload: &str,
        encrypt_key: Option<[u8; 32]>,
        alg_override: Option<&str>,
    ) -> String {
        let (default_alg, enc) = match encrypt_key {
            None => (ALG_PLAIN, B64.encode(payload.as_bytes())),
            Some(key) => {
                use aes_gcm::aead::Aead;
                use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
                use rand::{rngs::SysRng as AeadOsRng, TryRng as _};
                let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(key));
                let mut nonce_bytes = [0u8; NONCE_LEN];
                AeadOsRng
                    .try_fill_bytes(&mut nonce_bytes)
                    .expect("OS entropy");
                let ciphertext_and_tag = cipher
                    .encrypt(&Nonce::from(nonce_bytes), payload.as_bytes())
                    .unwrap();
                // `<nonce_b64>.<cipher_b64>` — separately encoded halves.
                (
                    ALG_AES,
                    format!(
                        "{}.{}",
                        B64.encode(nonce_bytes),
                        B64.encode(&ciphertext_and_tag)
                    ),
                )
            }
        };
        let sig = B64.encode(signer.sign(Context::MachineFile, enc.as_bytes()));
        let alg = alg_override.unwrap_or(default_alg);
        let cert = serde_json::json!({ "enc": enc, "sig": sig, "alg": alg });
        let pem_body = B64.encode(serde_json::to_string(&cert).unwrap().as_bytes());
        format!("{PEM_HEADER}\n{pem_body}\n{PEM_FOOTER}")
    }

    fn plain_pem(signer: &TestKey) -> String {
        build_pem(signer, &payload_json(None, &signer.kid()), None, None)
    }

    fn enc_key() -> [u8; 32] {
        *crate::crypto::hkdf::derive_machine_file_key(LICENSE_KEY, FINGERPRINT)
    }

    fn key_set(keys: &[&TestKey]) -> SigningKeySet {
        SigningKeySet::from_public_keys(keys.iter().map(|k| k.public_b64())).unwrap()
    }

    /// Verifies at a fixed instant, so no test here depends on the wall clock.
    fn verify_at_issue_time(
        pem: &str,
        pubkey: &PublicKey,
        license_key: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Result<VerifiedMachineFile, CheckoutError> {
        verify_machine_file_at(pem, pubkey, license_key, fingerprint, ISSUED_AT)
    }

    // ── Key rotation: verifying through a key set ────────────────────────

    #[test]
    fn a_machine_file_signed_before_a_rotation_verifies_against_the_retired_key() {
        let old = TestKey::generate();
        let new = TestKey::generate();
        let pem = build_pem(&old, &payload_json(None, &old.kid()), None, None);

        let keys = key_set(&[&new, &old]);
        let verified =
            verify_machine_file_with_key_set_at(&pem, &keys, None, None, ISSUED_AT).unwrap();
        assert_eq!(verified.claims.kid, old.kid());
        assert_eq!(verified.machine.attributes.fingerprint, FINGERPRINT);
    }

    #[test]
    fn an_unknown_kid_on_a_machine_file_is_distinct_from_a_bad_signature() {
        let signing = TestKey::generate();
        let other = TestKey::generate();
        let keys = key_set(&[&other]);

        // Names a kid nothing in the set holds.
        let unknown = build_pem(
            &signing,
            &payload_json(None, "0f0f0f0f0f0f0f0f"),
            None,
            None,
        );
        assert!(matches!(
            verify_machine_file_with_key_set_at(&unknown, &keys, None, None, ISSUED_AT).unwrap_err(),
            CheckoutError::UnknownSigningKey { ref kid } if kid == "0f0f0f0f0f0f0f0f"
        ));

        // Names a kid the set *does* hold — but a different key signed it.
        let forged = build_pem(&signing, &payload_json(None, &other.kid()), None, None);
        assert!(matches!(
            verify_machine_file_with_key_set_at(&forged, &keys, None, None, ISSUED_AT).unwrap_err(),
            CheckoutError::Crypto(CryptoError::VerificationFailed)
        ));
    }

    #[test]
    fn the_key_set_path_handles_the_dot_separated_encrypted_enc() {
        // The signature is checked against every held key before either half
        // of the dot-separated payload is decoded; both the licence key and
        // the fingerprint are then needed to open it.
        let signing = TestKey::generate();
        let keys = key_set(&[&signing]);
        let pem = build_pem(
            &signing,
            &payload_json(None, &signing.kid()),
            Some(enc_key()),
            None,
        );

        let verified = verify_machine_file_with_key_set_at(
            &pem,
            &keys,
            Some(LICENSE_KEY),
            Some(FINGERPRINT),
            ISSUED_AT,
        )
        .unwrap();
        assert_eq!(verified.claims.kid, signing.kid());

        assert!(matches!(
            verify_machine_file_with_key_set_at(&pem, &keys, None, Some(FINGERPRINT), ISSUED_AT)
                .unwrap_err(),
            CheckoutError::LicenseKeyMissing
        ));
        assert!(matches!(
            verify_machine_file_with_key_set_at(&pem, &keys, Some(LICENSE_KEY), None, ISSUED_AT)
                .unwrap_err(),
            CheckoutError::FingerprintMissing
        ));
    }

    #[test]
    fn the_machine_key_set_path_verifies_before_it_decrypts() {
        // After a verified signature, the wrong FINGERPRINT is the same
        // wrong-key report as the wrong licence key; against a set that does
        // not hold the signer the signature failure stands.
        let signing = TestKey::generate();
        let other = TestKey::generate();
        let pem = build_pem(
            &signing,
            &payload_json(None, &signing.kid()),
            Some(enc_key()),
            None,
        );

        let stale = key_set(&[&other]);
        assert!(matches!(
            verify_machine_file_with_key_set_at(
                &pem,
                &stale,
                Some("wrong-key"),
                Some(FINGERPRINT),
                ISSUED_AT
            )
            .unwrap_err(),
            CheckoutError::Crypto(CryptoError::VerificationFailed)
        ));

        let held = key_set(&[&signing]);
        for (key, fp) in [("wrong-key", FINGERPRINT), (LICENSE_KEY, "fp-other")] {
            assert!(matches!(
                verify_machine_file_with_key_set_at(&pem, &held, Some(key), Some(fp), ISSUED_AT)
                    .unwrap_err(),
                CheckoutError::Crypto(CryptoError::DecryptionFailed)
            ));
        }
        assert!(verify_machine_file_with_key_set_at(
            &pem,
            &held,
            Some(LICENSE_KEY),
            Some(FINGERPRINT),
            ISSUED_AT
        )
        .is_ok());
    }

    #[test]
    fn the_wall_clock_key_set_entry_point_verifies_a_file_that_never_expires() {
        // The `_at` variants carry the interesting cases; this pins that the
        // convenience wrapper reads the clock and reaches the same verdict for
        // a file with no `exp` claim, which is timeless by construction.
        let signing = TestKey::generate();
        let keys = key_set(&[&signing]);
        let pem = plain_pem(&signing);

        let verified = verify_machine_file_with_key_set(&pem, &keys, None, None).unwrap();
        assert_eq!(verified.claims.kid, signing.kid());
        assert!(verified.claims.exp.is_none());
    }

    #[test]
    fn the_key_set_path_still_enforces_the_signed_exp_claim() {
        let signing = TestKey::generate();
        let keys = key_set(&[&signing]);
        let exp = ISSUED_AT + 3600;
        let pem = build_pem(
            &signing,
            &payload_json(Some(exp), &signing.kid()),
            None,
            None,
        );

        assert!(verify_machine_file_with_key_set_at(&pem, &keys, None, None, exp - 1).is_ok());
        assert!(matches!(
            verify_machine_file_with_key_set_at(&pem, &keys, None, None, exp + 3600).unwrap_err(),
            CheckoutError::Expired { exp: e } if e == exp
        ));
    }

    // ── alg gate ─────────────────────────────────────────────────────────

    #[test]
    fn parse_alg_accepts_exactly_the_two_ml_dsa_strings() {
        assert_eq!(parse_alg(ALG_PLAIN).unwrap(), EncEncoding::Plain);
        assert_eq!(parse_alg(ALG_AES).unwrap(), EncEncoding::Aes256Gcm);
    }

    #[test]
    fn parse_alg_refuses_every_other_string() {
        for bad in [
            "base64+ed25519+v2",
            "aes-256-gcm+ed25519+v2",
            "base64+ecdsa-p256+v2",
            "aes-256-gcm+ecdsa-p256+v2",
            "base64+rsa-sha256+v2",
            "aes-256-gcm+rsa-pss-sha256+v2",
            "base64+ed25519",           // no version field at all
            "base64+ml-dsa-87+v2",      // the retired marker
            "aes-256-gcm+ml-dsa-87+v2", // ...on the encrypted form too
            "xbase64+ml-dsa-87",
            "base64+ml-dsa-87junk",
            "base64+ml-dsa-87 ",
            "BASE64+ECDSA-P384-SHA384",
            "base64+ecdsa-p384-sha256",
            "base64+ml-dsa-87+extra",
            "ecdsa-p384-sha384",
            "base64",
            "",
            "aes-256-cbc+ecdsa-p384-sha384",
        ] {
            assert!(
                matches!(parse_alg(bad), Err(CheckoutError::UnsupportedAlgorithm(ref a)) if a == bad),
                "alg {bad:?} must not be accepted"
            );
        }
    }

    #[test]
    fn an_old_alg_is_refused_before_the_signature_is_checked() {
        // `alg` is not covered by the signature, so rewriting it is the
        // downgrade an attacker can attempt; it must fail on the `alg` gate
        // whichever key the verifier holds.
        let signing = TestKey::generate();
        let wrong = TestKey::generate();
        let pem = build_pem(
            &signing,
            &payload_json(None, &signing.kid()),
            None,
            Some("base64+ed25519+v2"),
        );
        assert!(matches!(
            verify_at_issue_time(&pem, &wrong.public, None, None),
            Err(CheckoutError::UnsupportedAlgorithm(ref a)) if a == "base64+ed25519+v2"
        ));
        assert!(matches!(
            verify_machine_file_with_key_set_at(&pem, &key_set(&[&wrong]), None, None, ISSUED_AT),
            Err(CheckoutError::UnsupportedAlgorithm(ref a)) if a == "base64+ed25519+v2"
        ));
    }

    // ── round trips ──────────────────────────────────────────────────────

    #[test]
    fn an_ml_dsa_machine_file_round_trips() {
        let signing = TestKey::generate();
        let pem = plain_pem(&signing);
        let machine = verify_at_issue_time(&pem, &signing.public, None, None).unwrap();
        assert_eq!(machine.machine.attributes.fingerprint, FINGERPRINT);
    }

    #[test]
    fn the_plain_entry_point_returns_just_the_machine_resource() {
        let signing = TestKey::generate();
        let pem = plain_pem(&signing);
        // No `exp`, so the system-clock entry point is safe to call here.
        let machine = verify_machine_file(&pem, &signing.public, None, None).unwrap();
        assert_eq!(machine.attributes.fingerprint, FINGERPRINT);
    }

    #[test]
    fn a_signature_by_another_key_is_refused() {
        let signing = TestKey::generate();
        let other = TestKey::generate();
        let pem = plain_pem(&signing);
        assert!(matches!(
            verify_at_issue_time(&pem, &other.public, None, None),
            Err(CheckoutError::Crypto(CryptoError::VerificationFailed))
        ));
    }

    #[test]
    fn a_signature_that_is_not_96_bytes_is_refused() {
        let signing = TestKey::generate();
        let pem = plain_pem(&signing);
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut cert: serde_json::Value =
            serde_json::from_slice(&B64.decode(body.trim()).unwrap()).unwrap();
        let sig = B64.decode(cert["sig"].as_str().unwrap()).unwrap();
        for bad in [sig[..95].to_vec(), [sig.clone(), vec![0]].concat()] {
            cert["sig"] = serde_json::json!(B64.encode(&bad));
            let body = B64.encode(serde_json::to_string(&cert).unwrap().as_bytes());
            let repacked = format!("{PEM_HEADER}\n{body}\n{PEM_FOOTER}");
            assert!(matches!(
                verify_at_issue_time(&repacked, &signing.public, None, None),
                Err(CheckoutError::Crypto(CryptoError::InvalidSignature))
            ));
        }
    }

    // ── encryption ───────────────────────────────────────────────────────

    #[test]
    fn encrypted_machine_file_requires_correct_fingerprint() {
        let signing = TestKey::generate();
        let pem = build_pem(
            &signing,
            &payload_json(None, &signing.kid()),
            Some(enc_key()),
            None,
        );

        let machine =
            verify_at_issue_time(&pem, &signing.public, Some(LICENSE_KEY), Some(FINGERPRINT))
                .unwrap();
        assert_eq!(machine.machine.attributes.fingerprint, FINGERPRINT);

        // Wrong fingerprint fails cleanly (wrong derived key -> AEAD tag
        // mismatch), not a panic or silent corruption.
        assert!(matches!(
            verify_at_issue_time(
                &pem,
                &signing.public,
                Some(LICENSE_KEY),
                Some("wrong-fingerprint"),
            ),
            Err(CheckoutError::Crypto(CryptoError::DecryptionFailed))
        ));
    }

    #[test]
    fn an_encrypted_file_needs_both_the_licence_key_and_the_fingerprint() {
        let signing = TestKey::generate();
        let pem = build_pem(
            &signing,
            &payload_json(None, &signing.kid()),
            Some(enc_key()),
            None,
        );

        assert!(matches!(
            verify_at_issue_time(&pem, &signing.public, None, Some(FINGERPRINT)),
            Err(CheckoutError::LicenseKeyMissing)
        ));
        assert!(matches!(
            verify_at_issue_time(&pem, &signing.public, Some(LICENSE_KEY), None),
            Err(CheckoutError::FingerprintMissing)
        ));
    }

    #[test]
    fn an_encrypted_enc_without_a_dot_separator_is_refused() {
        // A single base64 blob of `nonce ‖ ciphertext ‖ tag` — what the
        // server's stale doc comment describes, and what every SDK
        // implemented. The server does not produce it, so it must not open.
        let signing = TestKey::generate();
        let payload = payload_json(None, &signing.kid());
        let enc = {
            use aes_gcm::aead::Aead;
            use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
            use rand::{rngs::SysRng as AeadOsRng, TryRng as _};
            let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(enc_key()));
            let mut nonce_bytes = [0u8; NONCE_LEN];
            AeadOsRng
                .try_fill_bytes(&mut nonce_bytes)
                .expect("OS entropy");
            let ciphertext_and_tag = cipher
                .encrypt(&Nonce::from(nonce_bytes), payload.as_bytes())
                .unwrap();
            let mut out = nonce_bytes.to_vec();
            out.extend_from_slice(&ciphertext_and_tag);
            B64.encode(&out)
        };
        let cert = serde_json::json!({
            "enc": enc,
            "sig": B64.encode(signing.sign(Context::MachineFile, enc.as_bytes())),
            "alg": ALG_AES,
        });
        let pem_body = B64.encode(serde_json::to_string(&cert).unwrap().as_bytes());
        let pem = format!("{PEM_HEADER}\n{pem_body}\n{PEM_FOOTER}");

        assert!(matches!(
            verify_at_issue_time(&pem, &signing.public, Some(LICENSE_KEY), Some(FINGERPRINT)),
            Err(CheckoutError::Crypto(CryptoError::DecryptionFailed))
        ));
    }

    // ── the signed exp claim ─────────────────────────────────────────────

    #[test]
    fn an_expired_machine_file_is_refused_even_though_its_signature_is_valid() {
        let exp = ISSUED_AT + 3600;
        let signing = TestKey::generate();
        let pem = build_pem(
            &signing,
            &payload_json(Some(exp), &signing.kid()),
            None,
            None,
        );
        let err =
            verify_machine_file_at(&pem, &signing.public, None, None, exp + 3600).unwrap_err();
        assert!(matches!(err, CheckoutError::Expired { exp: e } if e == exp));
    }

    #[test]
    fn a_machine_file_within_its_ttl_verifies() {
        let exp = ISSUED_AT + 3600;
        let signing = TestKey::generate();
        let pem = build_pem(
            &signing,
            &payload_json(Some(exp), &signing.kid()),
            None,
            None,
        );
        let verified = verify_machine_file_at(&pem, &signing.public, None, None, exp - 60).unwrap();
        assert_eq!(verified.claims.exp, Some(exp));
    }

    #[test]
    fn a_machine_file_without_an_exp_claim_never_expires() {
        // `check_out_machine.rs` sets `exp` to `ttl.map(..)`, so a checkout
        // made without a TTL genuinely produces a file with no expiry.
        // Absence is legitimate — not an error, and not "expired at the epoch".
        let signing = TestKey::generate();
        let pem = plain_pem(&signing);
        let verified =
            verify_machine_file_at(&pem, &signing.public, None, None, i64::MAX / 2).unwrap();
        assert!(verified.claims.exp.is_none());
    }

    #[test]
    fn machine_file_expiry_uses_the_same_skew_tolerance_as_the_licence_file() {
        let exp = ISSUED_AT + 3600;
        let signing = TestKey::generate();
        let pem = build_pem(
            &signing,
            &payload_json(Some(exp), &signing.kid()),
            None,
            None,
        );
        let at = |now| verify_machine_file_at(&pem, &signing.public, None, None, now);
        let tolerance = crate::checkout::license_file::CLOCK_SKEW_TOLERANCE_SECS;
        assert_eq!(tolerance, 60, "the tolerance is seconds, not hours");
        assert!(at(exp + tolerance).is_ok());
        assert!(at(exp + tolerance + 1).is_err());
    }

    #[test]
    fn a_payload_without_a_meta_block_is_refused() {
        // Every file carries `meta`. A payload without one has no `exp` to
        // enforce, so accepting it would be the permanent-file problem again.
        let signing = TestKey::generate();
        let payload = serde_json::json!({
            "data": {
                "type": "machines",
                "id": "01926b3e-2222-7000-8000-000000000000",
                "attributes": {
                    "fingerprint": FINGERPRINT, "cores": 4, "memory": null, "disk": null,
                    "ip": null, "hostname": "host1", "platform": "linux", "name": null,
                    "heartbeat_status": "NOT_STARTED", "last_heartbeat_at": null,
                    "next_heartbeat_at": null, "last_check_out_at": null, "metadata": {},
                    "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
                }
            }
        })
        .to_string();
        let pem = build_pem(&signing, &payload, None, None);

        assert!(matches!(
            verify_at_issue_time(&pem, &signing.public, None, None),
            Err(CheckoutError::InvalidJson(_))
        ));
    }

    // ── rejections ───────────────────────────────────────────────────────

    #[test]
    fn a_malformed_pem_envelope_is_refused() {
        let signing = TestKey::generate();
        assert!(matches!(
            verify_at_issue_time("not a pem", &signing.public, None, None),
            Err(CheckoutError::MalformedPem)
        ));
    }

    #[test]
    fn check_ttl_accepts_valid_range() {
        assert!(check_ttl(1).is_ok());
        assert!(check_ttl(MAX_TTL_SECS).is_ok());
    }

    #[test]
    fn check_ttl_rejects_zero_and_over_max() {
        assert!(check_ttl(0).is_err());
        assert!(check_ttl(MAX_TTL_SECS + 1).is_err());
    }
}
