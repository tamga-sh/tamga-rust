//! `.lic` file parsing and verification — the core payload format this SDK's
//! verifier must implement exactly right: the other Tamga SDKs check their
//! offline fixtures against this crate.
//!
//! **File format**:
//! ```text
//! -----BEGIN LICENSE FILE-----
//! <base64 of JSON: { "enc": "<base64>", "sig": "<base64 4627-byte ML-DSA-87 sig over enc's UTF-8 bytes>", "alg": "<algorithm string>" }>
//! -----END LICENSE FILE-----
//! ```
//!
//! `alg` is exactly `"base64+ml-dsa-87"` (plain) or
//! `"aes-256-gcm+ml-dsa-87"` (encrypted) — **ML-DSA-87
//! only**. There is no `+v2` suffix and no other `alg` string; a file signed
//! with Ed25519, ECDSA or RSA was issued by an older Tamga API and is refused
//! as [`crate::error::CheckoutError::UnsupportedAlgorithm`], never verified
//! under a fallback.
//!
//! The signature is verified with the FIPS 204 context string
//! `tamga/license-file/v1` ([`crate::crypto::ml_dsa::Context::LicenseFile`]).
//! The context is fixed by the function the caller chose, never read from the
//! file: the `BEGIN` label sits outside the signed bytes, so it is only
//! required to say `LICENSE FILE` (anything else is
//! [`crate::error::CheckoutError::MalformedPem`]). A genuine machine file
//! handed to these functions is refused whatever its label says, and so is a
//! signature made with an empty context.
//!
//! **Why the claims are inside the signature.** The `ttl`/`expiry` a caller
//! asked for must live in the signed bytes (`meta.exp`), not only in the
//! JSON:API envelope *around* the certificate: the client is the attacker, so
//! any check built on the envelope is bypassed by keeping — or
//! redistributing — the raw `certificate` string.
//!
//! **Verification flow** an implementation must follow:
//! 1. Strip the `-----BEGIN/END LICENSE FILE-----` PEM markers.
//! 2. Base64-decode the body → parse the inner `{ enc, sig, alg }` JSON.
//! 3. Base64-decode `sig`.
//! 4. ML-DSA-87 verify `sig` (exactly 4627 bytes, context
//!    `tamga/license-file/v1`) against **`enc`'s ASCII/UTF-8 bytes — the
//!    base64 STRING itself, not its decoded bytes** (see the gotcha
//!    documented in `src/crypto/ml_dsa.rs`) using the account's public
//!    ML-DSA-87 key.
//! 5. Base64-decode `enc`.
//! 6. If `alg` contains `aes-256-gcm`: split `nonce(12B) ‖ ciphertext ‖
//!    tag(16B)`, AES-256-GCM-open with
//!    `crypto::hkdf::derive_license_file_key` (HKDF-SHA256, salt
//!    `"tamga:license-file-key-v1"`, info `"license-file"`).
//! 7. Parse the resulting bytes as `{"data": <LicenseResource>, "meta": <claims>}`.
//! 8. **Enforce `meta.exp`.** Steps 1–7 only establish that the file is
//!    authentic; without this step an expired file would verify forever.
//!
//! Also documented here (doc comments only, not enforced by code yet):
//! - `includes` on the checkout response is **always `[]`** — there is no
//!   working `include[]` param despite the field existing; do not build a
//!   "checkout with embedded relationships" feature around it.
//! - `id` is a fresh UUIDv7 per call, **not idempotent** — calling checkout
//!   twice yields two different certificates (different signature nonce for
//!   the encrypted variant).
//! - The envelope's `ttl`/`expiry` fields are still metadata and still must
//!   not be trusted; the authoritative expiry is `meta.exp` inside the signed
//!   payload, which this module enforces.
//!
//! **Key rotation.** The single-key functions take one public key, which
//! means a file signed before the account rotated its signing key fails with
//! exactly the error a forged file produces. Where that distinction matters —
//! and it usually does, since one calls for shipping a build with the new
//! public key and the other for refusing the customer — verify through a
//! [`crate::checkout::key_set::SigningKeySet`] instead: every held key is
//! tried against the signature, and a failure is labelled by the `kid`: not
//! held is [`crate::error::CheckoutError::UnknownSigningKey`], held is
//! [`crate::error::CryptoError::VerificationFailed`].
//!
//! Public API: [`verify_license_file`] orchestrates the full flow above,
//! [`verify_license_file_with_claims`] additionally returns the signed claims,
//! and [`verify_license_file_at`] takes the current time from the caller.
//! [`verify_license_file_with_key_set`] and
//! [`verify_license_file_with_key_set_at`] are the rotation-aware equivalents.

use crate::checkout::options::LicenseVerifyOptions;
use crate::crypto::ml_dsa::{Context, PublicKey};

const PEM_HEADER: &str = "-----BEGIN LICENSE FILE-----";
const PEM_FOOTER: &str = "-----END LICENSE FILE-----";

/// The `license-files` JSON:API resource returned by
/// `POST .../licenses/{id}/actions/check-out`: `{ id, type, attributes }`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct LicenseFileResource {
    /// Fresh UUIDv7 per call — **not idempotent**; checking out twice
    /// yields two different certificates (different signature nonce for
    /// the encrypted variant).
    pub id: uuid::Uuid,
    /// Always `"license-files"`.
    #[serde(rename = "type")]
    pub resource_type: String,
    /// The resource's attribute bag — see [`LicenseFile`].
    pub attributes: LicenseFile,
}

/// `{ certificate, algorithm, includes, ttl, expiry, issued }` — the
/// checkout response attributes.
///
/// `Debug` omits `certificate`: a plain (`base64+...`) file carries the
/// licence key, only base64-encoded.
#[derive(Clone, serde::Deserialize)]
pub struct LicenseFile {
    /// The PEM-wrapped `.lic` certificate string — pass to
    /// [`verify_license_file`].
    pub certificate: String,
    /// `"base64+ml-dsa-87"` or `"aes-256-gcm+ml-dsa-87"`,
    /// matching `certificate`'s inner `alg` field.
    pub algorithm: String,
    /// **Always `[]`** — there is no working `include[]` param despite this
    /// field existing; do not build a "checkout with embedded
    /// relationships" feature around it.
    pub includes: Vec<String>,
    /// TTL in seconds, if requested. **Metadata only** — not embedded in
    /// the signed payload, and not re-checked by the server on any later
    /// validation. Expiry enforcement for an offline file is entirely this
    /// SDK's/caller's responsibility.
    pub ttl: Option<i64>,
    /// Absolute expiry timestamp derived from `issued + ttl`, if `ttl` was
    /// set. Same "metadata only" caveat as `ttl`.
    pub expiry: Option<jiff::Timestamp>,
    /// When this checkout call was issued.
    pub issued: jiff::Timestamp,
}

impl std::fmt::Debug for LicenseFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LicenseFile")
            .field("certificate", &"<omitted>")
            .field("algorithm", &self.algorithm)
            .field("includes", &self.includes)
            .field("ttl", &self.ttl)
            .field("expiry", &self.expiry)
            .field("issued", &self.issued)
            .finish()
    }
}

/// The inner `{ enc, sig, alg }` JSON payload wrapped by the PEM envelope.
#[derive(Debug, serde::Deserialize)]
struct CertPayload {
    enc: String,
    sig: String,
    alg: String,
}

/// `{"data": <LicenseResource>, "meta": <claims>}` — what `enc`
/// decodes/decrypts to.
#[derive(Debug, serde::Deserialize)]
struct DataPayload {
    data: crate::models::license::LicenseResource,
    meta: LicenseFileClaims,
}

/// The claims carried *inside* the signed bytes.
///
/// These are what make offline expiry enforceable. Everything here is covered by the
/// signature, so unlike the response envelope it cannot be edited by whoever
/// holds the file.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct LicenseFileClaims {
    /// Issued-at, seconds since the Unix epoch.
    pub iat: i64,
    /// Expiry, seconds since the Unix epoch. Absent means the file never
    /// expires (checkout was made without a `ttl`).
    #[serde(default)]
    pub exp: Option<i64>,
    /// Unique per checkout — usable for replay detection.
    pub jti: String,
    /// Identifies the signing key, so a file survives a key rotation.
    ///
    /// The first eight bytes of `SHA-384` over the signing key's SPKI DER
    /// bytes, lowercase hex — see [`crate::crypto::ml_dsa::key_id`], and
    /// [`verify_license_file_with_key_set`] for verifying through it rather
    /// than merely reading it back.
    pub kid: String,
}

/// A verified licence file: the resource plus the claims that were signed
/// alongside it.
///
/// `Debug` omits the raw payload, which contains the licence key of a plain
/// file.
#[derive(Clone)]
pub struct VerifiedLicenseFile {
    /// The licence the file describes.
    pub license: crate::models::license::LicenseResource,
    /// The claims that were covered by the signature.
    pub claims: LicenseFileClaims,
    /// The complete verified payload, `{"data": ..., "meta": ...}`, so a field
    /// the server signs later is never lost to a typed model.
    pub raw: serde_json::Value,
}

impl std::fmt::Debug for VerifiedLicenseFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedLicenseFile")
            .field("license", &self.license)
            .field("claims", &self.claims)
            .field("raw", &"<verified payload omitted>")
            .finish()
    }
}

/// How much clock skew to tolerate when checking `exp`.
///
/// Deliberately small. The client's clock is under the attacker's control, so
/// a generous allowance is just a free extension of every expired file; this
/// covers ordinary NTP drift and nothing more.
///
/// Shared with [`crate::checkout::machine_file`], which enforces the same
/// `exp` claim over the same signed `meta` block. Two constants would let the
/// two file formats silently drift into different grace periods.
pub(crate) const CLOCK_SKEW_TOLERANCE_SECS: i64 = 60;

/// Parses and fully verifies a `.lic` file (from either
/// [`crate::Client::check_out_license`]'s raw PEM string or
/// [`LicenseFileResource::attributes`]'s `certificate` field), returning
/// the embedded [`crate::models::license::LicenseResource`] once the
/// signature (and decryption, if encrypted) has checked out. Works fully
/// offline — no network access required — once `pubkey` is embedded in the
/// calling application ([`crate::crypto::ml_dsa::PublicKey::from_base64`]).
///
/// `license_key` is required only for the encrypted
/// (`aes-256-gcm+ml-dsa-87`) variant; pass `None` for a plain
/// (`base64+ml-dsa-87`) file. A file with any other `alg` is rejected
/// as [`crate::error::CheckoutError::UnsupportedAlgorithm`] — there is no
/// fallback to an older algorithm.
///
/// The signed `exp` claim is enforced against the system clock with a 60
/// second skew tolerance; use [`verify_license_file_at`] to supply the time
/// yourself.
///
/// See the module doc comment for the full verification flow this
/// implements, [`crate::crypto::ml_dsa`] for the signature gotcha (the
/// signature covers the base64 **string**, not its decoded bytes), and
/// [`crate::crypto::hkdf::derive_license_file_key`] for the encryption key
/// derivation.
pub fn verify_license_file(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
) -> Result<crate::models::license::LicenseResource, crate::error::CheckoutError> {
    verify_license_file_with_claims(pem, pubkey, license_key).map(|v| v.license)
}

/// As [`verify_license_file`], also returning the signed claims.
///
/// Use this when you want `jti` for replay detection or `kid` for key-rotation
/// bookkeeping. Expiry is enforced either way — it is not opt-in.
pub fn verify_license_file_with_claims(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
) -> Result<VerifiedLicenseFile, crate::error::CheckoutError> {
    verify_license_file_at(pem, pubkey, license_key, unix_now())
}

/// Current wall-clock time as a Unix timestamp.
///
/// `jiff` is built here without its tz/system-clock features on purpose (the
/// SDK does not want a system-time dependency in its default build), so this
/// reads the clock directly. A clock set before the epoch yields 0.
///
/// Shared with [`crate::checkout::machine_file`] so both offline file formats
/// read the same clock.
pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// As [`verify_license_file_with_claims`], with the current time supplied by
/// the caller.
///
/// Two uses. Tests get determinism. And an application that keeps a
/// server-supplied timestamp — the recommended defence against a user winding
/// the system clock back to revive an expired file — can pass that instead of
/// trusting the local clock.
///
/// Runs with [`LicenseVerifyOptions::default`]; see
/// [`verify_license_file_with_options_at`] to require more.
pub fn verify_license_file_at(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
    now_unix: i64,
) -> Result<VerifiedLicenseFile, crate::error::CheckoutError> {
    verify_license_file_with_options_at(
        pem,
        pubkey,
        license_key,
        &LicenseVerifyOptions::default(),
        now_unix,
    )
}

/// As [`verify_license_file_with_claims`], applying `options` (see
/// [`LicenseVerifyOptions`]) against the system clock.
pub fn verify_license_file_with_options(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
    options: &LicenseVerifyOptions,
) -> Result<VerifiedLicenseFile, crate::error::CheckoutError> {
    verify_license_file_with_options_at(pem, pubkey, license_key, options, unix_now())
}

/// As [`verify_license_file_with_options`], with the current time supplied by
/// the caller.
///
/// Checks run in this order, and an error from the first six never exposes
/// the licence or its claims: signature, encryption requirement,
/// decrypt/decode, payload shape, licence-key compare, product and policy,
/// then `iat`/`exp`, licence state, entitlements.
pub fn verify_license_file_with_options_at(
    pem: &str,
    pubkey: &PublicKey,
    license_key: Option<&str>,
    options: &LicenseVerifyOptions,
    now_unix: i64,
) -> Result<VerifiedLicenseFile, crate::error::CheckoutError> {
    let cert = parse_envelope(pem)?;
    // The `alg` gate runs before any key or signature work on every entry
    // point, so a v1 file gets the same answer whichever key it meets.
    let encoding = validate_alg(&cert.alg)?;
    // Nothing is decoded or decrypted until the signature over `enc` has
    // passed.
    verify_signature(pubkey, &cert)?;
    let plaintext = open_verified(&cert, encoding, license_key, options)?;
    finish(&plaintext, encoding, license_key, now_unix, options)
}

/// As [`verify_license_file`], verifying against a set of keys the caller
/// trusts rather than one, and labelling a failure by the file's own `kid`
/// claim.
///
/// This is what makes a key rotation survivable. Verifying against one
/// embedded key reports a file signed before the rotation with exactly the
/// error a forged file produces; through a key set the two are distinct:
///
/// - no held key verifies the signature and the `kid` is not in the set →
///   [`crate::error::CheckoutError::UnknownSigningKey`] — the key set in this
///   build predates the rotation. In an application on a customer's machine
///   the remedy is a release carrying the new public key; do **not** fetch
///   keys at runtime to repair it (see
///   [`crate::checkout::key_set::SigningKeySet`]);
/// - no held key verifies and the `kid` *is* in the set →
///   [`crate::error::CryptoError::VerificationFailed`] — refuse the file.
///
/// Build the set from public keys compiled into the binary with
/// [`crate::checkout::key_set::SigningKeySet::from_public_keys`]. A set built
/// from [`crate::Client::signing_key_set`] belongs in a backend you control
/// only.
///
/// `license_key` is required only for an encrypted file, exactly as in
/// [`verify_license_file`]. The signed `exp` claim is enforced the same way
/// too; use [`verify_license_file_with_key_set_at`] to supply the time.
///
/// The order is the same as [`verify_license_file`]'s: the `alg` gate, then
/// every held key against the signature over `enc`'s base64 string, and only
/// then is `enc` decoded — so nothing attacker-chosen reaches the decoder,
/// the cipher or the JSON parser on the success path. When no key verifies,
/// `enc` is decoded (and, when encrypted, decrypted under the licence key)
/// solely to read `meta.kid` and label the failure; nothing else is taken
/// from those bytes. One consequence worth knowing: once a signature has
/// verified, a [`crate::error::CryptoError::DecryptionFailed`] can only mean
/// the wrong licence key, because the ciphertext is inside the signature that
/// just passed.
pub fn verify_license_file_with_key_set(
    pem: &str,
    keys: &crate::checkout::key_set::SigningKeySet,
    license_key: Option<&str>,
) -> Result<VerifiedLicenseFile, crate::error::CheckoutError> {
    verify_license_file_with_key_set_at(pem, keys, license_key, unix_now())
}

/// As [`verify_license_file_with_key_set`], with the current time supplied by
/// the caller — see [`verify_license_file_at`] for why that matters.
pub fn verify_license_file_with_key_set_at(
    pem: &str,
    keys: &crate::checkout::key_set::SigningKeySet,
    license_key: Option<&str>,
    now_unix: i64,
) -> Result<VerifiedLicenseFile, crate::error::CheckoutError> {
    verify_license_file_with_key_set_options_at(
        pem,
        keys,
        license_key,
        &LicenseVerifyOptions::default(),
        now_unix,
    )
}

/// As [`verify_license_file_with_key_set`], applying `options` against the
/// system clock.
pub fn verify_license_file_with_key_set_options(
    pem: &str,
    keys: &crate::checkout::key_set::SigningKeySet,
    license_key: Option<&str>,
    options: &LicenseVerifyOptions,
) -> Result<VerifiedLicenseFile, crate::error::CheckoutError> {
    verify_license_file_with_key_set_options_at(pem, keys, license_key, options, unix_now())
}

/// As [`verify_license_file_with_key_set_options`], with the current time
/// supplied by the caller. This is the entry point to build on.
pub fn verify_license_file_with_key_set_options_at(
    pem: &str,
    keys: &crate::checkout::key_set::SigningKeySet,
    license_key: Option<&str>,
    options: &LicenseVerifyOptions,
    now_unix: i64,
) -> Result<VerifiedLicenseFile, crate::error::CheckoutError> {
    let cert = parse_envelope(pem)?;
    let encoding = validate_alg(&cert.alg)?;
    let sig_bytes = decode_signature(&cert)?;

    // ⚠️ Every held key is tried against `enc`'s base64 STRING bytes, before
    // a byte of `enc` is decoded — the same order as the single-key path.
    match keys.find_verifying_key(Context::LicenseFile, cert.enc.as_bytes(), &sig_bytes)? {
        Some(_verified_key) => {
            let plaintext = open_verified(&cert, encoding, license_key, options)?;
            finish(&plaintext, encoding, license_key, now_unix, options)
        }
        // No held key signed this. `enc` is opened now, and only now, and
        // only so the `kid` it names can label the failure.
        None => Err(keys.label_failure(decode_plaintext(&cert, encoding, license_key))),
    }
}

/// Applies the encryption requirement, then decodes/decrypts `enc`. Runs only
/// after the signature has verified.
fn open_verified(
    cert: &CertPayload,
    encoding: EncEncoding,
    license_key: Option<&str>,
    options: &LicenseVerifyOptions,
) -> Result<Vec<u8>, crate::error::CheckoutError> {
    if options.require_encrypted && encoding == EncEncoding::Plain {
        return Err(crate::error::CheckoutError::EncryptionRequired);
    }
    decode_plaintext(cert, encoding, license_key)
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
    Ok(serde_json::from_slice(&cert_json)?)
}

/// Base64-decodes `sig`. Shared by both entry points.
fn decode_signature(cert: &CertPayload) -> Result<Vec<u8>, crate::error::CheckoutError> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(&cert.sig)
        .map_err(|_| crate::error::CheckoutError::InvalidBase64)
}

/// ML-DSA-87 verifies `cert.sig` against `cert.enc` under the licence-file
/// context.
///
/// ⚠️ The signature covers `enc`'s ASCII/UTF-8 bytes — the base64 STRING
/// itself, never its decoded bytes. See `src/crypto/ml_dsa.rs`.
fn verify_signature(
    pubkey: &PublicKey,
    cert: &CertPayload,
) -> Result<(), crate::error::CheckoutError> {
    let sig_bytes = decode_signature(cert)?;
    crate::crypto::ml_dsa::verify(
        pubkey,
        Context::LicenseFile,
        cert.enc.as_bytes(),
        &sig_bytes,
    )?;
    Ok(())
}

/// How `enc` is encoded, as declared by `alg`. Private: the two legal
/// strings are matched whole and nothing outside this module needs the
/// distinction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncEncoding {
    /// `base64+ml-dsa-87` — `enc` is base64 of the payload JSON.
    Plain,
    /// `aes-256-gcm+ml-dsa-87` — `enc` is base64 of
    /// `nonce ‖ ciphertext ‖ tag`.
    Aes256Gcm,
}

/// The `alg` gate. Runs before any key or signature work on every entry
/// point, single-key and key-set alike.
///
/// Exactly two strings are legal, matched whole; anything else — an
/// `ed25519`, `ecdsa-*` or `rsa-*` file, or one with the retired `+v2`
/// suffix — is [`crate::error::CheckoutError::UnsupportedAlgorithm`] and
/// there is no fallback. The signature scheme stays pinned: `alg` only
/// selects plain versus encrypted. Running it first is what makes the answer
/// entry-point-independent: one file, one diagnosis, whichever key it meets.
fn validate_alg(alg: &str) -> Result<EncEncoding, crate::error::CheckoutError> {
    match alg {
        "base64+ml-dsa-87" => Ok(EncEncoding::Plain),
        "aes-256-gcm+ml-dsa-87" => Ok(EncEncoding::Aes256Gcm),
        other => Err(crate::error::CheckoutError::UnsupportedAlgorithm(
            other.to_string(),
        )),
    }
}

/// Base64-decodes `enc`, decrypting it first when `encoding` says so.
///
/// `encoding` comes from [`validate_alg`], which every caller has already
/// run, so no `alg` check happens here.
fn decode_plaintext(
    cert: &CertPayload,
    encoding: EncEncoding,
    license_key: Option<&str>,
) -> Result<Vec<u8>, crate::error::CheckoutError> {
    use base64::Engine as _;
    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    let enc_bytes = B64
        .decode(&cert.enc)
        .map_err(|_| crate::error::CheckoutError::InvalidBase64)?;

    match encoding {
        EncEncoding::Plain => Ok(enc_bytes),
        EncEncoding::Aes256Gcm => {
            let key_str = license_key.ok_or(crate::error::CheckoutError::LicenseKeyMissing)?;
            let key = crate::crypto::hkdf::derive_license_file_key(key_str);
            // nonce(12B) ‖ ciphertext ‖ tag(16B) — at least 28 bytes even
            // for an empty plaintext.
            if enc_bytes.len() < 12 + 16 {
                return Err(crate::error::CryptoError::DecryptionFailed.into());
            }
            let (nonce_bytes, ciphertext_and_tag) = enc_bytes.split_at(12);
            let nonce: [u8; 12] = nonce_bytes
                .try_into()
                .expect("split_at(12) guarantees a 12-byte slice");
            Ok(crate::crypto::aes_gcm::decrypt(
                &key,
                &nonce,
                ciphertext_and_tag,
            )?)
        }
    }
}

/// Reads **only** the `kid` claim out of not-yet-verified payload bytes.
///
/// Deliberately its own minimal type rather than a full [`DataPayload`] parse:
/// the one value taken from unverified bytes should be the one value needed to
/// pick a key, and everything else waits until the signature has passed.
///
/// Shared with [`crate::checkout::machine_file`], whose payload carries the
/// same `meta` block built from the same server-side struct.
pub(crate) fn probe_kid(plaintext: &[u8]) -> Result<String, crate::error::CheckoutError> {
    #[derive(serde::Deserialize)]
    struct KidProbe {
        meta: KidProbeMeta,
    }
    #[derive(serde::Deserialize)]
    struct KidProbeMeta {
        kid: String,
    }

    let probe: KidProbe = serde_json::from_slice(plaintext)?;
    Ok(probe.meta.kid)
}

/// Parses the verified payload and applies the checks the options and the
/// always-on rules call for. See [`verify_license_file_with_options_at`] for
/// the order.
fn finish(
    plaintext: &[u8],
    encoding: EncEncoding,
    license_key: Option<&str>,
    now_unix: i64,
    options: &LicenseVerifyOptions,
) -> Result<VerifiedLicenseFile, crate::error::CheckoutError> {
    use crate::checkout::options::{check_claims, check_policy, require_signed, secrets_equal};
    use crate::error::CheckoutError;

    let raw: serde_json::Value = serde_json::from_slice(plaintext)?;
    let payload: DataPayload = serde_json::from_value(raw.clone())?;
    let attrs = &payload.data.attributes;
    // The server always signs these; their absence is a malformed payload,
    // not an older file.
    let policy_id = require_signed(attrs.policy_id, "policy_id")?;
    let product_id = require_signed(attrs.product_id, "product_id")?;

    // A plain file is not bound to the licence key by decryption, so the key
    // is compared. An encrypted one already is: it opened under this key.
    if encoding == EncEncoding::Plain {
        if let (Some(supplied), Some(signed)) = (license_key, attrs.key.as_deref()) {
            if !secrets_equal(supplied, signed) {
                return Err(CheckoutError::LicenseKeyMismatch);
            }
        }
    }

    // Product and policy come before any time or state check, so a file of
    // another product never reaches a handler that reads the licence it
    // carries (an expired file of another product is `ProductMismatch`, not
    // `LicenseExpired`). Errors up to here expose neither licence nor claims.
    if options
        .expected_product_id
        .is_some_and(|expected| expected != product_id)
    {
        return Err(CheckoutError::ProductMismatch);
    }
    check_policy(policy_id, options.expected_policy_ids.as_deref())?;

    // The signature proves the file is authentic. It does not prove it is
    // still valid — that is this check, and skipping it is what made v1 files
    // permanent.
    check_claims(&payload.meta, now_unix, options.require_expiry)?;

    let verified = VerifiedLicenseFile {
        license: payload.data,
        claims: payload.meta,
        raw,
    };
    if options.enforce_license_state {
        let attrs = &verified.license.attributes;
        if attrs.suspended {
            return Err(CheckoutError::LicenseSuspended(Box::new(verified)));
        }
        let lapsed = attrs.expiry.is_some_and(|expiry| {
            expiry.as_second().saturating_add(CLOCK_SKEW_TOLERANCE_SECS) < now_unix
        });
        if lapsed {
            return Err(CheckoutError::LicenseExpired(Box::new(verified)));
        }
    }
    check_entitlements(&verified, options)?;
    Ok(verified)
}

fn check_entitlements(
    verified: &VerifiedLicenseFile,
    options: &LicenseVerifyOptions,
) -> Result<(), crate::error::CheckoutError> {
    let Some(required) = options.required_entitlements.as_deref() else {
        return Ok(());
    };
    if required.is_empty() {
        return Ok(());
    }
    let held = verified
        .license
        .attributes
        .entitlements
        .as_deref()
        .ok_or(crate::error::CheckoutError::EntitlementsUnavailable)?;
    let missing: Vec<String> = required
        .iter()
        .filter(|code| !held.contains(code))
        .cloned()
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(crate::error::CheckoutError::EntitlementsMissing { missing })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ml_dsa::testing::TestKey;

    const B64_TEST: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
    const POLICY_ID: &str = "01936f3e-0000-7000-8000-00000000c001";
    const PRODUCT_ID: &str = "01936f3e-0000-7000-8000-00000000d001";

    const ALG_PLAIN: &str = "base64+ml-dsa-87";
    const ALG_AES: &str = "aes-256-gcm+ml-dsa-87";

    fn gen_keypair() -> (PublicKey, TestKey) {
        let key = TestKey::generate();
        (key.public.clone(), key)
    }

    /// Builds a `.lic` PEM exactly the way the server's own encoder does, so
    /// these tests exercise the same wire format a real server produces —
    /// notably signing over the base64 **string**, not decoded bytes.
    fn build_pem(
        payload_json: &str,
        signing_key: &TestKey,
        encryption_key: Option<&[u8; 32]>,
    ) -> String {
        use base64::Engine as _;
        const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

        let (enc, alg) = match encryption_key {
            None => (B64.encode(payload_json.as_bytes()), ALG_PLAIN),
            Some(key) => {
                use aes_gcm::aead::Aead;
                use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
                use rand::{rngs::SysRng as AeadOsRng, TryRng as _};
                let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
                let mut nonce_bytes = [0u8; 12];
                AeadOsRng
                    .try_fill_bytes(&mut nonce_bytes)
                    .expect("OS entropy");
                let nonce = Nonce::from(nonce_bytes);
                let ciphertext_and_tag = cipher.encrypt(&nonce, payload_json.as_bytes()).unwrap();
                let mut out = nonce_bytes.to_vec();
                out.extend_from_slice(&ciphertext_and_tag);
                (B64.encode(&out), ALG_AES)
            }
        };

        let sig = B64.encode(signing_key.sign(Context::LicenseFile, enc.as_bytes()));
        let cert = serde_json::json!({ "enc": enc, "sig": sig, "alg": alg });
        let cert_json = serde_json::to_string(&cert).unwrap();
        let pem_body = B64.encode(cert_json.as_bytes());
        format!("{PEM_HEADER}\n{pem_body}\n{PEM_FOOTER}")
    }

    /// The same payload with a chosen `kid` claim, so a test can name a key.
    fn payload_json_with_kid(kid: &str) -> String {
        let mut v: serde_json::Value =
            serde_json::from_str(&representative_payload_json()).unwrap();
        v["meta"]["kid"] = serde_json::json!(kid);
        v.to_string()
    }

    /// Base64 of the SPKI DER, the format the server publishes.
    fn pubkey_b64(pubkey: &PublicKey) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(pubkey.to_spki_der())
    }

    /// Re-wraps `pem` with a different `alg`, leaving `enc` and `sig` intact.
    /// `alg` is not covered by the signature, so this is exactly the downgrade
    /// an attacker can attempt.
    fn repack_alg(pem: &str, alg: &str) -> String {
        use base64::Engine as _;
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let cert_json = B64_TEST.decode(body.trim()).unwrap();
        let mut cert: serde_json::Value = serde_json::from_slice(&cert_json).unwrap();
        cert["alg"] = serde_json::json!(alg);
        let repacked = B64_TEST.encode(serde_json::to_string(&cert).unwrap().as_bytes());
        format!("{PEM_HEADER}\n{repacked}\n{PEM_FOOTER}")
    }

    fn representative_payload_json() -> String {
        serde_json::json!({
            "data": {
                "type": "licenses",
                "id": "01926b3e-0000-7000-8000-000000000000",
                "attributes": {
                    "policy_id": POLICY_ID, "product_id": PRODUCT_ID,
                    "name": "Acme Corp", "key": "lic-abc123", "status": "ACTIVE",
                    "expiry": null, "suspended": false, "protected": false,
                    "scheme": null, "encrypted": false, "strict": false, "floating": false,
                    "max_machines": null, "max_users": null,
                    "last_validated_at": null, "last_check_in_at": null, "last_check_out_at": null,
                    "machines_count": 0, "metadata": {},
                    "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
                }
            },
            "meta": { "iat": 1_767_225_600, "jti": "test-jti", "kid": "test-kid" }
        })
        .to_string()
    }

    /// The same payload with an `exp` claim `offset` seconds from `iat`.
    fn payload_json_expiring_at(exp: i64) -> String {
        let mut v: serde_json::Value =
            serde_json::from_str(&representative_payload_json()).unwrap();
        v["meta"]["exp"] = serde_json::json!(exp);
        v.to_string()
    }

    // ── The signed expiry claim ──────────────────────────────────────

    #[test]
    fn an_expired_file_is_refused_even_though_its_signature_is_valid() {
        // The requested TTL has to live inside the signature. Kept only in the
        // JSON:API envelope around the certificate, a 24-hour trial file would
        // stay cryptographically valid forever and the client — which is the
        // attacker — would simply keep the raw PEM.
        let (pubkey, signing_key) = gen_keypair();
        let exp = 1_767_225_600;
        let pem = build_pem(&payload_json_expiring_at(exp), &signing_key, None);

        let err = verify_license_file_at(&pem, &pubkey, None, exp + 3600).unwrap_err();
        assert!(matches!(err, crate::error::CheckoutError::Expired { .. }));
    }

    #[test]
    fn a_file_within_its_ttl_verifies() {
        let (pubkey, signing_key) = gen_keypair();
        let exp = 1_767_225_600 + 7200;
        let pem = build_pem(&payload_json_expiring_at(exp), &signing_key, None);

        let verified = verify_license_file_at(&pem, &pubkey, None, exp - 3600).unwrap();
        assert_eq!(verified.claims.exp, Some(exp));
    }

    #[test]
    fn a_file_without_an_exp_claim_never_expires() {
        // Checkout without a `ttl` produces no `exp`. That must read as
        // perpetual, not as "expired at the epoch".
        let (pubkey, signing_key) = gen_keypair();
        let pem = build_pem(&representative_payload_json(), &signing_key, None);

        let verified = verify_license_file_at(&pem, &pubkey, None, i64::MAX / 2).unwrap();
        assert!(verified.claims.exp.is_none());
    }

    #[test]
    fn clock_skew_tolerance_is_seconds_not_hours() {
        // A generous allowance would just be a free extension on every expired
        // file, since the clock belongs to the attacker.
        let (pubkey, signing_key) = gen_keypair();
        let exp = 1_767_225_600;
        let pem = build_pem(&payload_json_expiring_at(exp), &signing_key, None);

        // Just inside the tolerance.
        assert!(verify_license_file_at(&pem, &pubkey, None, exp + 30).is_ok());
        // Comfortably outside it.
        assert!(verify_license_file_at(&pem, &pubkey, None, exp + 600).is_err());
    }

    /// Every `alg` an older server (or an attacker) could present. None may
    /// verify, and none may select a different primitive.
    const REFUSED_ALGS: [&str; 12] = [
        "base64+ed25519+v2",
        "aes-256-gcm+ed25519+v2",
        "base64+ed25519",
        "base64+ecdsa-p256+v2",
        "base64+rsa-sha256+v2",
        "base64+rsa-pss-sha256+v2",
        "base64+ml-dsa-87+v2",
        "aes-256-gcm+ml-dsa-87+v2",
        "BASE64+ECDSA-P384-SHA384",
        "base64+ml-dsa-87 ",
        "ecdsa-p384-sha384",
        "",
    ];

    #[test]
    fn an_older_or_unknown_alg_is_refused_outright() {
        // The signature scheme is pinned: `alg` only selects plain versus
        // encrypted, so an attacker who rewrites it (it is not covered by the
        // signature) cannot downgrade anything.
        let (pubkey, signing_key) = gen_keypair();
        let pem = build_pem(&representative_payload_json(), &signing_key, None);
        for alg in REFUSED_ALGS {
            let repacked = repack_alg(&pem, alg);
            let err = verify_license_file(&repacked, &pubkey, None).unwrap_err();
            assert!(
                matches!(err, crate::error::CheckoutError::UnsupportedAlgorithm(ref a) if a == alg),
                "{alg:?}: {err:?}"
            );
        }
    }

    #[test]
    fn an_old_alg_is_refused_before_the_signature_is_even_checked() {
        // The same file must produce the same error from every entry
        // point, and the `alg` gate must not depend on holding the right
        // key: presented with the WRONG key, an old-alg file used to report a
        // signature failure here and UnsupportedAlgorithm through a key set.
        let (_pubkey, signing_key) = gen_keypair();
        let (wrong_pubkey, _) = gen_keypair();
        let pem = build_pem(&representative_payload_json(), &signing_key, None);
        let old_pem = repack_alg(&pem, "base64+ed25519+v2");

        assert!(matches!(
            verify_license_file(&old_pem, &wrong_pubkey, None).unwrap_err(),
            crate::error::CheckoutError::UnsupportedAlgorithm(ref a) if a == "base64+ed25519+v2"
        ));
    }

    #[test]
    fn the_claims_carry_a_replay_id_and_a_key_id() {
        let (pubkey, signing_key) = gen_keypair();
        let pem = build_pem(&representative_payload_json(), &signing_key, None);

        let verified = verify_license_file_with_claims(&pem, &pubkey, None).unwrap();
        assert!(!verified.claims.jti.is_empty());
        assert!(!verified.claims.kid.is_empty());
    }

    #[test]
    fn verifies_a_known_good_plain_fixture() {
        let (pubkey, signing_key) = gen_keypair();
        let pem = build_pem(&representative_payload_json(), &signing_key, None);
        let license = verify_license_file(&pem, &pubkey, None).unwrap();
        assert_eq!(license.attributes.key, Some("lic-abc123".to_string()));
    }

    #[test]
    fn verifies_a_known_good_encrypted_fixture() {
        let (pubkey, signing_key) = gen_keypair();
        let license_key = "lic-abc123";
        let enc_key = crate::crypto::hkdf::derive_license_file_key(license_key);
        let pem = build_pem(&representative_payload_json(), &signing_key, Some(&enc_key));
        let license = verify_license_file(&pem, &pubkey, Some(license_key)).unwrap();
        assert_eq!(license.attributes.key, Some("lic-abc123".to_string()));
    }

    #[test]
    fn rejects_tampered_signature() {
        let (pubkey, signing_key) = gen_keypair();
        let mut pem = build_pem(&representative_payload_json(), &signing_key, None);
        // Flip a character inside the base64 PEM body — corrupts the
        // encoded `sig` field without breaking base64/JSON parsing.
        let mid = pem.len() / 2;
        let corrupted_char = if pem.as_bytes()[mid] == b'A' {
            'B'
        } else {
            'A'
        };
        pem.replace_range(mid..mid + 1, &corrupted_char.to_string());
        assert!(verify_license_file(&pem, &pubkey, None).is_err());
    }

    #[test]
    fn rejects_tampered_ciphertext_aead_tag_mismatch() {
        let (pubkey, signing_key) = gen_keypair();
        let license_key = "lic-abc123";
        let enc_key = crate::crypto::hkdf::derive_license_file_key(license_key);
        // Re-sign a manually tampered `enc` so signature verification
        // passes but AEAD decryption must fail — proves the AEAD tag
        // check itself, independent of signature verification.
        use base64::Engine as _;
        const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
        let mut enc_bytes = {
            use aes_gcm::aead::Aead;
            use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
            use rand::{rngs::SysRng as AeadOsRng, TryRng as _};
            let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*enc_key));
            let mut nonce_bytes = [0u8; 12];
            AeadOsRng
                .try_fill_bytes(&mut nonce_bytes)
                .expect("OS entropy");
            let nonce = Nonce::from(nonce_bytes);
            let ciphertext_and_tag = cipher
                .encrypt(&nonce, representative_payload_json().as_bytes())
                .unwrap();
            let mut out = nonce_bytes.to_vec();
            out.extend_from_slice(&ciphertext_and_tag);
            out
        };
        let last = enc_bytes.len() - 1;
        enc_bytes[last] ^= 0xff;
        let enc = B64.encode(&enc_bytes);
        let sig = B64.encode(signing_key.sign(Context::LicenseFile, enc.as_bytes()));
        let cert = serde_json::json!({ "enc": enc, "sig": sig, "alg": ALG_AES });
        let pem_body = B64.encode(serde_json::to_string(&cert).unwrap().as_bytes());
        let pem = format!("{PEM_HEADER}\n{pem_body}\n{PEM_FOOTER}");

        assert!(verify_license_file(&pem, &pubkey, Some(license_key)).is_err());
    }

    // ── Key rotation: verifying through a key set ────────────────────────

    #[test]
    fn a_file_signed_before_a_rotation_still_verifies_against_the_retired_key() {
        // The scenario the whole key-set path exists for. Two keys, the file
        // signed by the older one, and a set that holds both — the retired key
        // is in the set precisely because the server never deletes it.
        let (old_pubkey, old_signing) = gen_keypair();
        let (new_pubkey, _new_signing) = gen_keypair();
        let old_b64 = pubkey_b64(&old_pubkey);
        let kid = old_pubkey.kid();

        let pem = build_pem(&payload_json_with_kid(&kid), &old_signing, None);
        let keys = crate::checkout::key_set::SigningKeySet::from_public_keys([
            pubkey_b64(&new_pubkey),
            old_b64,
        ])
        .unwrap();

        let verified = verify_license_file_with_key_set(&pem, &keys, None).unwrap();
        assert_eq!(verified.claims.kid, kid);
        assert_eq!(
            verified.license.attributes.key,
            Some("lic-abc123".to_string())
        );

        // …and the single-key call against the *current* key is exactly the
        // false alarm this replaces.
        assert!(verify_license_file(&pem, &new_pubkey, None).is_err());
    }

    #[test]
    fn an_unknown_kid_is_reported_distinctly_from_a_bad_signature() {
        // The distinction M22 exists to create. Same file, two key sets: one
        // that has never heard of the signer, and one that has and rejects the
        // signature. Collapsing these into one error is what left a caller
        // unable to tell a stale key set from a forgery.
        let (_pubkey, signing) = gen_keypair();
        let (other_pubkey, _) = gen_keypair();
        let other_b64 = pubkey_b64(&other_pubkey);

        let pem = build_pem(&payload_json_with_kid("00ff00ff00ff00ff"), &signing, None);

        // 1. The claimed kid is in no key we hold.
        let stale =
            crate::checkout::key_set::SigningKeySet::from_public_keys([&other_b64]).unwrap();
        let err = verify_license_file_with_key_set(&pem, &stale, None).unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::CheckoutError::UnknownSigningKey { ref kid }
                    if kid == "00ff00ff00ff00ff"
            ),
            "expected UnknownSigningKey, got {err:?}"
        );

        // 2. The claimed kid resolves — to a key that did not sign this file.
        let wrong_key_under_the_claimed_kid =
            build_pem(&payload_json_with_kid(&other_pubkey.kid()), &signing, None);
        let err = verify_license_file_with_key_set(&wrong_key_under_the_claimed_kid, &stale, None)
            .unwrap_err();
        assert!(matches!(
            err,
            crate::error::CheckoutError::Crypto(crate::error::CryptoError::VerificationFailed)
        ));
    }

    #[test]
    fn an_empty_key_set_reports_the_kid_rather_than_a_forgery() {
        // A fetch that returned nothing, or an application shipped with no
        // pinned key: honest as "I hold no key for this", never as "forged".
        let (_pubkey, signing) = gen_keypair();
        let pem = build_pem(&payload_json_with_kid("abcdef0123456789"), &signing, None);
        let empty = crate::checkout::key_set::SigningKeySet::default();

        let err = verify_license_file_with_key_set(&pem, &empty, None).unwrap_err();
        assert!(matches!(
            err,
            crate::error::CheckoutError::UnknownSigningKey { ref kid } if kid == "abcdef0123456789"
        ));
    }

    #[test]
    fn the_key_set_path_verifies_before_it_decrypts() {
        // D16, stated as the order of two checks. Every held key is tried
        // against the signature BEFORE a byte of `enc` is opened; the kid
        // inside the ciphertext is read only when none verifies, and only
        // to label the failure. Two observable consequences:
        // - a set that does not hold the signer, plus the wrong licence key:
        //   a signature failure. The ciphertext was opened only to read the
        //   kid, could not be, and the failure stands unlabelled.
        // - a set that holds the signer, plus the wrong licence key:
        //   DecryptionFailed — and since `enc` is inside the signature that
        //   just passed, that can only mean the wrong key, never tampering.
        let (pubkey, signing) = gen_keypair();
        let (other_pubkey, _) = gen_keypair();
        let b64 = pubkey_b64(&pubkey);
        let kid = pubkey.kid();
        let enc_key = crate::crypto::hkdf::derive_license_file_key("lic-abc123");
        let pem = build_pem(&payload_json_with_kid(&kid), &signing, Some(&enc_key));

        let stale =
            crate::checkout::key_set::SigningKeySet::from_public_keys([pubkey_b64(&other_pubkey)])
                .unwrap();
        assert!(
            matches!(
                verify_license_file_with_key_set(&pem, &stale, Some("wrong-key")).unwrap_err(),
                crate::error::CheckoutError::Crypto(crate::error::CryptoError::VerificationFailed)
            ),
            "an unreadable kid leaves the signature failure standing"
        );

        let held = crate::checkout::key_set::SigningKeySet::from_public_keys([&b64]).unwrap();
        assert!(
            matches!(
                verify_license_file_with_key_set(&pem, &held, Some("wrong-key")).unwrap_err(),
                crate::error::CheckoutError::Crypto(crate::error::CryptoError::DecryptionFailed)
            ),
            "after a verified signature, a decryption failure is a wrong-key report"
        );
        assert!(verify_license_file_with_key_set(&pem, &held, Some("lic-abc123")).is_ok());
    }

    #[test]
    fn a_held_key_verifies_a_file_whatever_kid_it_names() {
        // The signature decides; the kid only labels a failure. A file
        // signed by a held key verifies even when its kid names another
        // held key — the "no try-every-key" rule is gone on purpose.
        let (pubkey_a, signing_a) = gen_keypair();
        let (pubkey_b, _) = gen_keypair();
        let a_b64 = pubkey_b64(&pubkey_a);
        let b_b64 = pubkey_b64(&pubkey_b);
        let pem = build_pem(&payload_json_with_kid(&pubkey_b.kid()), &signing_a, None);
        let keys =
            crate::checkout::key_set::SigningKeySet::from_public_keys([&a_b64, &b_b64]).unwrap();

        assert!(verify_license_file_with_key_set(&pem, &keys, None).is_ok());
    }

    #[test]
    fn a_stale_set_with_an_encrypted_file_still_names_the_kid_given_the_licence_key() {
        // The label needs the kid and the kid is inside the ciphertext: with
        // the right licence key the probe reads it and names the stale set.
        // With no licence key at all, the missing argument is reported as
        // such rather than dressed up as a verdict.
        let (_pubkey, signing) = gen_keypair();
        let (other_pubkey, _) = gen_keypair();
        let enc_key = crate::crypto::hkdf::derive_license_file_key("lic-abc123");
        let pem = build_pem(
            &payload_json_with_kid("abcdef0123456789"),
            &signing,
            Some(&enc_key),
        );
        let stale =
            crate::checkout::key_set::SigningKeySet::from_public_keys([pubkey_b64(&other_pubkey)])
                .unwrap();

        assert!(matches!(
            verify_license_file_with_key_set(&pem, &stale, Some("lic-abc123")).unwrap_err(),
            crate::error::CheckoutError::UnknownSigningKey { ref kid } if kid == "abcdef0123456789"
        ));
        assert!(matches!(
            verify_license_file_with_key_set(&pem, &stale, None).unwrap_err(),
            crate::error::CheckoutError::LicenseKeyMissing
        ));
    }

    #[test]
    fn the_key_set_path_opens_an_encrypted_file_and_still_enforces_exp() {
        // The signature is checked against every held key first; the
        // ciphertext is opened only afterwards — and expiry is enforced
        // exactly as on the single-key path, not skipped.
        let (pubkey, signing) = gen_keypair();
        let b64 = pubkey_b64(&pubkey);
        let kid = pubkey.kid();
        let keys = crate::checkout::key_set::SigningKeySet::from_public_keys([&b64]).unwrap();

        let license_key = "lic-abc123";
        let enc_key = crate::crypto::hkdf::derive_license_file_key(license_key);
        let exp = 1_767_225_600 + 7200;
        let mut payload: serde_json::Value =
            serde_json::from_str(&payload_json_with_kid(&kid)).unwrap();
        payload["meta"]["exp"] = serde_json::json!(exp);
        let pem = build_pem(&payload.to_string(), &signing, Some(&enc_key));

        let verified =
            verify_license_file_with_key_set_at(&pem, &keys, Some(license_key), exp - 3600)
                .unwrap();
        assert_eq!(verified.claims.exp, Some(exp));

        let err = verify_license_file_with_key_set_at(&pem, &keys, Some(license_key), exp + 3600)
            .unwrap_err();
        assert!(matches!(err, crate::error::CheckoutError::Expired { .. }));

        // Without the licence key the payload cannot be decoded at all, so no
        // key can be selected — reported as the missing key, not as a forgery.
        assert!(matches!(
            verify_license_file_with_key_set(&pem, &keys, None).unwrap_err(),
            crate::error::CheckoutError::LicenseKeyMissing
        ));
    }

    #[test]
    fn the_key_set_path_refuses_an_old_alg_too() {
        // The alg gate runs first on every entry point; the key-set path is
        // no way round it.
        let (pubkey, signing) = gen_keypair();
        let b64 = pubkey_b64(&pubkey);
        let keys = crate::checkout::key_set::SigningKeySet::from_public_keys([&b64]).unwrap();
        let pem = build_pem(&payload_json_with_kid(&pubkey.kid()), &signing, None);

        for alg in REFUSED_ALGS {
            let repacked = repack_alg(&pem, alg);
            assert!(
                matches!(
                    verify_license_file_with_key_set(&repacked, &keys, None).unwrap_err(),
                    crate::error::CheckoutError::UnsupportedAlgorithm(ref a) if a == alg
                ),
                "{alg:?}"
            );
        }
    }

    #[test]
    fn a_payload_without_a_kid_claim_is_a_parse_failure_not_an_unknown_key() {
        use base64::Engine as _;
        // Every v2 file the server issues carries one. A payload missing it is
        // malformed, and calling that "signed by a key I do not have" would
        // point the caller at the wrong remedy.
        let (pubkey, signing) = gen_keypair();
        let b64 = pubkey_b64(&pubkey);
        let keys = crate::checkout::key_set::SigningKeySet::from_public_keys([&b64]).unwrap();

        let mut payload: serde_json::Value =
            serde_json::from_str(&representative_payload_json()).unwrap();
        payload["meta"].as_object_mut().unwrap().remove("kid");
        let enc = B64_TEST.encode(payload.to_string().as_bytes());
        let sig = B64_TEST.encode(signing.sign(Context::LicenseFile, enc.as_bytes()));
        let cert = serde_json::json!({ "enc": enc, "sig": sig, "alg": ALG_PLAIN });
        let pem_body = B64_TEST.encode(serde_json::to_string(&cert).unwrap().as_bytes());
        let pem = format!("{PEM_HEADER}\n{pem_body}\n{PEM_FOOTER}");

        assert!(matches!(
            verify_license_file_with_key_set(&pem, &keys, None).unwrap_err(),
            crate::error::CheckoutError::InvalidJson(_)
        ));
    }

    #[test]
    fn decoded_bytes_signature_verification_fails_proving_the_string_bytes_gotcha() {
        // Negative test proving the SDK signs/verifies over the base64
        // STRING, not decoded bytes.
        let (pubkey, signing_key) = gen_keypair();
        let payload = representative_payload_json();
        use base64::Engine as _;
        const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
        let enc = B64.encode(payload.as_bytes());
        let decoded_enc_bytes = B64.decode(&enc).unwrap();

        // Sign over the DECODED bytes instead of the string — the wrong
        // way to do it.
        let wrong_sig = signing_key.sign(Context::LicenseFile, &decoded_enc_bytes);

        // This SDK's `verify_license_file` always verifies against the
        // base64 STRING bytes (`cert.enc.as_bytes()`), so a signature
        // computed over decoded bytes must NOT verify.
        let verify_result = crate::crypto::ml_dsa::verify(
            &pubkey,
            Context::LicenseFile,
            enc.as_bytes(),
            &wrong_sig,
        );
        assert!(
            verify_result.is_err(),
            "a signature over decoded bytes must not verify against the base64 string bytes"
        );
    }
}
