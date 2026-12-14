//! ML-DSA-87 (FIPS 204, pure mode), the only asymmetric signature Tamga
//! produces or accepts.
//!
//! Everything the server signs (licence files, machine files, offline proofs
//! and validation responses) uses the account's ML-DSA-87 key, with these wire
//! encodings:
//!
//! - **Public key:** SubjectPublicKeyInfo DER, 2614 bytes, standard base64. It
//!   is the fixed 22-byte prefix `30820a32300b060960864801650304031303820a2100`
//!   (OID 2.16.840.1.101.3.4.3.19, `id-ml-dsa-87`) followed by the 2592-byte
//!   raw public key.
//! - **Signature:** the raw FIPS 204 encoding, exactly 4627 bytes.
//! - **`kid`:** the first eight bytes of SHA-384 over the SPKI DER bytes,
//!   lower-case hex; see [`key_id`].
//!
//! # Context strings
//!
//! One account key signs four formats, so every signature is made with the
//! FIPS 204 context string of its format ([`Context`]) and is verified with the
//! same one. A machine-file signature therefore never verifies as a licence
//! file, an offline proof or a validation response, even over identical bytes.
//! The context comes from what the caller set out to verify (the function it
//! called), never from the input: a certificate's `BEGIN` label only has to
//! agree with that choice, and a label that does not is a rejection. The
//! context is handed to aws-lc as FIPS 204 encodes it, never emulated by
//! prepending bytes to the message.
//!
//! # Implementation
//!
//! `aws-lc-rs`'s safe API verifies with an empty context only, so this module
//! calls aws-lc itself through `aws-lc-sys` (`EVP_DigestVerify*` with
//! `EVP_PKEY_CTX_set1_signature_context_string`), exactly as the Tamga API
//! signs. It is the only `unsafe` code outside the hardware readers; every
//! block carries its `SAFETY` argument.
//!
//! ⚠️ **The `.lic`/`.mach` signature is computed over the ASCII/UTF-8 bytes of
//! the `enc` base64 STRING itself — NOT the decoded bytes of `enc`.** A
//! verifier that decodes `enc` first and then verifies over the decoded bytes
//! gets a false negative against every real server-produced file. This is
//! pinned by a negative test in `src/checkout/license_file.rs`.
#![allow(unsafe_code)]

use std::ptr::{null, null_mut};

use aws_lc_sys::{
    ERR_clear_error, EVP_DigestVerify, EVP_DigestVerifyInit, EVP_MD_CTX_free, EVP_MD_CTX_new,
    EVP_PKEY_CTX_set1_signature_context_string, EVP_PKEY_free, EVP_PKEY_pqdsa_new_raw_public_key,
    EVP_MD_CTX, EVP_PKEY, NID_MLDSA87,
};

use crate::error::CryptoError;

/// Length of an ML-DSA-87 signature (FIPS 204, Table 2).
pub const SIGNATURE_LEN: usize = 4627;

/// Length of a raw ML-DSA-87 public key (FIPS 204, Table 2).
pub const RAW_PUBLIC_KEY_LEN: usize = 2592;

/// Length of the SubjectPublicKeyInfo DER of an ML-DSA-87 public key.
pub const SPKI_LEN: usize = SPKI_PREFIX.len() + RAW_PUBLIC_KEY_LEN;

/// The SPKI up to the key bits: `SEQUENCE { SEQUENCE { id-ml-dsa-87 },
/// BIT STRING (0 unused bits) { ... } }`, with no algorithm parameters.
///
/// Matching it byte for byte is what pins the algorithm: an ML-DSA-44 or -65
/// key, an ECDSA, Ed25519 or RSA key, or an SPKI with parameters does not start
/// with these bytes.
const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];

/// The format a signature was made for. Each variant is one FIPS 204 context
/// string; the strings are part of the wire contract.
///
/// Non-exhaustive: a new signed format adds a context in a minor release, so
/// another crate's `match` needs a wildcard arm.
///
/// ```compile_fail,E0004
/// use tamga::crypto::ml_dsa::Context as C;
/// fn f(c: C) -> u8 {
///     match c {
///         C::LicenseFile => 0,
///         C::MachineFile => 1,
///         C::OfflineProof => 2,
///         C::ValidationResponse => 3,
///         C::OfflineBundle => 4,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Context {
    /// `-----BEGIN LICENSE FILE-----` certificates: `tamga/license-file/v1`.
    LicenseFile,
    /// `-----BEGIN MACHINE FILE-----` certificates: `tamga/machine-file/v1`.
    MachineFile,
    /// `v3.` offline proofs: `tamga/offline-proof/v3`.
    OfflineProof,
    /// Signed validation responses: `tamga/validation-response/v1`.
    ValidationResponse,
    /// `-----BEGIN TAMGA OFFLINE BUNDLE-----` offline activation bundles:
    /// `tamga/offline-bundle/v1`.
    OfflineBundle,
}

impl Context {
    /// Every context, in a fixed order.
    pub const ALL: &'static [Context] = &[
        Context::LicenseFile,
        Context::MachineFile,
        Context::OfflineProof,
        Context::ValidationResponse,
        Context::OfflineBundle,
    ];

    /// The context string as it is signed: ASCII, no terminator.
    pub const fn as_str(self) -> &'static str {
        match self {
            Context::LicenseFile => "tamga/license-file/v1",
            Context::MachineFile => "tamga/machine-file/v1",
            Context::OfflineProof => "tamga/offline-proof/v3",
            Context::ValidationResponse => "tamga/validation-response/v1",
            Context::OfflineBundle => "tamga/offline-bundle/v1",
        }
    }

    /// [`Context::as_str`] as bytes.
    pub const fn as_bytes(self) -> &'static [u8] {
        self.as_str().as_bytes()
    }
}

/// A validated ML-DSA-87 public key.
///
/// Built only from a SubjectPublicKeyInfo ([`PublicKey::from_spki_der`],
/// [`PublicKey::from_base64`]); construction checks the length and the
/// algorithm prefix, so a mistyped or foreign key fails when it is built
/// rather than as an opaque verification failure later.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    spki: Box<[u8]>,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", &"ml-dsa-87")
            .field("kid", &self.kid())
            .finish()
    }
}

impl PublicKey {
    /// Parses a 2614-byte ML-DSA-87 SubjectPublicKeyInfo DER.
    ///
    /// Anything else is [`CryptoError::InvalidKey`]: another length, another
    /// algorithm or parameter set, or a raw key without its SPKI prefix.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, CryptoError> {
        if der.len() != SPKI_LEN || der[..SPKI_PREFIX.len()] != SPKI_PREFIX {
            return Err(CryptoError::InvalidKey);
        }
        Ok(PublicKey { spki: der.into() })
    }

    /// Parses the standard-base64 SPKI DER the server publishes
    /// (`attributes.publicKey` of a key-set entry, `mlDsa87PublicKey` of the
    /// account).
    pub fn from_base64(spki_der_base64: &str) -> Result<Self, CryptoError> {
        use base64::Engine as _;
        let der = base64::engine::general_purpose::STANDARD
            .decode(spki_der_base64.trim())
            .map_err(|_| CryptoError::InvalidKey)?;
        Self::from_spki_der(&der)
    }

    /// The key's SubjectPublicKeyInfo DER, the bytes `kid` is computed over.
    pub fn to_spki_der(&self) -> &[u8] {
        &self.spki
    }

    /// The 2592-byte raw public key (the SPKI's key bits).
    pub fn raw(&self) -> &[u8] {
        &self.spki[SPKI_PREFIX.len()..]
    }

    /// The `kid` this key is published and signs under.
    pub fn kid(&self) -> String {
        key_id(&self.spki)
    }

    /// Verifies `signature` over `message` under `context`; see the free
    /// function [`verify`].
    pub fn verify(
        &self,
        context: Context,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        verify(self, context, message, signature)
    }
}

/// Verifies a 4627-byte ML-DSA-87 `signature` over `message` (pure ML-DSA, not
/// HashML-DSA) with the FIPS 204 context string of `context`.
///
/// A signature that is not exactly 4627 bytes is
/// [`CryptoError::InvalidSignature`] and never reaches the primitive; a
/// signature that does not verify is [`CryptoError::VerificationFailed`].
///
/// Callers verifying a `.lic`/`.mach` checkout file must pass `message` as the
/// **base64 string bytes of `enc`, not `enc`'s decoded bytes**; see the module
/// doc comment.
pub fn verify(
    pubkey: &PublicKey,
    context: Context,
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if signature.len() != SIGNATURE_LEN {
        return Err(CryptoError::InvalidSignature);
    }
    let raw_key = pubkey.raw();
    // SAFETY: `raw_key` is a live slice for the duration of the call; aws-lc
    // checks its length against the parameter set and copies it.
    let pkey =
        unsafe { EVP_PKEY_pqdsa_new_raw_public_key(NID_MLDSA87, raw_key.as_ptr(), raw_key.len()) };
    if pkey.is_null() {
        clear_errors();
        return Err(CryptoError::InvalidKey);
    }
    let pkey = Pkey(pkey);
    let Some(md) = MdCtx::new() else {
        clear_errors();
        return Err(CryptoError::VerificationFailed);
    };
    let ctx_str = context.as_bytes();

    // SAFETY: `md.0` and `pkey.0` are valid and non-null for the whole block.
    // `pctx` is written by EVP_DigestVerifyInit and owned by `md`, which
    // outlives every use of it. Every buffer is passed with its own length.
    let verified = unsafe {
        let mut pctx = null_mut();
        EVP_DigestVerifyInit(md.0, &mut pctx, null(), null_mut(), pkey.0) == 1
            && !pctx.is_null()
            && EVP_PKEY_CTX_set1_signature_context_string(pctx, ctx_str.as_ptr(), ctx_str.len())
                == 1
            && EVP_DigestVerify(
                md.0,
                signature.as_ptr(),
                signature.len(),
                message.as_ptr(),
                message.len(),
            ) == 1
    };
    if verified {
        Ok(())
    } else {
        clear_errors();
        Err(CryptoError::VerificationFailed)
    }
}

/// The `kid` a signed offline file names: the first eight bytes of SHA-384
/// over the public key's SPKI DER bytes, lower-case hex (16 characters).
///
/// ⚠️ The hash is over the 2614 **decoded** SPKI bytes: not the base64 string
/// and not the raw key.
///
/// Because it is a pure function of the key, a client holding any public key
/// can compute the id a file would name, which is what makes key rotation
/// solvable offline. See [`crate::checkout::key_set::SigningKeySet`].
pub fn key_id(spki_der: &[u8]) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha384::digest(spki_der);
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

struct Pkey(*mut EVP_PKEY);

impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an aws-lc constructor, is non-null
        // (checked before this wrapper is built) and is freed exactly once.
        unsafe { EVP_PKEY_free(self.0) }
    }
}

struct MdCtx(*mut EVP_MD_CTX);

impl MdCtx {
    fn new() -> Option<Self> {
        // SAFETY: no arguments; a null return is handled below.
        let ctx = unsafe { EVP_MD_CTX_new() };
        (!ctx.is_null()).then_some(MdCtx(ctx))
    }
}

impl Drop for MdCtx {
    fn drop(&mut self) {
        // SAFETY: non-null (checked in `new`) and freed exactly once. The
        // EVP_PKEY_CTX that EVP_DigestVerifyInit hands back is owned by this
        // context and is freed with it.
        unsafe { EVP_MD_CTX_free(self.0) }
    }
}

/// Clears aws-lc's thread-local error queue after a failure, so a later,
/// unrelated aws-lc call on this thread does not report a stale error.
fn clear_errors() {
    // SAFETY: no arguments; touches only the calling thread's error queue.
    unsafe { ERR_clear_error() }
}

/// A throwaway ML-DSA-87 signing key for tests. Production code only ever
/// verifies; the server signs.
///
/// Compiled for this crate's own unit tests and, publicly as
/// [`crate::testing`], under the `testing` cargo feature. Nothing in the
/// verification path above depends on it.
#[cfg(any(test, feature = "testing"))]
pub(crate) mod testing {
    use super::{Context, MdCtx, Pkey, PublicKey, RAW_PUBLIC_KEY_LEN, SIGNATURE_LEN, SPKI_PREFIX};
    use aws_lc_sys::{
        EVP_DigestSign, EVP_DigestSignInit, EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_id,
        EVP_PKEY_CTX_pqdsa_set_params, EVP_PKEY_CTX_set1_signature_context_string,
        EVP_PKEY_get_raw_public_key, EVP_PKEY_keygen, EVP_PKEY_keygen_init,
        EVP_PKEY_pqdsa_new_raw_private_key, EVP_PKEY_PQDSA, NID_MLDSA87,
    };
    use base64::Engine as _;
    use std::ptr::{null, null_mut};

    /// Length of the FIPS 204 key-generation seed (`ξ`) in bytes.
    pub const SEED_LEN: usize = 32;

    /// A throwaway ML-DSA-87 signing key for tests.
    ///
    /// It signs with the same aws-lc functions the Tamga API signs with, so
    /// everything it produces is accepted by this crate's public verifiers.
    /// The private half cannot be exported, printed or imported from any
    /// format other than a 32-byte FIPS 204 seed; [`std::fmt::Debug`] shows
    /// the `kid` only.
    ///
    /// **Test-only.** Never embed the public key of a test key in a shipped
    /// build and never use one with real data: whoever holds the private half
    /// can forge any licence.
    pub struct TestKey {
        pkey: Pkey,
        /// The public half, as a validated [`PublicKey`].
        pub public: PublicKey,
    }

    // SAFETY: the `EVP_PKEY` is created once, never mutated afterwards, and
    // signing only reads it; aws-lc reference-counts keys atomically and
    // documents concurrent use of one key from several threads as safe
    // (aws-lc-rs marks its own key types `Send + Sync` for the same reason).
    unsafe impl Send for TestKey {}
    // SAFETY: see the `Send` impl above.
    unsafe impl Sync for TestKey {}

    impl std::fmt::Debug for TestKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TestKey")
                .field("algorithm", &"ml-dsa-87")
                .field("kid", &self.kid())
                .finish_non_exhaustive()
        }
    }

    impl TestKey {
        /// A fresh random key pair.
        ///
        /// # Panics
        ///
        /// If aws-lc cannot generate a key (an operating-system entropy
        /// failure); a test should fail loudly in that case.
        pub fn generate() -> Self {
            // SAFETY: each pointer is checked before use; the key-generation
            // context is freed on every path, the generated key is owned by
            // the returned `Pkey`.
            let pkey = unsafe {
                let ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_PQDSA, null_mut());
                assert!(!ctx.is_null());
                let mut pkey = null_mut();
                let ok = EVP_PKEY_keygen_init(ctx) == 1
                    && EVP_PKEY_CTX_pqdsa_set_params(ctx, NID_MLDSA87) == 1
                    && EVP_PKEY_keygen(ctx, &mut pkey) == 1;
                EVP_PKEY_CTX_free(ctx);
                assert!(ok && !pkey.is_null(), "ML-DSA-87 key generation failed");
                Pkey(pkey)
            };
            Self::from_pkey(pkey)
        }

        /// The key pair FIPS 204 derives from `seed` (`ML-DSA.KeyGen_internal`),
        /// for reproducible fixtures: the same seed always gives the same
        /// public key and `kid`. Signatures stay randomised (hedged), so two
        /// signatures over one message differ even for one seed.
        ///
        /// Only the 32-byte seed is accepted; there is no way to import any
        /// other private-key encoding.
        ///
        /// # Panics
        ///
        /// If aws-lc rejects the seed, which a 32-byte value never is.
        pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
            // SAFETY: `seed` is a live 32-byte buffer and the call is told its
            // length; aws-lc treats a 32-byte input as a seed, expands it and
            // copies what it needs.
            let pkey =
                unsafe { EVP_PKEY_pqdsa_new_raw_private_key(NID_MLDSA87, seed.as_ptr(), SEED_LEN) };
            assert!(!pkey.is_null(), "ML-DSA-87 seed expansion failed");
            Self::from_pkey(Pkey(pkey))
        }

        fn from_pkey(pkey: Pkey) -> Self {
            let mut raw = vec![0u8; RAW_PUBLIC_KEY_LEN];
            let mut raw_len = raw.len();
            // SAFETY: `raw` has room for `raw_len` bytes, as the call is told.
            let ok = unsafe { EVP_PKEY_get_raw_public_key(pkey.0, raw.as_mut_ptr(), &mut raw_len) };
            assert!(ok == 1 && raw_len == RAW_PUBLIC_KEY_LEN);
            let mut der = SPKI_PREFIX.to_vec();
            der.extend_from_slice(&raw);
            TestKey {
                pkey,
                public: PublicKey::from_spki_der(&der).unwrap(),
            }
        }

        /// A 4627-byte pure ML-DSA-87 signature over `message` under the FIPS 204
        /// context string of `context`.
        ///
        /// # Panics
        ///
        /// If aws-lc fails to sign.
        pub fn sign(&self, context: Context, message: &[u8]) -> Vec<u8> {
            self.sign_with_context_bytes(context.as_bytes(), message)
        }

        /// A signature under an arbitrary (possibly empty) context string.
        ///
        /// **For negative tests only**: it produces signatures that no
        /// verifier of this crate accepts, which is how to prove one refuses
        /// a signature made for another format. Use [`TestKey::sign`] for
        /// anything that should verify.
        ///
        /// # Panics
        ///
        /// If aws-lc fails to sign, or `ctx_str` is longer than 255 bytes.
        pub fn sign_with_context_bytes(&self, ctx_str: &[u8], message: &[u8]) -> Vec<u8> {
            let md = MdCtx::new().unwrap();
            let mut sig = vec![0u8; SIGNATURE_LEN];
            let mut sig_len = SIGNATURE_LEN;
            // SAFETY: as in `super::verify`; `sig` has room for `sig_len`.
            let ok = unsafe {
                let mut pctx = null_mut();
                EVP_DigestSignInit(md.0, &mut pctx, null(), null_mut(), self.pkey.0) == 1
                    && !pctx.is_null()
                    && EVP_PKEY_CTX_set1_signature_context_string(
                        pctx,
                        ctx_str.as_ptr(),
                        ctx_str.len(),
                    ) == 1
                    && EVP_DigestSign(
                        md.0,
                        sig.as_mut_ptr(),
                        &mut sig_len,
                        message.as_ptr(),
                        message.len(),
                    ) == 1
            };
            assert!(ok && sig_len == SIGNATURE_LEN, "ML-DSA-87 signing failed");
            sig
        }

        /// The public key's 2614-byte SubjectPublicKeyInfo DER, what `kid` is
        /// computed over.
        pub fn public_spki_der(&self) -> &[u8] {
            self.public.to_spki_der()
        }

        /// Standard base64 of the SPKI DER, what the server publishes.
        pub fn public_b64(&self) -> String {
            base64::engine::general_purpose::STANDARD.encode(self.public.to_spki_der())
        }

        /// The key's `kid`: the first eight bytes of SHA-384 over the SPKI DER,
        /// lower-case hex ([`super::key_id`]).
        pub fn kid(&self) -> String {
            self.public.kid()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TestKey;
    use super::*;
    use base64::Engine as _;

    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/ml-dsa/ml_dsa_vectors.json"
        ))
        .unwrap()
    }

    fn vector_spki_b64() -> String {
        vectors()["key"]["public_key_spki_b64"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn context_strings_are_the_contract_and_pairwise_distinct() {
        let strings: Vec<&str> = Context::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            strings,
            [
                "tamga/license-file/v1",
                "tamga/machine-file/v1",
                "tamga/offline-proof/v3",
                "tamga/validation-response/v1",
                "tamga/offline-bundle/v1",
            ]
        );
        for (i, a) in strings.iter().enumerate() {
            assert!(a.is_ascii() && !a.is_empty() && a.len() <= 255);
            for b in &strings[i + 1..] {
                assert_ne!(a, b);
            }
        }
        let v = vectors();
        for (name, ctx) in [
            ("license_file", Context::LicenseFile),
            ("machine_file", Context::MachineFile),
            ("offline_proof", Context::OfflineProof),
            ("validation_response", Context::ValidationResponse),
        ] {
            assert_eq!(v["contexts"][name].as_str().unwrap(), ctx.as_str());
        }
    }

    #[test]
    fn accepts_a_valid_signature_under_its_own_context_only() {
        let key = TestKey::generate();
        for signed_as in Context::ALL.iter().copied() {
            let sig = key.sign(signed_as, b"data");
            assert_eq!(sig.len(), SIGNATURE_LEN);
            for checked_as in Context::ALL.iter().copied() {
                let outcome = verify(&key.public, checked_as, b"data", &sig);
                if signed_as == checked_as {
                    assert_eq!(outcome, Ok(()));
                    assert_eq!(key.public.verify(checked_as, b"data", &sig), Ok(()));
                } else {
                    assert_eq!(outcome, Err(CryptoError::VerificationFailed));
                }
            }
        }
    }

    #[test]
    fn an_empty_context_signature_never_verifies() {
        let key = TestKey::generate();
        let sig = key.sign_with_context_bytes(b"", b"data");
        for ctx in Context::ALL.iter().copied() {
            assert_eq!(
                verify(&key.public, ctx, b"data", &sig),
                Err(CryptoError::VerificationFailed)
            );
        }
        // A near-miss context string does not verify either.
        let sig = key.sign_with_context_bytes(b"tamga/license-file/v2", b"data");
        assert!(verify(&key.public, Context::LicenseFile, b"data", &sig).is_err());
    }

    #[test]
    fn rejects_a_tampered_message_signature_or_key() {
        let key = TestKey::generate();
        let ctx = Context::LicenseFile;
        let sig = key.sign(ctx, b"original");
        assert_eq!(
            verify(&key.public, ctx, b"tampered", &sig),
            Err(CryptoError::VerificationFailed)
        );
        let mut flipped = sig.clone();
        flipped[100] ^= 0x01;
        assert_eq!(
            verify(&key.public, ctx, b"original", &flipped),
            Err(CryptoError::VerificationFailed)
        );
        let other = TestKey::generate();
        assert_eq!(
            verify(&other.public, ctx, b"original", &sig),
            Err(CryptoError::VerificationFailed)
        );
    }

    #[test]
    fn rejects_every_signature_that_is_not_4627_bytes() {
        let key = TestKey::generate();
        let sig = key.sign(Context::MachineFile, b"data");
        for bad in [
            sig[..SIGNATURE_LEN - 1].to_vec(),
            [sig.clone(), vec![0]].concat(),
            Vec::new(),
            vec![0u8; 96],
        ] {
            let len = bad.len();
            assert_eq!(
                verify(&key.public, Context::MachineFile, b"data", &bad),
                Err(CryptoError::InvalidSignature),
                "len {len}"
            );
        }
    }

    #[test]
    fn an_empty_message_signs_and_verifies() {
        let key = TestKey::generate();
        let sig = key.sign(Context::OfflineProof, b"");
        assert_eq!(
            verify(&key.public, Context::OfflineProof, b"", &sig),
            Ok(())
        );
    }

    #[test]
    fn spki_round_trips_and_names_its_kid() {
        let v = vectors();
        let b64 = vector_spki_b64();
        let key = PublicKey::from_base64(&b64).unwrap();
        assert_eq!(B64.encode(key.to_spki_der()), b64);
        assert_eq!(key.to_spki_der().len(), SPKI_LEN);
        assert_eq!(key.raw().len(), RAW_PUBLIC_KEY_LEN);
        assert_eq!(key.kid(), v["key"]["kid"].as_str().unwrap());
        assert_eq!(key.kid().len(), 16);
    }

    #[test]
    fn rejects_malformed_public_keys() {
        let good = B64.decode(vector_spki_b64()).unwrap();
        assert!(PublicKey::from_spki_der(&good).is_ok());

        // Wrong length, in both directions, and empty.
        assert!(PublicKey::from_spki_der(&good[..SPKI_LEN - 1]).is_err());
        assert!(PublicKey::from_spki_der(&[good.clone(), vec![0]].concat()).is_err());
        assert!(PublicKey::from_spki_der(&[]).is_err());

        // The raw key without its SPKI prefix.
        assert!(PublicKey::from_spki_der(&good[SPKI_PREFIX.len()..]).is_err());

        // ML-DSA-65's OID arc (…3.18) in an otherwise identical header.
        let mut ml_dsa_65_oid = good.clone();
        ml_dsa_65_oid[16] = 0x12;
        assert!(PublicKey::from_spki_der(&ml_dsa_65_oid).is_err());

        // Not base64.
        assert!(PublicKey::from_base64("!!!").is_err());
    }

    #[test]
    fn rejects_classical_spkis() {
        // A P-384, a P-256 and an Ed25519 SubjectPublicKeyInfo.
        for spki in [
            "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEsUZdpBw+vgFGosH2a7JOgU4qw6mT1s5pVXZ/jj+Tcb4QkzMuVQcB/fyuqs2uvkG+H2Bp4MJiFnMAmzq2cuRTPWk6706j8XbZ0USRQS3jr89R8zDEIEFjnVOkvlGrFvqw",
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfdrj2IPc7ULSLQtPyXJsK9yA7EAgNvm/+w/m5pqDxIC+BkIAmz8cpgrNa4/mYGmd1yUfms2aF0/snj4r6Ep9AA==",
            "MCowBQYDK2VwAyEAopAdLG3v33VRxRyLll26zCQEkDcg/HN0jHlvaU/hrr4=",
        ] {
            assert_eq!(PublicKey::from_base64(spki), Err(CryptoError::InvalidKey));
        }
    }

    #[test]
    fn key_id_hashes_the_decoded_spki_bytes() {
        use sha2::Digest as _;
        let v = vectors();
        let b64 = vector_spki_b64();
        let der = B64.decode(&b64).unwrap();
        let kid = v["key"]["kid"].as_str().unwrap();
        assert_eq!(key_id(&der), kid);
        let over_base64: String = sha2::Sha384::digest(b64.as_bytes())[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_ne!(over_base64, kid);
        assert_ne!(key_id(&der[SPKI_PREFIX.len()..]), kid);
    }

    #[test]
    fn debug_shows_the_kid_only() {
        let key = PublicKey::from_base64(&vector_spki_b64()).unwrap();
        let shown = format!("{key:?}");
        assert!(shown.contains(&key.kid()));
        assert!(!shown.contains(&vector_spki_b64()[..40]));
    }

    #[test]
    fn a_generated_test_key_publishes_a_valid_spki() {
        let key = TestKey::generate();
        let parsed = PublicKey::from_base64(&key.public_b64()).unwrap();
        assert_eq!(parsed, key.public);
        assert_eq!(parsed.kid(), key.kid());
    }
}
