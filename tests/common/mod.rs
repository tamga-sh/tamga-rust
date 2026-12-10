//! Self-signed `.lic` / `.mach` builders for the hardening tests.
//!
//! These exist to exercise the verifier's *new checks* (identifiers, options,
//! cross-checks), which a captured server fixture cannot reach. Interop with
//! the bytes the server really emits stays pinned by `ml_dsa_vectors.rs` and
//! `machine_file_fixtures.rs`; nothing here replaces them.
//!
//! The signer calls aws-lc through `aws-lc-sys`, the same functions the Tamga
//! API signs with, because aws-lc-rs's safe API cannot sign with a FIPS 204
//! context string.
#![allow(dead_code)]

use std::ptr::{null, null_mut};

use aws_lc_sys::{
    CBS_len, ERR_clear_error, EVP_DigestSign, EVP_DigestSignInit, EVP_MD_CTX_free, EVP_MD_CTX_new,
    EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_id, EVP_PKEY_CTX_pqdsa_set_params,
    EVP_PKEY_CTX_set1_signature_context_string, EVP_PKEY_free, EVP_PKEY_get_raw_public_key,
    EVP_PKEY_keygen, EVP_PKEY_keygen_init, EVP_PKEY_pqdsa_get_type, EVP_parse_private_key, CBS,
    EVP_PKEY, EVP_PKEY_PQDSA, NID_MLDSA87,
};
use base64::Engine as _;
use rand::rngs::SysRng;
use rand::TryRng;
use tamga::checkout::key_set::SigningKeySet;
use tamga::crypto::ml_dsa::{Context, PublicKey, RAW_PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// The fixed SPKI prefix of an ML-DSA-87 key; the 2592-byte raw key follows.
pub const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];

pub const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

pub const NOW: i64 = 1_800_000_000;
pub const LICENSE_KEY: &str = "TAMGA-TEST-LICENSE-KEY-0001";
pub const FINGERPRINT: &str = "fp-test-0001";

pub const LICENSE_ID: &str = "01936f3e-0000-7000-8000-00000000b001";
pub const POLICY_ID: &str = "01936f3e-0000-7000-8000-00000000c001";
pub const PRODUCT_ID: &str = "01936f3e-0000-7000-8000-00000000d001";
pub const OTHER_ID: &str = "01936f3e-0000-7000-8000-00000000d999";
pub const MACHINE_ID: &str = "01936f3e-0000-7000-8000-00000000e001";

pub const ALG_PLAIN: &str = "base64+ml-dsa-87";
pub const ALG_AES: &str = "aes-256-gcm+ml-dsa-87";

/// A throwaway account signing key: ML-DSA-87, 4627-byte signatures.
pub struct Signer1 {
    pkey: *mut EVP_PKEY,
    pub pubkey_b64: String,
}

impl Drop for Signer1 {
    fn drop(&mut self) {
        // SAFETY: non-null (checked at construction), freed exactly once.
        unsafe { EVP_PKEY_free(self.pkey) }
    }
}

impl Signer1 {
    pub fn new() -> Self {
        // SAFETY: every pointer is checked before use; the keygen context is
        // freed on every path and the key is owned by the returned signer.
        let pkey = unsafe {
            let ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_PQDSA, null_mut());
            assert!(!ctx.is_null());
            let mut pkey = null_mut();
            let ok = EVP_PKEY_keygen_init(ctx) == 1
                && EVP_PKEY_CTX_pqdsa_set_params(ctx, NID_MLDSA87) == 1
                && EVP_PKEY_keygen(ctx, &mut pkey) == 1;
            EVP_PKEY_CTX_free(ctx);
            assert!(ok && !pkey.is_null(), "ML-DSA-87 key generation failed");
            pkey
        };
        Self::from_pkey(pkey)
    }

    /// A signer over an existing PKCS#8 key, such as the one the shared
    /// conformance vectors publish for re-signing modified messages.
    pub fn from_pkcs8_b64(pkcs8_b64: &str) -> Self {
        let der = B64.decode(pkcs8_b64).unwrap();
        let mut cbs = CBS {
            data: der.as_ptr(),
            len: der.len(),
        };
        // SAFETY: `cbs` points at `der`, which outlives the call; aws-lc
        // copies what it needs into the new key.
        let pkey = unsafe { EVP_parse_private_key(&mut cbs) };
        assert!(!pkey.is_null(), "not a PKCS#8 private key");
        // SAFETY: `cbs` and `pkey` are valid.
        let (rest, kind) = unsafe { (CBS_len(&cbs), EVP_PKEY_pqdsa_get_type(pkey)) };
        assert!(rest == 0 && kind == NID_MLDSA87, "not an ML-DSA-87 key");
        Self::from_pkey(pkey)
    }

    fn from_pkey(pkey: *mut EVP_PKEY) -> Self {
        let mut raw = vec![0u8; RAW_PUBLIC_KEY_LEN];
        let mut raw_len = raw.len();
        // SAFETY: `raw` has room for `raw_len` bytes, as the call is told.
        let ok = unsafe { EVP_PKEY_get_raw_public_key(pkey, raw.as_mut_ptr(), &mut raw_len) };
        assert!(ok == 1 && raw_len == RAW_PUBLIC_KEY_LEN);
        let mut der = SPKI_PREFIX.to_vec();
        der.extend_from_slice(&raw);
        Signer1 {
            pkey,
            pubkey_b64: B64.encode(der),
        }
    }

    /// A 4627-byte signature over `message` under `context`.
    pub fn sign(&self, context: Context, message: &[u8]) -> Vec<u8> {
        self.sign_with_context_bytes(context.as_bytes(), message)
    }

    /// A signature under an arbitrary (possibly empty or wrong) context string.
    pub fn sign_with_context_bytes(&self, ctx_str: &[u8], message: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; SIGNATURE_LEN];
        let mut sig_len = SIGNATURE_LEN;
        // SAFETY: `md` is checked non-null and freed once; `pctx` is owned by
        // `md`; every buffer is passed with its own length.
        let ok = unsafe {
            let md = EVP_MD_CTX_new();
            assert!(!md.is_null());
            let mut pctx = null_mut();
            let ok = EVP_DigestSignInit(md, &mut pctx, null(), null_mut(), self.pkey) == 1
                && !pctx.is_null()
                && EVP_PKEY_CTX_set1_signature_context_string(
                    pctx,
                    ctx_str.as_ptr(),
                    ctx_str.len(),
                ) == 1
                && EVP_DigestSign(
                    md,
                    sig.as_mut_ptr(),
                    &mut sig_len,
                    message.as_ptr(),
                    message.len(),
                ) == 1;
            EVP_MD_CTX_free(md);
            if !ok {
                ERR_clear_error();
            }
            ok
        };
        assert!(ok && sig_len == SIGNATURE_LEN, "ML-DSA-87 signing failed");
        sig
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_base64(&self.pubkey_b64).unwrap()
    }

    pub fn key_set(&self) -> SigningKeySet {
        SigningKeySet::from_public_keys([&self.pubkey_b64]).unwrap()
    }

    pub fn kid(&self) -> String {
        self.public_key().kid()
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
                "scheme": "ML_DSA_87_SIGN", "encrypted": true, "strict": false, "floating": false,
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

fn wrap(
    header: &str,
    footer: &str,
    signer: &Signer1,
    context: Context,
    enc: String,
    alg: &str,
) -> String {
    let sig = B64.encode(signer.sign(context, enc.as_bytes()));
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
        (B64.encode(blob), ALG_AES)
    } else {
        (B64.encode(json.as_bytes()), ALG_PLAIN)
    };
    wrap(
        "-----BEGIN LICENSE FILE-----",
        "-----END LICENSE FILE-----",
        signer,
        Context::LicenseFile,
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
            ALG_AES,
        )
    } else {
        (B64.encode(json.as_bytes()), ALG_PLAIN)
    };
    wrap(
        "-----BEGIN MACHINE FILE-----",
        "-----END MACHINE FILE-----",
        signer,
        Context::MachineFile,
        enc,
        alg,
    )
}
