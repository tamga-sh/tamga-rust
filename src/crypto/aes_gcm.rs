//! AES-256-GCM decryption, shared by both the license file (`.lic`) and
//! machine file (`.mach`) checkout formats.
//!
//! The two formats differ only in **which HKDF-SHA256 inputs derive the
//! 32-byte key** — see [`crate::crypto::hkdf::derive_license_file_key`] and
//! [`crate::crypto::hkdf::derive_machine_file_key`]. This module only
//! implements the decrypt primitive itself, key-agnostic.
//!
//! Wire format for both: `nonce(12B) ‖ ciphertext ‖ tag(16B)`, random nonce
//! per checkout call.
//!
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};

/// Decrypts `ciphertext_and_tag` (ciphertext with the 16-byte AEAD tag
/// appended, as produced by the server's `seal_in_place_append_tag`) with
/// AES-256-GCM. Returns [`crate::error::CryptoError::DecryptionFailed`] for
/// both a wrong key and a tampered ciphertext/tag — AEAD decryption
/// deliberately doesn't distinguish the two failure modes, since doing so
/// would leak information useful to a chosen-ciphertext attacker.
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, crate::error::CryptoError> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let nonce = Nonce::from(*nonce);
    cipher
        .decrypt(&nonce, ciphertext_and_tag)
        .map_err(|_| crate::error::CryptoError::DecryptionFailed)
}

/// AES-256-GCM decryption that also authenticates `aad`, for the sealed
/// offline state record. Same failure semantics as [`decrypt`].
///
/// ```compile_fail,E0603
/// let _ = tamga::crypto::aes_gcm::decrypt_with_aad(&[0; 32], &[0; 12], b"", b"");
/// ```
pub(crate) fn decrypt_with_aad(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, crate::error::CryptoError> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    cipher
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map_err(|_| crate::error::CryptoError::DecryptionFailed)
}

/// AES-256-GCM encryption with associated data. Returns `ciphertext ‖ tag`.
///
/// The caller owns nonce uniqueness: a nonce must never repeat under one key
/// (the offline state store draws a fresh random one per write).
///
/// ```compile_fail,E0603
/// let _ = tamga::crypto::aes_gcm::encrypt_with_aad(&[0; 32], &[0; 12], b"", b"");
/// ```
pub(crate) fn encrypt_with_aad(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, aes_gcm::Error> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    cipher.encrypt(
        &Nonce::from(*nonce),
        Payload {
            msg: plaintext,
            aad,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::SysRng, TryRng};

    fn encrypt_for_test(key: &[u8; 32], plaintext: &[u8]) -> ([u8; 12], Vec<u8>) {
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
        let mut nonce_bytes = [0u8; 12];
        SysRng.try_fill_bytes(&mut nonce_bytes).expect("OS entropy");
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext_and_tag = cipher.encrypt(&nonce, plaintext).unwrap();
        (nonce_bytes, ciphertext_and_tag)
    }

    #[test]
    fn round_trips_a_known_plaintext() {
        let key = [0x42u8; 32];
        let plaintext = b"license payload json";
        let (nonce, ciphertext_and_tag) = encrypt_for_test(&key, plaintext);
        let decrypted = decrypt(&key, &nonce, &ciphertext_and_tag).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let key = [0x42u8; 32];
        let (nonce, mut ciphertext_and_tag) = encrypt_for_test(&key, b"payload");
        let last = ciphertext_and_tag.len() - 1;
        ciphertext_and_tag[last] ^= 0xff; // flip a byte inside the AEAD tag
        assert!(decrypt(&key, &nonce, &ciphertext_and_tag).is_err());
    }

    #[test]
    fn aad_is_authenticated() {
        let key = [7u8; 32];
        let nonce = [1u8; 12];
        let sealed = encrypt_with_aad(&key, &nonce, b"aad-a", b"state").unwrap();
        assert_eq!(
            decrypt_with_aad(&key, &nonce, b"aad-a", &sealed).unwrap(),
            b"state"
        );
        assert!(decrypt_with_aad(&key, &nonce, b"aad-b", &sealed).is_err());
        assert!(decrypt(&key, &nonce, &sealed).is_err());
    }

    #[test]
    fn rejects_wrong_key() {
        let key = [0x42u8; 32];
        let wrong_key = [0x43u8; 32];
        let (nonce, ciphertext_and_tag) = encrypt_for_test(&key, b"payload");
        assert!(decrypt(&wrong_key, &nonce, &ciphertext_and_tag).is_err());
    }
}
