//! [`SigningKeySet`] — the trusted ML-DSA-87 keys an offline file is allowed to
//! have been signed by, indexed by the `kid` its claims name.
//!
//! # The problem this closes
//!
//! Verifying against one embedded public key collapses two completely
//! different outcomes into one error. A file signed last month, before the
//! account rotated its signing key, is authentic and its licence may well still
//! be valid — but it fails against the current key with exactly the error a
//! forgery produces, and the caller has no way to tell "my key set is stale"
//! from "this file was tampered with". The first calls for fetching the key
//! set or shipping an update; the second calls for refusing the customer.
//!
//! # How the `kid` is used, and why that is safe
//!
//! Every key the set holds is tried against the signature over `enc`'s
//! base64 string **before a single byte of `enc` is decoded**, so the only
//! bytes that reach a decoder, a cipher or the JSON parser are bytes a
//! trusted key has already vouched for. When no key verifies, nothing of the
//! file is opened at all: the result is
//! [`crate::error::CheckoutError::VerificationFailed`], which carries the
//! set's own `kid`s for the log line. A file signed by a key the set does not
//! hold (one that predates the build, or a rotation the build has not caught
//! up with) and a forgery are the same error on purpose: telling them apart
//! would mean decoding, and for an encrypted file decrypting, bytes nobody
//! has vouched for. The file's `kid` claim is read only after its signature
//! verified. (Until 0.9 an unverified file was opened to read its `kid` and
//! labelled `UnknownSigningKey`; the JS and Python SDKs dropped that too.)
//!
//! Trying every key is sound because a [`SigningKeySet`] can only be built
//! from keys the caller supplies, never from anything the file carries.
//!
//! # Trust anchor
//!
//! **Where the keys come from decides whether any of this protects you.** A
//! key set fetched at runtime ([`crate::Client::signing_key_set`]) is only
//! trustworthy in a backend the vendor controls. An application installed on a
//! customer's machine or site must verify only against keys compiled into its
//! build ([`SigningKeySet::from_public_keys`]) and must never merge fetched
//! keys into that set: a rogue host, a TLS-intercepting proxy or an edited
//! config could then inject the attacker's own key and sign any licence.
//!
//! Rotation is handled by shipping the new public key in a release *before*
//! rotating, and by keeping retired keys in the set
//! ([`SigningKeySet::with_retired_public_keys`]). When a genuine file stops
//! verifying in a customer-side application after a rotation, the remedy is
//! a release that carries the new key, never a fetch. Re-fetching is fine in
//! a vendor backend and nowhere else.
//!
//! # Retired keys
//!
//! Licence files, machine files and offline proofs verify against every key
//! the set holds, retired ones included, because they may have been signed
//! before a rotation. A signed validation reply is live and always signed by
//! the account's active key, so it is verified only against a key that is not
//! marked retired ([`SigningKeySet::find_active`]).
//!
//! # ML-DSA-87 only
//!
//! Every key the server publishes is an ML-DSA-87 key, and every licence
//! file, machine file, offline proof and signed validation reply is signed by
//! the account's active one, each under its own FIPS 204 context string
//! ([`crate::crypto::ml_dsa::Context`]). A key set can therefore verify all of
//! them; there is no per-licence scheme to select from any more. A key whose published
//! `algorithm` is anything else is skipped by
//! [`SigningKeySet::from_resources`].

use crate::crypto::ml_dsa::{Context, PublicKey};

/// A set of trusted ML-DSA-87 public keys, indexed by `kid`.
///
/// Build one from keys embedded in the binary with
/// [`SigningKeySet::from_public_keys`] — what an application on a customer's
/// machine must do, and the only thing it should do. A vendor backend may
/// instead build it from the account's published key set with
/// [`crate::Client::signing_key_set`] or [`SigningKeySet::from_resources`];
/// see the module's trust-anchor rule for why a customer-side application
/// must not. Then pass it to
/// [`crate::checkout::license_file::verify_license_file_with_key_set`] or
/// [`crate::checkout::machine_file::verify_machine_file_with_key_set`].
#[derive(Debug, Clone, Default)]
pub struct SigningKeySet {
    entries: Vec<Entry>,
}

#[derive(Debug, Clone)]
struct Entry {
    kid: String,
    key: PublicKey,
    retired: bool,
}

/// The only `status` that makes a fetched key live for signed replies.
const ACTIVE_STATUS: &str = "active";

/// The algorithm string the server writes for every key it publishes.
const ML_DSA_87_ALGORITHM: &str = "ml_dsa_87";

impl SigningKeySet {
    /// Builds a key set from public keys the caller holds, each the standard
    /// base64 of a 2614-byte ML-DSA-87 SubjectPublicKeyInfo DER — the format the
    /// server publishes (`mlDsa87PublicKey`, key-set `publicKey`).
    ///
    /// Strict on purpose: a key that is not valid base64 of an ML-DSA-87 SPKI (an
    /// ECDSA, Ed25519 or RSA key, another ML-DSA parameter set, a wrong length,
    /// a raw key without its SPKI prefix) is
    /// [`crate::error::CryptoError::InvalidKey`] rather than being skipped. A
    /// typo in a key pinned in an application binary must fail loudly at
    /// startup, not silently produce a set that refuses every genuine file.
    ///
    /// Each key's `kid` is derived with [`crate::crypto::ml_dsa::key_id`] (SHA-384
    /// over the SPKI DER), so this works with no network access at all.
    ///
    /// **This is the constructor for an application installed on a customer's
    /// machine**, fed with public keys compiled into the build. Include the
    /// next key in a release before the account rotates to it. Every key given
    /// here counts as active; add the account's retired keys with
    /// [`SigningKeySet::with_retired_public_keys`] so they verify old files
    /// but never a validation reply.
    pub fn from_public_keys<I, S>(public_keys: I) -> Result<Self, crate::error::CryptoError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        SigningKeySet::default().with_public_keys(public_keys, false)
    }

    /// Returns this set plus `public_keys`, marked retired: they verify
    /// licence files, machine files and offline proofs signed before the
    /// rotation, and are never used for a signed validation reply. Same
    /// strict format as [`SigningKeySet::from_public_keys`].
    pub fn with_retired_public_keys<I, S>(
        self,
        public_keys: I,
    ) -> Result<Self, crate::error::CryptoError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.with_public_keys(public_keys, true)
    }

    fn with_public_keys<I, S>(
        self,
        public_keys: I,
        retired: bool,
    ) -> Result<Self, crate::error::CryptoError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut entries = self.entries;
        for key in public_keys {
            let key = PublicKey::from_base64(key.as_ref())?;
            entries.push(Entry {
                kid: key.kid(),
                key,
                retired,
            });
        }
        Ok(SigningKeySet { entries })
    }

    /// Builds a key set from the account's published key set, as returned by
    /// [`crate::Client::list_signing_keys`].
    ///
    /// **Vendor backends and tooling only.** Never merge the result into the
    /// key set of an application installed on a customer's machine: keys
    /// fetched at runtime are exactly what a rogue host or an intercepting
    /// proxy would use to inject its own. See the module's trust-anchor rule.
    ///
    /// Lenient where [`SigningKeySet::from_public_keys`] is strict, and for the
    /// opposite reason: this input is the server's whole key history, and one
    /// unusable row — a future non-ML-DSA-87 algorithm, a legacy key that does
    /// not decode — must not strand every file the account has already signed.
    /// Such entries are skipped. Compare [`SigningKeySet::len`] against the
    /// number of resources fetched if you need to know that something was
    /// dropped.
    ///
    /// Each `kid` is computed locally ([`crate::crypto::ml_dsa::key_id`]) and
    /// an entry whose served `id` differs is skipped too, so a mislabelled row
    /// cannot index a key under another key's `kid`. A key counts as live
    /// only when its `status` is exactly `active` and it carries no `retired`
    /// time; any other status (`retired`, unknown, missing, differently
    /// cased) marks it retired (see the module's "Retired keys").
    pub fn from_resources(resources: &[crate::models::signing_key::SigningKeyResource]) -> Self {
        let entries = resources
            .iter()
            .filter(|r| {
                r.attributes
                    .algorithm
                    .eq_ignore_ascii_case(ML_DSA_87_ALGORITHM)
            })
            .filter_map(|r| {
                let key = PublicKey::from_base64(&r.attributes.public_key).ok()?;
                let kid = key.kid();
                if kid != r.id {
                    return None;
                }
                let retired =
                    r.attributes.status != ACTIVE_STATUS || r.attributes.retired.is_some();
                Some(Entry { kid, key, retired })
            })
            .collect();
        SigningKeySet { entries }
    }

    /// The public key this set holds under `kid`, if any.
    ///
    /// Matching is exact and case-sensitive: the server emits lowercase hex on
    /// both sides, in the resource `id` and in the file's claim alike.
    pub fn find(&self, kid: &str) -> Option<&PublicKey> {
        self.entries
            .iter()
            .find(|entry| entry.kid == kid)
            .map(|entry| &entry.key)
    }

    /// As [`SigningKeySet::find`], but never a key marked retired. A signed
    /// validation reply is verified only against this.
    pub fn find_active(&self, kid: &str) -> Option<&PublicKey> {
        self.entries
            .iter()
            .find(|entry| entry.kid == kid && !entry.retired)
            .map(|entry| &entry.key)
    }

    /// How many usable keys the set holds.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the set holds no usable key at all.
    ///
    /// An empty set is not an error here — every verification through it
    /// fails with [`crate::error::CheckoutError::VerificationFailed`] — but it
    /// is almost always a sign that the fetch or the embedded key list is
    /// wrong.
    ///
    /// Since the API patch every account publishes a key from creation and
    /// the startup sweep backfills older accounts, so an empty *fetched* set
    /// is no longer the healthy "never rotated" state it once was.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The `kid`s this set can verify against, in insertion order, retired
    /// ones included. [`crate::error::CheckoutError::VerificationFailed`]
    /// already carries them.
    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.kid.as_str())
    }

    /// Every key the set holds, in insertion order, retired ones included.
    fn keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.entries.iter().map(|entry| &entry.key)
    }

    /// Tries every held key against `signature` over `message` under
    /// `context`, returning the first that verifies.
    ///
    /// `Err` only for a signature malformed for *every* key
    /// ([`crate::error::CryptoError::InvalidSignature`]: not 4627 bytes,
    /// checked before any key, so an empty set reports it too). A plain
    /// mismatch under every key is `Ok(None)`, which the caller reports as
    /// [`SigningKeySet::verification_failed`].
    pub(crate) fn find_verifying_key(
        &self,
        context: Context,
        message: &[u8],
        signature: &[u8],
    ) -> Result<Option<&PublicKey>, crate::error::CryptoError> {
        self.find_verifying_among(false, context, message, signature)
    }

    /// As [`SigningKeySet::find_verifying_key`], restricted to keys not marked
    /// retired. Used where a signature must come from a key the issuer still
    /// stands behind (importing a fresh offline bundle).
    pub(crate) fn find_active_verifying_key(
        &self,
        context: Context,
        message: &[u8],
        signature: &[u8],
    ) -> Result<Option<&PublicKey>, crate::error::CryptoError> {
        self.find_verifying_among(true, context, message, signature)
    }

    fn find_verifying_among(
        &self,
        active_only: bool,
        context: Context,
        message: &[u8],
        signature: &[u8],
    ) -> Result<Option<&PublicKey>, crate::error::CryptoError> {
        if signature.len() != crate::crypto::ml_dsa::SIGNATURE_LEN {
            return Err(crate::error::CryptoError::InvalidSignature);
        }
        Ok(self
            .entries
            .iter()
            .filter(|entry| !(active_only && entry.retired))
            .map(|entry| &entry.key)
            .find(|key| crate::crypto::ml_dsa::verify(key, context, message, signature).is_ok()))
    }

    /// The error for a file no held key verified: always
    /// [`crate::error::CheckoutError::VerificationFailed`] with this set's
    /// `kid`s, whatever the unverified file claims.
    pub(crate) fn verification_failed(&self) -> crate::error::CheckoutError {
        crate::error::CheckoutError::VerificationFailed {
            trusted_kids: self.kids().map(str::to_owned).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/ml-dsa/ml_dsa_vectors.json"
        ))
        .unwrap()
    }

    /// The SPKI of the shared conformance key (`ml_dsa_vectors.json`).
    fn key_b64() -> String {
        vectors()["key"]["public_key_spki_b64"]
            .as_str()
            .unwrap()
            .into()
    }

    /// The conformance suite's second key, which signed nothing.
    fn other_key_b64() -> String {
        vectors()["other_public_key_spki_b64"]
            .as_str()
            .unwrap()
            .into()
    }

    /// The `kid` the conformance key names.
    const KEY_KID: &str = "b3ff80b967190625";

    fn resource(
        id: &str,
        algorithm: &str,
        public_key: &str,
    ) -> crate::models::signing_key::SigningKeyResource {
        serde_json::from_value(serde_json::json!({
            "type": "signing-keys",
            "id": id,
            "attributes": {
                "algorithm": algorithm,
                "publicKey": public_key,
                "status": "retired",
                "created": "2026-01-01T00:00:00Z",
            }
        }))
        .unwrap()
    }

    #[test]
    fn a_key_embedded_in_the_binary_indexes_itself_by_its_computed_kid() {
        let set = SigningKeySet::from_public_keys([key_b64()]).unwrap();
        assert_eq!(set.len(), 1);
        assert!(!set.is_empty());
        assert!(set.find(KEY_KID).is_some());
        assert_eq!(set.kids().collect::<Vec<_>>(), vec![KEY_KID]);
    }

    #[test]
    fn a_mistyped_embedded_key_fails_loudly_rather_than_silently() {
        // The alternative — skipping it — produces a set that reports every
        // genuine file as signed by an unknown key, at runtime, in the field.
        assert!(SigningKeySet::from_public_keys(["not base64 at all"]).is_err());
        assert!(
            SigningKeySet::from_public_keys(["QUJD"]).is_err(),
            "3 bytes is not a key"
        );
        // An Ed25519 SPKI and a P-256 SPKI are not ML-DSA-87 keys.
        assert!(SigningKeySet::from_public_keys([
            "MCowBQYDK2VwAyEAopAdLG3v33VRxRyLll26zCQEkDcg/HN0jHlvaU/hrr4="
        ])
        .is_err());
        assert!(SigningKeySet::from_public_keys([
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfdrj2IPc7ULSLQtPyXJsK9yA7EAgNvm/+w/m5pqDxIC+BkIAmz8cpgrNa4/mYGmd1yUfms2aF0/snj4r6Ep9AA=="
        ])
        .is_err());
    }

    #[test]
    fn a_fetched_key_is_indexed_by_its_computed_kid() {
        let set = SigningKeySet::from_resources(&[resource(KEY_KID, "ml_dsa_87", &key_b64())]);
        assert_eq!(set.kids().collect::<Vec<_>>(), vec![KEY_KID]);
        assert!(set.find(KEY_KID).is_some());
    }

    #[test]
    fn a_fetched_key_whose_id_is_not_its_kid_is_skipped() {
        // A row serving one key under another key's kid must not index it
        // there, nor under its own kid: the row is simply dropped.
        let other_kid = PublicKey::from_base64(&other_key_b64()).unwrap().kid();
        let set = SigningKeySet::from_resources(&[
            resource("deadbeefdeadbeef", "ml_dsa_87", &key_b64()),
            resource(&other_kid, "ml_dsa_87", &key_b64()),
            resource(&KEY_KID.to_uppercase(), "ml_dsa_87", &key_b64()),
            resource(&other_kid, "ml_dsa_87", &other_key_b64()),
        ]);
        assert_eq!(set.kids().collect::<Vec<_>>(), vec![other_kid.as_str()]);
        assert!(set.find("deadbeefdeadbeef").is_none());
        assert!(set.find(KEY_KID).is_none());
        assert_eq!(
            set.find(&other_kid).map(PublicKey::to_spki_der),
            Some(
                PublicKey::from_base64(&other_key_b64())
                    .unwrap()
                    .to_spki_der()
            )
        );
    }

    #[test]
    fn one_unusable_published_key_does_not_strand_the_others() {
        // A future parameter set, a retired Ed25519 row and a key that does
        // not decode are all skipped; the ML-DSA-87 row beside them stays.
        let other_kid = PublicKey::from_base64(&other_key_b64()).unwrap().kid();
        let set = SigningKeySet::from_resources(&[
            resource(KEY_KID, "ml-dsa-44", &key_b64()),
            resource("3333333333333333", "ed25519", &key_b64()),
            resource("1111111111111111", "ml_dsa_87", "!!!not base64!!!"),
            resource(&other_kid, "ml_dsa_87", &other_key_b64()),
        ]);
        assert_eq!(set.len(), 1);
        assert!(set.find(&other_kid).is_some());
        assert!(set.find(KEY_KID).is_none());
        assert!(set.find("1111111111111111").is_none());
        assert!(set.find("3333333333333333").is_none());
    }

    #[test]
    fn retired_keys_are_found_for_files_but_never_as_active() {
        let other_kid = PublicKey::from_base64(&other_key_b64()).unwrap().kid();

        let embedded = SigningKeySet::from_public_keys([key_b64()])
            .unwrap()
            .with_retired_public_keys([other_key_b64()])
            .unwrap();
        assert_eq!(embedded.len(), 2);
        assert!(embedded.find(&other_kid).is_some());
        assert!(embedded.find_active(&other_kid).is_none());
        assert!(embedded.find_active(KEY_KID).is_some());

        // Fetched: `status` or a `retired` time marks a key retired.
        let mut retired_by_time = resource(&other_kid, "ml_dsa_87", &other_key_b64());
        retired_by_time.attributes.status = "active".into();
        retired_by_time.attributes.retired = Some("2026-06-01T00:00:00Z".parse().unwrap());
        let mut active = resource(KEY_KID, "ml_dsa_87", &key_b64());
        active.attributes.status = "active".into();
        let fetched = SigningKeySet::from_resources(&[retired_by_time, active.clone()]);
        assert!(fetched.find(&other_kid).is_some());
        assert!(fetched.find_active(&other_kid).is_none());
        assert!(fetched.find_active(KEY_KID).is_some());

        // Only exactly "active" is live: retired, unknown, missing and
        // differently cased statuses are not, though files still verify.
        for status in [
            "retired",
            "RETIRED",
            "Active",
            "ACTIVE",
            "suspended",
            " active",
            "",
        ] {
            let mut key = active.clone();
            key.attributes.status = status.into();
            let fetched = SigningKeySet::from_resources(&[key]);
            assert!(fetched.find(KEY_KID).is_some(), "{status:?}");
            assert!(fetched.find_active(KEY_KID).is_none(), "{status:?}");
        }
    }

    #[test]
    fn a_fetched_key_without_a_status_decodes_and_is_not_live() {
        let key: crate::models::signing_key::SigningKeyResource =
            serde_json::from_value(serde_json::json!({
                "type": "signing-keys",
                "id": KEY_KID,
                "attributes": {
                    "algorithm": "ml_dsa_87",
                    "publicKey": key_b64(),
                    "created": "2026-01-01T00:00:00Z",
                }
            }))
            .unwrap();
        let fetched = SigningKeySet::from_resources(&[key]);
        assert!(fetched.find(KEY_KID).is_some());
        assert!(fetched.find_active(KEY_KID).is_none());
    }

    #[test]
    fn a_retired_embedded_key_with_a_typo_fails_loudly() {
        let set = SigningKeySet::from_public_keys([key_b64()]).unwrap();
        assert!(set.with_retired_public_keys(["QUJD"]).is_err());
    }

    #[test]
    fn the_key_set_failure_names_the_held_kids_in_order() {
        let set = SigningKeySet::from_public_keys([key_b64()])
            .unwrap()
            .with_retired_public_keys([other_key_b64()])
            .unwrap();
        let other_kid = PublicKey::from_base64(&other_key_b64()).unwrap().kid();
        let expected = vec![KEY_KID.to_string(), other_kid.clone()];
        assert!(matches!(
            set.verification_failed(),
            crate::error::CheckoutError::VerificationFailed { trusted_kids } if trusted_kids == expected
        ));
        assert!(set
            .verification_failed()
            .to_string()
            .ends_with(&format!("(held kids: {KEY_KID}, {other_kid})")));
    }

    #[test]
    fn kid_matching_is_exact() {
        let set = SigningKeySet::from_public_keys([key_b64()]).unwrap();
        assert!(set.find(&KEY_KID.to_uppercase()).is_none());
        assert!(set.find("b3ff80b96719062").is_none());
        assert!(set.find("").is_none());
    }

    #[test]
    fn an_empty_set_is_buildable_and_finds_nothing() {
        let set = SigningKeySet::default();
        assert!(set.is_empty());
        assert_eq!(set.len(), 0);
        assert!(set.find(KEY_KID).is_none());
        assert_eq!(SigningKeySet::from_resources(&[]).len(), 0);
        assert_eq!(
            SigningKeySet::from_public_keys(Vec::<String>::new())
                .unwrap()
                .len(),
            0
        );
    }
}
