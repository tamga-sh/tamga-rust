//! The sealed local state of an offline activation: the pending request, the
//! installed bundle, the trusted-time high-water mark and the deactivation
//! tombstones.
//!
//! One record per (account, product), sealed with AES-256-GCM under a key
//! derived from the licence key and the machine fingerprint
//! ([`crate::crypto::hkdf::derive_offline_state_key`]). The plaintext layout is
//! this SDK's own, not a cross-SDK format. Sealing makes the record
//! tamper-evident to anybody without the licence key and fingerprint; it cannot
//! stop someone who restores an older copy of the whole file (see the README).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::error::{internal, OfflineError, RNG_FAILED};
use super::request::RequestKind;
use crate::crypto::{aes_gcm, hkdf};

const AAD: &[u8] = b"tamga-offline-state/v1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// How many deactivated bundle ids are remembered.
pub(crate) const MAX_TOMBSTONES: usize = 16;

/// Where the sealed record lives. The record is opaque bytes: a backend never
/// sees plaintext and needs no format knowledge.
///
/// Implement it to keep the record in an OS keychain or a secrets store; a
/// keychain also narrows the "restored an older state file" residual risk.
/// `store` must be atomic: after a crash `load` returns the old record or the
/// new one, never a mixture.
pub trait StateBackend: Send + Sync {
    /// The stored record, or `None` when nothing was stored yet.
    ///
    /// An error of kind [`std::io::ErrorKind::InvalidData`] means "something is
    /// stored but it cannot be a record" (far too large, not a regular file, a
    /// symbolic link) and is reported as [`OfflineError::StateTampered`], which
    /// an activation request recovers from; any other error is
    /// [`OfflineError::Backend`].
    fn load(&self) -> std::io::Result<Option<Vec<u8>>>;
    /// Replaces the stored record.
    fn store(&self, bytes: &[u8]) -> std::io::Result<()>;

    /// Takes the backend's exclusive lock and returns a guard that releases it
    /// when dropped. **Required**: there is no default, so a backend cannot
    /// forget it.
    ///
    /// The activator holds it from the moment it re-loads the record to the
    /// moment it has stored the changed one, so two writers (two processes of
    /// one application, two activators over one backend in this process) never
    /// overwrite each other's update. A shared store (a file, a keychain item)
    /// must return a real lock, with a bounded wait that ends in an error. A
    /// backend that only one activator ever uses may return
    /// [`StateGuard::none`], an explicit opt-out that gives **no exclusion at
    /// all**. Never lock the same backend again while holding the guard.
    ///
    /// A file lock is advisory and tied to the lock file's inode: a process that
    /// replaces that file (rather than the record) defeats it. That is
    /// inherent to advisory locking.
    fn lock(&self) -> std::io::Result<StateGuard<'_>>;
}

/// Holds a [`StateBackend`]'s lock until dropped.
///
/// It is not `Send`: it is taken and released on one thread, so do not hold one
/// across an `.await`.
#[must_use = "the lock is released as soon as the guard is dropped"]
pub struct StateGuard<'a> {
    _held: Box<dyn Held + 'a>,
}

trait Held {}
impl<T> Held for T {}

impl<'a> StateGuard<'a> {
    /// A guard that holds nothing: the explicit opt-out for a backend that is
    /// never used by two activators or processes at once. It gives no
    /// exclusion whatsoever.
    pub fn none() -> Self {
        Self::new(())
    }

    /// A guard that keeps `held` (a lock guard, an open lock file) alive until
    /// it is dropped.
    pub fn new<T: 'a>(held: T) -> Self {
        StateGuard {
            _held: Box::new(held),
        }
    }
}

impl std::fmt::Debug for StateGuard<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateGuard").finish_non_exhaustive()
    }
}

/// An activation or renewal request waiting for its bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Pending {
    pub kind: RequestKind,
    pub nonce: String,
    pub digest: String,
    pub created: i64,
    /// The full request text, so a request lost on its way to the page can be
    /// shown again instead of minting a new one.
    pub text: String,
    pub license_id: Option<Uuid>,
    pub machine_id: Option<Uuid>,
}

/// The deactivation request handed out when the seat was given back. It lives
/// apart from [`Pending`] so a later activation request can never overwrite it:
/// only an explicit clear removes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Receipt {
    /// The handed-back bundle's id, the receipt's key.
    pub jti: Uuid,
    pub nonce: String,
    pub digest: String,
    pub created: i64,
    pub text: String,
    pub license_id: Uuid,
    pub machine_id: Uuid,
}

/// The bundle in force.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Installed {
    pub bundle: String,
    pub jti: Uuid,
    pub iat: i64,
    pub exp: Option<i64>,
    pub license_id: Uuid,
    pub machine_id: Uuid,
}

impl std::fmt::Debug for Installed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Installed")
            .field("jti", &self.jti)
            .field("iat", &self.iat)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

/// The decrypted record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StateRecord {
    pub v: u8,
    pub pending: Option<Pending>,
    /// Outstanding deactivation receipts, oldest first, at most
    /// `MAX_OUTSTANDING_RECEIPTS`.
    #[serde(default)]
    pub receipts: Vec<Receipt>,
    pub installed: Option<Installed>,
    pub high_water: i64,
    /// The last [`MAX_TOMBSTONES`] deactivated bundle ids, oldest first.
    pub tombstones: Vec<Uuid>,
    pub writes: u64,
}

impl StateRecord {
    pub(crate) fn empty() -> Self {
        StateRecord {
            v: 1,
            pending: None,
            receipts: Vec::new(),
            installed: None,
            high_water: 0,
            tombstones: Vec::new(),
            writes: 0,
        }
    }

    pub(crate) fn tombstone(&mut self, jti: Uuid) {
        if !self.tombstones.contains(&jti) {
            self.tombstones.push(jti);
        }
        let excess = self.tombstones.len().saturating_sub(MAX_TOMBSTONES);
        self.tombstones.drain(..excess);
    }
}

/// The sealing key and the identity it is bound to.
pub(crate) struct Sealer {
    key: zeroize::Zeroizing<[u8; 32]>,
}

impl Sealer {
    pub(crate) fn new(
        license_key: &str,
        account: Uuid,
        product: Uuid,
        fingerprint: &str,
    ) -> Result<Self, OfflineError> {
        let key = hkdf::derive_offline_state_key(
            license_key,
            &account.to_string(),
            &product.to_string(),
            fingerprint,
        )
        .map_err(internal("key derivation"))?;
        Ok(Sealer { key })
    }

    /// `nonce(12) ‖ ciphertext ‖ tag(16)`, a fresh random nonce per write.
    pub(crate) fn seal(&self, record: &StateRecord) -> Result<Vec<u8>, OfflineError> {
        let plaintext = zeroize::Zeroizing::new(
            serde_json::to_vec(record)
                .map_err(internal("the state record could not be encoded"))?,
        );
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(internal(RNG_FAILED))?;
        let sealed = aes_gcm::encrypt_with_aad(&self.key, &nonce, AAD, &plaintext)
            .map_err(internal("the state record could not be sealed"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Any failure, authentication or shape, is `STATE_TAMPERED`.
    pub(crate) fn open(&self, bytes: &[u8]) -> Result<StateRecord, OfflineError> {
        if bytes.len() < NONCE_LEN + TAG_LEN {
            return Err(OfflineError::StateTampered);
        }
        let (nonce, sealed) = bytes.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| OfflineError::StateTampered)?;
        let plaintext = zeroize::Zeroizing::new(
            aes_gcm::decrypt_with_aad(&self.key, &nonce, AAD, sealed)
                .map_err(|_| OfflineError::StateTampered)?,
        );
        let record: StateRecord =
            serde_json::from_slice(&plaintext).map_err(|_| OfflineError::StateTampered)?;
        if record.v != 1 {
            return Err(OfflineError::StateTampered);
        }
        Ok(record)
    }
}

/// An in-memory backend, for tests and for applications that persist the record
/// themselves between runs by reading it back with [`MemoryStateBackend::snapshot`].
#[derive(Debug, Default)]
pub struct MemoryStateBackend {
    bytes: std::sync::Mutex<Option<Vec<u8>>>,
    writer: std::sync::Mutex<()>,
}

impl MemoryStateBackend {
    /// An empty backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// The sealed record as last stored.
    pub fn snapshot(&self) -> Option<Vec<u8>> {
        self.bytes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces the stored bytes; tests use it to tamper or to restore.
    pub fn set(&self, bytes: Option<Vec<u8>>) {
        *self
            .bytes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = bytes;
    }
}

impl StateBackend for MemoryStateBackend {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.snapshot())
    }

    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.set(Some(bytes.to_vec()));
        Ok(())
    }

    fn lock(&self) -> std::io::Result<StateGuard<'_>> {
        self.lock_within(MEMORY_LOCK_WAIT)
    }
}

/// How long [`MemoryStateBackend`] waits for its lock, as a file backend does.
const MEMORY_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

impl MemoryStateBackend {
    /// The lock, waited for at most `wait`: a writer that locks twice or never
    /// lets go is an error here, not a hang.
    fn lock_within(&self, wait: std::time::Duration) -> std::io::Result<StateGuard<'_>> {
        let deadline = std::time::Instant::now() + wait;
        loop {
            match self.writer.try_lock() {
                Ok(guard) => return Ok(StateGuard::new(guard)),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    return Ok(StateGuard::new(poisoned.into_inner()))
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "the in-memory state lock is held",
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: Uuid = Uuid::from_u128(4);
    const PRODUCT: Uuid = Uuid::from_u128(5);

    fn sealer() -> Sealer {
        Sealer::new("LK", ACCOUNT, PRODUCT, "fp").unwrap()
    }

    fn record() -> StateRecord {
        let mut r = StateRecord::empty();
        r.high_water = 1_796_000_000;
        r.writes = 3;
        r.tombstone(Uuid::from_u128(9));
        r
    }

    #[test]
    fn the_memory_lock_is_bounded_and_not_reentrant() {
        let backend = MemoryStateBackend::new();
        let held = backend.lock().unwrap();
        let err = backend
            .lock_within(std::time::Duration::from_millis(20))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        drop(held);
        drop(backend.lock_within(std::time::Duration::ZERO).unwrap());
    }

    #[test]
    fn a_poisoned_memory_lock_still_locks() {
        let backend = std::sync::Arc::new(MemoryStateBackend::new());
        let poisoner = backend.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.writer.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        drop(backend.lock().unwrap());
    }

    #[test]
    fn a_state_guard_has_a_debug_form_and_holds_what_it_is_given() {
        assert!(format!("{:?}", StateGuard::none()).starts_with("StateGuard"));
        let lock = std::sync::Mutex::new(());
        let guard = StateGuard::new(lock.lock().unwrap());
        assert!(lock.try_lock().is_err(), "held while the guard lives");
        drop(guard);
        assert!(lock.try_lock().is_ok());
    }

    #[test]
    fn a_record_round_trips() {
        let sealed = sealer().seal(&record()).unwrap();
        assert_eq!(sealer().open(&sealed).unwrap(), record());
    }

    #[test]
    fn every_write_uses_a_fresh_nonce() {
        let a = sealer().seal(&record()).unwrap();
        let b = sealer().seal(&record()).unwrap();
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN]);
        assert_ne!(a, b);
    }

    #[test]
    fn flipping_any_one_byte_is_tamper_evident() {
        let sealed = sealer().seal(&record()).unwrap();
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(
                matches!(sealer().open(&bad), Err(OfflineError::StateTampered)),
                "byte {i}"
            );
        }
    }

    #[test]
    fn a_record_does_not_open_under_another_identity() {
        let sealed = sealer().seal(&record()).unwrap();
        for other in [
            Sealer::new("LK2", ACCOUNT, PRODUCT, "fp").unwrap(),
            Sealer::new("LK", Uuid::from_u128(40), PRODUCT, "fp").unwrap(),
            Sealer::new("LK", ACCOUNT, Uuid::from_u128(50), "fp").unwrap(),
            Sealer::new("LK", ACCOUNT, PRODUCT, "fp2").unwrap(),
        ] {
            assert!(matches!(
                other.open(&sealed),
                Err(OfflineError::StateTampered)
            ));
        }
    }

    #[test]
    fn truncated_and_foreign_bytes_are_tampered() {
        let s = sealer();
        assert!(s.open(&[]).is_err());
        assert!(s.open(&[0u8; NONCE_LEN + TAG_LEN - 1]).is_err());
        assert!(s.open(&[7u8; 100]).is_err());
    }

    #[test]
    fn a_sealed_non_record_is_tampered() {
        let key =
            hkdf::derive_offline_state_key("LK", &ACCOUNT.to_string(), &PRODUCT.to_string(), "fp")
                .unwrap();
        let nonce = [1u8; NONCE_LEN];
        let mut bytes = nonce.to_vec();
        bytes.extend(aes_gcm::encrypt_with_aad(&key, &nonce, AAD, b"not json").unwrap());
        assert!(matches!(
            sealer().open(&bytes),
            Err(OfflineError::StateTampered)
        ));
        let mut wrong_version = record();
        wrong_version.v = 2;
        let sealed = sealer().seal(&wrong_version).unwrap();
        assert!(matches!(
            sealer().open(&sealed),
            Err(OfflineError::StateTampered)
        ));
    }

    #[test]
    fn tombstones_keep_the_newest_sixteen_without_duplicates() {
        let mut r = StateRecord::empty();
        for i in 0..20u128 {
            r.tombstone(Uuid::from_u128(i));
        }
        r.tombstone(Uuid::from_u128(19));
        assert_eq!(r.tombstones.len(), MAX_TOMBSTONES);
        assert_eq!(r.tombstones.first(), Some(&Uuid::from_u128(4)));
        assert_eq!(r.tombstones.last(), Some(&Uuid::from_u128(19)));
    }

    #[test]
    fn debug_of_the_installed_bundle_does_not_print_it() {
        let installed = Installed {
            bundle: "SECRET-BUNDLE-TEXT".into(),
            jti: Uuid::from_u128(1),
            iat: 1,
            exp: None,
            license_id: Uuid::from_u128(2),
            machine_id: Uuid::from_u128(3),
        };
        assert!(!format!("{installed:?}").contains("SECRET"));
    }

    #[test]
    fn memory_backend_stores_and_returns_bytes() {
        let m = MemoryStateBackend::new();
        assert_eq!(m.load().unwrap(), None);
        m.store(b"a").unwrap();
        assert_eq!(m.load().unwrap().as_deref(), Some(&b"a"[..]));
        m.set(None);
        assert_eq!(m.load().unwrap(), None);
    }
}
