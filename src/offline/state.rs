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

use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::error::OfflineError;
use super::request::RequestKind;
use crate::crypto::{aes_gcm, hkdf};

const AAD: &[u8] = b"tamga-offline-state/v1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// How many deactivated bundle ids are remembered.
pub(crate) const MAX_TOMBSTONES: usize = 16;
const FILE_NAME: &str = "offline-state-v1.bin";

/// Where the sealed record lives. The record is opaque bytes: a backend never
/// sees plaintext and needs no format knowledge.
///
/// Implement it to keep the record in an OS keychain or a secrets store; a
/// keychain also narrows the "restored an older state file" residual risk.
/// `store` must be atomic: after a crash `load` returns the old record or the
/// new one, never a mixture.
pub trait StateBackend: Send + Sync {
    /// The stored record, or `None` when nothing was stored yet.
    fn load(&self) -> std::io::Result<Option<Vec<u8>>>;
    /// Replaces the stored record.
    fn store(&self, bytes: &[u8]) -> std::io::Result<()>;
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
    #[serde(default)]
    pub receipt: Option<Receipt>,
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
            receipt: None,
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
    pub(crate) fn new(license_key: &str, account: Uuid, product: Uuid, fingerprint: &str) -> Self {
        Sealer {
            key: hkdf::derive_offline_state_key(
                license_key,
                &account.to_string(),
                &product.to_string(),
                fingerprint,
            ),
        }
    }

    /// `nonce(12) ‖ ciphertext ‖ tag(16)`, a fresh random nonce per write.
    pub(crate) fn seal(&self, record: &StateRecord) -> Result<Vec<u8>, OfflineError> {
        let plaintext = zeroize::Zeroizing::new(
            serde_json::to_vec(record)
                .map_err(|_| OfflineError::Internal("the state record could not be encoded"))?,
        );
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| {
            OfflineError::Internal("the operating system random number generator failed")
        })?;
        let sealed = aes_gcm::encrypt_with_aad(&self.key, &nonce, AAD, &plaintext)
            .map_err(|_| OfflineError::Internal("the state record could not be sealed"))?;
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

/// Keeps the record in a file: written atomically (temp file in the same
/// directory, `fsync`, rename) with mode `0600` on Unix.
///
/// A temp file left behind by a crash is never read; the next write makes its
/// own. The file is not locked: two processes of one application writing the
/// same record can overwrite each other (the later write wins), so run one
/// activator per (account, product) per device.
#[derive(Debug, Clone)]
pub struct FileStateBackend {
    path: PathBuf,
}

impl FileStateBackend {
    /// A backend keeping its file in `dir` (created on first write).
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        FileStateBackend {
            path: dir.as_ref().join(FILE_NAME),
        }
    }

    /// The platform's default directory for (account, product): Linux
    /// `$XDG_DATA_HOME/tamga/<account>/<product>/` (fallback
    /// `~/.local/share/...`), macOS `~/Library/Application Support/tamga/...`,
    /// Windows `%LOCALAPPDATA%\tamga\...`. `None` on iOS and Android, where the
    /// application must pass a directory, and when the needed environment
    /// variable is unset.
    pub fn default_dir(account_id: Uuid, product_id: Uuid) -> Option<PathBuf> {
        let base = default_base()?;
        Some(
            base.join("tamga")
                .join(account_id.to_string())
                .join(product_id.to_string()),
        )
    }

    /// [`FileStateBackend::in_dir`] of [`FileStateBackend::default_dir`].
    pub fn with_default_dir(account_id: Uuid, product_id: Uuid) -> Option<Self> {
        Self::default_dir(account_id, product_id).map(Self::in_dir)
    }

    /// The file this backend reads and writes.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(any(target_os = "ios", target_os = "android"))]
fn default_base() -> Option<PathBuf> {
    None
}

#[cfg(target_os = "windows")]
fn default_base() -> Option<PathBuf> {
    non_empty_env("LOCALAPPDATA").map(PathBuf::from)
}

#[cfg(target_os = "macos")]
fn default_base() -> Option<PathBuf> {
    non_empty_env("HOME").map(|home| PathBuf::from(home).join("Library/Application Support"))
}

#[cfg(not(any(
    target_os = "ios",
    target_os = "android",
    target_os = "windows",
    target_os = "macos"
)))]
fn default_base() -> Option<PathBuf> {
    non_empty_env("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| non_empty_env("HOME").map(|home| PathBuf::from(home).join(".local/share")))
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl StateBackend for FileStateBackend {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        match std::fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| std::io::Error::other("state path has no parent directory"))?;
        std::fs::create_dir_all(dir)?;
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(|_| std::io::Error::other("random failure"))?;
        let tmp = dir.join(format!(".{FILE_NAME}.{}.tmp", super::request::hex(&suffix)));
        let result = write_synced(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, &self.path));
        if result.is_err() {
            // Best effort: the original write error is the one worth reporting.
            let _ = std::fs::remove_file(&tmp);
            return result;
        }
        sync_dir(dir);
        Ok(())
    }
}

fn write_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Makes the rename itself durable. Opening a directory is not possible on
/// Windows, and a failure here only weakens durability, never atomicity.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// An in-memory backend, for tests and for applications that persist the record
/// themselves between runs by reading it back with [`MemoryStateBackend::snapshot`].
#[derive(Debug, Default)]
pub struct MemoryStateBackend {
    bytes: std::sync::Mutex<Option<Vec<u8>>>,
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
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: Uuid = Uuid::from_u128(4);
    const PRODUCT: Uuid = Uuid::from_u128(5);

    fn sealer() -> Sealer {
        Sealer::new("LK", ACCOUNT, PRODUCT, "fp")
    }

    fn record() -> StateRecord {
        let mut r = StateRecord::empty();
        r.high_water = 1_796_000_000;
        r.writes = 3;
        r.tombstone(Uuid::from_u128(9));
        r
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
            Sealer::new("LK2", ACCOUNT, PRODUCT, "fp"),
            Sealer::new("LK", Uuid::from_u128(40), PRODUCT, "fp"),
            Sealer::new("LK", ACCOUNT, Uuid::from_u128(50), "fp"),
            Sealer::new("LK", ACCOUNT, PRODUCT, "fp2"),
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
            hkdf::derive_offline_state_key("LK", &ACCOUNT.to_string(), &PRODUCT.to_string(), "fp");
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
    fn file_backend_round_trips_and_ignores_leftover_temp_files() {
        let dir = scratch_dir("roundtrip");
        let backend = FileStateBackend::in_dir(&dir);
        assert_eq!(backend.load().unwrap(), None);
        // A crash mid-write leaves a temp file; it is never read.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!(".{FILE_NAME}.dead.tmp")), b"garbage").unwrap();
        assert_eq!(backend.load().unwrap(), None);
        backend.store(b"one").unwrap();
        backend.store(b"two").unwrap();
        assert_eq!(backend.load().unwrap().as_deref(), Some(&b"two"[..]));
        let leftovers = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(leftovers, 2, "the state file and the pre-existing leftover");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn file_backend_writes_mode_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("mode");
        let backend = FileStateBackend::in_dir(&dir);
        backend.store(b"x").unwrap();
        let mode = std::fs::metadata(backend.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_write_leaves_no_temp_file_and_keeps_the_old_record() {
        let dir = scratch_dir("failwrite");
        let backend = FileStateBackend::in_dir(&dir);
        backend.store(b"old").unwrap();
        // A directory where the state file should be makes the rename fail.
        std::fs::remove_file(backend.path()).unwrap();
        std::fs::create_dir(backend.path()).unwrap();
        assert!(backend.store(b"new").is_err());
        let files: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(files.len(), 1, "only the blocking directory remains");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn default_dir_is_namespaced_by_account_and_product() {
        if let Some(dir) = FileStateBackend::default_dir(ACCOUNT, PRODUCT) {
            let text = dir.to_string_lossy().into_owned();
            assert!(text.contains("tamga"));
            assert!(text.contains(&ACCOUNT.to_string()) && text.contains(&PRODUCT.to_string()));
        }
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

    fn scratch_dir(tag: &str) -> PathBuf {
        let mut suffix = [0u8; 6];
        getrandom::fill(&mut suffix).unwrap();
        std::env::temp_dir().join(format!(
            "tamga-offline-test-{tag}-{}",
            super::super::request::hex(&suffix)
        ))
    }
}
