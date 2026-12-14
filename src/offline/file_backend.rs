//! [`FileStateBackend`]: the sealed record in one file, written atomically.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use super::state::StateBackend;

const FILE_NAME: &str = "offline-state-v1.bin";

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

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: Uuid = Uuid::from_u128(4);
    const PRODUCT: Uuid = Uuid::from_u128(5);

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

    fn scratch_dir(tag: &str) -> PathBuf {
        let mut suffix = [0u8; 6];
        getrandom::fill(&mut suffix).unwrap();
        std::env::temp_dir().join(format!(
            "tamga-offline-test-{tag}-{}",
            super::super::request::hex(&suffix)
        ))
    }
}
