//! [`FileStateBackend`]: the sealed record in one file, written atomically.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use super::state::StateBackend;

const FILE_NAME: &str = "offline-state-v1.bin";
const TEMP_PREFIX: &str = ".offline-state-v1.bin.";
const TEMP_SUFFIX: &str = ".tmp";
/// A real record is a few kilobytes (it holds one bundle); this is generous.
pub(crate) const MAX_STATE_BYTES: usize = 2 * 1024 * 1024;
const STALE_TEMP_AGE: std::time::Duration = std::time::Duration::from_secs(60);
const RENAME_ATTEMPTS: u32 = 5;
const RENAME_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// Keeps the record in a file: written atomically (temp file in the same
/// directory, `fsync`, rename) with mode `0600` on Unix.
///
/// The directory is created with mode `0700` (Unix) and the file is opened
/// without following a symbolic link and read through a 2 MiB cap. A temp file
/// left behind by a crash is never read, and the next write removes those older
/// than a minute. The file is not locked: two processes of one application writing the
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
    /// Reads the file without following a symbolic link. A symbolic link, a
    /// file that is not a regular file and one larger than [`MAX_STATE_BYTES`]
    /// are `InvalidData` errors, which the activator reports as tampered state.
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        use std::io::Read as _;
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "the state path is a symbolic link; refusing to follow it",
                ))
            }
            Ok(meta) if !meta.is_file() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "the state path is not a regular file",
                ))
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        }
        let file = match std::fs::File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let mut bytes = Vec::new();
        file.take(MAX_STATE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the state file is larger than 2 MiB",
            ));
        }
        Ok(Some(bytes))
    }

    /// Succeeds once the rename landed: the directory sync after it is best
    /// effort and never turns a landed write into an error.
    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| std::io::Error::other("state path has no parent directory"))?;
        create_private_dir(dir)?;
        sweep_stale_temp_files(dir);
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(|_| std::io::Error::other("random failure"))?;
        let tmp = dir.join(format!(
            "{TEMP_PREFIX}{}{TEMP_SUFFIX}",
            super::request::hex(&suffix)
        ));
        let result = write_synced(&tmp, bytes).and_then(|()| {
            retry_transient(
                RENAME_ATTEMPTS,
                RENAME_RETRY_DELAY,
                is_transient_rename_error,
                || std::fs::rename(&tmp, &self.path),
            )
        });
        if result.is_err() {
            // Best effort: the original write error is the one worth reporting.
            let _ = std::fs::remove_file(&tmp);
            return result;
        }
        sync_dir(dir);
        Ok(())
    }
}

/// Creates `dir` and any missing parents, with mode `0700` on Unix.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Removes temp files a crashed write left behind. Only files older than
/// [`STALE_TEMP_AGE`] go, so a write another process of the same application is
/// making right now is never pulled from under it. Best effort.
fn sweep_stale_temp_files(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !(name.starts_with(TEMP_PREFIX) && name.ends_with(TEMP_SUFFIX)) {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .filter(|meta| meta.is_file())
            .and_then(|meta| meta.modified().ok())
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age >= STALE_TEMP_AGE);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Runs `op`, retrying up to `attempts` times in total while it fails with an
/// error `is_transient` accepts.
fn retry_transient<T>(
    attempts: u32,
    delay: std::time::Duration,
    is_transient: impl Fn(&std::io::Error) -> bool,
    mut op: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut attempt = 1;
    loop {
        match op() {
            Err(err) if attempt < attempts && is_transient(&err) => {
                attempt += 1;
                std::thread::sleep(delay);
            }
            other => return other,
        }
    }
}

/// On Windows a rename onto a file that an antivirus scanner or an indexer has
/// open fails with access denied or a sharing violation for a moment.
#[cfg(windows)]
fn is_transient_rename_error(err: &std::io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(
            err.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
}

#[cfg(not(windows))]
fn is_transient_rename_error(_: &std::io::Error) -> bool {
    false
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

    #[cfg(unix)]
    #[test]
    fn file_backend_creates_its_directory_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = scratch_dir("dirmode");
        let backend = FileStateBackend::in_dir(root.join("a").join("b"));
        backend.store(b"x").unwrap();
        for dir in [root.join("a"), root.join("a").join("b")] {
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", dir.display());
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_store_sweeps_old_temp_files_of_this_backend_only() {
        let dir = scratch_dir("sweep");
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join(format!("{TEMP_PREFIX}old{TEMP_SUFFIX}"));
        let young = dir.join(format!("{TEMP_PREFIX}young{TEMP_SUFFIX}"));
        let foreign = dir.join("something-else.tmp");
        for path in [&old, &young, &foreign] {
            std::fs::write(path, b"leftover").unwrap();
        }
        let two_minutes_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        for path in [&old, &foreign] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(two_minutes_ago)
                .unwrap();
        }
        let backend = FileStateBackend::in_dir(&dir);
        backend.store(b"state").unwrap();
        assert!(!old.exists(), "a stale leftover of this backend is removed");
        assert!(young.exists(), "a recent one may belong to a live write");
        assert!(
            foreign.exists(),
            "files of other programs are never touched"
        );
        assert_eq!(backend.load().unwrap().as_deref(), Some(&b"state"[..]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_not_followed() {
        let dir = scratch_dir("symlink");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("elsewhere");
        std::fs::write(&target, b"not a record").unwrap();
        let backend = FileStateBackend::in_dir(&dir);
        std::os::unix::fs::symlink(&target, backend.path()).unwrap();
        let err = backend.load().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("symbolic link"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn something_that_is_not_a_regular_file_is_refused() {
        let dir = scratch_dir("notfile");
        let backend = FileStateBackend::in_dir(&dir);
        std::fs::create_dir_all(backend.path()).unwrap();
        let err = backend.load().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_are_capped_so_an_oversized_file_cannot_be_buffered_whole() {
        let dir = scratch_dir("cap");
        std::fs::create_dir_all(&dir).unwrap();
        let backend = FileStateBackend::in_dir(&dir);
        std::fs::write(backend.path(), vec![7u8; MAX_STATE_BYTES + 4096]).unwrap();
        let err = backend.load().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        // A file exactly at the cap is returned whole.
        std::fs::write(backend.path(), vec![7u8; MAX_STATE_BYTES]).unwrap();
        assert_eq!(backend.load().unwrap().unwrap().len(), MAX_STATE_BYTES);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_transient_error_is_retried_a_bounded_number_of_times() {
        let transient = |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
        let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let delay = std::time::Duration::ZERO;

        let mut calls = 0;
        let result = retry_transient(5, delay, transient, || {
            calls += 1;
            if calls < 4 {
                Err(denied())
            } else {
                Ok(calls)
            }
        });
        assert_eq!(result.unwrap(), 4, "succeeds on the fourth attempt");

        let mut calls = 0;
        let result: std::io::Result<()> = retry_transient(5, delay, transient, || {
            calls += 1;
            Err(denied())
        });
        assert!(result.is_err());
        assert_eq!(calls, 5, "gives up after five attempts");

        let mut calls = 0;
        let result: std::io::Result<()> = retry_transient(5, delay, transient, || {
            calls += 1;
            Err(std::io::Error::other("disk full"))
        });
        assert!(result.is_err());
        assert_eq!(calls, 1, "a permanent error is not retried");
    }

    #[test]
    fn a_rename_that_cannot_succeed_is_not_treated_as_transient_off_windows() {
        let err = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(is_transient_rename_error(&err), cfg!(windows));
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
