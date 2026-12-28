//! [`FileStateBackend`]: the sealed record in one file, written atomically.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use super::state::{StateBackend, StateGuard};

/// Per-SDK, so two Tamga SDKs on one host for the same account and product
/// never read each other's record (each SDK's plaintext layout is its own).
const FILE_NAME: &str = "offline-state-rust-v1.bin";
const TEMP_PREFIX: &str = ".offline-state-rust-v1.bin.";
const TEMP_SUFFIX: &str = ".tmp";
const LOCK_SUFFIX: &str = ".lock";
/// How long a writer waits for another process's lock.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// The installation identity's lock is held across a heartbeat request, so a
/// sharer has to outwait a slow one and its retries.
const IDENTITY_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(120);
const LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(25);
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// A real record is a few kilobytes (it holds one bundle); this is generous.
pub(crate) const MAX_STATE_BYTES: usize = 2 * 1024 * 1024;
const STALE_TEMP_AGE: std::time::Duration = std::time::Duration::from_secs(60);
const RENAME_ATTEMPTS: u32 = 5;
const RENAME_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// Keeps the record in a file: written atomically (temp file in the same
/// directory, `fsync`, rename) with mode `0600` on Unix.
///
/// A directory this backend has to create gets mode `0700` (Unix); one that
/// already exists keeps its owner's mode, so the caller who passes a directory
/// owns its permissions. The state path is never followed through a symbolic
/// link, and a directory or other non-regular entry there is neither read nor
/// replaced nor deleted (`STATE_TAMPERED` on load, an error naming the path on
/// store); a symbolic link is the exception on store, which renames the new
/// file over the link itself (the target is never touched), so the recovery from
/// tampered state works. The file is read through a 2 MiB cap. A temp file
/// left behind by a crash is never read, and the next write removes those older
/// than a minute. A read-modify-write holds an exclusive advisory lock on a
/// sibling `.lock` file (`flock` / `LockFileEx`), so two processes of one
/// application updating the same record serialise instead of overwriting each
/// other. The lock is advisory and belongs to the lock file's inode, so a
/// process that swaps that file out defeats it (inherent to advisory locks).
/// The directory is made absolute when the backend is built. The file is named
/// `offline-state-rust-v1.bin`, so another Tamga SDK sharing the directory keeps
/// its own file.
#[derive(Debug, Clone)]
pub struct FileStateBackend {
    dir: PathBuf,
    path: PathBuf,
    lock_wait: std::time::Duration,
}

impl FileStateBackend {
    /// A backend keeping its file in `dir` (created on first write).
    ///
    /// The directory is made absolute now, so a later change of the working
    /// directory cannot move the record.
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        let dir = dir.as_ref();
        let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
        FileStateBackend {
            path: dir.join(FILE_NAME),
            dir,
            lock_wait: LOCK_WAIT,
        }
    }

    /// [`Self::in_dir`] with another file name, for the installation identity.
    pub(crate) fn named(dir: impl AsRef<Path>, file_name: &str) -> Self {
        let mut backend = Self::in_dir(dir);
        backend.path = backend.dir.join(file_name);
        backend.lock_wait = IDENTITY_LOCK_WAIT;
        backend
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

fn default_base() -> Option<PathBuf> {
    default_base_from(&non_empty_env)
}

/// The per-user data directory, reading the environment through `env`.
#[cfg(any(target_os = "ios", target_os = "android"))]
fn default_base_from(_env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    None
}

#[cfg(target_os = "windows")]
fn default_base_from(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    env("LOCALAPPDATA").map(PathBuf::from)
}

#[cfg(target_os = "macos")]
fn default_base_from(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    env("HOME").map(|home| PathBuf::from(home).join("Library/Application Support"))
}

#[cfg(not(any(
    target_os = "ios",
    target_os = "android",
    target_os = "windows",
    target_os = "macos"
)))]
fn default_base_from(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    env("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env("HOME").map(|home| PathBuf::from(home).join(".local/share")))
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl StateBackend for FileStateBackend {
    /// Reads the file through the handle it opens and nothing else: opened
    /// without following a symbolic link and without blocking (so a FIFO
    /// cannot hang a caller that holds a lock), then `fstat`ed, and it must be
    /// a regular file within the 2 MiB cap. No earlier look at the path is
    /// compared with the handle, so a file a concurrent store legitimately
    /// replaced is simply read, never reported as tampered. A symbolic link, a
    /// directory, a FIFO or device, and an oversized file are `InvalidData`
    /// errors, which the activator reports as tampered state.
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.load_via(|| {})
    }

    /// Succeeds once the rename landed: the directory sync after it is best
    /// effort and never turns a landed write into an error.
    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        let dir = self.dir.as_path();
        // Never replace, and never delete, a directory or another entry that is
        // not a regular file: the way out is the owner's to take. A symbolic
        // link is replaced itself by the rename, never followed.
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if !meta.is_file() && !meta.file_type().is_symlink() => {
                return Err(std::io::Error::other(format!(
                    "{}: {}; the SDK never deletes it, remove it by hand and retry",
                    self.path.display(),
                    not_regular_what(&meta)
                )))
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        create_private_dir(dir)?;
        sweep_stale_temp_files(dir);
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(std::io::Error::other)?;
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

    fn lock(&self) -> std::io::Result<StateGuard<'_>> {
        self.lock_within(self.lock_wait)
    }
}

impl FileStateBackend {
    /// [`StateBackend::load`], running `after_open` between the open and the
    /// `fstat`: the seam a test uses to replace the file at exactly that point.
    fn load_via(&self, after_open: impl FnOnce()) -> std::io::Result<Option<Vec<u8>>> {
        self.load_with(open_state_file, after_open)
    }

    /// [`FileStateBackend::load_via`] with the open injected, so the errors a
    /// flaky mount gives for a regular file can be tried.
    ///
    /// An open error classifies the entry as tampered (`InvalidData`) only
    /// when `lstat` confirms it is not a regular file (a link, a socket, a
    /// device, a FIFO); an error for a regular file (`ENXIO`, `ENODEV`,
    /// `EOPNOTSUPP`, `EIO`, a permission) stays the plain I/O error, because
    /// "tampered" invites the recovery that overwrites the record.
    pub(in crate::offline) fn load_with(
        &self,
        open: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
        after_open: impl FnOnce(),
    ) -> std::io::Result<Option<Vec<u8>>> {
        use std::io::Read as _;
        let file = match open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(match std::fs::symlink_metadata(&self.path) {
                    Ok(meta) if !meta.is_file() => std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        not_regular_message(&self.path, &meta),
                    ),
                    _ => err,
                })
            }
        };
        after_open();
        let opened = file.metadata()?;
        if !opened.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                not_regular_message(&self.path, &opened),
            ));
        }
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

    /// [`StateBackend::lock`] with its own bound on the wait.
    ///
    /// The lock file is a sibling of the record, created `0600` (the
    /// directory is created first when a first write has to make it), opened
    /// without following a link and without blocking on a FIFO, and must be a
    /// regular file. A lock another process holds is waited for up to `wait`,
    /// then it is a [`std::io::ErrorKind::TimedOut`] error; a file system that
    /// cannot lock fails closed with an `Unsupported` one. Nothing here runs
    /// for a read.
    fn lock_within(&self, wait: std::time::Duration) -> std::io::Result<StateGuard<'_>> {
        self.lock_with(wait, std::fs::File::try_lock)
    }

    /// [`FileStateBackend::lock_within`] with the locking call injected, so the
    /// failures a real file system rarely gives can be tried.
    fn lock_with(
        &self,
        wait: std::time::Duration,
        try_lock: impl Fn(&std::fs::File) -> Result<(), std::fs::TryLockError>,
    ) -> std::io::Result<StateGuard<'_>> {
        create_private_dir(&self.dir)?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut name = self.path.clone().into_os_string();
        name.push(LOCK_SUFFIX);
        let lock_path = PathBuf::from(name);
        let file = options.open(&lock_path).map_err(|err| {
            if is_symlink_refusal(&err) {
                std::io::Error::other(format!(
                    "{}: the lock path is a symbolic link; remove it by hand",
                    lock_path.display()
                ))
            } else {
                err
            }
        })?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::other(format!(
                "{}: the lock path is not a regular file; remove it by hand",
                lock_path.display()
            )));
        }
        let deadline = std::time::Instant::now() + wait;
        loop {
            match try_lock(&file) {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!(
                                "{}: another process holds the state lock",
                                lock_path.display()
                            ),
                        ));
                    }
                    std::thread::sleep(LOCK_POLL);
                }
                // Fails closed: a file system that cannot lock (`Unsupported`)
                // cannot be updated safely, so it is an error, not a skipped lock.
                Err(std::fs::TryLockError::Error(err)) => {
                    return Err(lock_failed(&lock_path, &err))
                }
            }
        }
        Ok(StateGuard::new(LockedFile(file)))
    }
}

/// Unlocks on drop. Closing alone is not enough: a child being spawned holds a
/// duplicate of the descriptor until it execs, and the lock would live that long.
struct LockedFile(std::fs::File);

impl Drop for LockedFile {
    fn drop(&mut self) {
        // Nothing can be reported from here, and closing the file still
        // releases the lock.
        let _ = self.0.unlock();
    }
}

fn lock_failed(path: &Path, err: &std::io::Error) -> std::io::Error {
    std::io::Error::new(
        err.kind(),
        format!(
            "{}: the state cannot be locked, so it is not updated: {err}",
            path.display()
        ),
    )
}

fn not_regular_what(meta: &std::fs::Metadata) -> &'static str {
    if meta.file_type().is_symlink() {
        "the state path is a symbolic link"
    } else if meta.is_dir() {
        "the state path is a directory"
    } else {
        "the state path is not a regular file"
    }
}

fn not_regular_message(path: &Path, meta: &std::fs::Metadata) -> String {
    format!("{}: {}", path.display(), not_regular_what(meta))
}

/// Opens the state file for reading without following a symbolic link and,
/// on Unix, without blocking on a FIFO.
fn open_state_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // Open a reparse point (a link) itself instead of what it points at, and
        // let a directory open too, so that it is reported as "not a regular
        // file" by the `fstat` after it rather than as an access error.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    }
    options.open(path)
}

/// Whether `err` is the platform's refusal to open a symbolic link under
/// `O_NOFOLLOW`.
fn is_symlink_refusal(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        // Linux and macOS answer ELOOP; FreeBSD answers EMLINK.
        matches!(err.raw_os_error(), Some(libc::ELOOP | libc::EMLINK))
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// Creates `dir` and any missing parents, with mode `0700` on Unix for the ones
/// it creates. An existing directory keeps whatever mode its owner gave it:
/// the caller who passes a directory to [`FileStateBackend::in_dir`] owns it.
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
    use crate::offline::tests::Scratch;

    const ACCOUNT: Uuid = Uuid::from_u128(4);
    const PRODUCT: Uuid = Uuid::from_u128(5);

    #[test]
    fn only_the_identity_record_waits_long_for_its_lock() {
        let offline = FileStateBackend::in_dir("state");
        let identity = FileStateBackend::named("state", "identity.bin");
        assert_eq!(offline.lock_wait.as_secs(), 10);
        assert_eq!(identity.lock_wait.as_secs(), 120);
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

    fn env_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    #[test]
    fn the_linux_base_is_xdg_data_home_when_absolute_else_home() {
        let base = |pairs: &[(&str, &str)]| default_base_from(&env_of(pairs));
        assert_eq!(
            base(&[("XDG_DATA_HOME", "/data"), ("HOME", "/home/u")]),
            Some(PathBuf::from("/data"))
        );
        // A relative XDG_DATA_HOME is ignored, as the XDG specification says.
        assert_eq!(
            base(&[("XDG_DATA_HOME", "data"), ("HOME", "/home/u")]),
            Some(PathBuf::from("/home/u/.local/share"))
        );
        assert_eq!(
            base(&[("HOME", "/home/u")]),
            Some(PathBuf::from("/home/u/.local/share"))
        );
        assert_eq!(base(&[]), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_base_is_application_support_under_home() {
        assert_eq!(
            default_base_from(&env_of(&[("HOME", "/Users/u")])),
            Some(PathBuf::from("/Users/u/Library/Application Support"))
        );
        assert_eq!(default_base_from(&env_of(&[])), None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn the_windows_base_is_local_app_data() {
        assert_eq!(
            default_base_from(&env_of(&[("LOCALAPPDATA", "C:\\Users\\u\\AppData\\Local")])),
            Some(PathBuf::from("C:\\Users\\u\\AppData\\Local"))
        );
        assert_eq!(default_base_from(&env_of(&[])), None);
    }

    #[test]
    fn the_default_backend_lives_in_the_namespaced_default_directory() {
        let backend = FileStateBackend::with_default_dir(ACCOUNT, PRODUCT).expect("a home");
        assert_eq!(
            backend.path().parent().unwrap(),
            FileStateBackend::default_dir(ACCOUNT, PRODUCT).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_state_file_is_a_backend_error_not_tampering() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("noread");
        let backend = FileStateBackend::in_dir(&dir);
        backend.store(b"record").unwrap();
        std::fs::set_permissions(backend.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
        // The superuser reads anything: then there is no error to look at.
        let loaded = backend.load();
        assert!(
            matches!(&loaded, Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied)
                || matches!(loaded, Ok(Some(_)))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_take_a_file_fails_the_store_and_leaves_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("nowrite");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let backend = FileStateBackend::in_dir(&dir);
        // The superuser writes anywhere: then there is no error to look at.
        let stored = backend.store(b"record");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(&stored, Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied)
                || stored.is_ok()
        );
        // A refused write leaves nothing behind (not even a temp file).
        assert!(stored.is_ok() || std::fs::read_dir(&dir).unwrap().count() == 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_be_listed_still_takes_the_store() {
        use std::os::unix::fs::PermissionsExt as _;
        // The sweep of old temp files is best effort: it must not fail a write.
        let dir = scratch_dir("nolist");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let backend = FileStateBackend::in_dir(&dir);
        backend.store(b"record").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(backend.load().unwrap().unwrap(), b"record");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_state_directory_under_a_file_is_a_store_error() {
        let dir = scratch_dir("underfile");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("plain");
        std::fs::write(&file, b"x").unwrap();
        let backend = FileStateBackend::in_dir(&file);
        assert!(backend.store(b"record").is_err());
        // Loading under a file is "nothing there" on some systems and an
        // error on others; it is never a panic and never data.
        assert!(!matches!(backend.load(), Ok(Some(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_lock_serialises_writers_across_handles() {
        let dir = scratch_dir("lock");
        let first = FileStateBackend::in_dir(&dir);
        let second = FileStateBackend::in_dir(&dir);
        let held = first.lock().unwrap();
        // No sleeping: a zero wait is one try, and the lock is held.
        let err = second.lock_within(std::time::Duration::ZERO).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        drop(held);
        drop(second.lock_within(std::time::Duration::ZERO).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_system_that_cannot_lock_fails_closed_without_waiting() {
        let dir = scratch_dir("nolock");
        let backend = FileStateBackend::in_dir(&dir);
        let started = std::time::Instant::now();
        let err = backend
            .lock_with(std::time::Duration::from_secs(60), |_| {
                Err(std::fs::TryLockError::Error(std::io::Error::from(
                    std::io::ErrorKind::Unsupported,
                )))
            })
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("cannot be locked"), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failing_lock_attempt_that_keeps_blocking_still_ends_at_the_deadline() {
        let dir = scratch_dir("deadline");
        let backend = FileStateBackend::in_dir(&dir);
        let tries = std::cell::Cell::new(0u32);
        let err = backend
            .lock_with(std::time::Duration::from_millis(100), |_| {
                tries.set(tries.get() + 1);
                Err(std::fs::TryLockError::WouldBlock)
            })
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            tries.get() >= 2 && tries.get() < 200,
            "{} tries",
            tries.get()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_lock_failure_names_the_path_and_keeps_the_kind() {
        let err = lock_failed(
            Path::new("/state/x.lock"),
            &std::io::Error::from(std::io::ErrorKind::Unsupported),
        );
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("/state/x.lock"), "{err}");
        assert!(err.to_string().contains("not updated"), "{err}");
    }

    #[test]
    fn a_lock_that_stays_held_times_out_with_a_backend_error() {
        let dir = scratch_dir("locktimeout");
        let first = FileStateBackend::in_dir(&dir);
        let held = first.lock().unwrap();
        let err = FileStateBackend::in_dir(&dir)
            .lock_within(std::time::Duration::from_millis(100))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("holds the state lock"), "{err}");
        drop(held);
        drop(FileStateBackend::in_dir(&dir).lock().unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_lock_file_is_private_and_regular() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("lockmode");
        let backend = FileStateBackend::in_dir(&dir);
        let _held = backend.lock().unwrap();
        let mut name = backend.path().to_path_buf().into_os_string();
        name.push(LOCK_SUFFIX);
        let meta = std::fs::metadata(PathBuf::from(name)).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_or_fifo_at_the_lock_path_is_refused_without_blocking() {
        let dir = scratch_dir("lockpath");
        std::fs::create_dir_all(&dir).unwrap();
        let backend = FileStateBackend::in_dir(&dir);
        let mut name = backend.path().to_path_buf().into_os_string();
        name.push(LOCK_SUFFIX);
        let lock_path = PathBuf::from(name);
        let target = dir.join("target");
        std::fs::write(&target, b"precious").unwrap();
        std::os::unix::fs::symlink(&target, &lock_path).unwrap();
        let err = backend.lock().unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");
        std::fs::remove_file(&lock_path).unwrap();

        // A directory cannot be opened for writing: the plain open error.
        std::fs::create_dir(&lock_path).unwrap();
        assert!(backend.lock().is_err());
        std::fs::remove_dir(&lock_path).unwrap();

        let made = std::process::Command::new("mkfifo")
            .arg(&lock_path)
            .status();
        // Without a `mkfifo` on the machine there is no FIFO to refuse.
        let made = matches!(made, Ok(status) if status.success());
        assert!(
            !made
                || backend
                    .lock()
                    .is_err_and(|err| err.to_string().contains("not a regular file"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn default_dir_is_namespaced_by_account_and_product() {
        let dir = FileStateBackend::default_dir(ACCOUNT, PRODUCT).expect("a home");
        let text = dir.to_string_lossy().into_owned();
        assert!(text.contains("tamga"));
        assert!(text.contains(&ACCOUNT.to_string()) && text.contains(&PRODUCT.to_string()));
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

    #[test]
    fn a_directory_at_the_state_path_is_refused_and_never_deleted() {
        let dir = scratch_dir("dirat");
        let backend = FileStateBackend::in_dir(&dir);
        std::fs::create_dir_all(backend.path()).unwrap();
        std::fs::write(backend.path().join("precious"), b"keep").unwrap();
        let err = backend.load().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("directory"), "{err}");
        let err = backend.store(b"new").unwrap_err();
        assert_ne!(err.kind(), std::io::ErrorKind::InvalidData);
        let text = err.to_string();
        assert!(
            text.contains(&backend.path().display().to_string()),
            "{text}"
        );
        assert!(text.contains("remove it by hand"), "{text}");
        assert_eq!(
            std::fs::read(backend.path().join("precious")).unwrap(),
            b"keep"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_is_replaced_by_a_store_and_never_followed() {
        let dir = scratch_dir("linkstore");
        std::fs::create_dir_all(&dir).unwrap();
        let backend = FileStateBackend::in_dir(&dir);
        let target = dir.join("target");
        std::fs::write(&target, b"precious").unwrap();
        std::os::unix::fs::symlink(&target, backend.path()).unwrap();
        let err = backend.load().unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        backend.store(b"new").unwrap();
        assert!(std::fs::symlink_metadata(backend.path()).unwrap().is_file());
        assert_eq!(backend.load().unwrap().unwrap(), b"new");
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = scratch_dir("fifo");
        std::fs::create_dir_all(&dir).unwrap();
        let backend = FileStateBackend::in_dir(&dir);
        let made = std::process::Command::new("mkfifo")
            .arg(backend.path())
            .status();
        // Without a `mkfifo` on the machine there is nothing to look at. A
        // blocking open of a FIFO with no writer would hang this test.
        let made = matches!(made, Ok(status) if status.success());
        assert!(
            !made
                || (backend
                    .load()
                    .is_err_and(|err| err.kind() == std::io::ErrorKind::InvalidData)
                    && backend.store(b"x").is_err())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_directory_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir("ownmode");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        FileStateBackend::in_dir(&dir).store(b"x").unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o750, "the caller owns an existing directory");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_replaced_between_the_open_and_the_check_is_read_not_tampering() {
        // The seam renames a new file over the path after the old one is open:
        // the handle is what counts, so the old bytes are read, with no error.
        let dir = scratch_dir("raceload");
        let backend = FileStateBackend::in_dir(&dir);
        backend.store(b"old record").unwrap();
        let replacement = dir.join("replacement");
        std::fs::write(&replacement, b"new record").unwrap();
        let bytes = backend
            .load_via(|| std::fs::rename(&replacement, backend.path()).unwrap())
            .unwrap();
        assert_eq!(bytes.unwrap(), b"old record");
        // The next load sees the replacement.
        assert_eq!(backend.load().unwrap().unwrap(), b"new record");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_open_failure_on_a_regular_file_is_an_io_error_never_tampering() {
        let dir = scratch_dir("flaky");
        let backend = FileStateBackend::in_dir(&dir);
        backend.store(b"record").unwrap();
        for errno in [
            libc::ENXIO,
            libc::ENODEV,
            libc::EOPNOTSUPP,
            libc::EIO,
            libc::ELOOP,
            libc::EMLINK,
        ] {
            let err = backend
                .load_with(|_| Err(std::io::Error::from_raw_os_error(errno)), || {})
                .unwrap_err();
            assert_ne!(err.kind(), std::io::ErrorKind::InvalidData, "errno {errno}");
            assert_eq!(err.raw_os_error(), Some(errno));
        }
        assert_eq!(backend.load().unwrap().unwrap(), b"record");
    }

    #[cfg(unix)]
    #[test]
    fn an_open_failure_on_an_entry_that_is_no_regular_file_is_tampering() {
        let dir = scratch_dir("noregular");
        let backend = FileStateBackend::in_dir(&dir);
        // A directory stands in for the socket or device whose open fails with
        // ENXIO: lstat says it is no regular file, so the entry is tampering.
        std::fs::create_dir_all(backend.path()).unwrap();
        let err = backend
            .load_with(
                |_| Err(std::io::Error::from_raw_os_error(libc::ENXIO)),
                || {},
            )
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("is a directory"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_is_tampered_not_missing() {
        let dir = scratch_dir("dangling");
        std::fs::create_dir_all(&dir).unwrap();
        let backend = FileStateBackend::in_dir(&dir);
        std::os::unix::fs::symlink(dir.join("nowhere"), backend.path()).unwrap();
        let err = backend.load().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("symbolic link"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A directory name that is removed, permissions restored, when the test
    /// ends, on a panic too.
    fn scratch_dir(tag: &str) -> Scratch {
        Scratch::new(&format!("test-{tag}"))
    }
}
