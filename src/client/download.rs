//! The pieces of a verified download: the expected digest and the temporary
//! file.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

enum Hasher {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

pub(super) struct Digest {
    hasher: Hasher,
    expected: Vec<u8>,
}

impl Digest {
    /// Reads a checksum the way the server writes and accepts it: hex when it
    /// is all hex digits, base64 (padded or not) otherwise; the digest length
    /// names the algorithm. `None` for no, a weak or an unreadable checksum.
    pub(super) fn expecting(checksum: Option<&str>) -> Option<Self> {
        let text = checksum?;
        let stripped = text.trim_end_matches('=');
        let expected = if stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
            decode_hex(text)?
        } else {
            base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(stripped)
                .ok()?
        };
        let hasher = match expected.len() {
            32 => Hasher::Sha256(Sha256::new()),
            48 => Hasher::Sha384(Sha384::new()),
            64 => Hasher::Sha512(Sha512::new()),
            _ => return None,
        };
        Some(Self { hasher, expected })
    }

    pub(super) fn update(&mut self, bytes: &[u8]) {
        match &mut self.hasher {
            Hasher::Sha256(h) => h.update(bytes),
            Hasher::Sha384(h) => h.update(bytes),
            Hasher::Sha512(h) => h.update(bytes),
        }
    }

    pub(super) fn matches(self) -> bool {
        match self.hasher {
            Hasher::Sha256(h) => h.finalize().as_slice() == self.expected.as_slice(),
            Hasher::Sha384(h) => h.finalize().as_slice() == self.expected.as_slice(),
            Hasher::Sha512(h) => h.finalize().as_slice() == self.expected.as_slice(),
        }
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// A file next to the destination, removed on drop unless persisted.
pub(super) struct TempFile {
    path: PathBuf,
    persisted: bool,
}

impl TempFile {
    pub(super) fn beside(destination: &Path) -> std::io::Result<(Self, std::fs::File)> {
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(std::io::Error::other)?;
        let mut name = destination.as_os_str().to_owned();
        name.push(format!(".tamga-part-{:016x}", u64::from_le_bytes(suffix)));
        let path = PathBuf::from(name);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok((
            Self {
                path,
                persisted: false,
            },
            file,
        ))
    }

    /// Gives `file` the permission bits (an executable bit, say) of the file
    /// at `destination` that it is about to replace.
    pub(super) fn keep_mode(file: &std::fs::File, destination: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            match std::fs::metadata(destination) {
                Ok(existing) if existing.is_file() => {
                    let mode = existing.permissions().mode() & 0o777;
                    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        #[cfg(not(unix))]
        let _ = (file, destination);
        Ok(())
    }

    pub(super) fn persist(mut self, destination: &Path) -> std::io::Result<()> {
        std::fs::rename(&self.path, destination)?;
        self.persisted = true;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.persisted {
            // Nothing can be reported from here; the caller already has the
            // failure that left the file behind.
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
