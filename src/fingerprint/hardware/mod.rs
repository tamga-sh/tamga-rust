//! Hardware fingerprint detection: one hardware source per fingerprint.
//!
//! [`fingerprint::compute`](crate::fingerprint::compute) hashes whatever
//! components the caller hands it. This module is the other half: it *reads*
//! the machine, picks **one** identifier by a fixed order, and hashes it
//! together with the Tamga account UUID:
//!
//! ```text
//! fingerprint = compute([("scheme", "tamga-hw-v1"), ("ns", <account uuid>),
//!                        ("source", <label>), ("value", <normalised value>)])
//! ```
//!
//! One source, never a hash of several, so replacing a NIC does not cost a
//! seat. The account UUID namespaces the result: one vendor's products see
//! the same fingerprint for a machine, and different vendors see different
//! ones. Only that SHA-256 leaves the machine. The raw serial or UUID never
//! leaves the function that read it, is not logged, is not part of any
//! `Debug` or error text, and is never written to disk.
//!
//! ## Sources
//!
//! | Label | [`Strength`] | Where |
//! |---|---|---|
//! | `smbios-system-uuid` | `hardware` | Windows (default), Linux (pinned only) |
//! | `smbios-serial` | `hardware` | Windows, macOS, Linux (pinned only) |
//! | `platform-uuid` | `hardware` | macOS |
//! | `boot-disk-serial` | `hardware` | Linux, Windows |
//! | `permanent-mac` | `hardware-weak` | Linux, Windows |
//! | `os-machine-id` | `os-install` | all (opt in) |
//!
//! Default order, first usable source wins:
//!
//! | Platform | Order |
//! |---|---|
//! | Windows | `smbios-system-uuid`, `smbios-serial`, `boot-disk-serial`, `permanent-mac`, `os-machine-id`* |
//! | macOS | `platform-uuid`, `smbios-serial`, `os-machine-id`* |
//! | Linux | `boot-disk-serial`, `permanent-mac`, `os-machine-id`* |
//! | anything else | none: [`DetectError::NoUsableSource`] with `not-on-this-platform` |
//!
//! \* Only after [`Detector::allow_os_install_ids`]. A machine id is copied
//! along with a disk image, so a cloned machine would keep its fingerprint and
//! its seat; that is why it is refused unless the caller opts in.
//!
//! The Linux default never reads SMBIOS, because `/sys/class/dmi/id/product_uuid`
//! is root-only and a fingerprint that depends on who ran the process is no
//! fingerprint. A root service that wants it pins it with
//! [`Detector::sources`].
//!
//! ## Recommended practice
//!
//! 1. On first activation, store the result's [`source`](HardwareFingerprint::source)
//!    label in the application's config.
//! 2. From then on, detect with `.sources([saved])`
//!    ([`Source::from_label`] reads the stored label back).
//!
//! That prevents a later source switch (a disk that gains a serial, say). It
//! does not weaken clone resistance: the value is always re-read from the
//! hardware.
//!
//! ## Blocking
//!
//! [`Detector::detect`] is synchronous and takes a few milliseconds. Inside
//! an async runtime call it through `tokio::task::spawn_blocking`.
//!
//! ## Example
//!
//! ```no_run
//! use tamga::fingerprint::hardware::Detector;
//!
//! let account = "0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40";
//! let fingerprint = Detector::new(account)?.detect()?;
//! println!("{} via {}", fingerprint.value(), fingerprint.source());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::fingerprint::{compute, FingerprintInput};

// Each reader's parsing code is compiled on every OS in test builds, so its
// tests run everywhere; outside tests only the modules a platform uses are
// built, which keeps the unused ones from being dead code.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
mod normalise;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
mod placeholder;

#[cfg(any(target_os = "linux", windows, test))]
mod fallback;

#[cfg(any(target_os = "linux", all(test, unix)))]
mod linux;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod macos_reader;

#[cfg(any(windows, test))]
mod smbios;
#[cfg(windows)]
mod windows;

#[cfg(test)]
mod vector_tests;

/// Every way of printing `error` and its causes, for the redaction tests: its
/// `Display` and `Debug`, then the same for each error in its `source` chain.
#[cfg(test)]
pub(super) fn printed_chain(error: &(dyn std::error::Error + 'static)) -> Vec<String> {
    let mut shown = vec![format!("{error}"), format!("{error:?}")];
    let mut cause = error.source();
    while let Some(next) = cause {
        shown.push(format!("{next}"));
        shown.push(format!("{next:?}"));
        cause = next.source();
    }
    shown
}
#[cfg(any(windows, test))]
mod windows_buffers;
#[cfg(any(windows, test))]
mod windows_reader;

/// The scheme string hashed into every detected fingerprint and written to
/// `metadata.fingerprint.scheme`. Any later change to the rules bumps it.
pub const SCHEME: &str = "tamga-hw-v1";

/// Where a fingerprint's value was read from.
///
/// The [`label`](Self::label) strings are wire strings: stable forever. A new
/// source gets a new label, an existing label never changes meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Source {
    /// SMBIOS system UUID (Windows; Linux only when pinned).
    SmbiosSystemUuid,
    /// SMBIOS system serial, then baseboard serial (Windows; macOS reads
    /// `IOPlatformSerialNumber`; Linux only when pinned).
    SmbiosSerial,
    /// macOS `IOPlatformUUID`.
    PlatformUuid,
    /// Serial number of the disk the root filesystem lives on.
    BootDiskSerial,
    /// The first permanent, non-USB NIC address by interface name.
    PermanentMac,
    /// An OS-install id (`/etc/machine-id`, `MachineGuid`): copied with a disk
    /// image. Refused unless [`Detector::allow_os_install_ids`] is set.
    OsMachineId,
}

impl Source {
    /// Every source, in a fixed order.
    pub(crate) const ALL: [Source; 6] = [
        Source::SmbiosSystemUuid,
        Source::SmbiosSerial,
        Source::PlatformUuid,
        Source::BootDiskSerial,
        Source::PermanentMac,
        Source::OsMachineId,
    ];

    /// The stable wire label, e.g. `"boot-disk-serial"`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Source::SmbiosSystemUuid => "smbios-system-uuid",
            Source::SmbiosSerial => "smbios-serial",
            Source::PlatformUuid => "platform-uuid",
            Source::BootDiskSerial => "boot-disk-serial",
            Source::PermanentMac => "permanent-mac",
            Source::OsMachineId => "os-machine-id",
        }
    }

    /// The source for a stored label, or `None` for a label this version does
    /// not know. Use it to pin the source saved at first activation.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Source> {
        Source::ALL.into_iter().find(|s| s.label() == label)
    }

    /// How strongly this source identifies hardware.
    #[must_use]
    pub const fn strength(self) -> Strength {
        match self {
            Source::SmbiosSystemUuid
            | Source::SmbiosSerial
            | Source::PlatformUuid
            | Source::BootDiskSerial => Strength::Hardware,
            Source::PermanentMac => Strength::HardwareWeak,
            Source::OsMachineId => Strength::OsInstall,
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// How well a [`Source`] identifies one machine. Wire strings, like
/// [`Source::label`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Strength {
    /// Tied to the machine's hardware (SMBIOS, platform id, disk serial).
    Hardware,
    /// Hardware, but easy to change or share (a NIC address).
    HardwareWeak,
    /// Written by the OS installer: copied along with a disk image.
    OsInstall,
}

impl Strength {
    /// The stable wire label: `"hardware"`, `"hardware-weak"` or
    /// `"os-install"`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Strength::Hardware => "hardware",
            Strength::HardwareWeak => "hardware-weak",
            Strength::OsInstall => "os-install",
        }
    }
}

impl fmt::Display for Strength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Why one source could not be used. The wire string is also the per-source
/// reason in [`DetectError::NoUsableSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Unavailable {
    /// The source does not exist on this operating system.
    NotOnThisPlatform,
    /// The OS refused the read (`EACCES`, `ERROR_ACCESS_DENIED`).
    PermissionDenied,
    /// The source exists, but this machine has no value for it (a disk
    /// without a serial, a truncated table).
    Missing,
    /// The value is a known filler (`To be filled by O.E.M.`, all zeros...).
    Placeholder,
    /// Any other OS error. Carries the OS error code, never a value read from
    /// the system.
    IoError {
        /// `errno` / `GetLastError()`, when the OS gave one.
        os_code: Option<i32>,
    },
}

impl Unavailable {
    /// The stable wire string: `"not-on-this-platform"`, `"permission-denied"`,
    /// `"missing"`, `"placeholder"` or `"io-error"`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Unavailable::NotOnThisPlatform => "not-on-this-platform",
            Unavailable::PermissionDenied => "permission-denied",
            Unavailable::Missing => "missing",
            Unavailable::Placeholder => "placeholder",
            Unavailable::IoError { .. } => "io-error",
        }
    }

    /// Classifies a failed read by its `io::ErrorKind`, keeping the OS code.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn from_io(err: &std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::PermissionDenied => Unavailable::PermissionDenied,
            std::io::ErrorKind::NotFound => Unavailable::Missing,
            _ => Unavailable::IoError {
                os_code: err.raw_os_error(),
            },
        }
    }
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unavailable::IoError {
                os_code: Some(code),
            } => write!(f, "io-error (os error {code})"),
            other => f.write_str(other.code()),
        }
    }
}

/// Why [`Detector::detect`] (or [`Detector::new`]) failed. The text never
/// contains a value read from the machine.
///
/// [`DetectError::InvalidNamespace`] and [`DetectError::InvalidOptions`] are
/// raised before anything is read, in that order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DetectError {
    /// The namespace is not a lowercase hyphenated UUID (`8-4-4-4-12`).
    ///
    /// A slug is refused on purpose: one app hashing the slug and another the
    /// UUID would split one machine into two seats. An uppercase UUID is
    /// refused too, never silently lowercased, so an integration mistake is
    /// not hidden. If the client's account id is a slug, pass the UUID
    /// explicitly.
    InvalidNamespace,
    /// The pin given to [`Detector::sources`] is unusable: empty, listing a
    /// source twice, or listing [`Source::OsMachineId`] while
    /// [`Detector::allow_os_install_ids`] is off. The opt-in cannot be
    /// bypassed by a pin, so a saved `os-machine-id` label needs the opt-in
    /// again.
    InvalidOptions,
    /// No source produced a value.
    ///
    /// `tried` lists every source tried, in order, with its reason. It is
    /// **empty** when the platform has nothing to try (anything other than
    /// Windows, macOS and Linux); [`DetectError::reason`] is then
    /// [`Unavailable::NotOnThisPlatform`].
    NoUsableSource {
        /// Every source that was tried, in order, with its reason.
        tried: Vec<(Source, Unavailable)>,
    },
}

impl DetectError {
    /// The reason carried by the error itself rather than by a source:
    /// [`Unavailable::NotOnThisPlatform`] when no source was tried at all,
    /// `None` otherwise.
    #[must_use]
    pub fn reason(&self) -> Option<Unavailable> {
        match self {
            DetectError::NoUsableSource { tried } if tried.is_empty() => {
                Some(Unavailable::NotOnThisPlatform)
            }
            _ => None,
        }
    }
}

impl fmt::Display for DetectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DetectError::InvalidNamespace => f.write_str(
                "invalid-namespace: the namespace must be a lowercase hyphenated account UUID",
            ),
            DetectError::InvalidOptions => f.write_str(
                "invalid-options: the pinned sources must be non-empty and free of duplicates, \
                 and os-machine-id needs allow_os_install_ids",
            ),
            DetectError::NoUsableSource { tried } if tried.is_empty() => {
                f.write_str("no usable hardware fingerprint source: not-on-this-platform")
            }
            DetectError::NoUsableSource { tried } => {
                f.write_str("no usable hardware fingerprint source")?;
                for (index, (source, reason)) in tried.iter().enumerate() {
                    f.write_str(if index == 0 { ": " } else { ", " })?;
                    write!(f, "{source}={reason}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for DetectError {}

/// A detected fingerprint and where it came from.
///
/// `Debug` shows `source` and `strength` and leaves the value out, so a stray
/// `{:?}` in a log line carries nothing about the machine.
#[derive(Clone, PartialEq, Eq)]
pub struct HardwareFingerprint {
    value: String,
    source: Source,
    strength: Strength,
}

impl HardwareFingerprint {
    /// The 64-character lowercase hex fingerprint to send to the server.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Consumes the result, returning the fingerprint string.
    #[must_use]
    pub fn into_value(self) -> String {
        self.value
    }

    /// The source the value was read from. Store its
    /// [`label`](Source::label) at first activation (see the module docs).
    #[must_use]
    pub fn source(&self) -> Source {
        self.source
    }

    /// The strength of [`Self::source`].
    #[must_use]
    pub fn strength(&self) -> Strength {
        self.strength
    }

    /// The descriptor written to `metadata.fingerprint` on activation:
    /// `{"scheme": "tamga-hw-v1", "source": ..., "strength": ...}`.
    #[must_use]
    pub fn metadata(&self) -> Value {
        json!({
            "scheme": SCHEME,
            "source": self.source.label(),
            "strength": self.strength.label(),
        })
    }
}

impl fmt::Debug for HardwareFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HardwareFingerprint")
            .field("source", &self.source)
            .field("strength", &self.strength)
            .finish_non_exhaustive()
    }
}

impl From<&HardwareFingerprint> for FingerprintInput {
    fn from(fingerprint: &HardwareFingerprint) -> Self {
        FingerprintInput::described(fingerprint.value.clone(), fingerprint.metadata())
    }
}

impl From<HardwareFingerprint> for FingerprintInput {
    fn from(fingerprint: HardwareFingerprint) -> Self {
        let descriptor = fingerprint.metadata();
        FingerprintInput::described(fingerprint.value, descriptor)
    }
}

/// Reads hardware identifiers and turns one of them into a
/// [`HardwareFingerprint`].
///
/// Built from the namespace (the Tamga account UUID) and adjusted with the
/// consuming builder methods:
///
/// ```no_run
/// use tamga::fingerprint::hardware::{Detector, Source};
///
/// # let account = "0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40";
/// // A root Linux service that wants the SMBIOS UUID:
/// let fingerprint = Detector::new(account)?
///     .sources([Source::SmbiosSystemUuid])
///     .detect()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detector {
    namespace: String,
    pinned: Option<Vec<Source>>,
    allow_os_install_ids: bool,
}

impl Detector {
    /// A detector for `namespace`, the Tamga account UUID in lowercase
    /// hyphenated form.
    ///
    /// # Errors
    ///
    /// [`DetectError::InvalidNamespace`] for anything else, a slug included.
    pub fn new(namespace: &str) -> Result<Self, DetectError> {
        if !is_canonical_uuid(namespace) {
            return Err(DetectError::InvalidNamespace);
        }
        Ok(Self::with_namespace(namespace.to_owned()))
    }

    /// A detector for an account [`uuid::Uuid`]. Cannot fail: `Uuid`'s
    /// `Display` is already lowercase hyphenated.
    #[must_use]
    pub fn from_uuid(namespace: uuid::Uuid) -> Self {
        Self::with_namespace(namespace.hyphenated().to_string())
    }

    fn with_namespace(namespace: String) -> Self {
        Self {
            namespace,
            pinned: None,
            allow_os_install_ids: false,
        }
    }

    /// Replaces the default order: only these sources are tried, in this
    /// order.
    ///
    /// [`Self::detect`] refuses the pin with [`DetectError::InvalidOptions`],
    /// before reading anything, when it is empty, lists a source twice, or
    /// lists [`Source::OsMachineId`] without [`Self::allow_os_install_ids`].
    /// A source that does not exist on this platform is not an options error:
    /// it is tried and reported as [`Unavailable::NotOnThisPlatform`].
    #[must_use]
    pub fn sources(mut self, sources: impl IntoIterator<Item = Source>) -> Self {
        self.pinned = Some(sources.into_iter().collect());
        self
    }

    /// Whether [`Source::OsMachineId`] may be used (default `false`).
    ///
    /// An OS-install id is copied along with a disk image: a cloned machine
    /// keeps the same fingerprint, so one seat covers both. Opt in only when
    /// that is acceptable; the result then reports
    /// [`Strength::OsInstall`].
    #[must_use]
    pub fn allow_os_install_ids(mut self, allow: bool) -> Self {
        self.allow_os_install_ids = allow;
        self
    }

    /// Reads the machine and returns the first usable source's fingerprint.
    ///
    /// Blocking, a few milliseconds: see the module docs for async callers.
    /// Two calls on one machine return the same value.
    ///
    /// # Errors
    ///
    /// [`DetectError::NoUsableSource`], listing each source tried and why it
    /// was not usable.
    pub fn detect(&self) -> Result<HardwareFingerprint, DetectError> {
        self.detect_with(&native_reader())
    }

    /// [`Self::detect`] against an explicit reader: the seam the tests use.
    pub(crate) fn detect_with(
        &self,
        reader: &dyn Reader,
    ) -> Result<HardwareFingerprint, DetectError> {
        // The namespace was checked when the detector was built; the pin is
        // checked here, before the first read.
        let order = self.order(reader)?;
        let mut tried = Vec::with_capacity(order.len());
        for source in order {
            match self.fingerprint_of(reader, source) {
                Ok(fingerprint) => return Ok(fingerprint),
                Err(reason) => tried.push((source, reason)),
            }
        }
        Err(DetectError::NoUsableSource { tried })
    }

    /// The sources to try, in order.
    fn order(&self, reader: &dyn Reader) -> Result<Vec<Source>, DetectError> {
        match &self.pinned {
            Some(pinned) => {
                let has_duplicate = pinned
                    .iter()
                    .enumerate()
                    .any(|(index, source)| pinned[..index].contains(source));
                let refused_os_id =
                    !self.allow_os_install_ids && pinned.contains(&Source::OsMachineId);
                if pinned.is_empty() || has_duplicate || refused_os_id {
                    return Err(DetectError::InvalidOptions);
                }
                Ok(pinned.clone())
            }
            None => Ok(reader
                .default_order()
                .iter()
                .copied()
                .filter(|source| self.allow_os_install_ids || *source != Source::OsMachineId)
                .collect()),
        }
    }

    fn fingerprint_of(
        &self,
        reader: &dyn Reader,
        source: Source,
    ) -> Result<HardwareFingerprint, Unavailable> {
        let value = reader.read(source)?;
        Ok(HardwareFingerprint {
            value: hash(&self.namespace, source, &value)?,
            source,
            strength: source.strength(),
        })
    }
}

/// `compute` over the scheme, namespace, source label and value.
fn hash(namespace: &str, source: Source, value: &str) -> Result<String, Unavailable> {
    compute([
        ("scheme", SCHEME),
        ("ns", namespace),
        ("source", source.label()),
        ("value", value),
    ])
    // The readers hand back a trimmed value without control characters, so
    // this is unreachable in practice; if a reader ever breaks that, the
    // source is unusable, not the process.
    .map_err(|_| Unavailable::Missing)
}

/// One source's finished result: normalised, checked against the placeholder
/// list, and wiped when dropped.
pub(crate) type Reading = Result<Zeroizing<String>, Unavailable>;

/// A platform's way of reading sources. A reader returns the *normalised*
/// value of a source, already checked against the placeholder list, or the
/// reason it could not.
pub(crate) trait Reader {
    /// The default order for this platform, `os-machine-id` last where it
    /// exists.
    fn default_order(&self) -> &'static [Source];

    /// One source's normalised value. The value is wiped when dropped.
    fn read(&self, source: Source) -> Reading;
}

/// The reader for platforms with no hardware source (BSDs, WebAssembly, ...):
/// there is nothing to try by default, and a pinned source is
/// `not-on-this-platform`.
#[cfg(any(test, not(any(target_os = "linux", target_os = "macos", windows))))]
struct Unsupported;

#[cfg(any(test, not(any(target_os = "linux", target_os = "macos", windows))))]
impl Reader for Unsupported {
    fn default_order(&self) -> &'static [Source] {
        &[]
    }

    fn read(&self, _source: Source) -> Reading {
        Err(Unavailable::NotOnThisPlatform)
    }
}

#[cfg(target_os = "linux")]
fn native_reader() -> impl Reader {
    linux::LinuxReader::system()
}

#[cfg(windows)]
fn native_reader() -> impl Reader {
    windows_reader::WindowsReader(windows::Win32)
}

#[cfg(target_os = "macos")]
fn native_reader() -> impl Reader {
    macos_reader::MacosReader(macos::IoKit)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn native_reader() -> impl Reader {
    Unsupported
}

/// Lowercase `8-4-4-4-12` hex.
fn is_canonical_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use super::*;

    const NS: &str = "0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40";

    /// A reader that serves canned results and records what was asked for.
    struct Fake {
        order: &'static [Source],
        results: HashMap<Source, Result<&'static str, Unavailable>>,
        asked: RefCell<Vec<Source>>,
    }

    impl Fake {
        fn new(
            order: &'static [Source],
            results: &[(Source, Result<&'static str, Unavailable>)],
        ) -> Self {
            Self {
                order,
                results: results.iter().cloned().collect(),
                asked: RefCell::new(Vec::new()),
            }
        }
    }

    impl Reader for Fake {
        fn default_order(&self) -> &'static [Source] {
            self.order
        }

        fn read(&self, source: Source) -> Result<Zeroizing<String>, Unavailable> {
            self.asked.borrow_mut().push(source);
            match self.results.get(&source) {
                Some(Ok(value)) => Ok(Zeroizing::new((*value).to_owned())),
                Some(Err(reason)) => Err(*reason),
                None => Err(Unavailable::NotOnThisPlatform),
            }
        }
    }

    const LINUX_LIKE: &[Source] = &[
        Source::BootDiskSerial,
        Source::PermanentMac,
        Source::OsMachineId,
    ];

    #[test]
    fn the_first_usable_source_wins_and_later_ones_are_not_read() {
        let reader = Fake::new(
            LINUX_LIKE,
            &[
                (Source::BootDiskSerial, Err(Unavailable::Missing)),
                (Source::PermanentMac, Ok("aa:bb:cc:dd:ee:ff")),
                (Source::OsMachineId, Ok("0123")),
            ],
        );
        let detected = Detector::new(NS).unwrap().detect_with(&reader).unwrap();
        assert_eq!(detected.source(), Source::PermanentMac);
        assert_eq!(detected.strength(), Strength::HardwareWeak);
        assert_eq!(
            *reader.asked.borrow(),
            [Source::BootDiskSerial, Source::PermanentMac]
        );
    }

    #[test]
    fn the_fingerprint_is_compute_over_scheme_namespace_source_and_value() {
        let reader = Fake::new(LINUX_LIKE, &[(Source::BootDiskSerial, Ok("SN-1"))]);
        let detected = Detector::new(NS).unwrap().detect_with(&reader).unwrap();
        let expected = compute([
            ("scheme", "tamga-hw-v1"),
            ("ns", NS),
            ("source", "boot-disk-serial"),
            ("value", "SN-1"),
        ])
        .unwrap();
        assert_eq!(detected.value(), expected);
        assert_eq!(detected.value().len(), 64);
    }

    #[test]
    fn another_namespace_gives_another_fingerprint() {
        let reader = Fake::new(LINUX_LIKE, &[(Source::BootDiskSerial, Ok("SN-1"))]);
        let a = Detector::new(NS).unwrap().detect_with(&reader).unwrap();
        let b = Detector::new("0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a41")
            .unwrap()
            .detect_with(&reader)
            .unwrap();
        assert_ne!(a.value(), b.value());
    }

    #[test]
    fn os_install_ids_are_refused_unless_allowed() {
        let reader = Fake::new(
            LINUX_LIKE,
            &[
                (Source::BootDiskSerial, Err(Unavailable::Missing)),
                (Source::PermanentMac, Err(Unavailable::Missing)),
                (Source::OsMachineId, Ok("0123456789abcdef")),
            ],
        );

        let refused = Detector::new(NS).unwrap().detect_with(&reader);
        assert_eq!(
            refused,
            Err(DetectError::NoUsableSource {
                tried: vec![
                    (Source::BootDiskSerial, Unavailable::Missing),
                    (Source::PermanentMac, Unavailable::Missing),
                ]
            })
        );
        assert!(!reader.asked.borrow().contains(&Source::OsMachineId));

        let allowed = Detector::new(NS)
            .unwrap()
            .allow_os_install_ids(true)
            .detect_with(&reader)
            .unwrap();
        assert_eq!(allowed.source(), Source::OsMachineId);
        assert_eq!(allowed.strength(), Strength::OsInstall);
    }

    #[test]
    fn pinning_replaces_the_default_order_and_tries_only_the_listed_sources() {
        let reader = Fake::new(
            LINUX_LIKE,
            &[
                (Source::BootDiskSerial, Ok("SN-1")),
                (Source::SmbiosSystemUuid, Ok("uuid")),
            ],
        );
        let detected = Detector::new(NS)
            .unwrap()
            .sources([Source::SmbiosSystemUuid])
            .detect_with(&reader)
            .unwrap();
        assert_eq!(detected.source(), Source::SmbiosSystemUuid);
        assert_eq!(*reader.asked.borrow(), [Source::SmbiosSystemUuid]);
    }

    #[test]
    fn a_pinned_os_machine_id_without_the_opt_in_is_invalid_options_before_any_read() {
        let reader = Fake::new(LINUX_LIKE, &[(Source::OsMachineId, Ok("0123"))]);
        let pinned = Detector::new(NS).unwrap().sources([Source::OsMachineId]);
        assert_eq!(
            pinned.detect_with(&reader),
            Err(DetectError::InvalidOptions)
        );
        assert!(reader.asked.borrow().is_empty());
        assert!(pinned
            .allow_os_install_ids(true)
            .detect_with(&reader)
            .is_ok());
    }

    #[test]
    fn an_os_machine_id_hidden_among_other_pinned_sources_is_still_refused() {
        let reader = Fake::new(LINUX_LIKE, &[(Source::BootDiskSerial, Ok("SN-1"))]);
        let result = Detector::new(NS)
            .unwrap()
            .sources([Source::BootDiskSerial, Source::OsMachineId])
            .detect_with(&reader);
        assert_eq!(result, Err(DetectError::InvalidOptions));
        assert!(reader.asked.borrow().is_empty());
    }

    #[test]
    fn an_empty_or_duplicated_pin_is_invalid_options_before_any_read() {
        let reader = Fake::new(
            LINUX_LIKE,
            &[(Source::PermanentMac, Ok("aa:bb:cc:dd:ee:ff"))],
        );
        for pin in [
            vec![],
            vec![Source::PermanentMac, Source::PermanentMac],
            vec![
                Source::PermanentMac,
                Source::BootDiskSerial,
                Source::PermanentMac,
            ],
        ] {
            for allow in [false, true] {
                let result = Detector::new(NS)
                    .unwrap()
                    .sources(pin.clone())
                    .allow_os_install_ids(allow)
                    .detect_with(&reader);
                assert_eq!(result, Err(DetectError::InvalidOptions), "{pin:?} {allow}");
            }
        }
        assert!(reader.asked.borrow().is_empty());
    }

    #[test]
    fn a_pinned_source_missing_on_this_platform_is_tried_not_refused() {
        let reader = Fake::new(LINUX_LIKE, &[]);
        let err = Detector::new(NS)
            .unwrap()
            .sources([Source::PlatformUuid])
            .detect_with(&reader)
            .unwrap_err();
        assert_eq!(
            err,
            DetectError::NoUsableSource {
                tried: vec![(Source::PlatformUuid, Unavailable::NotOnThisPlatform)]
            }
        );
        assert_eq!(err.reason(), None);
    }

    #[test]
    fn no_usable_source_names_every_source_with_its_reason() {
        let reader = Fake::new(
            LINUX_LIKE,
            &[
                (Source::BootDiskSerial, Err(Unavailable::Missing)),
                (
                    Source::PermanentMac,
                    Err(Unavailable::IoError { os_code: Some(5) }),
                ),
            ],
        );
        let err = Detector::new(NS).unwrap().detect_with(&reader).unwrap_err();
        assert_eq!(
            err.to_string(),
            "no usable hardware fingerprint source: boot-disk-serial=missing, \
             permanent-mac=io-error (os error 5)"
        );
    }

    #[test]
    fn a_platform_with_nothing_to_try_has_an_empty_attempts_list_and_its_own_reason() {
        for allow in [false, true] {
            let err = Detector::new(NS)
                .unwrap()
                .allow_os_install_ids(allow)
                .detect_with(&Unsupported)
                .unwrap_err();
            assert_eq!(err, DetectError::NoUsableSource { tried: vec![] });
            assert_eq!(err.reason(), Some(Unavailable::NotOnThisPlatform));
            assert_eq!(
                err.to_string(),
                "no usable hardware fingerprint source: not-on-this-platform"
            );
        }
    }

    #[test]
    fn a_pin_on_a_platform_with_nothing_to_try_is_listed_as_not_on_this_platform() {
        let err = Detector::new(NS)
            .unwrap()
            .sources([Source::PermanentMac])
            .detect_with(&Unsupported)
            .unwrap_err();
        assert_eq!(
            err,
            DetectError::NoUsableSource {
                tried: vec![(Source::PermanentMac, Unavailable::NotOnThisPlatform)]
            }
        );
    }

    #[test]
    fn namespaces_must_be_lowercase_hyphenated_uuids() {
        for bad in [
            "",
            "my-account",
            "0198A3B1-7C4E-7D21-8F3A-2B6C5D9E1A40",
            "0198a3b17c4e7d218f3a2b6c5d9e1a40",
            "0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a4",
            "0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40 ",
            "0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a4g",
            "{0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40}",
        ] {
            assert_eq!(
                Detector::new(bad).unwrap_err(),
                DetectError::InvalidNamespace,
                "{bad:?}"
            );
        }
        assert!(Detector::new(NS).is_ok());
    }

    #[test]
    fn from_uuid_matches_new_for_the_same_account() {
        let uuid = uuid::Uuid::parse_str(NS).unwrap();
        assert_eq!(Detector::from_uuid(uuid), Detector::new(NS).unwrap());
    }

    #[test]
    fn labels_round_trip_and_strengths_follow_the_contract_table() {
        for source in Source::ALL {
            assert_eq!(Source::from_label(source.label()), Some(source));
        }
        assert_eq!(Source::from_label("machine-id"), None);
        assert_eq!(Source::from_label("Boot-Disk-Serial"), None);

        assert_eq!(Source::SmbiosSystemUuid.strength().label(), "hardware");
        assert_eq!(Source::SmbiosSerial.strength().label(), "hardware");
        assert_eq!(Source::PlatformUuid.strength().label(), "hardware");
        assert_eq!(Source::BootDiskSerial.strength().label(), "hardware");
        assert_eq!(Source::PermanentMac.strength().label(), "hardware-weak");
        assert_eq!(Source::OsMachineId.strength().label(), "os-install");
    }

    #[test]
    fn reason_codes_are_the_wire_strings() {
        assert_eq!(
            Unavailable::NotOnThisPlatform.code(),
            "not-on-this-platform"
        );
        assert_eq!(Unavailable::PermissionDenied.code(), "permission-denied");
        assert_eq!(Unavailable::Missing.code(), "missing");
        assert_eq!(Unavailable::Placeholder.code(), "placeholder");
        assert_eq!(Unavailable::IoError { os_code: None }.code(), "io-error");
    }

    #[test]
    fn io_errors_classify_by_kind_and_keep_only_the_os_code() {
        use std::io::{Error, ErrorKind};

        // OS error numbers mean different things on Unix and Windows (5 is EIO
        // on one and ACCESS_DENIED on the other), so each OS gets its own.
        const DENIED: i32 = if cfg!(windows) { 5 } else { 13 };
        const OTHER: i32 = if cfg!(windows) { 87 } else { 5 };

        assert_eq!(
            Unavailable::from_io(&Error::from(ErrorKind::PermissionDenied)),
            Unavailable::PermissionDenied
        );
        assert_eq!(
            Unavailable::from_io(&Error::from_raw_os_error(DENIED)),
            Unavailable::PermissionDenied
        );
        assert_eq!(
            Unavailable::from_io(&Error::from(ErrorKind::NotFound)),
            Unavailable::Missing
        );
        assert_eq!(
            Unavailable::from_io(&Error::from_raw_os_error(2)),
            Unavailable::Missing
        );
        assert_eq!(
            Unavailable::from_io(&Error::from_raw_os_error(OTHER)),
            Unavailable::IoError {
                os_code: Some(OTHER)
            }
        );
        assert_eq!(
            Unavailable::from_io(&Error::other("secret-path-or-value")),
            Unavailable::IoError { os_code: None }
        );
    }

    /// The helper the redaction tests use really walks a `source` chain.
    #[test]
    fn the_printed_chain_includes_every_cause() {
        #[derive(Debug)]
        struct Inner;
        impl fmt::Display for Inner {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("inner cause")
            }
        }
        impl std::error::Error for Inner {}
        #[derive(Debug)]
        struct Outer(Inner);
        impl fmt::Display for Outer {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("outer failure")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let shown = printed_chain(&Outer(Inner));
        assert_eq!(shown.len(), 4);
        assert!(shown[0].contains("outer failure") && shown[2].contains("inner cause"));
        assert_eq!(printed_chain(&DetectError::InvalidNamespace).len(), 2);
    }

    #[test]
    fn the_options_and_namespace_errors_say_what_to_fix() {
        let namespace = DetectError::InvalidNamespace.to_string();
        assert!(namespace.starts_with("invalid-namespace"), "{namespace}");
        let options = DetectError::InvalidOptions.to_string();
        assert!(options.starts_with("invalid-options"), "{options}");
        assert!(options.contains("os-machine-id"), "{options}");
    }

    #[test]
    fn into_value_gives_the_same_string_as_value() {
        let reader = Fake::new(LINUX_LIKE, &[(Source::BootDiskSerial, Ok("SN-1"))]);
        let detected = Detector::new(NS).unwrap().detect_with(&reader).unwrap();
        let shown = detected.value().to_owned();
        assert_eq!(detected.into_value(), shown);
    }

    #[test]
    fn debug_leaves_the_value_out() {
        let reader = Fake::new(LINUX_LIKE, &[(Source::BootDiskSerial, Ok("SN-RAW-VALUE"))]);
        let detected = Detector::new(NS).unwrap().detect_with(&reader).unwrap();
        let shown = format!("{detected:?}");
        assert!(shown.contains("BootDiskSerial") && shown.contains("Hardware"));
        assert!(!shown.contains(detected.value()));
        assert!(!shown.contains("SN-RAW-VALUE"));
    }

    #[test]
    fn metadata_is_the_scheme_source_strength_descriptor() {
        let reader = Fake::new(LINUX_LIKE, &[(Source::BootDiskSerial, Ok("SN-1"))]);
        let detected = Detector::new(NS).unwrap().detect_with(&reader).unwrap();
        assert_eq!(
            detected.metadata(),
            json!({
                "scheme": "tamga-hw-v1",
                "source": "boot-disk-serial",
                "strength": "hardware"
            })
        );
        let input = FingerprintInput::from(&detected);
        assert_eq!(input.value(), detected.value());
        assert_eq!(input.descriptor(), &detected.metadata());
    }

    /// A value the reader really returned, then every way of printing what
    /// detection reports about it: success, the failure that follows when the
    /// value is rejected, and the error chain.
    #[test]
    fn nothing_detection_prints_holds_a_value_that_was_read() {
        let usable = Fake::new(LINUX_LIKE, &[(Source::BootDiskSerial, Ok("SN-RAW-VALUE"))]);
        let detector = Detector::new(NS).unwrap();
        let detected = detector.detect_with(&usable).unwrap();
        assert_eq!(*usable.asked.borrow(), [Source::BootDiskSerial]);
        for text in [
            format!("{detected:?}"),
            format!("{detector:?}"),
            format!("{:?}", detected.source()),
            format!("{:?}", detected.metadata()),
            format!("{:?}", FingerprintInput::from(&detected)),
        ] {
            assert!(!text.contains("SN-RAW-VALUE"), "{text}");
        }

        // The same disk, but the reader reports the value as unusable.
        let rejected = Fake::new(
            LINUX_LIKE,
            &[
                (Source::BootDiskSerial, Err(Unavailable::Placeholder)),
                (
                    Source::PermanentMac,
                    Err(Unavailable::IoError { os_code: Some(5) }),
                ),
            ],
        );
        let err = detector.detect_with(&rejected).unwrap_err();
        let mut shown = printed_chain(&err);
        // Each reason and source, however they are printed.
        for (source, reason) in [
            (Source::BootDiskSerial, Unavailable::Placeholder),
            (
                Source::PermanentMac,
                Unavailable::IoError { os_code: Some(5) },
            ),
        ] {
            shown.push(format!("{source} {source:?} {reason} {reason:?}"));
        }
        for text in shown {
            assert!(!text.contains("SN-RAW-VALUE"), "{text}");
            assert!(!text.contains(detected.value()), "{text}");
        }
    }

    /// A detected fingerprint sent through `activate_machine` reaches the
    /// server as the fingerprint attribute plus its descriptor in the metadata,
    /// whether it is passed by reference or by value.
    #[tokio::test]
    async fn a_detected_fingerprint_is_sent_with_its_descriptor() {
        use serde_json::Value as Json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const LICENSE: &str = "01936f3e-0000-7000-8000-00000000b001";
        let machine = json!({
            "type": "machines", "id": "01936f3e-0000-7000-8000-00000000e001",
            "attributes": {
                "license_id": LICENSE, "fingerprint": "x", "cores": null, "memory": null,
                "disk": null, "ip": null, "hostname": null, "platform": null, "name": null,
                "heartbeat_status": "NOT_STARTED", "last_heartbeat_at": null,
                "next_heartbeat_at": null, "last_check_out_at": null, "metadata": {},
                "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z"
            }
        });
        let verdict = json!({
            "data": {
                "type": "licenses", "id": LICENSE,
                "attributes": {
                    "policy_id": "01936f3e-0000-7000-8000-00000000c001",
                    "product_id": "01936f3e-0000-7000-8000-00000000d001",
                    "name": null, "key": "k", "status": "ACTIVE", "expiry": null,
                    "suspended": false, "protected": false, "scheme": null, "encrypted": false,
                    "strict": false, "floating": false, "max_machines": 1, "max_users": null,
                    "last_validated_at": null, "last_check_in_at": null,
                    "last_check_out_at": null, "machines_count": 1, "metadata": {},
                    "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z"
                }
            },
            "meta": { "ts": "2026-01-01T00:00:00Z", "valid": true, "detail": "ok", "code": "VALID" }
        });
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/accounts/acc-123/machines"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "data": machine })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/accounts/acc-123/licenses/{LICENSE}/actions/validate"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(verdict))
            .mount(&server)
            .await;
        let client = crate::Client::new(
            crate::ClientConfig::builder("acc-123", server.uri())
                .auth(crate::transport::AuthTransport::License("k".to_owned()))
                .max_retries(0)
                .build(),
        )
        .unwrap();

        let reader = Fake::new(
            LINUX_LIKE,
            &[(Source::PermanentMac, Ok("aa:bb:cc:dd:ee:ff"))],
        );
        let detected = Detector::new(NS)
            .unwrap()
            .sources([Source::PermanentMac])
            .detect_with(&reader)
            .unwrap();
        let license: uuid::Uuid = LICENSE.parse().unwrap();
        let opts = || crate::client::CreateMachineOptions {
            metadata: Some(json!({ "team": "core" })),
            ..Default::default()
        };
        client
            .activate_machine(license, &detected, opts(), None, false)
            .await
            .unwrap();
        client
            .activate_machine_idempotent(license, detected.clone(), opts(), None, false)
            .await
            .unwrap();

        let bodies: Vec<Json> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with("/machines"))
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(bodies.len(), 2);
        for body in bodies {
            let attributes = &body["data"]["attributes"];
            assert_eq!(attributes["fingerprint"], detected.value());
            assert_eq!(
                attributes["metadata"],
                json!({
                    "team": "core",
                    "fingerprint": {
                        "scheme": "tamga-hw-v1",
                        "source": "permanent-mac",
                        "strength": "hardware-weak"
                    }
                })
            );
        }
    }
}
