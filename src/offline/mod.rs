//! Offline (air-gapped) activation.
//!
//! A device that never reaches the Internet gets its licence by exchanging one
//! small request and one signed bundle, carried by the customer:
//!
//! 1. [`OfflineActivator::create_request`] returns an [`OfflineRequest`]: a text
//!    (`tor1.…`) to show as a QR code, a `.req` file, and, when a page base URL
//!    is configured, the offline activation page URL.
//! 2. The customer opens the page on any connected device, types the licence key
//!    and downloads the `.tamga` bundle.
//! 3. [`OfflineActivator::import_bundle`] verifies and installs it.
//! 4. At every start, [`OfflineActivator::verify_installed`] re-verifies it
//!    against a trusted clock.
//!
//! The module does no networking and does not render QR codes. It feeds a
//! trusted time (`max(system clock, high-water mark)`) into the existing
//! `.lic`/`.mach` pair verifier, so winding the system clock back no longer
//! extends an offline licence.
//!
//! # Import order
//!
//! Strict; nothing of the bundle is decoded, decrypted or logged before step 2.
//!
//! 1. Envelope parsed (at most 1 MiB, unknown members tolerated), `alg` exactly
//!    `base64+ml-dsa-87`.
//! 2. Signature over `enc` under `tamga/offline-bundle/v1` against the
//!    compiled-in keys whose status is `active` (an installed bundle is later
//!    checked against every key in the set); any failure up to here is the one
//!    opaque [`OfflineError::BundleInvalid`].
//! 3. Payload decoded; `kind` is `activate` or `renew`; account, product and
//!    fingerprint (constant-time) match the configuration.
//! 4. The bundle's `jti` is not tombstoned ([`OfflineError::BundleRevoked`]); a
//!    request is pending, younger than 30 days and not made more than five
//!    minutes ahead of the trusted time
//!    ([`OfflineError::NoPendingRequest`]) and its kind, nonce and digest equal
//!    the bundle's, compared in constant time, with the bundle issued no more
//!    than five minutes before the request was made
//!    ([`OfflineError::NonceMismatch`]).
//! 5. A renewal continues the installed bundle (same licence and machine, newer
//!    `iat`, [`OfflineError::BundleOutdated`]).
//! 6. The bundle's `iat` is at most 60 seconds ahead of the **system** clock
//!    (the device is behind: fix the clock). The stored high-water mark is not
//!    consulted: the remaining checks run at `max(system clock, iat)` and the
//!    mark is then set to that, so importing a fresh bundle is the way out of a
//!    stuck [`OfflineError::ClockRollback`].
//! 7. The pair verifier at that time, `require_encrypted`, the expected
//!    product, this machine's fingerprint; the envelope's licence id, machine id
//!    and `exp` agree with the files.
//! 8. State written atomically; the verified payload returned.
//!
//! [`OfflineActivator::verify_installed`] repeats the checks that apply to an
//! installed bundle at the trusted time `max(system clock, high-water mark)`,
//! with the rollback check and the same `iat` bound.
//!
//! # Residual risks
//!
//! The sealed state stops third parties and casual edits. It does **not** stop
//! the licence holder: they hold the licence key and the fingerprint, so they
//! can derive the sealing key and forge the record (replay an old bundle, undo
//! a local deactivation, lower the high-water mark) until the bundle's own
//! expiry. The real bounds are the policy's server-side `offline_ttl` and the
//! transfer limit. A keychain- or TPM-backed [`StateBackend`] raises the bar for
//! everyone but the holder. Vendors who need a hard bound must set
//! `offline_ttl`.

mod activator;
mod bundle;
mod config;
mod error;
mod file_backend;
mod request;
mod state;
#[cfg(test)]
mod tests;

pub use activator::{
    DeactivationReceipt, OfflineActivator, OfflineStatus, VerifiedOffline, MAX_OUTSTANDING_RECEIPTS,
};
pub use bundle::BundleInfo;
pub use config::{
    Clock, OfflineConfig, SystemClock, DEFAULT_ROLLBACK_TOLERANCE_SECS,
    MAX_ROLLBACK_TOLERANCE_SECS, MIN_ROLLBACK_TOLERANCE_SECS,
};
pub use error::OfflineError;
pub use file_backend::FileStateBackend;
pub use request::{
    request_digest, MachineInfo, OfflineRequest, RequestKind, MAX_REQUEST_BYTES, NONCE_BYTES,
    REQUEST_PREFIX,
};
pub use state::{MemoryStateBackend, StateBackend, StateGuard};
