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
//! 1. Envelope parsed, `alg` exactly `base64+ml-dsa-87`.
//! 2. Signature over `enc` under `tamga/offline-bundle/v1` against the compiled-in
//!    keys; any failure is [`OfflineError::BundleInvalid`].
//! 3. Payload decoded; `kind` is `activate` or `renew`; account, product and
//!    fingerprint match the configuration.
//! 4. The bundle's `jti` is not tombstoned ([`OfflineError::BundleRevoked`]); a
//!    request is pending ([`OfflineError::NoPendingRequest`]) and its kind, nonce
//!    and digest equal the bundle's, compared in constant time
//!    ([`OfflineError::NonceMismatch`]).
//! 5. A renewal continues the installed bundle (same licence and machine, newer
//!    `iat`, [`OfflineError::BundleOutdated`]).
//! 6. Trusted time, with the rollback check; `iat` at most 60 seconds ahead.
//! 7. The pair verifier at the trusted time, `require_encrypted`, the expected
//!    product, this machine's fingerprint.
//! 8. State written atomically; the verified payload returned.
//!
//! # Residual risks
//!
//! The state is sealed, so editing it is detected, but a **restored older copy**
//! of the whole state file passes: it carries an older high-water mark. Keep the
//! state where a user cannot copy it back (an OS keychain through a custom
//! [`StateBackend`]) when that matters, and bound exposure with the policy's
//! `offline_ttl`.

mod activator;
mod bundle;
mod error;
mod file_backend;
mod request;
mod state;
#[cfg(test)]
mod tests;

pub use activator::{
    Clock, DeactivationReceipt, OfflineActivator, OfflineConfig, OfflineStatus, SystemClock,
    VerifiedOffline, DEFAULT_ROLLBACK_TOLERANCE_SECS, MAX_OUTSTANDING_RECEIPTS,
    MAX_ROLLBACK_TOLERANCE_SECS, MIN_ROLLBACK_TOLERANCE_SECS,
};
pub use bundle::BundleInfo;
pub use error::OfflineError;
pub use file_backend::FileStateBackend;
pub use request::{
    request_digest, MachineInfo, OfflineRequest, RequestKind, MAX_REQUEST_BYTES, NONCE_BYTES,
    REQUEST_PREFIX,
};
pub use state::{MemoryStateBackend, StateBackend};
