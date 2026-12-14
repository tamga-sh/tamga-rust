//! The error type of the offline activation module.

use crate::error::CheckoutError;

/// Why an offline activation step failed.
///
/// The names in [`OfflineError::code`] are the cross-SDK ones (plan §3.4). They
/// never travel on the wire.
///
/// Non-exhaustive: new failure modes can be added in a minor release, so a
/// `match` needs a wildcard arm.
///
/// Every variant listed and still refused, because another crate cannot
/// know the list is complete:
///
/// ```compile_fail,E0004
/// use tamga::offline::OfflineError as E;
/// fn name(err: E) -> u8 {
///     match err {
///         E::BundleInvalid | E::NoPendingRequest | E::NonceMismatch | E::BundleOutdated
///         | E::BundleRevoked | E::ClockRollback { .. } | E::StateTampered
///         | E::StateMissing | E::ReceiptLimit | E::AlreadyInstalled | E::Checkout(_) | E::InvalidRequest(_) | E::RequestTooLarge | E::Config(_)
///         | E::Internal(_) | E::Backend(_) => 1,
///     }
/// }
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OfflineError {
    /// The bundle is not a genuine bundle for this build: format, `alg`,
    /// signature, signing key and payload shape all land here, one error on
    /// purpose, so a forgery cannot learn which check it failed
    /// (`OFFLINE_BUNDLE_INVALID`).
    #[error("offline bundle is invalid (OFFLINE_BUNDLE_INVALID)")]
    BundleInvalid,
    /// No request is waiting for an answer: nothing was requested, the answer
    /// was already imported, or the request was replaced
    /// (`OFFLINE_NO_PENDING_REQUEST`).
    #[error("no offline request is pending (OFFLINE_NO_PENDING_REQUEST)")]
    NoPendingRequest,
    /// The bundle answers another request than the pending one
    /// (`OFFLINE_NONCE_MISMATCH`).
    #[error("bundle does not answer the pending request (OFFLINE_NONCE_MISMATCH)")]
    NonceMismatch,
    /// A renewal that is not newer than the installed bundle, or that is for
    /// another licence or machine (`OFFLINE_BUNDLE_OUTDATED`).
    #[error("bundle is not newer than the installed one (OFFLINE_BUNDLE_OUTDATED)")]
    BundleOutdated,
    /// The bundle was handed back through a deactivation receipt
    /// (`OFFLINE_BUNDLE_REVOKED`).
    #[error("bundle was deactivated on this device (OFFLINE_BUNDLE_REVOKED)")]
    BundleRevoked,
    /// The system clock is behind the highest time this device has seen by more
    /// than the configured tolerance (`CLOCK_ROLLBACK`). The application
    /// decides what to do; nothing is verified meanwhile.
    #[error(
        "system clock ({system_now}) is behind the trusted high-water mark ({high_water}) (CLOCK_ROLLBACK)"
    )]
    ClockRollback {
        /// The system clock reading, Unix seconds.
        system_now: i64,
        /// The highest time this device has seen, Unix seconds.
        high_water: i64,
    },
    /// The sealed state record failed authentication or is malformed
    /// (`STATE_TAMPERED`). Recover with a new activation request: the server
    /// adopts the same machine, so no seat is lost. A wrong licence key or
    /// fingerprint in the configuration fails authentication the same way and
    /// cannot be told from damage: check the configuration before recovering,
    /// because recovery drops the rollback mark and any outstanding receipt.
    #[error("offline state record is corrupt or was modified (STATE_TAMPERED)")]
    StateTampered,
    /// There is nothing installed on this device (`STATE_MISSING`): no record,
    /// or a record with no bundle in it, as after a deactivation receipt.
    #[error("no offline activation is installed (STATE_MISSING)")]
    StateMissing,
    /// The pair verifier refused the bundle's files, or the files do not match
    /// what was requested. Carries the existing checklist error of `docs/sdk.md`
    /// §18 (expired, suspended, fingerprint mismatch, ...).
    #[error(transparent)]
    Checkout(#[from] CheckoutError),
    /// The request would not be accepted by the server, or does not fit the
    /// QR-code budget. Names the problem, never a value.
    #[error("invalid offline request: {0}")]
    InvalidRequest(&'static str),
    /// The built request is longer than the 1536 bytes a QR code and the
    /// server's parser allow (`OFFLINE_REQUEST_TOO_LARGE`). An SDK-only name:
    /// it never travels on the wire and is not the server's
    /// `OFFLINE_REQUEST_INVALID`. Shorten the machine name, hostname or
    /// platform.
    #[error("offline request is longer than 1536 bytes (OFFLINE_REQUEST_TOO_LARGE)")]
    RequestTooLarge,
    /// Too many deactivation receipts are waiting to be carried to the page;
    /// the installed bundle was left alone. Clear one first
    /// (`OFFLINE_RECEIPT_LIMIT`).
    #[error("too many outstanding deactivation receipts (OFFLINE_RECEIPT_LIMIT)")]
    ReceiptLimit,
    /// A bundle is already installed, so another activation would strand its
    /// seat. Renew it, or deactivate it first (`OFFLINE_ALREADY_INSTALLED`).
    #[error("a bundle is already installed; renew it or deactivate it first (OFFLINE_ALREADY_INSTALLED)")]
    AlreadyInstalled,
    /// Something that cannot fail in practice did: encoding the state record,
    /// the operating system's random number generator, the AEAD. Never a
    /// statement about the stored state or the backend.
    #[error("offline activation failed internally: {0}")]
    Internal(&'static str),
    /// The activator's configuration is unusable.
    #[error("invalid offline configuration: {0}")]
    Config(&'static str),
    /// The state backend failed to read or write.
    #[error("offline state backend failed: {0}")]
    Backend(#[from] std::io::Error),
}

impl OfflineError {
    /// The cross-SDK error name, for the variants that have one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            OfflineError::BundleInvalid => Some("OFFLINE_BUNDLE_INVALID"),
            OfflineError::NoPendingRequest => Some("OFFLINE_NO_PENDING_REQUEST"),
            OfflineError::NonceMismatch => Some("OFFLINE_NONCE_MISMATCH"),
            OfflineError::BundleOutdated => Some("OFFLINE_BUNDLE_OUTDATED"),
            OfflineError::BundleRevoked => Some("OFFLINE_BUNDLE_REVOKED"),
            OfflineError::ClockRollback { .. } => Some("CLOCK_ROLLBACK"),
            OfflineError::StateTampered => Some("STATE_TAMPERED"),
            OfflineError::StateMissing => Some("STATE_MISSING"),
            OfflineError::ReceiptLimit => Some("OFFLINE_RECEIPT_LIMIT"),
            OfflineError::AlreadyInstalled => Some("OFFLINE_ALREADY_INSTALLED"),
            OfflineError::RequestTooLarge => Some("OFFLINE_REQUEST_TOO_LARGE"),
            OfflineError::Checkout(err) => err.code(),
            _ => None,
        }
    }
}

/// `map_err` adapter for the failures that cannot be the caller's doing (the
/// random number generator, an encoder): one [`OfflineError::Internal`].
pub(crate) fn internal<E>(what: &'static str) -> impl FnOnce(E) -> OfflineError {
    move |_| OfflineError::Internal(what)
}

pub(crate) const RNG_FAILED: &str = "the operating system random number generator failed";

#[cfg(test)]
mod internal_tests {
    use super::*;

    #[test]
    fn the_internal_adapter_discards_the_cause_and_keeps_the_what() {
        let err = internal::<std::io::Error>("encoder")(std::io::Error::other("secret detail"));
        assert!(matches!(err, OfflineError::Internal("encoder")));
        assert!(!err.to_string().contains("secret"));
    }
}
