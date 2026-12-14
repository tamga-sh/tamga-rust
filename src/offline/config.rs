//! [`OfflineConfig`], the clock abstraction and the limits a configuration is
//! checked against.

use std::sync::Arc;

use uuid::Uuid;
use zeroize::Zeroizing;

use super::state::StateBackend;
use crate::checkout::key_set::SigningKeySet;
use crate::checkout::license_file::unix_now;
use crate::checkout::options::LicenseVerifyOptions;
use crate::fingerprint::FingerprintInput;

/// Default tolerance for a system clock behind the high-water mark.
pub const DEFAULT_ROLLBACK_TOLERANCE_SECS: i64 = 300;
/// The smallest tolerance a configuration may ask for: less would turn
/// ordinary clock adjustments (NTP steps, DST bugs) into `CLOCK_ROLLBACK`.
pub const MIN_ROLLBACK_TOLERANCE_SECS: i64 = 60;
/// The largest tolerance a configuration may ask for.
pub const MAX_ROLLBACK_TOLERANCE_SECS: i64 = 3600;

/// A source of "now" in Unix seconds. Inject one in tests; any
/// `Fn() -> i64 + Send + Sync` closure is a clock.
pub trait Clock: Send + Sync {
    /// The current time, Unix seconds.
    fn now_unix(&self) -> i64;
}

/// The operating system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        unix_now()
    }
}

impl<F: Fn() -> i64 + Send + Sync> Clock for F {
    fn now_unix(&self) -> i64 {
        self()
    }
}

/// Configuration of an [`OfflineActivator`](super::OfflineActivator).
///
/// `trusted_keys` must be the public keys compiled into your build, never keys
/// fetched at runtime (the trust-anchor rule of [`SigningKeySet`]).
pub struct OfflineConfig {
    pub(super) account_id: Uuid,
    pub(super) product_id: Uuid,
    pub(super) license_key: Zeroizing<String>,
    pub(super) fingerprint: FingerprintInput,
    pub(super) trusted_keys: SigningKeySet,
    pub(super) license_id: Option<Uuid>,
    pub(super) state: Option<Arc<dyn StateBackend>>,
    pub(super) page_base_url: Option<String>,
    pub(super) rollback_tolerance_secs: i64,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) verify_options: LicenseVerifyOptions,
}

impl std::fmt::Debug for OfflineConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineConfig")
            .field("account_id", &self.account_id)
            .field("product_id", &self.product_id)
            .field("license_key", &"<redacted>")
            .field("page_base_url", &self.page_base_url)
            .field("rollback_tolerance_secs", &self.rollback_tolerance_secs)
            .finish_non_exhaustive()
    }
}

impl OfflineConfig {
    /// A configuration with the defaults: the platform's default
    /// [`FileStateBackend`](super::FileStateBackend) directory, the system clock, a 300 second rollback
    /// tolerance and no page URL.
    ///
    /// `fingerprint` is this machine's fingerprint, the same value an online
    /// activation would send (a `&str`, or the result of
    /// `fingerprint::hardware::detect`).
    pub fn new(
        account_id: Uuid,
        product_id: Uuid,
        license_key: impl Into<String>,
        fingerprint: impl Into<FingerprintInput>,
        trusted_keys: SigningKeySet,
    ) -> Self {
        OfflineConfig {
            account_id,
            product_id,
            license_key: Zeroizing::new(license_key.into()),
            fingerprint: fingerprint.into(),
            trusted_keys,
            license_id: None,
            state: None,
            page_base_url: None,
            rollback_tolerance_secs: DEFAULT_ROLLBACK_TOLERANCE_SECS,
            clock: Arc::new(SystemClock),
            verify_options: LicenseVerifyOptions::default(),
        }
    }

    /// The licence's id, sent in `activate` requests. Optional when the page is
    /// used with the licence key; required for a vendor-assisted flow.
    #[must_use]
    pub fn license_id(mut self, license_id: Uuid) -> Self {
        self.license_id = Some(license_id);
        self
    }

    /// Where the sealed state lives. Default: [`FileStateBackend`](super::FileStateBackend) in the
    /// platform's default directory (an error on iOS/Android, where the
    /// application must supply one).
    #[must_use]
    pub fn state_backend(mut self, backend: Arc<dyn StateBackend>) -> Self {
        self.state = Some(backend);
        self
    }

    /// The console origin, for example `https://console.example.com`. Requests
    /// then carry a ready-made page URL.
    #[must_use]
    pub fn page_base_url(mut self, url: impl Into<String>) -> Self {
        self.page_base_url = Some(url.into());
        self
    }

    /// How far the system clock may trail the highest time seen before
    /// `CLOCK_ROLLBACK` (60 to 3600 seconds, default 300).
    #[must_use]
    pub fn rollback_tolerance_secs(mut self, secs: i64) -> Self {
        self.rollback_tolerance_secs = secs;
        self
    }

    /// A clock other than the system's, for tests.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Extra requirements for the bundle's licence file (expected policies,
    /// entitlements, `require_expiry`, ...). `require_encrypted` is always
    /// forced (an offline bundle is always encrypted) and the expected product
    /// is this configuration's: options that name a different product are
    /// refused by [`OfflineActivator::new`](super::OfflineActivator::new) rather than silently overridden.
    #[must_use]
    pub fn verify_options(mut self, options: LicenseVerifyOptions) -> Self {
        self.verify_options = options;
        self
    }
}
