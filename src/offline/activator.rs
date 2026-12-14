//! [`OfflineActivator`]: request building, bundle import, start-up
//! verification, deactivation receipts and the trusted clock.

use std::sync::{Arc, Mutex};

use uuid::Uuid;

use super::bundle::{self, BundleInfo, KeyUse, OpenedBundle};
use super::config::{OfflineConfig, MAX_ROLLBACK_TOLERANCE_SECS, MIN_ROLLBACK_TOLERANCE_SECS};
use super::error::OfflineError;
use super::file_backend::FileStateBackend;
use super::request::{self, MachineInfo, OfflineRequest, RequestInputs, RequestKind};
use super::state::{Installed, Pending, Receipt, Sealer, StateBackend, StateRecord};
use crate::checkout::license_file::VerifiedLicenseFile;
use crate::checkout::machine_file::VerifiedMachineFile;
use crate::checkout::options::{secrets_equal, LicenseVerifyOptions};
use crate::checkout::pair::verify_license_and_machine_at;
use crate::error::CheckoutError;

/// How many deactivation receipts may wait to be carried to the page.
pub const MAX_OUTSTANDING_RECEIPTS: usize = 16;
/// A pending request older than this is forgotten (the server's own freshness
/// window for a request's `iat`).
const PENDING_TTL_SECS: i64 = 30 * 24 * 60 * 60;
/// A request made this far ahead of the trusted clock is not live (it was
/// made while the clock ran ahead).
const PENDING_FUTURE_SLACK_SECS: i64 = 300;
/// A stored deactivation receipt older than this is made again when it is
/// shown: the server refuses a request older than 30 days.
const RECEIPT_REMINT_AFTER_SECS: i64 = 7 * 24 * 60 * 60;
/// A bundle may carry an `iat` this far before its request was created
/// (device clock against server clock).
const PENDING_CLOCK_SLACK_SECS: i64 = 300;
/// The SDK identifier sent in every request.
const SDK_ID: &str = concat!("tamga-rust/", env!("CARGO_PKG_VERSION"));
/// A bundle may be issued this far ahead of the trusted clock.
const ISSUED_AT_SKEW_SECS: i64 = 60;
/// The high-water mark is persisted at most this often by `verify_installed`.
const PERSIST_INTERVAL_SECS: i64 = 60;

/// A bundle that verified. Non-exhaustive: it only ever comes from the
/// activator, and gains fields without a breaking change.
///
/// ```compile_fail,E0639
/// fn forge(
///     license: tamga::checkout::license_file::VerifiedLicenseFile,
///     machine: tamga::checkout::machine_file::VerifiedMachineFile,
///     bundle: tamga::offline::BundleInfo,
/// ) -> tamga::offline::VerifiedOffline {
///     tamga::offline::VerifiedOffline { license, machine, bundle, trusted_now: 0 }
/// }
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VerifiedOffline {
    /// The verified licence file.
    pub license: VerifiedLicenseFile,
    /// The verified machine file.
    pub machine: VerifiedMachineFile,
    /// The bundle's own claims.
    pub bundle: BundleInfo,
    /// The trusted time the files were checked at.
    pub trusted_now: i64,
}

/// A deactivation request, with the id of the bundle it frees the seat of.
///
/// Non-exhaustive: it is only produced by the activator.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeactivationReceipt {
    /// The handed-back bundle's id: the key for
    /// [`OfflineActivator::clear_deactivation_receipt`].
    pub jti: Uuid,
    /// The request to carry to the page.
    pub request: OfflineRequest,
    /// When the request was made (Unix seconds, device clock). A receipt shown
    /// again after seven days is made again, so this moves forward then.
    pub created: i64,
}

/// Where an activator stands.
///
/// Non-exhaustive: a `match` needs a wildcard arm.
///
/// ```compile_fail,E0004
/// use tamga::offline::OfflineStatus as S;
/// fn f(s: S) -> u8 {
///     match s {
///         S::None => 0,
///         S::Pending(_) => 1,
///         S::Installed { .. } => 2,
///         S::Tombstoned => 3,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OfflineStatus {
    /// Nothing requested, nothing installed.
    None,
    /// A request of this kind waits for its bundle.
    Pending(RequestKind),
    /// A bundle is installed; `expiry` is its files' `exp`.
    Installed {
        /// Unix seconds; `None` for a file that never expires.
        expiry: Option<i64>,
    },
    /// The bundle was handed back and nothing else is pending; the
    /// deactivation receipt is waiting to be carried to the page. While a new
    /// request is also pending the status is [`OfflineStatus::Pending`] and the
    /// receipts are still available from [`OfflineActivator::pending_receipts`].
    Tombstoned,
}

/// Offline activation for one (account, product, machine).
///
/// Does no networking. Every method takes an in-process lock around its
/// read-modify-write of the state; use one activator per (account, product) per
/// device, the file backend does not lock across processes.
///
/// **Blocking.** The methods are synchronous and hold that lock across the
/// state backend's file I/O and, for [`OfflineActivator::import_bundle`] and
/// [`OfflineActivator::verify_installed`], across the signature checks. From
/// async code call them through `tokio::task::spawn_blocking` (or your
/// runtime's equivalent) rather than directly on an executor thread.
pub struct OfflineActivator {
    cfg: OfflineConfig,
    backend: Arc<dyn StateBackend>,
    sealer: Sealer,
    lock: Mutex<()>,
    /// Receipts made again, by bundle id: what a failed persist would
    /// otherwise lose, so a receipt is made again once per window and not on
    /// every call (A36).
    reminted: Mutex<std::collections::HashMap<Uuid, Receipt>>,
}

impl std::fmt::Debug for OfflineActivator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineActivator")
            .field("config", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl OfflineActivator {
    /// Builds an activator, refusing an unusable configuration.
    pub fn new(mut cfg: OfflineConfig) -> Result<Self, OfflineError> {
        if !(MIN_ROLLBACK_TOLERANCE_SECS..=MAX_ROLLBACK_TOLERANCE_SECS)
            .contains(&cfg.rollback_tolerance_secs)
        {
            return Err(OfflineError::Config(
                "rollback tolerance must be between 60 and 3600 seconds",
            ));
        }
        if let Some(product) = cfg.verify_options.expected_product_id {
            if product != cfg.product_id {
                return Err(OfflineError::Config(
                    "verify options expect a different product than the configuration",
                ));
            }
        }
        if cfg.license_key.is_empty() {
            return Err(OfflineError::Config("license key is empty"));
        }
        if let Some(url) = &cfg.page_base_url {
            let lower = url.to_ascii_lowercase();
            let origin_like = (lower.starts_with("https://") || lower.starts_with("http://"))
                && !url.contains(['#', '?'])
                && !url.chars().any(char::is_whitespace);
            if !origin_like {
                return Err(OfflineError::Config(
                    "page base URL must be an http(s) URL without query or fragment",
                ));
            }
        }
        let backend = match cfg.state.take() {
            Some(backend) => backend,
            None => Arc::new(
                FileStateBackend::with_default_dir(cfg.account_id, cfg.product_id).ok_or(
                    OfflineError::Config(
                        "no default state directory on this platform: pass a state backend",
                    ),
                )?,
            ),
        };
        let sealer = Sealer::new(
            &cfg.license_key,
            cfg.account_id,
            cfg.product_id,
            cfg.fingerprint.value(),
        )?;
        Ok(OfflineActivator {
            cfg,
            backend,
            sealer,
            lock: Mutex::new(()),
            reminted: Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Builds an activation or renewal request.
    ///
    /// Idempotent: while a request of the same kind is still waiting for its
    /// bundle, the same request comes back (and `machine` is ignored), so an
    /// application that calls this at every start never invalidates the request
    /// the customer is carrying to the page. A request of the other kind
    /// replaces the pending one; [`OfflineActivator::discard_pending`] drops it.
    ///
    /// `Activate` is refused with [`OfflineError::AlreadyInstalled`] while a
    /// bundle is installed (renew it, or deactivate it first).
    ///
    /// `Deactivate` is refused here: use
    /// [`OfflineActivator::create_deactivation_receipt`]. `Renew` needs an
    /// installed bundle ([`OfflineError::StateMissing`] otherwise).
    ///
    /// **Unreadable state.** An `Activate` request over a state record that
    /// fails authentication ([`OfflineError::StateTampered`]) starts from an
    /// empty record: the only way out of a corrupted or foreign file short of
    /// deleting it. That drops the rollback high-water mark and the list of
    /// handed-back bundles, so treat it as the deliberate reset it is. No other
    /// operation resets anything. Like deleting the state file, the recovery
    /// also loses the handed-back bundle ids and every outstanding deactivation
    /// receipt: a receipt that was lost this way is not on any page, so the
    /// vendor frees that seat in the console instead.
    pub fn create_request(
        &self,
        kind: RequestKind,
        machine: MachineInfo,
    ) -> Result<OfflineRequest, OfflineError> {
        if kind == RequestKind::Deactivate {
            return Err(OfflineError::InvalidRequest(
                "use create_deactivation_receipt for a deactivation",
            ));
        }
        let now = self.cfg.clock.now_unix();
        // Decide on an unlocked look first: a refusal, or the request already
        // out, needs no lock, and no directory or lock file is made for it.
        // The answer is as fresh as that read: a request handed out just as
        // another writer consumed it is refused at import
        // (`OFFLINE_NO_PENDING_REQUEST`), never accepted twice.
        {
            let _guard = self.guard();
            if let (_, RequestPlan::Existing(request)) = self.plan_request(kind, now)? {
                return Ok(request);
            }
        }
        let _guard = self.writer()?;
        let (mut record, plan) = self.plan_request(kind, now)?;
        let (license_id, machine_id) = match plan {
            RequestPlan::Existing(request) => return Ok(request),
            RequestPlan::Fresh {
                license_id,
                machine_id,
            } => (license_id, machine_id),
        };
        let request = self.build(kind, license_id, machine_id, &machine, now)?;
        record.pending = Some(Pending {
            kind,
            nonce: request.nonce.clone(),
            digest: request.digest.clone(),
            created: now,
            text: request.text.clone(),
            license_id,
            machine_id,
        });
        self.save(record)?;
        Ok(request)
    }

    /// Loads the record and decides what `create_request(kind)` does with it:
    /// refuse, hand out the request already out, or make a new one.
    fn plan_request(
        &self,
        kind: RequestKind,
        now: i64,
    ) -> Result<(StateRecord, RequestPlan), OfflineError> {
        let record = match self.load() {
            Ok(record) => record.unwrap_or_else(StateRecord::empty),
            Err(OfflineError::StateTampered) if kind == RequestKind::Activate => {
                StateRecord::empty()
            }
            Err(err) => return Err(err),
        };
        // An activation over an installed bundle would strand its seat: the
        // old machine record would stay on the server with nothing to free it.
        if kind == RequestKind::Activate && record.installed.is_some() {
            return Err(OfflineError::AlreadyInstalled);
        }
        let (license_id, machine_id) = match kind {
            RequestKind::Renew => {
                let installed = record
                    .installed
                    .as_ref()
                    .ok_or(OfflineError::StateMissing)?;
                (Some(installed.license_id), Some(installed.machine_id))
            }
            _ => (self.cfg.license_id, None),
        };
        if let Some(pending) = live_pending(&record, now) {
            if pending.kind == kind
                && pending.license_id == license_id
                && pending.machine_id == machine_id
            {
                let request = self.rebuild(pending.kind, &pending.text, &pending.nonce);
                return Ok((record, RequestPlan::Existing(request)));
            }
        }
        Ok((
            record,
            RequestPlan::Fresh {
                license_id,
                machine_id,
            },
        ))
    }

    /// The activation or renewal request still waiting for its bundle, if any,
    /// exactly as it was handed out. A deactivation receipt is not a pending
    /// request: see [`OfflineActivator::pending_receipts`].
    pub fn pending_request(&self) -> Result<Option<OfflineRequest>, OfflineError> {
        let _guard = self.guard();
        let now = self.cfg.clock.now_unix();
        Ok(self.load()?.and_then(|record| {
            live_pending(&record, now).map(|p| self.rebuild(p.kind, &p.text, &p.nonce))
        }))
    }

    /// Forgets the pending request, for example because the customer gave up
    /// on it. A bundle that answers it is refused afterwards
    /// ([`OfflineError::NoPendingRequest`]). Does nothing without one.
    pub fn discard_pending(&self) -> Result<(), OfflineError> {
        // Look first: with nothing to forget no lock is taken and no
        // directory is made.
        {
            let _guard = self.guard();
            if self.load()?.is_none_or(|record| record.pending.is_none()) {
                return Ok(());
            }
        }
        let _guard = self.writer()?;
        if let Some(mut record) = self.load()? {
            if record.pending.take().is_some() {
                self.save(record)?;
            }
        }
        Ok(())
    }

    /// Imports the bundle the page returned.
    ///
    /// A successful import also removes every outstanding deactivation receipt
    /// for the bundle's machine id (in the same locked write): the device is
    /// no longer handed back, so such a receipt must not be submitted. Receipts
    /// of other machine ids stay.
    ///
    /// The order is strict and nothing of the bundle is decoded before its
    /// signature verified against the compiled-in keys. See the module docs of
    /// [`crate::offline`] for the error each step maps to.
    pub fn import_bundle(&self, bundle_text: &str) -> Result<VerifiedOffline, OfflineError> {
        let opened = bundle::open(bundle_text, &self.cfg.trusted_keys, KeyUse::Import)?;
        self.check_identity(&opened)?;
        // With no state at all nothing can be answered, and nothing is written
        // (so no directory or lock file is made for a refusal).
        if self.load()?.is_none() {
            return Err(OfflineError::NoPendingRequest);
        }
        let _guard = self.writer()?;
        let system_now = self.cfg.clock.now_unix();
        let mut record = self.load()?.unwrap_or_else(StateRecord::empty);
        let info = &opened.info;
        self.check_answers_pending(&record, info, system_now)?;
        if info.kind == RequestKind::Activate && record.installed.is_some() {
            return Err(OfflineError::AlreadyInstalled);
        }
        self.check_continuity(&record, &opened)?;
        // No rollback check against the stored mark here: a fresh bundle signed
        // by the issuer is better evidence of the time than a mark a wrong
        // clock may have inflated, and importing one is how a device recovers
        // from a stuck CLOCK_ROLLBACK. The bundle's own `iat` is therefore the
        // floor of the time its files are checked at.
        // The one check that still looks at the device clock: a bundle issued
        // ahead of it means the device is behind, and only the user can fix
        // that. Everything else is checked at `max(system, iat)`.
        if info.iat > system_now.saturating_add(ISSUED_AT_SKEW_SECS) {
            return Err(CheckoutError::FileNotYetValid { iat: info.iat }.into());
        }
        let trusted = system_now.max(info.iat);
        let verified = self.verify_files(&opened, trusted)?;
        record.installed = Some(Installed {
            bundle: opened.canonical.clone(),
            jti: info.jti,
            iat: info.iat,
            exp: info.exp,
            license_id: info.license_id,
            machine_id: info.machine_id,
        });
        record.pending = None;
        // A receipt says "this device disabled itself"; this bundle makes that
        // false for its machine, so the receipt must not be submittable. The
        // receipts of other machines stay. Same write, same lock.
        record
            .receipts
            .retain(|receipt| receipt.machine_id != info.machine_id);
        // May go down: see above.
        record.high_water = trusted;
        self.save(record)?;
        Ok(verified)
    }

    /// The bundle must answer the pending request, and must not be one that was
    /// handed back.
    fn check_answers_pending(
        &self,
        record: &StateRecord,
        info: &BundleInfo,
        now: i64,
    ) -> Result<(), OfflineError> {
        // Ahead of the pending check so that a bundle handed back through a
        // deactivation receipt reports REVOKED, which the pending check would
        // otherwise always pre-empt (the receipt is the pending request).
        if record.tombstones.contains(&info.jti) {
            return Err(OfflineError::BundleRevoked);
        }
        let pending = live_pending(record, now).ok_or(OfflineError::NoPendingRequest)?;
        if pending.kind != info.kind
            || !secrets_equal(&pending.nonce, &info.request_nonce)
            || !secrets_equal(&pending.digest, &info.request_digest)
            // A bundle cannot answer a request made after it was issued.
            || info.iat < pending.created.saturating_sub(PENDING_CLOCK_SLACK_SECS)
        {
            return Err(OfflineError::NonceMismatch);
        }
        Ok(())
    }

    /// Verifies the installed bundle. Call it at every start.
    ///
    /// Nothing is cached between calls: each one opens and authenticates the
    /// state, verifies the envelope signature and both files' signatures
    /// (ML-DSA-87) and decrypts both files. That is a few milliseconds
    /// (hardware-dependent), cheap enough for a start-up check; keep the returned [`VerifiedOffline`] instead of calling it per
    /// operation, and call it again when the clock may have moved far.
    ///
    /// Re-checks the signature, the identity and the pair at the trusted time,
    /// and moves the high-water mark forward (persisted at most once a minute).
    /// A persistence failure is returned: continuing without it would silently
    /// weaken the rollback protection.
    pub fn verify_installed(&self) -> Result<VerifiedOffline, OfflineError> {
        let system_now = self.cfg.clock.now_unix();
        let (mut verified, raise) = {
            let _guard = self.guard();
            let record = self.load()?.ok_or(OfflineError::StateMissing)?;
            let verified = self.verify_record(&record, system_now)?;
            (
                verified,
                system_now >= record.high_water.saturating_add(PERSIST_INTERVAL_SECS),
            )
        };
        if raise {
            // Never write back the record verified above: another writer may
            // have changed it since. Re-load under the lock, re-check what is
            // about to be reported, and only raise the mark on that record
            // (A27, A34).
            let _guard = self.writer()?;
            let mut fresh = self.load()?.ok_or(OfflineError::StateMissing)?;
            let jti = verified.bundle.jti;
            if fresh.tombstones.contains(&jti) {
                return Err(OfflineError::BundleRevoked);
            }
            match fresh.installed.as_ref().map(|i| i.jti) {
                Some(installed) if installed == jti => {}
                // A renewal landed meanwhile: verify what is installed now,
                // once, and report that (A34b). What is verified is `fresh`
                // itself, read under the lock, so it cannot change again before
                // it is saved: there is no second retry (A34c). A backend that
                // opted out of locking with `StateGuard::none()` has no such
                // guarantee, and a lost update there is the opt-out's price.
                Some(_) => verified = self.verify_record(&fresh, system_now)?,
                None => return Err(OfflineError::StateMissing),
            }
            if system_now >= fresh.high_water.saturating_add(PERSIST_INTERVAL_SECS) {
                fresh.high_water = fresh.high_water.max(system_now);
                self.save(fresh)?;
            }
        }
        Ok(verified)
    }

    /// Verifies the bundle `record` holds, at the trusted time.
    fn verify_record(
        &self,
        record: &StateRecord,
        system_now: i64,
    ) -> Result<VerifiedOffline, OfflineError> {
        let installed = record
            .installed
            .as_ref()
            .ok_or(OfflineError::StateMissing)?;
        if record.tombstones.contains(&installed.jti) {
            return Err(OfflineError::BundleRevoked);
        }
        let trusted = self.trusted_from(record, system_now)?;
        let opened = bundle::open(&installed.bundle, &self.cfg.trusted_keys, KeyUse::Installed)?;
        self.check_identity(&opened)?;
        if opened.info.iat > trusted.saturating_add(ISSUED_AT_SKEW_SECS) {
            return Err(CheckoutError::FileNotYetValid {
                iat: opened.info.iat,
            }
            .into());
        }
        self.verify_files(&opened, trusted)
    }

    /// Hands the seat back: removes the installed bundle, remembers its id so it
    /// cannot be re-imported, and returns the deactivation receipt to carry to
    /// the page. The state is written before the receipt is returned, so a
    /// crash in between leaves the licence disabled locally, the safe
    /// direction. A renewal request waiting for this seat is dropped.
    ///
    /// With a bundle installed this always makes a **new** receipt, keyed by
    /// the bundle's id, and appends it to the outstanding ones: replacing an
    /// undelivered receipt would strand the seat it frees. With nothing
    /// installed it returns the most recent outstanding receipt again (so a
    /// receipt lost on its way to the page can be shown again), else
    /// [`OfflineError::StateMissing`]. At most [`MAX_OUTSTANDING_RECEIPTS`] can
    /// be outstanding; one more fails with [`OfflineError::ReceiptLimit`] and
    /// leaves the installed bundle alone until one is cleared with
    /// [`OfflineActivator::clear_deactivation_receipt`].
    pub fn create_deactivation_receipt(&self) -> Result<DeactivationReceipt, OfflineError> {
        let system_now = self.cfg.clock.now_unix();
        // Nothing installed: showing the receipt again is a listing, which
        // never needs the lock to be able to answer (A36b).
        let unlocked = {
            let _guard = self.guard();
            self.load()?.ok_or(OfflineError::StateMissing)?
        };
        if unlocked.installed.is_none() {
            return self
                .shown_receipts(unlocked, system_now)
                .into_iter()
                .next_back()
                .ok_or(OfflineError::StateMissing);
        }
        let _guard = self.writer()?;
        let now = system_now;
        let mut record = self.load()?.ok_or(OfflineError::StateMissing)?;
        let Some(installed) = record.installed.take() else {
            // Handed back by another writer while this one waited. The lock is
            // held here, so the receipts are made again under it, not behind a
            // second `writer()`.
            return self
                .shown_receipts_locked(record, system_now)
                .into_iter()
                .next_back()
                .ok_or(OfflineError::StateMissing);
        };
        if record.receipts.len() >= MAX_OUTSTANDING_RECEIPTS {
            return Err(OfflineError::ReceiptLimit);
        }
        let request = self.build(
            RequestKind::Deactivate,
            Some(installed.license_id),
            Some(installed.machine_id),
            &MachineInfo::default(),
            now,
        )?;
        record.tombstone(installed.jti);
        // A renewal waiting for the seat just handed back can never complete.
        if record
            .pending
            .as_ref()
            .is_some_and(|p| p.kind == RequestKind::Renew)
        {
            record.pending = None;
        }
        let receipt = Receipt {
            jti: installed.jti,
            nonce: request.nonce.clone(),
            digest: request.digest.clone(),
            created: now,
            text: request.text.clone(),
            license_id: installed.license_id,
            machine_id: installed.machine_id,
        };
        let shown = self.receipt_of(&receipt);
        record.receipts.push(receipt);
        self.save(record)?;
        Ok(shown)
    }

    /// Every deactivation receipt that has not been cleared yet, oldest first,
    /// to show again. A receipt older than seven days is made again first
    /// (fresh nonce and time, the same bundle, stored): the server refuses a
    /// request older than 30 days, so a receipt is never shown stale. Pending
    /// activation and renewal requests are not re-made, a bundle for their nonce
    /// may be on its way.
    pub fn pending_receipts(&self) -> Result<Vec<DeactivationReceipt>, OfflineError> {
        let system_now = self.cfg.clock.now_unix();
        let record = {
            let _guard = self.guard();
            match self.load()? {
                Some(record) => record,
                None => return Ok(Vec::new()),
            }
        };
        Ok(self.shown_receipts(record, system_now))
    }

    /// The receipts of `record` as they are shown, made again where they are
    /// stale or from the future. Persisting the made-again ones is best effort
    /// and needs the lock; when the lock cannot be taken, or the save fails,
    /// the list is still returned, made again in memory and with nothing
    /// written, because a receipt frees a seat and must never be hidden by a
    /// storage problem (A36, A36b).
    fn shown_receipts(&self, record: StateRecord, system_now: i64) -> Vec<DeactivationReceipt> {
        let trusted = system_now.max(record.high_water);
        if !record
            .receipts
            .iter()
            .any(|r| receipt_needs_remint(r, trusted))
        {
            return record.receipts.iter().map(|r| self.receipt_of(r)).collect();
        }
        match self.writer() {
            Ok(_guard) => self.shown_receipts_locked(record, system_now),
            Err(_) => {
                let mut shown = record;
                self.remint_stale_receipts(&mut shown, trusted);
                shown.receipts.iter().map(|r| self.receipt_of(r)).collect()
            }
        }
    }

    /// [`Self::shown_receipts`] for a caller that already holds the write
    /// lock: it never locks again (the lock is not re-entrant). The record is
    /// re-loaded, and what was made again is saved only when that re-load found
    /// a record; if it found none, or failed, the snapshot is made again in
    /// memory and nothing is written, so a reset state is never resurrected.
    fn shown_receipts_locked(
        &self,
        snapshot: StateRecord,
        system_now: i64,
    ) -> Vec<DeactivationReceipt> {
        match self.load() {
            Ok(Some(mut fresh)) => {
                let trusted = system_now.max(fresh.high_water);
                if self.remint_stale_receipts(&mut fresh, trusted) {
                    let _ = self.save(fresh.clone());
                }
                fresh.receipts.iter().map(|r| self.receipt_of(r)).collect()
            }
            _ => {
                let mut shown = snapshot;
                let trusted = system_now.max(shown.high_water);
                self.remint_stale_receipts(&mut shown, trusted);
                shown.receipts.iter().map(|r| self.receipt_of(r)).collect()
            }
        }
    }

    /// Makes every receipt older than seven days, or dated more than five
    /// minutes ahead of the trusted time, again (fresh nonce and time, same
    /// bundle, licence and machine). Returns whether any changed. A receipt
    /// that cannot be made again stays as it is: it is still shown.
    fn remint_stale_receipts(&self, record: &mut StateRecord, trusted: i64) -> bool {
        let mut changed = false;
        let mut cache = self
            .reminted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for receipt in &mut record.receipts {
            if !receipt_needs_remint(receipt, trusted) {
                continue;
            }
            let again = match cache.get(&receipt.jti) {
                Some(kept)
                    if !receipt_needs_remint(kept, trusted)
                        && kept.license_id == receipt.license_id
                        && kept.machine_id == receipt.machine_id =>
                {
                    kept.clone()
                }
                // One that cannot be made again (the system's random number
                // generator failed) is shown as it is.
                _ => self
                    .build(
                        RequestKind::Deactivate,
                        Some(receipt.license_id),
                        Some(receipt.machine_id),
                        &MachineInfo::default(),
                        trusted,
                    )
                    .ok()
                    .map(|request| Receipt {
                        nonce: request.nonce,
                        digest: request.digest,
                        text: request.text,
                        created: trusted,
                        ..receipt.clone()
                    })
                    .unwrap_or(receipt.clone()),
            };
            cache.insert(receipt.jti, again.clone());
            *receipt = again;
            changed = true;
        }
        changed
    }

    /// Whether any deactivation receipt is still waiting to be carried to the
    /// page, whatever [`OfflineActivator::status`] says (a new activation may
    /// be installed or pending while it is).
    pub fn receipt_outstanding(&self) -> Result<bool, OfflineError> {
        let _guard = self.guard();
        Ok(self
            .load()?
            .is_some_and(|record| !record.receipts.is_empty()))
    }

    /// Drops the receipt of the bundle `jti` once the page accepted it. Does
    /// nothing for an id that has no outstanding receipt. The bundle stays
    /// revoked either way.
    pub fn clear_deactivation_receipt(&self, jti: Uuid) -> Result<(), OfflineError> {
        {
            let _guard = self.guard();
            if self
                .load()?
                .is_none_or(|record| record.receipts.iter().all(|r| r.jti != jti))
            {
                return Ok(());
            }
        }
        let _guard = self.writer()?;
        if let Some(mut record) = self.load()? {
            let before = record.receipts.len();
            record.receipts.retain(|r| r.jti != jti);
            if record.receipts.len() != before {
                self.save(record)?;
            }
        }
        Ok(())
    }

    /// `max(system clock, high-water mark)`. Fails with
    /// [`OfflineError::ClockRollback`] when the system clock trails the
    /// high-water mark by more than the tolerance. With no stored state the
    /// system clock is the trusted time.
    pub fn trusted_now(&self) -> Result<i64, OfflineError> {
        let _guard = self.guard();
        let system_now = self.cfg.clock.now_unix();
        match self.load()? {
            Some(record) => self.trusted_from(&record, system_now),
            None => Ok(system_now),
        }
    }

    /// Where the activator stands.
    pub fn status(&self) -> Result<OfflineStatus, OfflineError> {
        let _guard = self.guard();
        let now = self.cfg.clock.now_unix();
        let Some(record) = self.load()? else {
            return Ok(OfflineStatus::None);
        };
        if record
            .installed
            .as_ref()
            .is_some_and(|installed| record.tombstones.contains(&installed.jti))
        {
            return Err(OfflineError::BundleRevoked);
        }
        let pending = live_pending(&record, now);
        Ok(match (&record.installed, pending) {
            (Some(installed), _) => OfflineStatus::Installed {
                expiry: installed.exp,
            },
            (None, Some(p)) => OfflineStatus::Pending(p.kind),
            (None, None) if !record.receipts.is_empty() => OfflineStatus::Tombstoned,
            (None, None) => OfflineStatus::None,
        })
    }

    /// The process lock plus the backend's own exclusive lock: held from the
    /// re-load of a record to the moment its changed copy is stored, so two
    /// writers never overwrite each other's update (A27).
    fn writer(&self) -> Result<WriteGuard<'_>, OfflineError> {
        // The backend's lock first, so a thread waiting for another writer
        // waits there, once, under that lock's own deadline; the process
        // mutex then only ever waits for a reader's short look.
        let backend = self.backend.lock()?;
        let process = self.guard();
        Ok(WriteGuard {
            _process: process,
            _backend: backend,
        })
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn load(&self) -> Result<Option<StateRecord>, OfflineError> {
        match self.backend.load() {
            Ok(Some(bytes)) => self.sealer.open(&bytes).map(Some),
            Ok(None) => Ok(None),
            // The backend's way of saying "something is there but it cannot be
            // a record" (oversized, a symlink, not a file).
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                Err(OfflineError::StateTampered)
            }
            Err(err) => Err(err.into()),
        }
    }

    fn save(&self, mut record: StateRecord) -> Result<(), OfflineError> {
        record.writes = record.writes.saturating_add(1);
        let sealed = self.sealer.seal(&record)?;
        self.backend.store(&sealed)?;
        Ok(())
    }

    fn build(
        &self,
        kind: RequestKind,
        license_id: Option<Uuid>,
        machine_id: Option<Uuid>,
        machine: &MachineInfo,
        iat: i64,
    ) -> Result<OfflineRequest, OfflineError> {
        let nonce = request::new_nonce()?;
        request::encode(
            &RequestInputs {
                kind,
                account_id: self.cfg.account_id,
                product_id: self.cfg.product_id,
                license_id,
                machine_id,
                fingerprint: self.cfg.fingerprint.value(),
                descriptor: self.cfg.fingerprint.descriptor(),
                machine,
                nonce: &nonce,
                iat,
                sdk: SDK_ID,
            },
            self.cfg.page_base_url.as_deref(),
        )
    }

    fn receipt_of(&self, receipt: &Receipt) -> DeactivationReceipt {
        DeactivationReceipt {
            jti: receipt.jti,
            request: self.rebuild(RequestKind::Deactivate, &receipt.text, &receipt.nonce),
            created: receipt.created,
        }
    }

    fn rebuild(&self, kind: RequestKind, text: &str, nonce: &str) -> OfflineRequest {
        request::wrap(
            kind,
            text.to_owned(),
            nonce,
            self.cfg.account_id,
            self.cfg.fingerprint.value(),
            self.cfg.page_base_url.as_deref(),
        )
    }

    /// Account, product and fingerprint of the bundle against the configuration.
    fn check_identity(&self, opened: &OpenedBundle) -> Result<(), OfflineError> {
        // Another account's or product's bundle is a bundle this build was not
        // made for: the one opaque answer, as the signature step gives (A37).
        if opened.account_id != self.cfg.account_id || opened.product_id != self.cfg.product_id {
            return Err(OfflineError::BundleInvalid);
        }
        if !secrets_equal(&opened.fingerprint, self.cfg.fingerprint.value()) {
            return Err(CheckoutError::FingerprintMismatch.into());
        }
        Ok(())
    }

    /// A renewal continues the installed bundle; an activation answers the
    /// configured licence, if one is configured.
    fn check_continuity(
        &self,
        record: &StateRecord,
        opened: &OpenedBundle,
    ) -> Result<(), OfflineError> {
        let info = &opened.info;
        if info.kind == RequestKind::Renew {
            let installed = record
                .installed
                .as_ref()
                // A renewal of nothing: the same answer as asking for one.
                .ok_or(OfflineError::StateMissing)?;
            if installed.license_id != info.license_id
                || installed.machine_id != info.machine_id
                || info.iat <= installed.iat
            {
                return Err(OfflineError::BundleOutdated);
            }
        }
        if let Some(license_id) = self.cfg.license_id {
            if license_id != info.license_id {
                return Err(CheckoutError::LicenseMismatch.into());
            }
        }
        Ok(())
    }

    fn trusted_from(&self, record: &StateRecord, system_now: i64) -> Result<i64, OfflineError> {
        if system_now.saturating_add(self.cfg.rollback_tolerance_secs) < record.high_water {
            return Err(OfflineError::ClockRollback {
                system_now,
                high_water: record.high_water,
            });
        }
        Ok(system_now.max(record.high_water))
    }

    /// Step 7: the existing pair verifier at the trusted time, then the checks
    /// that tie the signed envelope to the files it carries.
    fn verify_files(
        &self,
        opened: &OpenedBundle,
        trusted_now: i64,
    ) -> Result<VerifiedOffline, OfflineError> {
        let options = LicenseVerifyOptions {
            expected_product_id: Some(self.cfg.product_id),
            require_encrypted: true,
            ..self.cfg.verify_options.clone()
        };
        let pair = verify_license_and_machine_at(
            &opened.license_file,
            &opened.machine_file,
            &self.cfg.license_key,
            self.cfg.fingerprint.value(),
            &self.cfg.trusted_keys,
            &options,
            trusted_now,
        )?;
        let info = &opened.info;
        if pair.license.license.id != info.license_id
            || pair.machine.machine.id != info.machine_id
            || pair.machine.claims.exp != info.exp
        {
            return Err(OfflineError::BundleInvalid);
        }
        Ok(VerifiedOffline {
            license: pair.license,
            machine: pair.machine,
            bundle: info.clone(),
            trusted_now,
        })
    }
}

/// What `create_request` does with the record it found.
enum RequestPlan {
    /// The request already out is handed out again.
    Existing(OfflineRequest),
    /// A new request is made for these ids.
    Fresh {
        license_id: Option<Uuid>,
        machine_id: Option<Uuid>,
    },
}

/// A receipt older than seven days, or dated more than five minutes ahead.
fn receipt_needs_remint(receipt: &Receipt, now: i64) -> bool {
    now.saturating_sub(receipt.created) > RECEIPT_REMINT_AFTER_SECS
        || receipt.created > now.saturating_add(PENDING_FUTURE_SLACK_SECS)
}

/// Both locks of a write. Fields drop in order, so the process mutex (taken
/// last) is released first and the backend's lock last.
struct WriteGuard<'a> {
    _process: std::sync::MutexGuard<'a, ()>,
    _backend: super::state::StateGuard<'a>,
}

/// The pending request, unless it is older than [`PENDING_TTL_SECS`] or was
/// made more than [`PENDING_FUTURE_SLACK_SECS`] ahead of the trusted time.
fn live_pending(record: &StateRecord, system_now: i64) -> Option<&Pending> {
    let trusted = system_now.max(record.high_water);
    record.pending.as_ref().filter(|p| {
        p.created <= trusted.saturating_add(PENDING_FUTURE_SLACK_SECS)
            && trusted.saturating_sub(p.created) <= PENDING_TTL_SECS
    })
}
