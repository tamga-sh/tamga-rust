//! A26-A29: tombstones on every read, no lost updates, receipts of the future,
//! canonical storage.

use std::sync::Mutex;

use super::*;
use crate::testing::OfflineBundleParams;

/// A backend over `inner` that runs a hook the first time it is locked: the
/// point between `verify_installed`'s verification and its write-back, where
/// another writer can get in.
struct Interleaving {
    inner: Arc<MemoryStateBackend>,
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl StateBackend for Interleaving {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }

    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.inner.store(bytes)
    }

    fn lock(&self) -> std::io::Result<StateGuard<'_>> {
        let hook = self.hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        // The memory backend's own lock: a real, non-reentrant one, so a
        // writer that locks twice shows up as a hang, not as a pass.
        self.inner.lock()
    }
}

fn activator_over(
    key: &TestKey,
    backend: Arc<dyn StateBackend>,
    clock: &Arc<AtomicI64>,
) -> OfflineActivator {
    OfflineActivator::new(config(key, backend, clock.clone())).unwrap()
}

fn install(key: &TestKey, act: &OfflineActivator, iat: i64) -> (VerifiedOffline, String) {
    let req = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let params = OfflineBundleParams::answering(
        &req.text,
        LicensePayload::issued_at(iat),
        MachinePayload::issued_at(iat),
        iat,
    );
    let bundle = build_offline_bundle(key, &params);
    (act.import_bundle(&bundle).unwrap(), bundle)
}

// --- A26 ---------------------------------------------------------------------

#[test]
fn an_installed_bundle_that_is_tombstoned_is_revoked_on_every_read() {
    let fx = fixture();
    let (verified, _) = fx.activate();
    // A lost update brought the bundle back next to its tombstone.
    let mut record = fx.record();
    record.tombstone(verified.bundle.jti);
    fx.backend.set(Some(fx.sealer().seal(&record).unwrap()));
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "OFFLINE_BUNDLE_REVOKED"
    );
    assert_eq!(
        code(&fx.act.status().unwrap_err()),
        "OFFLINE_BUNDLE_REVOKED"
    );
}

// --- A27 ---------------------------------------------------------------------

#[test]
fn verify_installed_never_writes_back_a_stale_record() {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let memory = Arc::new(MemoryStateBackend::new());
    let other = Arc::new(activator_over(&key, memory.clone(), &clock));
    let (verified, _) = install(&key, &other, NOW);

    // The start-up check runs a minute later and wants to move the mark; just
    // before it writes, the other writer hands the seat back.
    clock.store(NOW + 120, Ordering::SeqCst);
    let interleaving = Arc::new(Interleaving {
        inner: memory.clone(),
        hook: Mutex::new(Some(Box::new({
            let other = other.clone();
            move || {
                other.create_deactivation_receipt().unwrap();
            }
        }))),
    });
    let checking = activator_over(&key, interleaving, &clock);
    // The bundle was handed back while the check was between its verification
    // and its write-back: it must not report success for it (A34).
    let err = checking.verify_installed().unwrap_err();
    assert_eq!(code(&err), "OFFLINE_BUNDLE_REVOKED", "{err}");

    let sealer = Sealer::new(&license().key, ACCOUNT, license().product_id, FINGERPRINT).unwrap();
    let record = sealer.open(&memory.snapshot().unwrap()).unwrap();
    assert!(record.installed.is_none(), "the deactivation survived");
    assert_eq!(record.tombstones, vec![verified.bundle.jti]);
    assert_eq!(record.receipts.len(), 1, "the receipt survived");
    assert_eq!(record.receipts[0].jti, verified.bundle.jti);
}

#[test]
fn verify_installed_only_raises_the_mark_on_the_fresh_record() {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let memory = Arc::new(MemoryStateBackend::new());
    let other = Arc::new(activator_over(&key, memory.clone(), &clock));
    install(&key, &other, NOW);
    clock.store(NOW + 120, Ordering::SeqCst);
    // Between verification and write-back another writer raises the mark
    // further (a renewal installed later in time).
    let sealer = Sealer::new(&license().key, ACCOUNT, license().product_id, FINGERPRINT).unwrap();
    let interleaving = Arc::new(Interleaving {
        inner: memory.clone(),
        hook: Mutex::new(Some(Box::new({
            let memory = memory.clone();
            let sealer =
                Sealer::new(&license().key, ACCOUNT, license().product_id, FINGERPRINT).unwrap();
            move || {
                let mut record = sealer.open(&memory.snapshot().unwrap()).unwrap();
                record.high_water = NOW + 5_000;
                memory.set(Some(sealer.seal(&record).unwrap()));
            }
        }))),
    });
    let checking = activator_over(&key, interleaving, &clock);
    // The system clock is behind the raised mark by more than the tolerance
    // only after the fact; this call still succeeds and must not lower it.
    checking.verify_installed().unwrap();
    let record = sealer.open(&memory.snapshot().unwrap()).unwrap();
    assert_eq!(record.high_water, NOW + 5_000, "a mark is only ever raised");
}

#[test]
fn every_writer_takes_the_backend_lock_around_its_update() {
    // Counts how often the backend's lock is taken by each write path.
    struct Counting {
        inner: MemoryStateBackend,
        locks: std::sync::atomic::AtomicUsize,
    }
    impl StateBackend for Counting {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            self.inner.load()
        }
        fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.inner.store(bytes)
        }
        fn lock(&self) -> std::io::Result<StateGuard<'_>> {
            self.locks.fetch_add(1, Ordering::SeqCst);
            self.inner.lock()
        }
    }
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let counting = Arc::new(Counting {
        inner: MemoryStateBackend::new(),
        locks: std::sync::atomic::AtomicUsize::new(0),
    });
    let act = activator_over(&key, counting.clone(), &clock);
    let taken = || counting.locks.load(Ordering::SeqCst);

    // Reads take none.
    assert_eq!(act.status().unwrap(), OfflineStatus::None);
    assert_eq!(taken(), 0);

    install(&key, &act, NOW);
    assert!(taken() >= 2, "create_request and import_bundle each lock");

    let before = taken();
    act.create_deactivation_receipt().unwrap();
    assert!(taken() > before, "the receipt locks");
    let before = taken();
    let jti = act.pending_receipts().unwrap()[0].jti;
    assert_eq!(taken(), before, "showing a fresh receipt is a read");
    act.clear_deactivation_receipt(jti).unwrap();
    assert!(taken() > before, "clearing locks");
    let before = taken();
    act.create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    act.discard_pending().unwrap();
    assert!(taken() >= before + 2);
}

// --- A28 / A36 ---------------------------------------------------------------

/// Seeds `receipt.created` directly: the mark stays where it was.
fn receipt_created_at(fx: &super::Fx, created: i64) -> DeactivationReceipt {
    fx.activate();
    let made = fx.act.create_deactivation_receipt().unwrap();
    let mut record = fx.record();
    record.receipts[0].created = created;
    fx.backend.set(Some(fx.sealer().seal(&record).unwrap()));
    made
}

#[test]
fn a_future_dated_receipt_is_reminted_when_shown() {
    let fx = fixture();
    let before = receipt_created_at(&fx, NOW + 10_000);
    let shown = fx.act.pending_receipts().unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].jti, before.jti);
    assert_eq!(shown[0].created, NOW);
    assert_ne!(shown[0].request.nonce, before.request.nonce);
    assert_eq!(request_json(&shown[0].request)["iat"], NOW);
    // And it was stored: the next listing shows the same one.
    assert_eq!(fx.act.pending_receipts().unwrap(), shown);
}

#[test]
fn a_receipt_up_to_five_minutes_ahead_is_left_alone() {
    let fx = fixture();
    let before = receipt_created_at(&fx, NOW + 300);
    let shown = fx.act.pending_receipts().unwrap();
    assert_eq!(shown[0].request.nonce, before.request.nonce);
}

#[test]
fn a_receipt_is_judged_and_made_against_the_trusted_time_not_the_system_clock() {
    // The mark is ahead of a clock that was set back: the receipt stamped
    // between them is neither future nor stale for the trusted time.
    let fx = fixture();
    fx.set_now(NOW + 10_000);
    fx.activate();
    let made = fx.act.create_deactivation_receipt().unwrap();
    fx.set_now(NOW);
    assert_eq!(fx.act.pending_receipts().unwrap(), vec![made]);
}

/// Wraps a backend whose stores can be made to fail.
struct Failing {
    inner: Arc<MemoryStateBackend>,
    fail: std::sync::atomic::AtomicBool,
    /// Makes `lock` fail, as a read-only directory or a lock timeout does.
    lock_fails: std::sync::atomic::AtomicBool,
}

impl StateBackend for Failing {
    fn lock(&self) -> std::io::Result<StateGuard<'_>> {
        if self.lock_fails.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("read-only file system"));
        }
        Ok(StateGuard::none())
    }
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("disk full"));
        }
        self.inner.store(bytes)
    }
}

#[test]
fn a_receipt_made_again_is_shown_even_when_it_cannot_be_saved_and_made_once_per_window() {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let memory = Arc::new(MemoryStateBackend::new());
    let failing = Arc::new(Failing {
        inner: memory.clone(),
        fail: std::sync::atomic::AtomicBool::new(false),
        lock_fails: std::sync::atomic::AtomicBool::new(false),
    });
    let act = activator_over(&key, failing.clone(), &clock);
    install(&key, &act, NOW);
    let first = act.create_deactivation_receipt().unwrap();
    clock.store(NOW + 8 * 24 * 3600, Ordering::SeqCst);
    failing.fail.store(true, Ordering::SeqCst);

    let shown = act.pending_receipts().unwrap();
    assert_eq!(shown.len(), 1);
    assert_ne!(shown[0].request.nonce, first.request.nonce, "made again");
    assert_eq!(shown[0].created, NOW + 8 * 24 * 3600);
    // Nothing could be saved, yet the next call shows the same one.
    assert_eq!(act.pending_receipts().unwrap(), shown);
    assert_eq!(act.create_deactivation_receipt().unwrap(), shown[0]);

    // Once the disk is back it is stored, still the same receipt.
    failing.fail.store(false, Ordering::SeqCst);
    assert_eq!(act.pending_receipts().unwrap(), shown);
    assert_eq!(act.pending_receipts().unwrap(), shown);
    let sealer = Sealer::new(&license().key, ACCOUNT, license().product_id, FINGERPRINT).unwrap();
    let stored = sealer.open(&memory.snapshot().unwrap()).unwrap();
    assert_eq!(stored.receipts[0].nonce, shown[0].request.nonce);
}

// --- A29 ---------------------------------------------------------------------

#[test]
fn the_installed_bundle_is_stored_canonically() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let bundle = fx.bundle_for(&req, NOW);
    // Unsigned padding: an unknown envelope member and odd whitespace.
    let padded = {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        let body: String = bundle
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>();
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&B64.decode(body).unwrap()).unwrap();
        envelope["padding"] = serde_json::Value::String("x".repeat(200_000));
        format!(
            "{}\n\n  {}\n{}\n\n\n",
            super::super::bundle::PEM_HEADER,
            B64.encode(serde_json::to_vec(&envelope).unwrap()),
            super::super::bundle::PEM_FOOTER
        )
    };
    assert!(padded.len() > 200_000);
    fx.act.import_bundle(&padded).unwrap();

    let stored = fx.record().installed.unwrap().bundle;
    assert!(
        stored.len() < bundle.len() + 64,
        "stored {} bytes for a {} byte bundle",
        stored.len(),
        bundle.len()
    );
    assert!(!stored.contains("padding"));
    assert!(stored.starts_with(super::super::bundle::PEM_HEADER));
    assert!(stored
        .lines()
        .all(|l| l.len() <= 64 || l.starts_with("-----")));
    // And it still verifies from the stored form.
    fx.act.verify_installed().unwrap();
    // Importing the canonical form stores the same text.
    assert_eq!(fx.record().installed.unwrap().bundle, stored);
}

// --- A33 ---------------------------------------------------------------------

type Edit = fn(&mut serde_json::Value);

/// The envelope of `bundle`, rebuilt with `edit` applied to its members.
fn rebuilt(bundle: &str, edit: impl FnOnce(&mut serde_json::Value)) -> String {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    let body: String = bundle.lines().filter(|l| !l.starts_with("-----")).collect();
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&B64.decode(body).unwrap()).unwrap();
    edit(&mut envelope);
    format!(
        "{}\n{}\n{}",
        super::super::bundle::PEM_HEADER,
        B64.encode(serde_json::to_vec(&envelope).unwrap()),
        super::super::bundle::PEM_FOOTER
    )
}

#[test]
fn a_signature_or_payload_in_another_spelling_is_refused() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let bundle = fx.bundle_for(&req, NOW);
    let spellings: [(&str, Edit); 4] = [
        ("newline in sig", |e| {
            let sig = e["sig"].as_str().unwrap().to_owned();
            e["sig"] = format!("{}\n{}", &sig[..40], &sig[40..]).into();
        }),
        ("trailing whitespace in sig", |e| {
            let sig = e["sig"].as_str().unwrap().to_owned();
            e["sig"] = format!("{sig}\n").into();
        }),
        ("padding bits in sig", |e| {
            // The last data character carries unused bits; setting one keeps
            // the decoded bytes the same under a lenient decoder.
            let mut sig = e["sig"].as_str().unwrap().to_owned();
            let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let at = sig.trim_end_matches('=').len() - 1;
            let last = sig.as_bytes()[at] as char;
            let bumped = alphabet
                .chars()
                .nth(alphabet.find(last).unwrap() ^ 1)
                .unwrap();
            sig.replace_range(at..=at, &bumped.to_string());
            e["sig"] = sig.into();
        }),
        ("newline in enc", |e| {
            let enc = e["enc"].as_str().unwrap().to_owned();
            e["enc"] = format!("{}\n{}", &enc[..40], &enc[40..]).into();
        }),
    ];
    for (name, edit) in spellings {
        let err = fx.act.import_bundle(&rebuilt(&bundle, edit)).unwrap_err();
        assert_eq!(code(&err), "OFFLINE_BUNDLE_INVALID", "{name}");
    }
    // The untouched bundle still imports, so the refusals were the spelling.
    fx.act.import_bundle(&rebuilt(&bundle, |_| {})).unwrap();
}

// --- A34 ---------------------------------------------------------------------

#[test]
fn a_record_that_vanishes_or_changes_under_the_check_is_never_reported_as_fine() {
    for wipe in [true, false] {
        let key = TestKey::generate();
        let clock = Arc::new(AtomicI64::new(NOW));
        let memory = Arc::new(MemoryStateBackend::new());
        let other = activator_over(&key, memory.clone(), &clock);
        install(&key, &other, NOW);
        clock.store(NOW + 120, Ordering::SeqCst);
        let sealer =
            Sealer::new(&license().key, ACCOUNT, license().product_id, FINGERPRINT).unwrap();
        let interleaving = Arc::new(Interleaving {
            inner: memory.clone(),
            hook: Mutex::new(Some(Box::new({
                let memory = memory.clone();
                move || {
                    if wipe {
                        memory.set(None);
                    } else {
                        let mut record = sealer.open(&memory.snapshot().unwrap()).unwrap();
                        record.installed = None;
                        memory.set(Some(sealer.seal(&record).unwrap()));
                    }
                }
            }))),
        });
        let err = activator_over(&key, interleaving, &clock)
            .verify_installed()
            .unwrap_err();
        assert_eq!(code(&err), "STATE_MISSING", "wipe={wipe}");
        assert_eq!(memory.snapshot().is_none(), wipe, "no record from nothing");
    }
}

// --- A34b --------------------------------------------------------------------

#[test]
fn a_renewal_that_lands_during_the_check_is_verified_and_reported_instead() {
    let key = TestKey::from_seed(&[7u8; crate::testing::SEED_LEN]);
    let clock = Arc::new(AtomicI64::new(NOW));
    let memory = Arc::new(MemoryStateBackend::new());
    let other = Arc::new(activator_over(&key, memory.clone(), &clock));
    let (first, _) = install(&key, &other, NOW);
    clock.store(NOW + 120, Ordering::SeqCst);

    let interleaving = Arc::new(Interleaving {
        inner: memory.clone(),
        hook: Mutex::new(Some(Box::new({
            let other = other.clone();
            let key = TestKey::from_seed(&[7u8; crate::testing::SEED_LEN]);
            move || {
                let request = other
                    .create_request(RequestKind::Renew, MachineInfo::default())
                    .unwrap();
                let params = OfflineBundleParams::answering(
                    &request.text,
                    LicensePayload::issued_at(NOW + 100),
                    MachinePayload::issued_at(NOW + 100),
                    NOW + 100,
                );
                other
                    .import_bundle(&build_offline_bundle(&key, &params))
                    .unwrap();
            }
        }))),
    });
    let checking = activator_over(&key, interleaving, &clock);
    let verified = checking.verify_installed().unwrap();
    assert_ne!(
        verified.bundle.jti, first.bundle.jti,
        "the renewal is what is reported"
    );
    let sealer = Sealer::new(&license().key, ACCOUNT, license().product_id, FINGERPRINT).unwrap();
    let stored = sealer.open(&memory.snapshot().unwrap()).unwrap();
    assert_eq!(stored.installed.unwrap().jti, verified.bundle.jti);
}

// --- the write paths against a record that changes before they lock ----------

/// An activator over a backend whose first lock runs `hook`, with a record
/// installed and a receipt outstanding for it.
fn raced(
    hook: impl FnOnce(&Arc<MemoryStateBackend>) + Send + 'static,
) -> (OfflineActivator, Uuid, Arc<AtomicI64>) {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let memory = Arc::new(MemoryStateBackend::new());
    let setup = activator_over(&key, memory.clone(), &clock);
    install(&key, &setup, NOW);
    let jti = setup.create_deactivation_receipt().unwrap().jti;
    setup
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let interleaving = Arc::new(Interleaving {
        inner: memory.clone(),
        hook: Mutex::new(Some(Box::new(move || hook(&memory)))),
    });
    let act = activator_over(&key, interleaving, &clock);
    (act, jti, clock)
}

fn sealer() -> Sealer {
    Sealer::new(&license().key, ACCOUNT, license().product_id, FINGERPRINT).unwrap()
}

#[test]
fn discarding_what_another_writer_already_discarded_changes_nothing() {
    let (act, _, _) = raced(|memory| {
        let mut record = sealer().open(&memory.snapshot().unwrap()).unwrap();
        record.pending = None;
        memory.set(Some(sealer().seal(&record).unwrap()));
    });
    assert!(matches!(act.status().unwrap(), OfflineStatus::Pending(_)));
    act.discard_pending().unwrap();
    // Only the receipt is left: nothing was written over the other writer's
    // change.
    assert_eq!(act.status().unwrap(), OfflineStatus::Tombstoned);
}

#[test]
fn discarding_when_the_record_vanished_meanwhile_is_a_no_op() {
    let (act, _, _) = raced(|memory| memory.set(None));
    act.discard_pending().unwrap();
    assert_eq!(act.status().unwrap(), OfflineStatus::None);
}

#[test]
fn clearing_a_receipt_another_writer_cleared_or_a_record_that_vanished_is_a_no_op() {
    let (act, jti, _) = raced(|memory| {
        let mut record = sealer().open(&memory.snapshot().unwrap()).unwrap();
        record.receipts.clear();
        memory.set(Some(sealer().seal(&record).unwrap()));
    });
    act.clear_deactivation_receipt(jti).unwrap();
    assert!(!act.receipt_outstanding().unwrap());

    let (act, jti, _) = raced(|memory| memory.set(None));
    act.clear_deactivation_receipt(jti).unwrap();
    assert_eq!(act.status().unwrap(), OfflineStatus::None);
}

#[test]
fn a_listing_still_shows_the_receipts_it_saw_when_the_record_vanishes_before_the_lock() {
    let (act, _, clock) = raced(|memory| memory.set(None));
    // Age the receipt past seven days so the listing has to lock.
    clock.store(NOW + 8 * 24 * 3600, Ordering::SeqCst);
    // The receipt this process saw is shown, made again in memory: a listing
    // never hides one because the record changed under it.
    let shown = act.pending_receipts().unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].created, NOW + 8 * 24 * 3600);
}

// --- A36b / RSEC-L1 / RSEC-L2 ------------------------------------------------

fn failing_lock_activator() -> (
    OfflineActivator,
    Arc<Failing>,
    Arc<MemoryStateBackend>,
    Arc<AtomicI64>,
    TestKey,
) {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let memory = Arc::new(MemoryStateBackend::new());
    let failing = Arc::new(Failing {
        inner: memory.clone(),
        fail: std::sync::atomic::AtomicBool::new(false),
        lock_fails: std::sync::atomic::AtomicBool::new(false),
    });
    let act = activator_over(&key, failing.clone(), &clock);
    (act, failing, memory, clock, key)
}

#[test]
fn receipts_are_listed_made_again_in_memory_when_the_lock_cannot_be_taken() {
    let (act, failing, memory, clock, key) = failing_lock_activator();
    install(&key, &act, NOW);
    let first = act.create_deactivation_receipt().unwrap();
    clock.store(NOW + 8 * 24 * 3600, Ordering::SeqCst);
    failing.lock_fails.store(true, Ordering::SeqCst);
    let stored_before = memory.snapshot();

    let shown = act.pending_receipts().unwrap();
    assert_eq!(shown.len(), 1);
    assert_ne!(shown[0].request.nonce, first.request.nonce, "made again");
    assert_eq!(memory.snapshot(), stored_before, "nothing was written");
    // The same receipt again, and the same through re-showing the last one.
    assert_eq!(act.pending_receipts().unwrap(), shown);
    assert_eq!(act.create_deactivation_receipt().unwrap(), shown[0]);
    assert_eq!(memory.snapshot(), stored_before);
}

#[test]
fn a_fresh_receipt_is_shown_without_ever_asking_for_the_lock() {
    let (act, failing, _, _, key) = failing_lock_activator();
    install(&key, &act, NOW);
    let made = act.create_deactivation_receipt().unwrap();
    failing.lock_fails.store(true, Ordering::SeqCst);
    assert_eq!(act.pending_receipts().unwrap(), vec![made.clone()]);
    assert_eq!(act.create_deactivation_receipt().unwrap(), made);
}

#[test]
fn refusals_and_the_request_already_out_never_need_the_lock() {
    let (act, failing, _, _, key) = failing_lock_activator();
    // Nothing installed: renewing nothing is STATE_MISSING, whatever the lock.
    failing.lock_fails.store(true, Ordering::SeqCst);
    let err = act
        .create_request(RequestKind::Renew, MachineInfo::default())
        .unwrap_err();
    assert_eq!(code(&err), "STATE_MISSING");
    failing.lock_fails.store(false, Ordering::SeqCst);

    let first = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    failing.lock_fails.store(true, Ordering::SeqCst);
    // The request out is handed out again with the lock unavailable.
    let again = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    assert_eq!(again.nonce, first.nonce);
    // A new kind of request does need it, and says so.
    failing.lock_fails.store(false, Ordering::SeqCst);
    let req = act.pending_request().unwrap().unwrap();
    let params = OfflineBundleParams::answering(
        &req.text,
        LicensePayload::issued_at(NOW),
        MachinePayload::issued_at(NOW),
        NOW,
    );
    act.import_bundle(&build_offline_bundle(&key, &params))
        .unwrap();
    failing.lock_fails.store(true, Ordering::SeqCst);
    let err = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap_err();
    assert_eq!(code(&err), "OFFLINE_ALREADY_INSTALLED");
}

#[test]
fn a_reader_is_not_held_up_by_a_writer_waiting_for_the_backend_lock() {
    // The writer waits on the backend's lock before it takes the process mutex,
    // so a status read answers at once while it waits (RSEC-L2).
    struct Slow {
        inner: MemoryStateBackend,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        waiting: std::sync::mpsc::SyncSender<()>,
    }
    impl StateBackend for Slow {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            self.inner.load()
        }
        fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.inner.store(bytes)
        }
        fn lock(&self) -> std::io::Result<StateGuard<'_>> {
            let _ = self.waiting.send(());
            let _ = self.release.lock().unwrap().recv();
            Ok(StateGuard::none())
        }
    }
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (waiting_tx, waiting_rx) = std::sync::mpsc::sync_channel(1);
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let act = Arc::new(activator_over(
        &key,
        Arc::new(Slow {
            inner: MemoryStateBackend::new(),
            release: Mutex::new(release_rx),
            waiting: waiting_tx,
        }),
        &clock,
    ));
    let writer = {
        let act = act.clone();
        std::thread::spawn(move || {
            act.create_request(RequestKind::Activate, MachineInfo::default())
                .unwrap()
        })
    };
    waiting_rx.recv().unwrap();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    {
        let act = act.clone();
        std::thread::spawn(move || {
            let _ = done_tx.send(act.status());
        });
    }
    let status = done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the read waited for the writer");
    assert_eq!(status.unwrap(), OfflineStatus::None);
    release_tx.send(()).unwrap();
    writer.join().unwrap();
}

#[test]
fn a_request_another_writer_made_while_this_one_waited_is_handed_out() {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let memory = Arc::new(MemoryStateBackend::new());
    let other = Arc::new(activator_over(&key, memory.clone(), &clock));
    let made = Arc::new(Mutex::new(None));
    let interleaving = Arc::new(Interleaving {
        inner: memory,
        hook: Mutex::new(Some(Box::new({
            let (other, made) = (other.clone(), made.clone());
            move || {
                *made.lock().unwrap() = Some(
                    other
                        .create_request(RequestKind::Activate, MachineInfo::default())
                        .unwrap(),
                );
            }
        }))),
    });
    let mine = activator_over(&key, interleaving, &clock)
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    // Not a second request that would strand the first.
    assert_eq!(mine.nonce, made.lock().unwrap().as_ref().unwrap().nonce);
}

#[test]
fn a_seat_handed_back_by_another_writer_while_this_one_waited_shows_that_receipt() {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let memory = Arc::new(MemoryStateBackend::new());
    let other = Arc::new(activator_over(&key, memory.clone(), &clock));
    install(&key, &other, NOW);
    let made = Arc::new(Mutex::new(None));
    let interleaving = Arc::new(Interleaving {
        inner: memory,
        hook: Mutex::new(Some(Box::new({
            let (other, made) = (other.clone(), made.clone());
            move || *made.lock().unwrap() = Some(other.create_deactivation_receipt().unwrap())
        }))),
    });
    let mine = activator_over(&key, interleaving, &clock)
        .create_deactivation_receipt()
        .unwrap();
    assert_eq!(&mine, made.lock().unwrap().as_ref().unwrap());
}

#[test]
fn only_the_receipts_that_need_it_are_made_again() {
    let fx = fixture();
    fx.activate();
    let first = fx.act.create_deactivation_receipt().unwrap();
    // A second seat, handed back later.
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW + 1);
    params.jti = Uuid::from_u128(77);
    params.machine.id = Uuid::from_u128(78);
    fx.act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap();
    let second = fx.act.create_deactivation_receipt().unwrap();
    let mut record = fx.record();
    record.receipts[0].created = NOW - 8 * 24 * 3600;
    fx.backend.set(Some(fx.sealer().seal(&record).unwrap()));
    let shown = fx.act.pending_receipts().unwrap();
    assert_eq!(shown.len(), 2);
    assert_ne!(shown[0].request.nonce, first.request.nonce, "the stale one");
    assert_eq!(shown[1], second, "the fresh one is left alone");
}

/// Runs `work` on its own thread and fails, rather than hangs, when it does not
/// finish in time: a lock taken twice by one thread never returns.
fn within_a_few_seconds<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    rx.recv_timeout(std::time::Duration::from_secs(3))
        .expect("the call did not return: it locked the backend twice")
}

#[test]
fn a_stale_receipt_for_a_seat_handed_back_while_this_one_waited_does_not_lock_twice() {
    let key = TestKey::generate();
    let clock = Arc::new(AtomicI64::new(NOW));
    let memory = Arc::new(MemoryStateBackend::new());
    let other = Arc::new(activator_over(&key, memory.clone(), &clock));
    install(&key, &other, NOW);
    let made = Arc::new(Mutex::new(None));
    let interleaving = Arc::new(Interleaving {
        inner: memory.clone(),
        hook: Mutex::new(Some(Box::new({
            let (other, made, memory) = (other.clone(), made.clone(), memory.clone());
            move || {
                *made.lock().unwrap() = Some(other.create_deactivation_receipt().unwrap());
                // That receipt was made a long time ago.
                let mut record = sealer().open(&memory.snapshot().unwrap()).unwrap();
                record.receipts[0].created = NOW - 8 * 24 * 3600;
                memory.set(Some(sealer().seal(&record).unwrap()));
            }
        }))),
    });
    let mine = activator_over(&key, interleaving, &clock);
    let shown = within_a_few_seconds(move || mine.create_deactivation_receipt().unwrap());
    let first = made.lock().unwrap().clone().unwrap();
    assert_eq!(shown.jti, first.jti);
    assert_ne!(shown.request.nonce, first.request.nonce, "made again");
    // And stored, once.
    let stored = sealer().open(&memory.snapshot().unwrap()).unwrap();
    assert_eq!(stored.receipts[0].nonce, shown.request.nonce);
}
