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
        Ok(StateGuard::none())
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
    // It verified what it loaded: that is a fair answer for that moment.
    checking.verify_installed().unwrap();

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

// --- A28 ---------------------------------------------------------------------

#[test]
fn a_future_dated_receipt_is_reminted_when_shown() {
    let fx = fixture();
    fx.set_now(NOW + 10_000);
    fx.activate();
    let ahead = fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(ahead.created, NOW + 10_000);
    // The clock is corrected: a receipt from the future is not shown as it is.
    fx.set_now(NOW);
    let shown = fx.act.pending_receipts().unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].jti, ahead.jti);
    assert_eq!(shown[0].created, NOW);
    assert_ne!(shown[0].request.nonce, ahead.request.nonce);
    assert_eq!(request_json(&shown[0].request)["iat"], NOW);
}

#[test]
fn a_receipt_up_to_five_minutes_ahead_is_left_alone() {
    let fx = fixture();
    fx.set_now(NOW + 300);
    fx.activate();
    let ahead = fx.act.create_deactivation_receipt().unwrap();
    fx.set_now(NOW);
    assert_eq!(fx.act.pending_receipts().unwrap(), vec![ahead]);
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
