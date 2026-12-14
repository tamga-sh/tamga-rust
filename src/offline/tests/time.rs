//! Tests of the offline module.

use std::sync::atomic::AtomicI64;
use std::sync::Arc;

use super::*;
use crate::error::CheckoutError;
use crate::testing::TestKey;

#[test]
fn the_high_water_mark_follows_verified_starts_at_most_once_a_minute() {
    let fx = fixture();
    fx.activate();
    let writes = fx.record().writes;
    fx.set_now(NOW + 30);
    fx.act.verify_installed().unwrap();
    assert_eq!(
        fx.record().writes,
        writes,
        "inside the 60 s interval nothing is written"
    );
    assert_eq!(fx.record().high_water, NOW);
    fx.set_now(NOW + 61);
    let verified = fx.act.verify_installed().unwrap();
    assert_eq!(verified.trusted_now, NOW + 61);
    assert_eq!(fx.record().high_water, NOW + 61);
    assert_eq!(fx.record().writes, writes + 1);
}

#[test]
fn winding_the_clock_back_is_clock_rollback() {
    let fx = fixture();
    fx.activate();
    fx.set_now(NOW + 4_000);
    fx.act.verify_installed().unwrap();
    // 300 s tolerance: exactly at the edge is fine, one second more is not.
    fx.set_now(NOW + 4_000 - 300);
    let verified = fx.act.verify_installed().unwrap();
    assert_eq!(
        verified.trusted_now,
        NOW + 4_000,
        "time never goes backwards"
    );
    assert_eq!(fx.act.trusted_now().unwrap(), NOW + 4_000);
    fx.set_now(NOW + 4_000 - 301);
    let err = fx.act.verify_installed().unwrap_err();
    assert!(
        matches!(err, OfflineError::ClockRollback { system_now, high_water }
            if system_now == NOW + 3_699 && high_water == NOW + 4_000),
        "{err}"
    );
    assert_eq!(code(&err), "CLOCK_ROLLBACK");
    assert!(fx.act.trusted_now().is_err());
    // Moving forward again recovers: nothing was lost.
    fx.set_now(NOW + 5_000);
    fx.act.verify_installed().unwrap();
}

#[test]
fn a_late_start_that_fails_does_not_move_the_mark_but_the_last_good_mark_still_blocks_rollback() {
    let fx = fixture();
    fx.activate();
    // A good start late in the bundle's life records the time it saw.
    let late = NOW + 86_000;
    fx.set_now(late);
    fx.act.verify_installed().unwrap();
    assert_eq!(fx.record().high_water, late);
    // Past `exp` the check fails, and a failed check records nothing.
    fx.set_now(NOW + 86_400 + 600);
    let err = fx.act.verify_installed().unwrap_err();
    assert!(matches!(
        err,
        OfflineError::Checkout(CheckoutError::Expired { .. })
    ));
    assert_eq!(fx.record().high_water, late);
    // Winding the clock back to the bundle's early life is caught by the mark
    // the last good start left, so the expired bundle is not resurrected.
    fx.set_now(NOW + 10);
    assert!(matches!(
        fx.act.verify_installed().unwrap_err(),
        OfflineError::ClockRollback { .. }
    ));
}

#[test]
fn the_tolerance_is_configurable_and_range_checked() {
    let fx = fixture_with(|c| c.rollback_tolerance_secs(60));
    fx.activate();
    fx.set_now(NOW - 60);
    fx.act.verify_installed().unwrap();
    fx.set_now(NOW - 61);
    assert!(matches!(
        fx.act.verify_installed().unwrap_err(),
        OfflineError::ClockRollback { .. }
    ));
    for bad in [-1, 0, 59, 3_601] {
        let key = TestKey::generate();
        let cfg = config(
            &key,
            Arc::new(MemoryStateBackend::new()),
            Arc::new(AtomicI64::new(NOW)),
        )
        .rollback_tolerance_secs(bad);
        assert!(
            matches!(OfflineActivator::new(cfg), Err(OfflineError::Config(_))),
            "{bad}"
        );
    }
    let key = TestKey::generate();
    let cfg = config(
        &key,
        Arc::new(MemoryStateBackend::new()),
        Arc::new(AtomicI64::new(NOW)),
    )
    .rollback_tolerance_secs(3_600);
    assert!(OfflineActivator::new(cfg).is_ok());
}

#[test]
fn trusted_now_without_state_is_the_system_clock() {
    let fx = fixture();
    assert_eq!(fx.act.trusted_now().unwrap(), NOW);
}

// --- A20: one clock reading per public call --------------------------------

/// A clock that counts how often it is read and moves one second per reading,
/// so a call that read it twice would see two different times.
fn counting_fixture() -> (Fx, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let reads = Arc::new(AtomicUsize::new(0));
    let ticking = Arc::new(AtomicI64::new(NOW));
    let (counter, time) = (reads.clone(), ticking.clone());
    let fx = fixture_with(|c| {
        c.clock(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            time.load(Ordering::SeqCst)
        }))
    });
    (fx, reads)
}

#[test]
fn every_public_call_reads_the_clock_once() {
    use std::sync::atomic::Ordering;
    let (fx, reads) = counting_fixture();
    let mut once = |name: &str, call: &mut dyn FnMut()| {
        reads.store(0, Ordering::SeqCst);
        call();
        assert_eq!(reads.load(Ordering::SeqCst), 1, "{name}");
    };
    let mut req = None;
    once("create_request(activate)", &mut || {
        req = Some(fx.request(RequestKind::Activate));
    });
    once("create_request again", &mut || {
        fx.request(RequestKind::Activate);
    });
    once("pending_request", &mut || {
        fx.act.pending_request().unwrap();
    });
    once("status", &mut || {
        fx.act.status().unwrap();
    });
    let bundle = fx.bundle_for(req.as_ref().unwrap(), NOW);
    once("import_bundle", &mut || {
        fx.act.import_bundle(&bundle).unwrap();
    });
    once("verify_installed", &mut || {
        fx.act.verify_installed().unwrap();
    });
    once("trusted_now", &mut || {
        fx.act.trusted_now().unwrap();
    });
    once("create_request(renew)", &mut || {
        fx.request(RequestKind::Renew);
    });
    once("create_deactivation_receipt", &mut || {
        fx.act.create_deactivation_receipt().unwrap();
    });
}
