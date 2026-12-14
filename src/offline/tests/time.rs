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
fn rolling_the_clock_back_does_not_resurrect_an_expired_bundle() {
    let fx = fixture();
    fx.activate();
    fx.set_now(NOW + 86_400 + 600);
    let err = fx.act.verify_installed().unwrap_err();
    assert!(matches!(
        err,
        OfflineError::Checkout(CheckoutError::Expired { .. })
    ));
    // The expired verify never raised the high-water mark, so only the import's
    // bound holds; winding back by hours is rollback only past the tolerance of
    // a mark that was recorded. Record the late time, then go back:
    fx.set_now(NOW + 86_400 + 600);
    let mut record = fx.record();
    record.high_water = NOW + 86_400 + 600;
    fx.backend.set(Some(fx.sealer().seal(&record).unwrap()));
    fx.set_now(NOW + 10);
    assert!(matches!(
        fx.act.verify_installed().unwrap_err(),
        OfflineError::ClockRollback { .. }
    ));
}

#[test]
fn the_tolerance_is_configurable_and_range_checked() {
    let fx = fixture_with(|c| c.rollback_tolerance_secs(0));
    fx.activate();
    fx.set_now(NOW - 1);
    assert!(matches!(
        fx.act.verify_installed().unwrap_err(),
        OfflineError::ClockRollback { .. }
    ));
    for bad in [-1, 3_601] {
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
