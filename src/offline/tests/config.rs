//! Tests of the offline module.

use std::sync::atomic::AtomicI64;
use std::sync::Arc;

use super::*;
use crate::checkout::key_set::SigningKeySet;
use crate::error::CheckoutError;
use crate::testing::TestKey;

#[test]
fn bad_configuration_is_refused_and_secrets_stay_out_of_debug() {
    let key = TestKey::generate();
    let cfg = || {
        config(
            &key,
            Arc::new(MemoryStateBackend::new()),
            Arc::new(AtomicI64::new(NOW)),
        )
    };
    for url in [
        "console.example.com",
        "https://x.test/?a=1",
        "https://x.test/#f",
        "https://x .test",
        "ftp://x.test",
    ] {
        let err = OfflineActivator::new(cfg().page_base_url(url)).unwrap_err();
        assert!(matches!(err, OfflineError::Config(_)), "{url}");
    }
    let empty_key = OfflineConfig::new(
        ACCOUNT,
        license().product_id,
        "",
        FINGERPRINT,
        SigningKeySet::default(),
    );
    assert!(matches!(
        OfflineActivator::new(empty_key),
        Err(OfflineError::Config(_))
    ));
    let debug = format!("{:?}", cfg());
    assert!(!debug.contains(&license().key) && debug.contains("redacted"));
    let act = OfflineActivator::new(cfg()).unwrap();
    assert!(!format!("{act:?}").contains(&license().key));
}

#[test]
fn error_codes_use_the_cross_sdk_names() {
    let cases: Vec<(OfflineError, Option<&str>)> = vec![
        (OfflineError::BundleInvalid, Some("OFFLINE_BUNDLE_INVALID")),
        (
            OfflineError::NoPendingRequest,
            Some("OFFLINE_NO_PENDING_REQUEST"),
        ),
        (OfflineError::NonceMismatch, Some("OFFLINE_NONCE_MISMATCH")),
        (
            OfflineError::BundleOutdated,
            Some("OFFLINE_BUNDLE_OUTDATED"),
        ),
        (OfflineError::BundleRevoked, Some("OFFLINE_BUNDLE_REVOKED")),
        (
            OfflineError::ClockRollback {
                system_now: 1,
                high_water: 2,
            },
            Some("CLOCK_ROLLBACK"),
        ),
        (OfflineError::StateTampered, Some("STATE_TAMPERED")),
        (OfflineError::StateMissing, Some("STATE_MISSING")),
        (
            OfflineError::Checkout(CheckoutError::ProductMismatch),
            Some("PRODUCT_MISMATCH"),
        ),
        (OfflineError::InvalidRequest("x"), None),
        (
            OfflineError::RequestTooLarge,
            Some("OFFLINE_REQUEST_TOO_LARGE"),
        ),
        (OfflineError::Config("x"), None),
        (OfflineError::Internal("x"), None),
    ];
    for (err, expected) in cases {
        assert_eq!(err.code(), expected, "{err}");
        assert!(!err.to_string().is_empty());
    }
}

#[test]
fn the_system_clock_is_a_clock() {
    assert!(SystemClock.now_unix() > 1_700_000_000);
    let closure = || 42i64;
    assert_eq!(Clock::now_unix(&closure), 42);
}

#[test]
fn an_internal_failure_is_not_reported_as_state_or_backend_trouble() {
    let err = OfflineError::Internal("the operating system random number generator failed");
    let text = err.to_string();
    assert!(text.contains("internally") && text.contains("random number generator"));
    assert!(err.code().is_none());
    assert!(!matches!(
        err,
        OfflineError::StateTampered | OfflineError::Backend(_)
    ));
}

#[test]
fn verify_options_naming_another_product_are_refused_not_overridden() {
    let key = TestKey::generate();
    let backend = Arc::new(MemoryStateBackend::new());
    let clock = Arc::new(AtomicI64::new(NOW));
    let product = license().product_id;
    let wrong = config(&key, backend.clone(), clock.clone()).verify_options(
        crate::checkout::options::LicenseVerifyOptions {
            expected_product_id: Some(Uuid::from_u128(0xdead)),
            ..Default::default()
        },
    );
    let err = OfflineActivator::new(wrong).unwrap_err();
    assert!(matches!(err, OfflineError::Config(_)), "{err}");
    // The same product is fine, and so is leaving it out.
    let same = config(&key, backend.clone(), clock.clone()).verify_options(
        crate::checkout::options::LicenseVerifyOptions {
            expected_product_id: Some(product),
            ..Default::default()
        },
    );
    assert!(OfflineActivator::new(same).is_ok());
}
