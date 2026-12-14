//! The licence key never leaves through Debug, Display or an error.

use super::*;
use crate::testing::build_offline_bundle;

/// Everything printable that the module can produce, across the happy path and
/// a spread of failures.
fn everything_printed(fx: &Fx) -> Vec<String> {
    let mut out = vec![format!("{:?}", fx.act)];
    let mut take = |label: &str, text: String| out.push(format!("{label}: {text}"));

    let req = fx.request(RequestKind::Activate);
    take("request", format!("{req:?}"));
    take("pending", format!("{:?}", fx.act.pending_request()));
    let bundle = fx.bundle_for(&req, NOW);
    let verified = fx.act.import_bundle(&bundle);
    take("verified", format!("{verified:?}"));
    take("status", format!("{:?}", fx.act.status()));
    take("record", format!("{:?}", fx.record()));
    take("again", format!("{:?}", fx.act.import_bundle(&bundle)));
    for err in [
        fx.act.import_bundle("garbage").unwrap_err(),
        fx.act
            .import_bundle(&build_offline_bundle(
                &crate::testing::TestKey::generate(),
                &fx.params(&req, NOW),
            ))
            .unwrap_err(),
        fx.act
            .create_request(RequestKind::Deactivate, MachineInfo::default())
            .unwrap_err(),
    ] {
        take("error", format!("{err} / {err:?}"));
    }
    take("verify", format!("{:?}", fx.act.verify_installed()));
    let receipt = fx.act.create_deactivation_receipt();
    take("receipt", format!("{receipt:?}"));
    take("receipts", format!("{:?}", fx.act.pending_receipts()));
    take("verify after", format!("{:?}", fx.act.verify_installed()));
    out
}

#[test]
fn the_licence_key_appears_in_no_debug_display_or_error_text() {
    let fx = fixture();
    let key = license().key;
    for text in everything_printed(&fx) {
        assert!(!text.contains(&key), "the licence key leaked: {text}");
    }
    // The wrong-key and wrong-state errors carry no key either.
    let other = fixture_with(|c| c);
    other.activate();
    let mut bytes = other.backend.snapshot().unwrap();
    bytes[20] ^= 1;
    other.backend.set(Some(bytes));
    let err = other.act.status().unwrap_err();
    assert!(!format!("{err} {err:?}").contains(&key));
}

#[test]
fn the_config_debug_names_no_secret_field() {
    let fx = fixture();
    let key = license().key;
    let cfg = config(
        &fx.key,
        Arc::new(MemoryStateBackend::new()),
        Arc::new(AtomicI64::new(NOW)),
    );
    let text = format!("{cfg:?} {cfg:#?}");
    assert!(!text.contains(&key));
    assert!(text.contains("redacted"));
}
