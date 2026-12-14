//! Tests of the offline module.

use super::*;

use super::import::wrap_body;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn arbitrary_bundle_text_is_refused_without_panicking(text in ".{0,400}") {
        let fx = fixture();
        fx.request(RequestKind::Activate);
        prop_assert!(fx.act.import_bundle(&text).is_err());
    }

    #[test]
    fn armoured_garbage_is_the_single_invalid_error(body in proptest::collection::vec(any::<u8>(), 0..300)) {
        let fx = fixture();
        fx.request(RequestKind::Activate);
        let text = wrap_body(&body);
        prop_assert!(matches!(fx.act.import_bundle(&text), Err(OfflineError::BundleInvalid)));
    }

    #[test]
    fn arbitrary_state_bytes_are_tampered_without_panicking(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let fx = fixture();
        fx.backend.set(Some(bytes));
        prop_assert!(matches!(fx.act.status(), Err(OfflineError::StateTampered)));
    }
}
