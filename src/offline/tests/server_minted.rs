//! Bundles minted by the Tamga API's own encoders
//! (`examples/gen_offline_bundle_fixtures.rs`, copied to
//! `tests/fixtures/offline/server-minted/`): the one place the inner `.lic` and
//! `.mach` files are real, so a full import runs end to end against bytes this
//! crate did not produce.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use serde_json::Value;

use super::super::state::{Pending, Sealer, StateRecord};
use super::*;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/offline/server-minted"
);

struct Minted {
    manifest: Value,
    backend: Arc<MemoryStateBackend>,
    clock: Arc<AtomicI64>,
    act: OfflineActivator,
    sealer: Sealer,
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("{key}"))
}

fn id(v: &Value, key: &str) -> Uuid {
    s(v, key).parse().unwrap()
}

impl Minted {
    fn new(device_fingerprint: Option<&str>) -> Self {
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(format!("{DIR}/manifest.json")).unwrap())
                .unwrap();
        let backend = Arc::new(MemoryStateBackend::new());
        let clock = Arc::new(AtomicI64::new(0));
        let fingerprint = device_fingerprint.unwrap_or_else(|| s(&manifest, "fingerprint"));
        let cfg = OfflineConfig::new(
            id(&manifest, "account_id"),
            id(&manifest, "product_id"),
            s(&manifest, "license_key"),
            fingerprint,
            SigningKeySet::from_public_keys([s(&manifest, "public_key_b64")]).unwrap(),
        )
        .state_backend(backend.clone())
        .clock({
            let clock = clock.clone();
            Arc::new(move || clock.load(Ordering::SeqCst))
        });
        let sealer = Sealer::new(
            s(&manifest, "license_key"),
            id(&manifest, "account_id"),
            id(&manifest, "product_id"),
            fingerprint,
        )
        .unwrap();
        Minted {
            manifest,
            backend,
            clock,
            act: OfflineActivator::new(cfg).unwrap(),
            sealer,
        }
    }

    fn case(&self, name: &str) -> &Value {
        &self.manifest["cases"][name]
    }

    /// Makes the request the case answers the pending one, as `create_request`
    /// would have (the nonce there is random, so the record is written directly).
    fn pend(&self, name: &str) {
        let case = self.case(name);
        let text = s(case, "request_text");
        assert_eq!(request_digest(text), s(case, "request_digest"));
        let kind = match s(case, "kind") {
            "activate" => RequestKind::Activate,
            _ => RequestKind::Renew,
        };
        let mut record = self
            .backend
            .snapshot()
            .map(|b| self.sealer.open(&b).unwrap())
            .unwrap_or_else(StateRecord::empty);
        let (license_id, machine_id) = match kind {
            RequestKind::Renew => (
                Some(id(&self.manifest, "license_id")),
                Some(id(&self.manifest, "machine_id")),
            ),
            _ => (None, None),
        };
        record.pending = Some(Pending {
            kind,
            nonce: s(case, "request_nonce").to_owned(),
            digest: s(case, "request_digest").to_owned(),
            created: case["iat"].as_i64().unwrap() - 5,
            text: text.to_owned(),
            license_id,
            machine_id,
        });
        self.backend.set(Some(self.sealer.seal(&record).unwrap()));
    }

    fn import(&self, name: &str) -> Result<VerifiedOffline, OfflineError> {
        let case = self.case(name);
        self.pend(name);
        self.clock
            .store(case["valid_at"].as_i64().unwrap(), Ordering::SeqCst);
        let text = std::fs::read_to_string(format!("{DIR}/{}", s(case, "bundle_file"))).unwrap();
        self.act.import_bundle(&text)
    }
}

#[test]
fn the_server_minted_activation_imports_and_verifies_at_start() {
    let m = Minted::new(None);
    let verified = m.import("activate_valid").expect("imports");
    let case = m.case("activate_valid");
    assert_eq!(verified.bundle.jti, id(case, "jti"));
    assert_eq!(verified.bundle.exp, case["exp"].as_i64());
    assert_eq!(verified.bundle.license_id, id(&m.manifest, "license_id"));
    assert_eq!(verified.bundle.machine_id, id(&m.manifest, "machine_id"));
    assert_eq!(
        m.act.status().unwrap(),
        OfflineStatus::Installed {
            expiry: case["exp"].as_i64()
        }
    );
    // A later start: the stored bundle verifies again.
    m.clock.store(
        case["valid_at"].as_i64().unwrap() + 86_400,
        Ordering::SeqCst,
    );
    let again = m.act.verify_installed().expect("verifies");
    assert_eq!(again.bundle.jti, verified.bundle.jti);
}

#[test]
fn a_server_minted_renewal_replaces_the_activation() {
    let m = Minted::new(None);
    m.import("activate_valid").unwrap();
    let renewed = m.import("renew_valid").expect("renews");
    let case = m.case("renew_valid");
    assert_eq!(renewed.bundle.jti, id(case, "jti"));
    assert_eq!(renewed.bundle.kind, RequestKind::Renew);
    assert_eq!(
        m.act.status().unwrap(),
        OfflineStatus::Installed {
            expiry: case["exp"].as_i64()
        }
    );
}

#[test]
fn a_server_minted_renewal_older_than_the_activation_is_outdated() {
    let m = Minted::new(None);
    m.import("activate_valid").unwrap();
    let err = m.import("renew_older_than_activation").unwrap_err();
    assert_eq!(code(&err), "OFFLINE_BUNDLE_OUTDATED", "{err}");
    // The activation stays installed.
    assert!(matches!(
        m.act.status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
}

#[test]
fn a_server_minted_bundle_on_another_device_is_refused() {
    let manifest = Minted::new(None).manifest;
    let other = s(&manifest, "other_fingerprint").to_owned();
    let m = Minted::new(Some(&other));
    let err = m.import("activate_wrong_fingerprint").unwrap_err();
    assert_eq!(code(&err), "FINGERPRINT_MISMATCH", "{err}");
    assert!(m.act.verify_installed().is_err());
}
