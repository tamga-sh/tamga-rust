//! Behavioural tests of the offline module, built on the test signer. Wire-format
//! interop is pinned separately by the vector tests in `tests/`.

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::Value;
use uuid::Uuid;

use super::state::{Sealer, StateRecord};
use super::*;
use crate::checkout::key_set::SigningKeySet;
use crate::checkout::options::LicenseVerifyOptions;
use crate::crypto::ml_dsa::Context;
use crate::error::CheckoutError;
use crate::testing::{
    build_offline_bundle, offline_bundle_armour, offline_bundle_from_json, LicensePayload,
    MachinePayload, OfflineBundleParams, TestKey,
};

const NOW: i64 = 1_800_000_000;
const ACCOUNT: Uuid = Uuid::from_u128(0x01936f2a_0000_7000_8000_000000000004);
const FINGERPRINT: &str = "fp-unit-test-1";

struct Fx {
    key: TestKey,
    backend: Arc<MemoryStateBackend>,
    clock: Arc<AtomicI64>,
    act: OfflineActivator,
}

fn license() -> LicensePayload {
    LicensePayload::issued_at(NOW)
}

fn config(
    fx_key: &TestKey,
    backend: Arc<dyn StateBackend>,
    clock: Arc<AtomicI64>,
) -> OfflineConfig {
    let lic = license();
    OfflineConfig::new(
        ACCOUNT,
        lic.product_id,
        lic.key,
        FINGERPRINT,
        SigningKeySet::from_public_keys([fx_key.public_b64()]).unwrap(),
    )
    .state_backend(backend)
    .clock(Arc::new(move || clock.load(Ordering::SeqCst)))
}

fn fixture_with(tweak: impl FnOnce(OfflineConfig) -> OfflineConfig) -> Fx {
    let key = TestKey::generate();
    let backend = Arc::new(MemoryStateBackend::new());
    let clock = Arc::new(AtomicI64::new(NOW));
    let cfg = tweak(config(&key, backend.clone(), clock.clone()));
    Fx {
        act: OfflineActivator::new(cfg).unwrap(),
        key,
        backend,
        clock,
    }
}

fn fixture() -> Fx {
    fixture_with(|c| c)
}

impl Fx {
    fn set_now(&self, t: i64) {
        self.clock.store(t, Ordering::SeqCst);
    }

    fn sealer(&self) -> Sealer {
        Sealer::new(&license().key, ACCOUNT, license().product_id, FINGERPRINT)
    }

    fn record(&self) -> StateRecord {
        self.sealer()
            .open(&self.backend.snapshot().expect("a record"))
            .unwrap()
    }

    fn params(&self, req: &OfflineRequest, iat: i64) -> OfflineBundleParams {
        OfflineBundleParams::answering(
            &req.text,
            LicensePayload::issued_at(iat),
            MachinePayload::issued_at(iat),
            iat,
        )
    }

    fn bundle_for(&self, req: &OfflineRequest, iat: i64) -> String {
        build_offline_bundle(&self.key, &self.params(req, iat))
    }

    fn request(&self, kind: RequestKind) -> OfflineRequest {
        self.act
            .create_request(kind, MachineInfo::default())
            .unwrap()
    }

    /// Activates at the current clock and returns the verified result and bundle.
    fn activate(&self) -> (VerifiedOffline, String) {
        let req = self.request(RequestKind::Activate);
        let bundle = self.bundle_for(&req, self.clock.load(Ordering::SeqCst));
        (self.act.import_bundle(&bundle).unwrap(), bundle)
    }
}

fn request_json(req: &OfflineRequest) -> Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let body = req.text.strip_prefix(REQUEST_PREFIX).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap()
}

fn code(err: &OfflineError) -> &'static str {
    err.code().unwrap_or("-")
}

// --- requests -------------------------------------------------------------

#[test]
fn an_activation_request_names_this_account_product_and_machine() {
    let fx = fixture();
    let req = fx
        .act
        .create_request(
            RequestKind::Activate,
            MachineInfo {
                hostname: Some("edge-1".into()),
                cores: Some(4),
                ..Default::default()
            },
        )
        .unwrap();
    let json = request_json(&req);
    assert_eq!(json["v"], 1);
    assert_eq!(json["kind"], "activate");
    assert_eq!(json["account_id"], ACCOUNT.to_string());
    assert_eq!(json["license_id"], Value::Null);
    assert_eq!(json["machine_id"], Value::Null);
    assert_eq!(json["fingerprint"], FINGERPRINT);
    assert_eq!(
        json["fingerprint_meta"],
        serde_json::json!({"scheme": "custom"})
    );
    assert_eq!(
        json["machine"],
        serde_json::json!({"hostname": "edge-1", "cores": 4})
    );
    assert_eq!(json["iat"], NOW);
    assert!(json["sdk"].as_str().unwrap().starts_with("tamga-rust/"));
    assert_eq!(req.digest, request_digest(&req.text));
    assert!(req.text.len() <= MAX_REQUEST_BYTES);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    let pending = fx.record().pending.unwrap();
    assert_eq!((pending.nonce, pending.digest), (req.nonce, req.digest));
}

#[test]
fn a_new_request_replaces_the_pending_one() {
    let fx = fixture();
    let first = fx.request(RequestKind::Activate);
    let second = fx.request(RequestKind::Activate);
    assert_ne!(first.nonce, second.nonce);
    assert_eq!(fx.record().pending.unwrap().nonce, second.nonce);
    let err = fx
        .act
        .import_bundle(&fx.bundle_for(&first, NOW))
        .unwrap_err();
    assert!(matches!(err, OfflineError::NonceMismatch), "{err}");
}

#[test]
fn the_configured_licence_id_and_page_url_appear_in_the_request() {
    let lic_id = Uuid::from_u128(77);
    let fx = fixture_with(|c| {
        c.license_id(lic_id)
            .page_base_url("https://console.example.com/")
    });
    let req = fx.request(RequestKind::Activate);
    assert_eq!(request_json(&req)["license_id"], lic_id.to_string());
    assert_eq!(
        req.url.as_deref(),
        Some(
            format!(
                "https://console.example.com/{ACCOUNT}/activate#r={}",
                req.text
            )
            .as_str()
        )
    );
}

#[test]
fn a_deactivation_goes_through_the_receipt_not_create_request() {
    let fx = fixture();
    let err = fx
        .act
        .create_request(RequestKind::Deactivate, MachineInfo::default())
        .unwrap_err();
    assert!(matches!(err, OfflineError::InvalidRequest(_)));
}

#[test]
fn an_oversized_request_is_refused_and_changes_nothing() {
    let key = TestKey::generate();
    let backend = Arc::new(MemoryStateBackend::new());
    let lic = license();
    let cfg = OfflineConfig::new(
        ACCOUNT,
        lic.product_id,
        lic.key,
        "f".repeat(255),
        SigningKeySet::from_public_keys([key.public_b64()]).unwrap(),
    )
    .state_backend(backend.clone());
    let act = OfflineActivator::new(cfg).unwrap();
    let big = MachineInfo {
        name: Some("n".repeat(255)),
        hostname: Some("h".repeat(255)),
        platform: Some("p".repeat(255)),
        ..Default::default()
    };
    let err = act.create_request(RequestKind::Activate, big).unwrap_err();
    assert!(matches!(err, OfflineError::InvalidRequest(_)), "{err}");
    assert!(backend.snapshot().is_none());
}

#[test]
fn a_renewal_needs_an_installed_bundle() {
    let fx = fixture();
    let err = fx
        .act
        .create_request(RequestKind::Renew, MachineInfo::default())
        .unwrap_err();
    assert_eq!(code(&err), "STATE_MISSING");
}

// --- import ---------------------------------------------------------------

#[test]
fn a_matching_bundle_installs_and_verifies() {
    let fx = fixture();
    let (verified, _) = fx.activate();
    assert_eq!(verified.bundle.kind, RequestKind::Activate);
    assert_eq!(verified.trusted_now, NOW);
    assert_eq!(verified.license.license.id, license().id);
    assert_eq!(verified.machine.machine.attributes.fingerprint, FINGERPRINT);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Installed {
            expiry: verified.bundle.exp
        }
    );
    let record = fx.record();
    assert!(record.pending.is_none());
    assert_eq!(record.high_water, NOW);
    assert_eq!(record.installed.unwrap().jti, verified.bundle.jti);
    assert!(record.writes >= 2);
}

#[test]
fn importing_the_same_bundle_twice_is_refused() {
    let fx = fixture();
    let (_, bundle) = fx.activate();
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert_eq!(code(&err), "OFFLINE_NO_PENDING_REQUEST");
}

#[test]
fn importing_with_no_state_at_all_has_no_pending_request() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let bundle = fx.bundle_for(&req, NOW);
    fx.backend.set(None);
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert!(matches!(err, OfflineError::NoPendingRequest));
}

#[test]
fn a_bundle_for_another_request_is_a_nonce_mismatch() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.request_nonce = "A".repeat(43);
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert_eq!(code(&err), "OFFLINE_NONCE_MISMATCH");
}

#[test]
fn a_matching_nonce_with_another_digest_is_a_nonce_mismatch() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.request_digest = "0".repeat(64);
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert!(matches!(err, OfflineError::NonceMismatch));
}

#[test]
fn a_bundle_of_another_kind_than_the_pending_request_is_a_nonce_mismatch() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.kind = RequestKind::Renew;
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert!(matches!(err, OfflineError::NonceMismatch));
}

#[test]
fn every_forgery_is_the_same_single_error() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let good = fx.bundle_for(&req, NOW);
    let params = fx.params(&req, NOW);
    let payload = crate::testing::offline_payload_json(&fx.key, &params);
    let enc = B64.encode(payload.as_bytes());
    let other = TestKey::generate();

    let mut tampered_lines: Vec<String> = good.lines().map(str::to_owned).collect();
    let mid = tampered_lines.len() / 2;
    let mut chars: Vec<char> = tampered_lines[mid].chars().collect();
    chars[3] = if chars[3] == 'A' { 'B' } else { 'A' };
    tampered_lines[mid] = chars.into_iter().collect();

    let cases: Vec<(&str, String)> = vec![
        (
            "signed by an unknown key",
            build_offline_bundle(&other, &params),
        ),
        (
            "licence-file context",
            offline_bundle_armour(&fx.key, Context::LicenseFile, &enc, "base64+ml-dsa-87"),
        ),
        (
            "machine-file context",
            offline_bundle_armour(&fx.key, Context::MachineFile, &enc, "base64+ml-dsa-87"),
        ),
        (
            "offline-proof context",
            offline_bundle_armour(&fx.key, Context::OfflineProof, &enc, "base64+ml-dsa-87"),
        ),
        (
            "encrypted alg",
            offline_bundle_armour(
                &fx.key,
                Context::OfflineBundle,
                &enc,
                "aes-256-gcm+ml-dsa-87",
            ),
        ),
        (
            "legacy alg",
            offline_bundle_armour(&fx.key, Context::OfflineBundle, &enc, "base64+ml-dsa-87+v2"),
        ),
        ("flipped byte", tampered_lines.join("\n")),
        ("empty", String::new()),
        ("garbage", "not a bundle".into()),
        (
            "wrong label",
            good.replace("TAMGA OFFLINE BUNDLE", "LICENSE FILE"),
        ),
        ("truncated", good[..good.len() / 2].to_owned()),
        ("oversized", format!("{good}{}", " ".repeat(1024 * 1024))),
        (
            "not base64",
            format!("{}\n!!!\n{}", bundle::PEM_HEADER, bundle::PEM_FOOTER),
        ),
        ("array envelope", wrap_body(br#"["a","b","c"]"#)),
        (
            "unknown envelope member",
            wrap_body(br#"{"enc":"","sig":"","alg":"base64+ml-dsa-87","x":1}"#),
        ),
        (
            "short signature",
            wrap_body(br#"{"enc":"AAAA","sig":"AAAA","alg":"base64+ml-dsa-87"}"#),
        ),
        (
            "signature not base64",
            wrap_body(br#"{"enc":"AAAA","sig":"!!","alg":"base64+ml-dsa-87"}"#),
        ),
    ];
    for (name, text) in cases {
        let err = fx.act.import_bundle(&text).unwrap_err();
        assert!(matches!(err, OfflineError::BundleInvalid), "{name}: {err}");
    }
    // The pending request survives every refused bundle.
    fx.act.import_bundle(&good).unwrap();
}

type Mutation = Box<dyn Fn(&mut Value)>;

fn wrap_body(json: &[u8]) -> String {
    format!(
        "{}\n{}\n{}",
        bundle::PEM_HEADER,
        B64.encode(json),
        bundle::PEM_FOOTER
    )
}

#[test]
fn a_correctly_signed_but_malformed_payload_is_invalid() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let good: Value = serde_json::from_str(&crate::testing::offline_payload_json(
        &fx.key,
        &fx.params(&req, NOW),
    ))
    .unwrap();
    let mutations: Vec<(&str, Mutation)> = vec![
        ("not json", Box::new(|_| {})),
        (
            "wrong type",
            Box::new(|v| v["data"]["type"] = "licenses".into()),
        ),
        (
            "id is not the jti",
            Box::new(|v| v["data"]["id"] = Uuid::from_u128(1).to_string().into()),
        ),
        (
            "deactivate kind",
            Box::new(|v| v["data"]["attributes"]["kind"] = "deactivate".into()),
        ),
        (
            "unknown kind",
            Box::new(|v| v["data"]["attributes"]["kind"] = "rotate".into()),
        ),
        (
            "missing member",
            Box::new(|v| {
                v["data"]["attributes"]
                    .as_object_mut()
                    .unwrap()
                    .remove("machine_id");
            }),
        ),
        (
            "other account",
            Box::new(|v| {
                v["data"]["attributes"]["account_id"] = Uuid::from_u128(9).to_string().into()
            }),
        ),
        (
            "exp the files do not have",
            Box::new(|v| v["meta"]["exp"] = (NOW + 5).into()),
        ),
        (
            "licence id the files do not have",
            Box::new(|v| {
                v["data"]["attributes"]["license_id"] = Uuid::from_u128(9).to_string().into()
            }),
        ),
        (
            "machine id the files do not have",
            Box::new(|v| {
                v["data"]["attributes"]["machine_id"] = Uuid::from_u128(9).to_string().into()
            }),
        ),
    ];
    for (name, mutate) in mutations {
        let mut v = good.clone();
        mutate(&mut v);
        let text = if name == "not json" {
            offline_bundle_from_json(&fx.key, "{")
        } else {
            offline_bundle_from_json(&fx.key, &v.to_string())
        };
        let err = fx.act.import_bundle(&text).unwrap_err();
        assert!(matches!(err, OfflineError::BundleInvalid), "{name}: {err}");
    }
}

#[test]
fn a_bundle_for_another_product_or_machine_is_refused_by_its_own_name() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.product_id = Uuid::from_u128(5);
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert_eq!(code(&err), "PRODUCT_MISMATCH");

    let mut params = fx.params(&req, NOW);
    params.machine.fingerprint = "another-machine".into();
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert_eq!(code(&err), "FINGERPRINT_MISMATCH");
}

#[test]
fn a_machine_file_encrypted_for_another_machine_does_not_open() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let params = fx.params(&req, NOW);
    let mut payload: Value =
        serde_json::from_str(&crate::testing::offline_payload_json(&fx.key, &params)).unwrap();
    let mut other = params.machine.clone();
    other.fingerprint = "another-machine".into();
    payload["data"]["attributes"]["machine_file"] =
        crate::testing::encrypted_machine_file(&fx.key, &other, &params.license.key).into();
    let err = fx
        .act
        .import_bundle(&offline_bundle_from_json(&fx.key, &payload.to_string()))
        .unwrap_err();
    assert!(
        matches!(err, OfflineError::Checkout(CheckoutError::Crypto(_))),
        "{err}"
    );
}

#[test]
fn plain_files_inside_a_bundle_are_refused() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let params = fx.params(&req, NOW);
    let mut payload: Value =
        serde_json::from_str(&crate::testing::offline_payload_json(&fx.key, &params)).unwrap();
    payload["data"]["attributes"]["license_file"] =
        crate::testing::license_file(&fx.key, &params.license).into();
    let err = fx
        .act
        .import_bundle(&offline_bundle_from_json(&fx.key, &payload.to_string()))
        .unwrap_err();
    assert_eq!(code(&err), "ENCRYPTION_REQUIRED");
}

#[test]
fn a_licence_id_configured_for_another_licence_is_refused() {
    let fx = fixture_with(|c| c.license_id(Uuid::from_u128(77)));
    let req = fx.request(RequestKind::Activate);
    let err = fx.act.import_bundle(&fx.bundle_for(&req, NOW)).unwrap_err();
    assert_eq!(code(&err), "LICENSE_MISMATCH");
}

#[test]
fn an_expired_bundle_is_refused_and_leaves_the_request_pending() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let bundle = fx.bundle_for(&req, NOW);
    fx.set_now(NOW + 86_400 + 3_600);
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert!(
        matches!(err, OfflineError::Checkout(CheckoutError::Expired { .. })),
        "{err}"
    );
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
}

#[test]
fn a_bundle_from_the_future_is_refused() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let err = fx
        .act
        .import_bundle(&fx.bundle_for(&req, NOW + 500))
        .unwrap_err();
    assert!(
        matches!(
            err,
            OfflineError::Checkout(CheckoutError::FileNotYetValid { .. })
        ),
        "{err}"
    );
    // 60 seconds ahead is inside the tolerance.
    fx.act
        .import_bundle(&fx.bundle_for(&req, NOW + 60))
        .unwrap();
}

#[test]
fn the_licence_state_and_extra_options_are_enforced() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.license.suspended = true;
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert_eq!(code(&err), "LICENSE_SUSPENDED");

    let fx = fixture_with(|c| {
        c.verify_options(LicenseVerifyOptions {
            expected_policy_ids: Some(vec![Uuid::from_u128(123)]),
            ..Default::default()
        })
    });
    let req = fx.request(RequestKind::Activate);
    let err = fx.act.import_bundle(&fx.bundle_for(&req, NOW)).unwrap_err();
    assert_eq!(code(&err), "POLICY_MISMATCH");
}

// --- renewal --------------------------------------------------------------

#[test]
fn a_renewal_replaces_the_installed_bundle() {
    let fx = fixture();
    let (first, _) = fx.activate();
    fx.set_now(NOW + 3_600);
    let req = fx.request(RequestKind::Renew);
    let json = request_json(&req);
    assert_eq!(json["kind"], "renew");
    assert_eq!(json["license_id"], first.bundle.license_id.to_string());
    assert_eq!(json["machine_id"], first.bundle.machine_id.to_string());
    // The installed bundle keeps governing while the renewal is pending.
    assert!(matches!(
        fx.act.status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
    fx.act.verify_installed().unwrap();
    let renewed = fx
        .act
        .import_bundle(&fx.bundle_for(&req, NOW + 3_600))
        .unwrap();
    assert_eq!(renewed.bundle.kind, RequestKind::Renew);
    assert_ne!(renewed.bundle.jti, first.bundle.jti);
    assert_eq!(fx.record().installed.unwrap().jti, renewed.bundle.jti);
}

#[test]
fn a_renewal_that_is_not_newer_is_outdated() {
    let fx = fixture();
    fx.activate();
    for iat in [NOW, NOW - 10] {
        let req = fx.request(RequestKind::Renew);
        let err = fx.act.import_bundle(&fx.bundle_for(&req, iat)).unwrap_err();
        assert_eq!(code(&err), "OFFLINE_BUNDLE_OUTDATED", "iat {iat}");
    }
}

#[test]
fn a_renewal_for_another_licence_or_machine_is_outdated() {
    let fx = fixture();
    fx.activate();
    fx.set_now(NOW + 100);
    let req = fx.request(RequestKind::Renew);
    let mut params = fx.params(&req, NOW + 100);
    params.machine.id = Uuid::from_u128(4242);
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert!(matches!(err, OfflineError::BundleOutdated));
}

#[test]
fn a_renewal_with_nothing_installed_is_outdated() {
    let fx = fixture();
    let req = fx.request(RequestKind::Activate);
    let mut params = fx.params(&req, NOW);
    params.kind = RequestKind::Renew;
    // Pending says activate, so this is also a kind mismatch; build the pending
    // renew state directly to reach the continuity check.
    let mut record = fx.record();
    record.pending.as_mut().unwrap().kind = RequestKind::Renew;
    fx.backend.set(Some(fx.sealer().seal(&record).unwrap()));
    let err = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap_err();
    assert!(matches!(err, OfflineError::BundleOutdated));
}

// --- trusted time ---------------------------------------------------------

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

// --- state ----------------------------------------------------------------

#[test]
fn a_modified_state_record_is_tampered_everywhere() {
    let fx = fixture();
    fx.activate();
    let mut bytes = fx.backend.snapshot().unwrap();
    bytes[20] ^= 1;
    fx.backend.set(Some(bytes));
    for result in [
        fx.act.verify_installed().map(|_| ()),
        fx.act.status().map(|_| ()),
        fx.act.trusted_now().map(|_| ()),
        fx.act.create_deactivation_receipt().map(|_| ()),
        fx.act
            .create_request(RequestKind::Activate, MachineInfo::default())
            .map(|_| ()),
    ] {
        let err = result.unwrap_err();
        assert_eq!(code(&err), "STATE_TAMPERED");
    }
}

#[test]
fn no_state_is_missing_not_tampered() {
    let fx = fixture();
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::None);
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "STATE_MISSING"
    );
    assert_eq!(
        code(&fx.act.create_deactivation_receipt().unwrap_err()),
        "STATE_MISSING"
    );
    // Only a pending request, nothing installed.
    fx.request(RequestKind::Activate);
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "STATE_MISSING"
    );
    assert_eq!(
        code(&fx.act.create_deactivation_receipt().unwrap_err()),
        "STATE_MISSING"
    );
}

#[test]
fn state_sealed_for_another_licence_key_is_tampered() {
    let fx = fixture();
    fx.activate();
    let other =
        OfflineActivator::new(config(&fx.key, fx.backend.clone(), fx.clock.clone())).unwrap();
    other.verify_installed().unwrap();
    let key2 = TestKey::generate();
    let cfg = OfflineConfig::new(
        ACCOUNT,
        license().product_id,
        "ANOTHER-LICENSE-KEY",
        FINGERPRINT,
        SigningKeySet::from_public_keys([key2.public_b64()]).unwrap(),
    )
    .state_backend(fx.backend.clone())
    .clock(Arc::new(|| NOW));
    let err = OfflineActivator::new(cfg)
        .unwrap()
        .verify_installed()
        .unwrap_err();
    assert!(matches!(err, OfflineError::StateTampered));
}

struct FailingBackend {
    inner: MemoryStateBackend,
    fail_stores: AtomicUsize,
}

impl StateBackend for FailingBackend {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        if self.fail_stores.load(Ordering::SeqCst) > 0 {
            return Err(std::io::Error::other("disk full"));
        }
        self.inner.store(bytes)
    }
}

#[test]
fn a_failed_write_is_reported_and_the_old_state_stays() {
    let key = TestKey::generate();
    let backend = Arc::new(FailingBackend {
        inner: MemoryStateBackend::new(),
        fail_stores: AtomicUsize::new(0),
    });
    let clock = Arc::new(AtomicI64::new(NOW));
    let act = OfflineActivator::new(config(&key, backend.clone(), clock.clone())).unwrap();
    let req = act
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let bundle = build_offline_bundle(
        &key,
        &OfflineBundleParams::answering(&req.text, license(), MachinePayload::issued_at(NOW), NOW),
    );
    backend.fail_stores.store(1, Ordering::SeqCst);
    let err = act.import_bundle(&bundle).unwrap_err();
    assert!(matches!(err, OfflineError::Backend(_)), "{err}");
    assert_eq!(
        act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    backend.fail_stores.store(0, Ordering::SeqCst);
    act.import_bundle(&bundle).unwrap();
    // A failed receipt write leaves the licence installed.
    backend.fail_stores.store(1, Ordering::SeqCst);
    assert!(act.create_deactivation_receipt().is_err());
    assert!(matches!(
        act.status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
    act.verify_installed().unwrap();
}

#[test]
fn state_survives_a_restart_through_the_file_backend() {
    let dir = std::env::temp_dir().join(format!("tamga-offline-restart-{}", Uuid::now_v7()));
    let key = TestKey::generate();
    let make = || {
        OfflineActivator::new(config(
            &key,
            Arc::new(FileStateBackend::in_dir(&dir)),
            Arc::new(AtomicI64::new(NOW)),
        ))
        .unwrap()
    };
    let first = make();
    let req = first
        .create_request(RequestKind::Activate, MachineInfo::default())
        .unwrap();
    let bundle = build_offline_bundle(
        &key,
        &OfflineBundleParams::answering(&req.text, license(), MachinePayload::issued_at(NOW), NOW),
    );
    // A second process start finds the pending request.
    make().import_bundle(&bundle).unwrap();
    make().verify_installed().unwrap();
    assert!(matches!(
        make().status().unwrap(),
        OfflineStatus::Installed { .. }
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

// --- deactivation ---------------------------------------------------------

#[test]
fn the_receipt_disables_the_licence_before_it_is_returned() {
    let fx = fixture();
    let (verified, bundle) = fx.activate();
    let receipt = fx.act.create_deactivation_receipt().unwrap();
    let json = request_json(&receipt);
    assert_eq!(json["kind"], "deactivate");
    assert_eq!(json["license_id"], verified.bundle.license_id.to_string());
    assert_eq!(json["machine_id"], verified.bundle.machine_id.to_string());
    assert_eq!(json["machine"], serde_json::json!({}));
    assert_eq!(
        receipt.file_bytes,
        format!("{}\n", receipt.text).into_bytes()
    );
    assert_eq!(fx.act.status().unwrap(), OfflineStatus::Tombstoned);
    let record = fx.record();
    assert!(record.installed.is_none());
    assert_eq!(record.tombstones, vec![verified.bundle.jti]);
    assert_eq!(record.pending.unwrap().kind, RequestKind::Deactivate);
    assert_eq!(
        code(&fx.act.verify_installed().unwrap_err()),
        "STATE_MISSING"
    );
    // The handed-back bundle can never be installed again.
    let err = fx.act.import_bundle(&bundle).unwrap_err();
    assert_eq!(code(&err), "OFFLINE_BUNDLE_REVOKED");
}

#[test]
fn asking_for_the_receipt_again_shows_the_same_one() {
    let fx = fixture();
    fx.activate();
    let first = fx.act.create_deactivation_receipt().unwrap();
    let again = fx.act.create_deactivation_receipt().unwrap();
    assert_eq!(first, again);
}

#[test]
fn recovery_after_a_receipt_is_a_fresh_activation() {
    let fx = fixture();
    let (first, _) = fx.activate();
    fx.act.create_deactivation_receipt().unwrap();
    let req = fx.request(RequestKind::Activate);
    assert_eq!(
        fx.act.status().unwrap(),
        OfflineStatus::Pending(RequestKind::Activate)
    );
    let mut params = fx.params(&req, NOW);
    params.machine.id = first.bundle.machine_id; // the server adopts the same machine
    let again = fx
        .act
        .import_bundle(&build_offline_bundle(&fx.key, &params))
        .unwrap();
    assert_eq!(again.bundle.machine_id, first.bundle.machine_id);
    assert_eq!(fx.record().tombstones, vec![first.bundle.jti]);
}

// --- configuration --------------------------------------------------------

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
        (OfflineError::Config("x"), None),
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

mod no_panic {
    use super::*;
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
}
