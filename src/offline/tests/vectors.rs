//! The API's committed wire vectors (`tests/fixtures/offline/`, copied from the
//! Tamga API repository, made by an implementation independent of this crate).
//! ML-DSA signing is randomised: signatures are verified, never compared.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use uuid::Uuid;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use super::super::bundle::{self, KeyUse};
use super::super::request::{self, RequestInputs};
use super::super::state::{Pending, Sealer, StateRecord};
use super::*;

fn load(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/offline/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string"))
}

fn uuid_of(v: &Value) -> Option<Uuid> {
    v.as_str().map(|s| s.parse().expect("a uuid"))
}

/// Builds a request from a vector's `inputs`, or `None` when the inputs cannot
/// be expressed by the SDK's types at all (a number that does not fit an `i32`).
fn build(inputs: &Value) -> Option<Result<OfflineRequest, OfflineError>> {
    let machine = &inputs["machine"];
    let info = MachineInfo {
        name: machine["name"].as_str().map(str::to_owned),
        hostname: machine["hostname"].as_str().map(str::to_owned),
        platform: machine["platform"].as_str().map(str::to_owned),
        cores: match machine.get("cores") {
            Some(n) => Some(i32::try_from(n.as_i64()?).ok()?),
            None => None,
        },
        memory: match machine.get("memory") {
            Some(n) => Some(n.as_i64()?),
            None => None,
        },
        disk: match machine.get("disk") {
            Some(n) => Some(n.as_i64()?),
            None => None,
        },
    };
    let kind = match text(inputs, "kind") {
        "activate" => RequestKind::Activate,
        "renew" => RequestKind::Renew,
        "deactivate" => RequestKind::Deactivate,
        _ => return None,
    };
    Some(request::encode(
        &RequestInputs {
            kind,
            account_id: uuid_of(&inputs["account_id"])?,
            product_id: uuid_of(&inputs["product_id"])?,
            license_id: uuid_of(&inputs["license_id"]),
            machine_id: uuid_of(&inputs["machine_id"]),
            fingerprint: inputs["fingerprint"].as_str()?,
            descriptor: &inputs["fingerprint_meta"],
            machine: &info,
            nonce: text(inputs, "nonce"),
            iat: inputs["iat"].as_i64()?,
            sdk: inputs["sdk"].as_str()?,
        },
        None,
    ))
}

fn decoded_members(request_text: &str) -> Value {
    let body = request_text.strip_prefix(REQUEST_PREFIX).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap()
}

#[test]
fn every_valid_request_vector_is_built_byte_for_byte() {
    let vectors = load("offline-request-v1.json");
    let (mut exact, mut equivalent) = (0, 0);
    for case in vectors["cases"].as_array().unwrap() {
        if case["expect"] != "ok" {
            continue;
        }
        let name = text(case, "name");
        let built = build(&case["inputs"])
            .unwrap_or_else(|| panic!("{name}: inputs not expressible"))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        if case["build_exact"].as_bool().unwrap() {
            exact += 1;
            assert_eq!(built.text, text(case, "text"), "{name}: text");
            assert_eq!(built.digest, text(case, "digest"), "{name}: digest");
        } else {
            // The vector's generator escapes non-ASCII; the members are what
            // the server reads, and they must be the same.
            equivalent += 1;
            let server_reads = case
                .get("decoded")
                .cloned()
                .unwrap_or_else(|| decoded_members(text(case, "text")));
            assert_eq!(decoded_members(&built.text), server_reads, "{name}");
        }
    }
    assert!(exact == 9 && equivalent == 4, "{exact} / {equivalent}");
}

#[test]
fn the_request_vectors_the_sdk_refuses_to_build_are_all_refused() {
    // Every invalid vector whose refusal is a build-side content rule.
    let vectors = load("offline-request-v1.json");
    let mut refused = 0;
    for case in vectors["cases"].as_array().unwrap() {
        let name = text(case, "name");
        let content_rule = [
            "empty_fingerprint",
            "fingerprint_256_bytes",
            "fingerprint_contains_nul",
            "sdk_",
            "machine_name_",
            "machine_hostname_",
            "machine_platform_",
            "fingerprint_meta_scheme_",
            "machine_cores_negative",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix));
        if case["expect"] == "ok" || !content_rule {
            continue;
        }
        let body = text(case, "text").strip_prefix(REQUEST_PREFIX).unwrap();
        let members: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // Not expressible by the types (a number outside the integer range)
        // counts as refused.
        if let Some(Err(_)) | None = build(&members) {
            refused += 1;
        } else {
            panic!("{name}: the SDK built a request the server refuses");
        }
    }
    assert!(refused >= 20, "refused {refused}");
}

#[test]
fn the_request_vector_bounds_match_the_constants() {
    let vectors = load("offline-request-v1.json");
    assert_eq!(vectors["max_text_bytes"], MAX_REQUEST_BYTES);
    assert_eq!(vectors["version"], 1);
}

fn key_set(trusted: &Value) -> Option<SigningKeySet> {
    let keys: Vec<&str> = trusted
        .as_array()?
        .iter()
        .map(|k| k.as_str().unwrap())
        .collect();
    SigningKeySet::from_public_keys(keys).ok()
}

#[test]
fn every_bundle_vector_gets_its_expected_outcome() {
    let vectors = load("offline-bundle-v1.json");
    let (mut ok, mut refused) = (0, 0);
    for case in vectors["cases"].as_array().unwrap() {
        let name = text(case, "name");
        let keys = key_set(&case["trusted_keys"]);
        let outcome = match &keys {
            Some(keys) => bundle::open(text(case, "bundle"), keys, KeyUse::Import).map(Some),
            None => Err(OfflineError::BundleInvalid),
        };
        match text(case, "expect") {
            "ok" => {
                ok += 1;
                let opened = outcome
                    .unwrap_or_else(|e| panic!("{name}: {e}"))
                    .expect("opened");
                let payload = &case["payload"];
                let attrs = &payload["data"]["attributes"];
                let info = &opened.info;
                assert_eq!(
                    info.jti.to_string(),
                    text(&payload["meta"], "jti"),
                    "{name}"
                );
                assert_eq!(info.kind.as_str(), text(attrs, "kind"), "{name}");
                assert_eq!(info.iat, payload["meta"]["iat"].as_i64().unwrap(), "{name}");
                assert_eq!(info.exp, payload["meta"]["exp"].as_i64(), "{name}");
                assert_eq!(info.request_nonce, text(attrs, "request_nonce"), "{name}");
                assert_eq!(info.request_digest, text(attrs, "request_digest"), "{name}");
                assert_eq!(opened.fingerprint, text(attrs, "fingerprint"), "{name}");
                assert_eq!(opened.license_file, text(attrs, "license_file"), "{name}");
            }
            code => {
                refused += 1;
                assert_eq!(code, "OFFLINE_BUNDLE_INVALID");
                let err = outcome.err().unwrap_or_else(|| panic!("{name}: accepted"));
                assert!(matches!(err, OfflineError::BundleInvalid), "{name}: {err}");
                assert_eq!(err.code(), Some("OFFLINE_BUNDLE_INVALID"), "{name}");
            }
        }
    }
    assert!(ok >= 5 && refused >= 22, "ok {ok}, refused {refused}");
}

/// Vectors that are known to be defective upstream and are therefore refused
/// by a cross-check this SDK is right to make (A8). Each entry fails the test
/// as soon as the vector is fixed, so the pin cannot outlive its defect.
const KNOWN_VECTOR_DEFECTS: &[(&str, &str)] = &[(
    "valid_renew_without_exp",
    "its machine file carries an exp but meta.exp is absent (A8 requires them to agree)",
)];

/// Imports `name` of the bundle vectors through the public flow: pending state
/// seeded from the payload, the clock one minute after the bundle's `iat`.
fn import_vector(
    vectors: &Value,
    case: &Value,
    backend: &Arc<MemoryStateBackend>,
    clock: &Arc<AtomicI64>,
) -> Result<VerifiedOffline, OfflineError> {
    let attrs = &case["payload"]["data"]["attributes"];
    let meta = &case["payload"]["meta"];
    let (account_id, product_id) = (id_of(attrs, "account_id"), id_of(attrs, "product_id"));
    let fingerprint = text(vectors, "fingerprint");
    let licence_key = text(vectors, "licence_key");
    let iat = meta["iat"].as_i64().unwrap();
    let keys = key_set(&case["trusted_keys"]).expect("a key set");
    let cfg = OfflineConfig::new(account_id, product_id, licence_key, fingerprint, keys)
        .state_backend(backend.clone())
        .clock({
            let clock = clock.clone();
            Arc::new(move || clock.load(Ordering::SeqCst))
        });
    let act = OfflineActivator::new(cfg).unwrap();
    let sealer = Sealer::new(licence_key, account_id, product_id, fingerprint).unwrap();
    let mut record = backend
        .snapshot()
        .map(|b| sealer.open(&b).unwrap())
        .unwrap_or_else(StateRecord::empty);
    record.pending = Some(Pending {
        kind: if text(attrs, "kind") == "renew" {
            RequestKind::Renew
        } else {
            RequestKind::Activate
        },
        nonce: text(attrs, "request_nonce").to_owned(),
        digest: text(attrs, "request_digest").to_owned(),
        created: iat - 5,
        text: "tor1.vector".to_owned(),
        license_id: None,
        machine_id: None,
    });
    backend.set(Some(sealer.seal(&record).unwrap()));
    clock.store(iat + 60, Ordering::SeqCst);
    act.import_bundle(text(case, "bundle"))
}

fn id_of(v: &Value, key: &str) -> Uuid {
    text(v, key).parse().unwrap()
}

#[test]
fn every_valid_bundle_vector_imports_through_the_pair_verifier() {
    let vectors = load("offline-bundle-v1.json");
    let by_name = |name: &str| {
        vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| text(c, "name") == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    let mut imported = 0;
    for case in vectors["cases"].as_array().unwrap() {
        let name = text(case, "name");
        if case["expect"] != "ok" {
            continue;
        }
        let backend = Arc::new(MemoryStateBackend::new());
        let clock = Arc::new(AtomicI64::new(0));
        if text(&case["payload"]["data"]["attributes"], "kind") == "renew" {
            // A renewal continues an installed activation.
            import_vector(&vectors, by_name("valid_activate"), &backend, &clock)
                .expect("the activation installs");
        }
        let outcome = import_vector(&vectors, case, &backend, &clock);
        match KNOWN_VECTOR_DEFECTS.iter().find(|(n, _)| *n == name) {
            Some((_, why)) => {
                let err = outcome.expect_err(&format!(
                    "{name} imports now: the vector is fixed, drop its entry from KNOWN_VECTOR_DEFECTS"
                ));
                assert!(
                    matches!(err, OfflineError::BundleInvalid),
                    "{name} ({why}): {err}"
                );
            }
            None => {
                imported += 1;
                let verified = outcome.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(
                    verified.bundle.jti.to_string(),
                    text(&case["payload"]["meta"], "jti"),
                    "{name}"
                );
            }
        }
    }
    assert_eq!(imported, 4);
}
