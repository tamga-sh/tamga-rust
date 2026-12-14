//! The API's committed wire vectors (`tests/fixtures/offline/`, copied from the
//! Tamga API repository, made by an implementation independent of this crate).
//! ML-DSA signing is randomised: signatures are verified, never compared.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use uuid::Uuid;

use super::super::bundle::{self, KeyUse};
use super::super::request::{self, RequestInputs};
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
