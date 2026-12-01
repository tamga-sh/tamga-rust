//! `license_id` and `policy_id` are required on every verified `.mach`, at
//! every entry point (contract B1, second revision of 2026-12-01).
//!
//! Files here are fully formed ones made with this crate's own test signer,
//! mirroring the attribute set the server serialises. The server-minted
//! fixtures predate the ids and are exercised only at the crypto stage
//! (`src/checkout/legacy_fixtures_tests.rs`).
//! TODO(server fixtures): add the server-regenerated set here when it is supplied.

mod common;

use common::*;
use tamga::checkout::machine_file::{
    verify_machine_file, verify_machine_file_at, verify_machine_file_with_claims,
    verify_machine_file_with_key_set, verify_machine_file_with_key_set_at,
    verify_machine_file_with_key_set_options_at, verify_machine_file_with_options_at,
};
use tamga::checkout::options::{LicenseVerifyOptions, MachineVerifyOptions};
use tamga::checkout::pair::verify_license_and_machine_at;
use tamga::error::CheckoutError;
use tamga::models::policy::LicenseScheme;

const IDS: [&str; 2] = ["license_id", "policy_id"];

/// Each way an id can be unusable: absent, null, not a uuid, wrong type.
fn broken_payloads(signer: &Signer1, field: &str) -> Vec<(&'static str, serde_json::Value)> {
    let make = |edit: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
        let mut payload = machine_payload(&signer.kid());
        edit(payload["data"]["attributes"].as_object_mut().unwrap());
        payload
    };
    vec![
        (
            "absent",
            make(&|a| {
                a.remove(field);
            }),
        ),
        (
            "null",
            make(&|a| {
                a.insert(field.to_string(), serde_json::Value::Null);
            }),
        ),
        (
            "not a uuid",
            make(&|a| {
                a.insert(field.to_string(), "not-a-uuid".into());
            }),
        ),
        (
            "wrong type",
            make(&|a| {
                a.insert(field.to_string(), 7.into());
            }),
        ),
    ]
}

fn is_payload_error(err: &CheckoutError) -> bool {
    matches!(err, CheckoutError::InvalidJson(_))
}

fn assert_names_field(err: &CheckoutError, field: &str, how: &str) {
    assert!(is_payload_error(err), "{field} {how}: {err:?}");
    // An absent or null id names the field; a malformed one is a parse error.
    if how == "absent" || how == "null" {
        assert!(err.to_string().contains(field), "{field} {how}: {err}");
    }
}

#[test]
fn the_complete_file_verifies_at_every_entry_point() {
    let signer = Signer1::new();
    for encrypted in [false, true] {
        let pem = build_mach(&signer, &machine_payload(&signer.kid()), encrypted);
        let pubkey = signer.signing.verifying_key().to_bytes();
        let keys = signer.key_set();
        let (lk, fp) = (Some(LICENSE_KEY), Some(FINGERPRINT));
        let scheme = LicenseScheme::Ed25519Sign;
        verify_machine_file_at(&pem, scheme, &pubkey, lk, fp, NOW).unwrap();
        verify_machine_file_with_key_set_at(&pem, &keys, lk, fp, NOW).unwrap();
        verify_machine_file_with_options_at(
            &pem,
            scheme,
            &pubkey,
            lk,
            fp,
            &Default::default(),
            NOW,
        )
        .unwrap();
        verify_machine_file_with_key_set_options_at(&pem, &keys, lk, fp, &Default::default(), NOW)
            .unwrap();
    }
}

#[test]
fn a_machine_file_without_a_usable_id_is_a_payload_error_at_every_standalone_entry_point() {
    let signer = Signer1::new();
    let pubkey = signer.signing.verifying_key().to_bytes();
    let keys = signer.key_set();
    let scheme = LicenseScheme::Ed25519Sign;
    let (lk, fp) = (Some(LICENSE_KEY), Some(FINGERPRINT));
    for field in IDS {
        for (how, payload) in broken_payloads(&signer, field) {
            for encrypted in [false, true] {
                let pem = build_mach(&signer, &payload, encrypted);
                let outcomes: Vec<(&str, Result<(), CheckoutError>)> = vec![
                    (
                        "at",
                        verify_machine_file_at(&pem, scheme, &pubkey, lk, fp, NOW).map(|_| ()),
                    ),
                    (
                        "with_options_at",
                        verify_machine_file_with_options_at(
                            &pem,
                            scheme,
                            &pubkey,
                            lk,
                            fp,
                            &MachineVerifyOptions::default(),
                            NOW,
                        )
                        .map(|_| ()),
                    ),
                    (
                        "key_set_at",
                        verify_machine_file_with_key_set_at(&pem, &keys, lk, fp, NOW).map(|_| ()),
                    ),
                    (
                        "key_set_options_at",
                        verify_machine_file_with_key_set_options_at(
                            &pem,
                            &keys,
                            lk,
                            fp,
                            &MachineVerifyOptions::default(),
                            NOW,
                        )
                        .map(|_| ()),
                    ),
                ];
                for (entry, outcome) in outcomes {
                    let err = outcome.expect_err(entry);
                    assert_names_field(&err, field, how);
                }
            }
        }
    }
}

#[test]
fn the_system_clock_entry_points_refuse_it_too() {
    // Dated against the real clock so the only thing wrong is the id.
    let signer = Signer1::new();
    let pubkey = signer.signing.verifying_key().to_bytes();
    let keys = signer.key_set();
    for field in IDS {
        let mut payload = machine_payload(&signer.kid());
        payload["meta"]["iat"] = (now_secs() - 60).into();
        payload["meta"]["exp"] = (now_secs() + 3600).into();
        payload["data"]["attributes"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        let pem = build_mach(&signer, &payload, false);
        let scheme = LicenseScheme::Ed25519Sign;
        for err in [
            verify_machine_file(&pem, scheme, &pubkey, None, Some(FINGERPRINT)).map(|_| ()),
            verify_machine_file_with_claims(&pem, scheme, &pubkey, None, Some(FINGERPRINT))
                .map(|_| ()),
            verify_machine_file_with_key_set(&pem, &keys, None, Some(FINGERPRINT)).map(|_| ()),
        ] {
            assert_names_field(&err.unwrap_err(), field, "absent");
        }
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn the_pair_helper_refuses_a_machine_without_a_usable_id() {
    let signer = Signer1::new();
    let lic = build_lic(&signer, &license_payload(&signer.kid()), true);
    for field in IDS {
        for (how, payload) in broken_payloads(&signer, field) {
            let mach = build_mach(&signer, &payload, true);
            let err = verify_license_and_machine_at(
                &lic,
                &mach,
                LICENSE_KEY,
                FINGERPRINT,
                &signer.key_set(),
                &LicenseVerifyOptions::default(),
                NOW,
            )
            .unwrap_err();
            assert_names_field(&err, field, how);
        }
    }
}

#[test]
fn the_expected_ids_still_mean_a_mismatch_not_a_presence_check() {
    let signer = Signer1::new();
    let pem = build_mach(&signer, &machine_payload(&signer.kid()), true);
    let keys = signer.key_set();
    let verify = |options: MachineVerifyOptions| {
        verify_machine_file_with_key_set_options_at(
            &pem,
            &keys,
            Some(LICENSE_KEY),
            Some(FINGERPRINT),
            &options,
            NOW,
        )
    };
    assert!(matches!(
        verify(MachineVerifyOptions {
            expected_license_id: Some(OTHER_ID.parse().unwrap()),
            ..Default::default()
        })
        .unwrap_err(),
        CheckoutError::LicenseMismatch
    ));
    assert!(matches!(
        verify(MachineVerifyOptions {
            expected_policy_ids: Some(vec![OTHER_ID.parse().unwrap()]),
            ..Default::default()
        })
        .unwrap_err(),
        CheckoutError::PolicyMismatch
    ));
}

#[test]
fn the_old_cached_file_case_is_a_clear_payload_error() {
    // A machine file issued before 2026-09-06 has neither id. The error names
    // the field so an application can tell the user to check out again.
    let signer = Signer1::new();
    let mut payload = machine_payload(&signer.kid());
    let attrs = payload["data"]["attributes"].as_object_mut().unwrap();
    for field in [
        "license_id",
        "policy_id",
        "owner_id",
        "group_id",
        "environment_id",
    ] {
        attrs.remove(field);
    }
    let pem = build_mach(&signer, &payload, true);
    let err = verify_machine_file_with_key_set_at(
        &pem,
        &signer.key_set(),
        Some(LICENSE_KEY),
        Some(FINGERPRINT),
        NOW,
    )
    .unwrap_err();
    assert!(err.to_string().contains("license_id"), "{err}");
}
