//! Contract B1, B3 and B4: lossless models, verify options, machine-file
//! fingerprint compare and the licence + machine pair helper.

mod common;

use common::*;
use tamga::checkout::license_file::{
    verify_license_file_with_key_set_options_at, verify_license_file_with_options_at,
};
use tamga::checkout::machine_file::{
    verify_machine_file_with_key_set_options_at, verify_machine_file_with_options_at,
};
use tamga::checkout::options::{LicenseVerifyOptions, MachineVerifyOptions};
use tamga::checkout::pair::verify_license_and_machine_at;
use tamga::error::CheckoutError;
use tamga::models::policy::LicenseScheme;

fn product() -> uuid::Uuid {
    PRODUCT_ID.parse().unwrap()
}

fn lic_with(signer: &Signer1, edit: impl FnOnce(&mut serde_json::Value), enc: bool) -> String {
    let mut payload = license_payload(&signer.kid());
    edit(&mut payload);
    build_lic(signer, &payload, enc)
}

fn verify_lic(
    pem: &str,
    signer: &Signer1,
    options: &LicenseVerifyOptions,
) -> Result<tamga::checkout::license_file::VerifiedLicenseFile, CheckoutError> {
    verify_license_file_with_key_set_options_at(
        pem,
        &signer.key_set(),
        Some(LICENSE_KEY),
        options,
        NOW,
    )
}

// ── B1 ───────────────────────────────────────────────────────────────────────

#[test]
fn a_verified_license_exposes_every_signed_field_and_the_raw_payload() {
    let signer = Signer1::new();
    let pem = build_lic(&signer, &license_payload(&signer.kid()), true);
    let verified = verify_lic(&pem, &signer, &LicenseVerifyOptions::default()).unwrap();

    let a = &verified.license.attributes;
    assert_eq!(a.policy_id, Some(POLICY_ID.parse().unwrap()));
    assert_eq!(a.product_id, Some(PRODUCT_ID.parse().unwrap()));
    assert!(a.owner_id.is_none() && a.group_id.is_none() && a.environment_id.is_none());
    assert_eq!(
        (a.max_cores, a.max_memory, a.max_disk, a.max_processes),
        (Some(8), Some(16384), Some(512000), Some(4))
    );
    assert_eq!(
        a.entitlements.as_deref(),
        Some(&["pro".to_string(), "sso".to_string()][..])
    );
    // The raw payload is the verified JSON, so a future signed field survives.
    assert_eq!(verified.raw, license_payload(&signer.kid()));
    assert_eq!(
        verified.raw["data"]["attributes"]["metadata"]["tier"],
        "gold"
    );
}

#[test]
fn a_verified_machine_exposes_every_signed_field_and_the_raw_payload() {
    let signer = Signer1::new();
    let pem = build_mach(&signer, &machine_payload(&signer.kid()), true);
    let verified = verify_machine_file_with_key_set_options_at(
        &pem,
        &signer.key_set(),
        Some(LICENSE_KEY),
        Some(FINGERPRINT),
        &MachineVerifyOptions::default(),
        NOW,
    )
    .unwrap();
    let a = &verified.machine.attributes;
    assert_eq!(a.license_id, Some(LICENSE_ID.parse().unwrap()));
    assert_eq!(a.policy_id, Some(POLICY_ID.parse().unwrap()));
    assert!(a.owner_id.is_none() && a.group_id.is_none() && a.environment_id.is_none());
    assert_eq!(verified.raw, machine_payload(&signer.kid()));
}

#[test]
fn a_license_file_without_its_signed_ids_is_a_payload_error() {
    let signer = Signer1::new();
    for field in ["policy_id", "product_id"] {
        let pem = lic_with(
            &signer,
            |p| {
                p["data"]["attributes"]
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
            },
            true,
        );
        let err = verify_lic(&pem, &signer, &LicenseVerifyOptions::default()).unwrap_err();
        assert!(
            matches!(&err, CheckoutError::InvalidJson(e) if e.to_string().contains(field)),
            "{field}: {err:?}"
        );
    }
}

// ── B3: options, each pass and fail ──────────────────────────────────────────

#[test]
fn expected_product_id_passes_and_fails() {
    let signer = Signer1::new();
    let pem = lic_with(&signer, |_| {}, true);
    let mut options = LicenseVerifyOptions {
        expected_product_id: Some(product()),
        ..Default::default()
    };
    assert!(verify_lic(&pem, &signer, &options).is_ok());

    options.expected_product_id = Some(OTHER_ID.parse().unwrap());
    let err = verify_lic(&pem, &signer, &options).unwrap_err();
    assert!(matches!(err, CheckoutError::ProductMismatch));
    assert_eq!(err.code(), Some("PRODUCT_MISMATCH"));
}

#[test]
fn expected_policy_ids_passes_and_fails() {
    let signer = Signer1::new();
    let pem = lic_with(&signer, |_| {}, true);
    let mut options = LicenseVerifyOptions {
        expected_policy_ids: Some(vec![OTHER_ID.parse().unwrap(), POLICY_ID.parse().unwrap()]),
        ..Default::default()
    };
    assert!(verify_lic(&pem, &signer, &options).is_ok());

    options.expected_policy_ids = Some(vec![OTHER_ID.parse().unwrap()]);
    let err = verify_lic(&pem, &signer, &options).unwrap_err();
    assert!(matches!(err, CheckoutError::PolicyMismatch));
    assert_eq!(err.code(), Some("POLICY_MISMATCH"));
}

#[test]
fn require_encrypted_refuses_a_plain_file_and_accepts_an_encrypted_one() {
    let signer = Signer1::new();
    let options = LicenseVerifyOptions {
        require_encrypted: true,
        ..Default::default()
    };
    let plain = lic_with(&signer, |_| {}, false);
    let err = verify_lic(&plain, &signer, &options).unwrap_err();
    assert!(matches!(err, CheckoutError::EncryptionRequired));
    assert_eq!(err.code(), Some("ENCRYPTION_REQUIRED"));

    let sealed = lic_with(&signer, |_| {}, true);
    assert!(verify_lic(&sealed, &signer, &options).is_ok());
    // Not required: a plain file verifies.
    assert!(verify_lic(&plain, &signer, &LicenseVerifyOptions::default()).is_ok());
}

#[test]
fn the_encryption_requirement_applies_after_the_signature_not_before() {
    // A forged file must report a signature failure, not leak that the
    // verifier wanted encryption.
    let signer = Signer1::new();
    let other = Signer1::new();
    let plain = lic_with(&other, |_| {}, false);
    let err = verify_lic(
        &plain,
        &signer,
        &LicenseVerifyOptions {
            require_encrypted: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            CheckoutError::UnknownSigningKey { .. } | CheckoutError::Crypto(_)
        ),
        "{err:?}"
    );
}

#[test]
fn require_expiry_refuses_a_file_without_exp() {
    let signer = Signer1::new();
    let pem = lic_with(
        &signer,
        |p| {
            p["meta"].as_object_mut().unwrap().remove("exp");
        },
        true,
    );
    let options = LicenseVerifyOptions {
        require_expiry: true,
        ..Default::default()
    };
    let err = verify_lic(&pem, &signer, &options).unwrap_err();
    assert!(matches!(err, CheckoutError::ExpiryRequired));
    assert_eq!(err.code(), Some("EXPIRY_REQUIRED"));
    assert!(verify_lic(&pem, &signer, &LicenseVerifyOptions::default()).is_ok());
    // A file that has an exp satisfies the requirement.
    let with_exp = lic_with(&signer, |_| {}, true);
    assert!(verify_lic(&with_exp, &signer, &options).is_ok());
}

#[test]
fn a_suspended_license_is_refused_and_the_error_carries_the_verified_file() {
    let signer = Signer1::new();
    let pem = lic_with(
        &signer,
        |p| p["data"]["attributes"]["suspended"] = true.into(),
        true,
    );
    let err = verify_lic(&pem, &signer, &LicenseVerifyOptions::default()).unwrap_err();
    assert_eq!(err.code(), Some("LICENSE_SUSPENDED"));
    let CheckoutError::LicenseSuspended(verified) = err else {
        panic!("expected LicenseSuspended");
    };
    assert!(verified.license.attributes.suspended);
    assert_eq!(verified.license.attributes.max_machines, Some(3));
    assert_eq!(verified.claims.jti, "jti-1");

    let relaxed = LicenseVerifyOptions {
        enforce_license_state: false,
        ..Default::default()
    };
    assert!(verify_lic(&pem, &signer, &relaxed).is_ok());
}

#[test]
fn a_lapsed_license_expiry_is_refused_with_a_sixty_second_grace() {
    let signer = Signer1::new();
    let expiry = |offset: i64| {
        jiff::Timestamp::from_second(NOW + offset)
            .unwrap()
            .to_string()
    };
    // The file's own exp is far in the future; only attributes.expiry lapsed.
    let build = |offset: i64| {
        lic_with(
            &signer,
            |p| p["data"]["attributes"]["expiry"] = expiry(offset).into(),
            true,
        )
    };

    assert!(verify_lic(&build(-59), &signer, &LicenseVerifyOptions::default()).is_ok());
    assert!(verify_lic(&build(-60), &signer, &LicenseVerifyOptions::default()).is_ok());
    let err = verify_lic(&build(-61), &signer, &LicenseVerifyOptions::default()).unwrap_err();
    assert_eq!(err.code(), Some("LICENSE_EXPIRED"));
    let CheckoutError::LicenseExpired(verified) = err else {
        panic!("expected LicenseExpired");
    };
    assert_eq!(verified.license.attributes.max_machines, Some(3));

    let relaxed = LicenseVerifyOptions {
        enforce_license_state: false,
        ..Default::default()
    };
    assert!(verify_lic(&build(-3600), &signer, &relaxed).is_ok());
}

#[test]
fn a_perpetual_license_with_no_exp_still_verifies_by_default() {
    // On-premises products rely on a perpetual licence staying perpetual.
    let signer = Signer1::new();
    let pem = lic_with(
        &signer,
        |p| {
            p["data"]["attributes"]["expiry"] = serde_json::Value::Null;
            p["meta"].as_object_mut().unwrap().remove("exp");
        },
        true,
    );
    assert!(verify_lic(&pem, &signer, &LicenseVerifyOptions::default()).is_ok());
}

#[test]
fn required_entitlements_pass_fail_and_fail_closed_when_absent() {
    let signer = Signer1::new();
    let pem = lic_with(&signer, |_| {}, true);
    let need = |codes: &[&str]| LicenseVerifyOptions {
        required_entitlements: Some(codes.iter().map(|c| c.to_string()).collect()),
        ..Default::default()
    };
    assert!(verify_lic(&pem, &signer, &need(&["pro", "sso"])).is_ok());

    let err = verify_lic(&pem, &signer, &need(&["pro", "audit", "scim"])).unwrap_err();
    assert_eq!(err.code(), Some("ENTITLEMENTS_MISSING"));
    assert!(matches!(
        err,
        CheckoutError::EntitlementsMissing { ref missing } if missing == &["audit", "scim"]
    ));

    // A file from a server that predates the field: unknown, not "none held".
    let old = lic_with(
        &signer,
        |p| {
            p["data"]["attributes"]
                .as_object_mut()
                .unwrap()
                .remove("entitlements");
        },
        true,
    );
    let err = verify_lic(&old, &signer, &need(&["pro"])).unwrap_err();
    assert!(matches!(err, CheckoutError::EntitlementsUnavailable));
    assert_eq!(err.code(), Some("ENTITLEMENTS_UNAVAILABLE"));
    // Nothing required: an absent list is fine.
    assert!(verify_lic(&old, &signer, &LicenseVerifyOptions::default()).is_ok());
}

#[test]
fn the_checks_run_in_the_contract_order() {
    // product mismatch is reported before the licence-state error.
    let signer = Signer1::new();
    let pem = lic_with(
        &signer,
        |p| p["data"]["attributes"]["suspended"] = true.into(),
        true,
    );
    let options = LicenseVerifyOptions {
        expected_product_id: Some(OTHER_ID.parse().unwrap()),
        ..Default::default()
    };
    assert!(matches!(
        verify_lic(&pem, &signer, &options).unwrap_err(),
        CheckoutError::ProductMismatch
    ));
}

// ── always-on checks ─────────────────────────────────────────────────────────

#[test]
fn a_plain_license_with_the_wrong_key_is_a_key_mismatch() {
    let signer = Signer1::new();
    let pem = lic_with(&signer, |_| {}, false);
    let err = verify_license_file_with_key_set_options_at(
        &pem,
        &signer.key_set(),
        Some("TAMGA-SOMEBODY-ELSES-KEY"),
        &LicenseVerifyOptions::default(),
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, CheckoutError::LicenseKeyMismatch));
    assert_eq!(err.code(), Some("LICENSE_KEY_MISMATCH"));

    // The right key, and no key at all, both verify (nothing to compare).
    assert!(verify_lic(&pem, &signer, &LicenseVerifyOptions::default()).is_ok());
    assert!(verify_license_file_with_key_set_options_at(
        &pem,
        &signer.key_set(),
        None,
        &LicenseVerifyOptions::default(),
        NOW
    )
    .is_ok());
}

#[test]
fn a_plain_license_that_carries_no_key_has_nothing_to_compare() {
    let signer = Signer1::new();
    let pem = lic_with(
        &signer,
        |p| p["data"]["attributes"]["key"] = serde_json::Value::Null,
        false,
    );
    assert!(verify_lic(&pem, &signer, &LicenseVerifyOptions::default()).is_ok());
}

#[test]
fn a_file_issued_in_the_future_is_refused_beyond_sixty_seconds() {
    let signer = Signer1::new();
    let build = |iat: i64| lic_with(&signer, |p| p["meta"]["iat"] = iat.into(), true);
    let options = LicenseVerifyOptions::default();
    assert!(verify_lic(&build(NOW + 60), &signer, &options).is_ok());
    let err = verify_lic(&build(NOW + 61), &signer, &options).unwrap_err();
    assert!(matches!(err, CheckoutError::FileNotYetValid { iat } if iat == NOW + 61));
    assert_eq!(err.code(), Some("FILE_NOT_YET_VALID"));
}

#[test]
fn the_old_entry_points_enforce_the_always_on_checks_too() {
    let signer = Signer1::new();
    let pem = lic_with(
        &signer,
        |p| p["data"]["attributes"]["suspended"] = true.into(),
        false,
    );
    let pubkey: [u8; 32] = signer.signing.verifying_key().to_bytes();
    let err = tamga::checkout::license_file::verify_license_file_at(&pem, &pubkey, None, NOW)
        .unwrap_err();
    assert!(matches!(err, CheckoutError::LicenseSuspended(_)));
    let wrong = tamga::checkout::license_file::verify_license_file_at(
        &lic_with(&signer, |_| {}, false),
        &pubkey,
        Some("not-the-key"),
        NOW,
    )
    .unwrap_err();
    assert!(matches!(wrong, CheckoutError::LicenseKeyMismatch));
}

#[test]
fn single_key_options_entry_point_applies_options() {
    let signer = Signer1::new();
    let pubkey: [u8; 32] = signer.signing.verifying_key().to_bytes();
    let pem = lic_with(&signer, |_| {}, false);
    let err = verify_license_file_with_options_at(
        &pem,
        &pubkey,
        Some(LICENSE_KEY),
        &LicenseVerifyOptions {
            require_encrypted: true,
            ..Default::default()
        },
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, CheckoutError::EncryptionRequired));
}

// ── B4: machine files ────────────────────────────────────────────────────────

#[test]
fn a_plain_machine_file_is_bound_to_its_fingerprint() {
    let signer = Signer1::new();
    let pem = build_mach(&signer, &machine_payload(&signer.kid()), false);
    let verify = |fingerprint: Option<&str>| {
        verify_machine_file_with_key_set_options_at(
            &pem,
            &signer.key_set(),
            None,
            fingerprint,
            &MachineVerifyOptions::default(),
            NOW,
        )
    };
    assert!(verify(Some(FINGERPRINT)).is_ok());
    let err = verify(Some("fp-another-machine")).unwrap_err();
    assert!(matches!(err, CheckoutError::FingerprintMismatch));
    assert_eq!(err.code(), Some("FINGERPRINT_MISMATCH"));
    // Nothing supplied, nothing to compare.
    assert!(verify(None).is_ok());
}

#[test]
fn the_single_key_machine_entry_point_compares_the_fingerprint_too() {
    let signer = Signer1::new();
    let pem = build_mach(&signer, &machine_payload(&signer.kid()), false);
    let pubkey = signer.signing.verifying_key().to_bytes();
    let err = verify_machine_file_with_options_at(
        &pem,
        LicenseScheme::Ed25519Sign,
        &pubkey,
        None,
        Some("fp-another-machine"),
        &MachineVerifyOptions::default(),
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, CheckoutError::FingerprintMismatch));
}

#[test]
fn machine_options_pass_and_fail() {
    let signer = Signer1::new();
    let keys = signer.key_set();
    let verify = |pem: &str, options: &MachineVerifyOptions| {
        verify_machine_file_with_key_set_options_at(
            pem,
            &keys,
            Some(LICENSE_KEY),
            Some(FINGERPRINT),
            options,
            NOW,
        )
    };
    let plain = build_mach(&signer, &machine_payload(&signer.kid()), false);
    let sealed = build_mach(&signer, &machine_payload(&signer.kid()), true);

    let encrypted = MachineVerifyOptions {
        require_encrypted: true,
        ..Default::default()
    };
    assert!(matches!(
        verify(&plain, &encrypted).unwrap_err(),
        CheckoutError::EncryptionRequired
    ));
    assert!(verify(&sealed, &encrypted).is_ok());

    let mut no_exp = machine_payload(&signer.kid());
    no_exp["meta"].as_object_mut().unwrap().remove("exp");
    let no_exp = build_mach(&signer, &no_exp, true);
    let expiry = MachineVerifyOptions {
        require_expiry: true,
        ..Default::default()
    };
    assert!(matches!(
        verify(&no_exp, &expiry).unwrap_err(),
        CheckoutError::ExpiryRequired
    ));
    assert!(verify(&sealed, &expiry).is_ok());

    let wrong_license = MachineVerifyOptions {
        expected_license_id: Some(OTHER_ID.parse().unwrap()),
        ..Default::default()
    };
    assert!(matches!(
        verify(&sealed, &wrong_license).unwrap_err(),
        CheckoutError::LicenseMismatch
    ));
    let right_license = MachineVerifyOptions {
        expected_license_id: Some(LICENSE_ID.parse().unwrap()),
        expected_policy_ids: Some(vec![POLICY_ID.parse().unwrap()]),
        ..Default::default()
    };
    assert!(verify(&sealed, &right_license).is_ok());
    let wrong_policy = MachineVerifyOptions {
        expected_policy_ids: Some(vec![OTHER_ID.parse().unwrap()]),
        ..Default::default()
    };
    assert!(matches!(
        verify(&sealed, &wrong_policy).unwrap_err(),
        CheckoutError::PolicyMismatch
    ));
}

#[test]
fn a_machine_file_issued_in_the_future_is_refused() {
    let signer = Signer1::new();
    let mut payload = machine_payload(&signer.kid());
    payload["meta"]["iat"] = (NOW + 3600).into();
    let pem = build_mach(&signer, &payload, true);
    let err = verify_machine_file_with_key_set_options_at(
        &pem,
        &signer.key_set(),
        Some(LICENSE_KEY),
        Some(FINGERPRINT),
        &MachineVerifyOptions::default(),
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, CheckoutError::FileNotYetValid { .. }));
}

// ── B4: the pair helper ──────────────────────────────────────────────────────

fn pair(
    signer: &Signer1,
    lic: &serde_json::Value,
    mach: &serde_json::Value,
    options: &LicenseVerifyOptions,
) -> Result<tamga::checkout::pair::VerifiedPair, CheckoutError> {
    verify_license_and_machine_at(
        &build_lic(signer, lic, true),
        &build_mach(signer, mach, true),
        LICENSE_KEY,
        FINGERPRINT,
        &signer.key_set(),
        options,
        NOW,
    )
}

fn secure_options() -> LicenseVerifyOptions {
    LicenseVerifyOptions {
        expected_product_id: Some(product()),
        require_encrypted: true,
        require_expiry: true,
        ..Default::default()
    }
}

#[test]
fn the_pair_helper_returns_both_verified_results() {
    let signer = Signer1::new();
    let verified = pair(
        &signer,
        &license_payload(&signer.kid()),
        &machine_payload(&signer.kid()),
        &secure_options(),
    )
    .unwrap();
    assert_eq!(verified.license.license.id.to_string(), LICENSE_ID);
    assert_eq!(verified.machine.machine.id.to_string(), MACHINE_ID);
}

#[test]
fn the_pair_helper_refuses_a_machine_of_another_license() {
    let signer = Signer1::new();
    let mut mach = machine_payload(&signer.kid());
    mach["data"]["attributes"]["license_id"] = OTHER_ID.into();
    let err = pair(
        &signer,
        &license_payload(&signer.kid()),
        &mach,
        &secure_options(),
    )
    .unwrap_err();
    assert!(matches!(err, CheckoutError::LicenseMismatch));
    assert_eq!(err.code(), Some("LICENSE_MISMATCH"));
}

#[test]
fn the_pair_helper_refuses_a_machine_of_another_policy() {
    let signer = Signer1::new();
    let mut mach = machine_payload(&signer.kid());
    mach["data"]["attributes"]["policy_id"] = OTHER_ID.into();
    let err = pair(
        &signer,
        &license_payload(&signer.kid()),
        &mach,
        &secure_options(),
    )
    .unwrap_err();
    assert!(matches!(err, CheckoutError::PolicyMismatch));
}

#[test]
fn the_pair_helper_refuses_another_machines_fingerprint() {
    let signer = Signer1::new();
    let err = verify_license_and_machine_at(
        &build_lic(&signer, &license_payload(&signer.kid()), true),
        &build_mach(&signer, &machine_payload(&signer.kid()), true),
        LICENSE_KEY,
        "fp-another-machine",
        &signer.key_set(),
        &secure_options(),
        NOW,
    )
    .unwrap_err();
    // The fingerprint keys the encrypted file's AES key, so a wrong one cannot
    // even decrypt; a plain file reports FingerprintMismatch (tested above).
    assert!(matches!(
        err,
        CheckoutError::Crypto(tamga::error::CryptoError::DecryptionFailed)
            | CheckoutError::FingerprintMismatch
    ));
}

#[test]
fn the_pair_helper_requires_the_machine_to_carry_its_ids() {
    let signer = Signer1::new();
    for field in ["license_id", "policy_id"] {
        let mut mach = machine_payload(&signer.kid());
        mach["data"]["attributes"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        let err = pair(
            &signer,
            &license_payload(&signer.kid()),
            &mach,
            &secure_options(),
        )
        .unwrap_err();
        assert!(
            matches!(&err, CheckoutError::InvalidJson(e) if e.to_string().contains(field)),
            "{field}: {err:?}"
        );
    }
}

#[test]
fn the_pair_helper_requires_both_files_encrypted_when_asked() {
    let signer = Signer1::new();
    let err = verify_license_and_machine_at(
        &build_lic(&signer, &license_payload(&signer.kid()), true),
        &build_mach(&signer, &machine_payload(&signer.kid()), false),
        LICENSE_KEY,
        FINGERPRINT,
        &signer.key_set(),
        &secure_options(),
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, CheckoutError::EncryptionRequired));
}

#[test]
fn the_pair_helper_applies_the_license_options_and_the_state_checks() {
    let signer = Signer1::new();
    let mut lic = license_payload(&signer.kid());
    lic["data"]["attributes"]["suspended"] = true.into();
    let err = pair(
        &signer,
        &lic,
        &machine_payload(&signer.kid()),
        &secure_options(),
    )
    .unwrap_err();
    assert!(matches!(err, CheckoutError::LicenseSuspended(_)));

    let wrong_product = LicenseVerifyOptions {
        expected_product_id: Some(OTHER_ID.parse().unwrap()),
        ..secure_options()
    };
    let err = pair(
        &signer,
        &license_payload(&signer.kid()),
        &machine_payload(&signer.kid()),
        &wrong_product,
    )
    .unwrap_err();
    assert!(matches!(err, CheckoutError::ProductMismatch));
}

// ── contract 2026-12-01: order and exact matching ───────────────────────────

#[test]
fn an_expired_or_suspended_file_of_another_product_is_a_product_mismatch() {
    // Product and policy are checked before time and state, so such a file
    // never reaches a grace-period handler that reads the licence it carries.
    let signer = Signer1::new();
    let wrong_product = LicenseVerifyOptions {
        expected_product_id: Some(OTHER_ID.parse().unwrap()),
        ..Default::default()
    };
    let wrong_policy = LicenseVerifyOptions {
        expected_policy_ids: Some(vec![OTHER_ID.parse().unwrap()]),
        ..Default::default()
    };
    let lapsed = jiff::Timestamp::from_second(NOW - 86_400)
        .unwrap()
        .to_string();
    let edits: [&dyn Fn(&mut serde_json::Value); 3] = [
        &|p| p["data"]["attributes"]["suspended"] = true.into(),
        &|p| p["data"]["attributes"]["expiry"] = lapsed.clone().into(),
        // The file's own exp has passed, and iat is in the future.
        &|p| {
            p["meta"]["exp"] = (NOW - 3600).into();
            p["meta"]["iat"] = (NOW + 3600).into();
        },
    ];
    for edit in edits {
        let pem = lic_with(&signer, |p| edit(p), true);
        assert!(matches!(
            verify_lic(&pem, &signer, &wrong_product).unwrap_err(),
            CheckoutError::ProductMismatch
        ));
        assert!(matches!(
            verify_lic(&pem, &signer, &wrong_policy).unwrap_err(),
            CheckoutError::PolicyMismatch
        ));
    }
    // With the right product the same files report their own problem.
    let suspended = lic_with(
        &signer,
        |p| p["data"]["attributes"]["suspended"] = true.into(),
        true,
    );
    assert!(matches!(
        verify_lic(&suspended, &signer, &LicenseVerifyOptions::default()).unwrap_err(),
        CheckoutError::LicenseSuspended(_)
    ));
}

#[test]
fn required_entitlements_are_matched_exactly_and_case_sensitively() {
    let signer = Signer1::new();
    // The licence carries lowercase "pro" and "sso".
    let pem = lic_with(&signer, |_| {}, true);
    let need = |code: &str| LicenseVerifyOptions {
        required_entitlements: Some(vec![code.to_string()]),
        ..Default::default()
    };
    for near_miss in ["Pro", "PRO", " pro", "pro ", "pr\u{6f}\u{301}"] {
        let err = verify_lic(&pem, &signer, &need(near_miss)).unwrap_err();
        assert_eq!(err.code(), Some("ENTITLEMENTS_MISSING"), "{near_miss:?}");
    }
    assert!(verify_lic(&pem, &signer, &need("pro")).is_ok());
}
