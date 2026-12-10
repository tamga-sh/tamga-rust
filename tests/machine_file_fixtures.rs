//! Machine-file (`.mach`) verification against files the Tamga API's own
//! encoder wrote (`tests/fixtures/machine-file-ml-dsa/`, see its README).
//!
//! These tests iterate `manifest.json` rather than naming fixtures, so a new
//! variant extends coverage by being dropped into the directory with a manifest
//! entry. Each fixture is evaluated at its own `meta.iat`, not at the wall
//! clock. Unit coverage of the same verifier against synthesised inputs lives
//! in `src/checkout/machine_file.rs`.

use base64::Engine as _;
use std::collections::BTreeMap;
use std::path::PathBuf;
use tamga::checkout::key_set::SigningKeySet;
use tamga::checkout::license_file::verify_license_file_at;
use tamga::checkout::machine_file::{
    verify_machine_file, verify_machine_file_at, verify_machine_file_with_key_set_at,
};
use tamga::crypto::ml_dsa::PublicKey;
use tamga::error::{CheckoutError, CryptoError};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// The `iat` every fixture carries. The live fixtures are in date at that
/// instant, and the `*_expired` ones, whose `exp` is an hour before their
/// `iat`, are expired.
const AT_FIXTURE_ISSUE_TIME: i64 = 1_796_083_200; // 2026-12-01T00:00:00Z

/// Mirrors the verifier's clock-skew tolerance. A literal on purpose: if the
/// constant is ever widened, these tests must notice rather than move with it.
const EXPECTED_SKEW_TOLERANCE_SECS: i64 = 60;

#[derive(Debug, Clone, serde::Deserialize)]
struct Fixture {
    file: String,
    alg: String,
    encrypted: bool,
    enc_is_dot_separated: bool,
    public_key_b64: String,
    kid: String,
    license_key: Option<String>,
    fingerprint: String,
    expired: bool,
    scheme: String,
    machine_id: uuid::Uuid,
    license_id: uuid::Uuid,
    policy_id: uuid::Uuid,
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/machine-file-ml-dsa")
}

fn manifest() -> BTreeMap<String, Fixture> {
    let path = fixtures_dir().join("manifest.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let parsed: BTreeMap<String, Fixture> = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()));
    assert!(
        !parsed.is_empty(),
        "the fixture manifest is empty: these tests would vacuously pass"
    );
    parsed
}

impl Fixture {
    fn pem(&self) -> String {
        let path = fixtures_dir().join(&self.file);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read fixture {}: {e}", path.display()))
    }

    fn pubkey(&self) -> PublicKey {
        PublicKey::from_base64(&self.public_key_b64).expect("manifest key is an ML-DSA-87 SPKI")
    }

    fn key_set(&self) -> SigningKeySet {
        SigningKeySet::from_public_keys([&self.public_key_b64]).unwrap()
    }

    fn verify_at(
        &self,
        pem: &str,
        now: i64,
    ) -> Result<tamga::checkout::machine_file::VerifiedMachineFile, CheckoutError> {
        verify_machine_file_at(
            pem,
            &self.pubkey(),
            self.license_key.as_deref(),
            Some(&self.fingerprint),
            now,
        )
    }
}

fn cert_of(pem: &str) -> serde_json::Value {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    serde_json::from_slice(&B64.decode(body.trim()).unwrap()).unwrap()
}

/// Re-wraps an edited certificate. `sig` covers only `enc`, so editing `alg`
/// leaves a genuinely well-signed file: the downgrade an attacker would try.
fn repack(pem: &str, label: &str, edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut cert = cert_of(pem);
    edit(&mut cert);
    let body = B64.encode(serde_json::to_string(&cert).unwrap().as_bytes());
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----")
}

#[test]
fn every_fixture_declares_the_alg_scheme_and_key_the_manifest_records() {
    for (name, fx) in manifest() {
        let cert = cert_of(&fx.pem());
        assert_eq!(cert["alg"].as_str().unwrap(), fx.alg, "{name}");
        let expected_alg = if fx.encrypted {
            "aes-256-gcm+ml-dsa-87"
        } else {
            "base64+ml-dsa-87"
        };
        assert_eq!(fx.alg, expected_alg, "{name}");
        assert_eq!(fx.scheme, "MlDsa87Sign", "{name}");
        assert_eq!(fx.pubkey().kid(), fx.kid, "{name}");
        assert_eq!(
            B64.decode(cert["sig"].as_str().unwrap()).unwrap().len(),
            4627,
            "{name}"
        );
    }
}

#[test]
fn an_encrypted_enc_is_two_separately_base64_encoded_halves() {
    let mut seen_encrypted = false;
    for (name, fx) in manifest() {
        let cert = cert_of(&fx.pem());
        let enc = cert["enc"].as_str().unwrap();
        assert_eq!(enc.contains('.'), fx.enc_is_dot_separated, "{name}");
        if !fx.encrypted {
            assert!(!enc.contains('.'), "{name}: a plain enc is one base64 blob");
            continue;
        }
        seen_encrypted = true;
        let (nonce_b64, cipher_b64) = enc.split_once('.').unwrap();
        assert_eq!(B64.decode(nonce_b64).unwrap().len(), 12, "{name}");
        assert!(B64.decode(cipher_b64).unwrap().len() > 16, "{name}");
        assert!(B64.decode(enc).is_err(), "{name}: enc is not one blob");
    }
    assert!(seen_encrypted, "the manifest carries no encrypted fixture");
}

#[test]
fn every_fixture_verifies_with_its_own_key_alone_and_through_a_key_set() {
    for (name, fx) in manifest() {
        let pem = fx.pem();
        let through_set = verify_machine_file_with_key_set_at(
            &pem,
            &fx.key_set(),
            fx.license_key.as_deref(),
            Some(&fx.fingerprint),
            AT_FIXTURE_ISSUE_TIME,
        );
        for outcome in [fx.verify_at(&pem, AT_FIXTURE_ISSUE_TIME), through_set] {
            if fx.expired {
                assert!(
                    matches!(outcome, Err(CheckoutError::Expired { .. })),
                    "{name}: an authentic expired file must report Expired, got {outcome:?}"
                );
                continue;
            }
            let verified = outcome.unwrap_or_else(|e| panic!("{name}: {e}"));
            let attrs = &verified.machine.attributes;
            assert_eq!(attrs.fingerprint, fx.fingerprint, "{name}");
            assert_eq!(verified.machine.id, fx.machine_id, "{name}");
            assert_eq!(attrs.license_id, Some(fx.license_id), "{name}");
            assert_eq!(attrs.policy_id, Some(fx.policy_id), "{name}");
            assert_eq!(verified.claims.kid, fx.kid, "{name}");
            assert!(!verified.claims.jti.is_empty(), "{name}");
            assert_eq!(verified.claims.iat, AT_FIXTURE_ISSUE_TIME, "{name}");
        }
    }
}

#[test]
fn the_system_clock_entry_point_refuses_an_expired_fixture() {
    let mut seen = 0usize;
    for (name, fx) in manifest().into_iter().filter(|(_, f)| f.expired) {
        seen += 1;
        let err = verify_machine_file(
            &fx.pem(),
            &fx.pubkey(),
            fx.license_key.as_deref(),
            Some(&fx.fingerprint),
        )
        .expect_err("an expired fixture stays expired against the real clock");
        assert!(
            matches!(err, CheckoutError::Expired { .. }),
            "{name}: {err:?}"
        );
    }
    assert!(seen > 0, "no fixture is marked expired");
}

#[test]
fn exp_is_enforced_with_a_sixty_second_skew_tolerance() {
    let mut checked = 0usize;
    for (name, fx) in manifest().into_iter().filter(|(_, f)| !f.expired) {
        let pem = fx.pem();
        let Some(exp) = fx
            .verify_at(&pem, AT_FIXTURE_ISSUE_TIME)
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .claims
            .exp
        else {
            continue;
        };
        checked += 1;
        fx.verify_at(&pem, exp)
            .unwrap_or_else(|e| panic!("{name}: rejected exactly at exp: {e}"));
        fx.verify_at(&pem, exp + EXPECTED_SKEW_TOLERANCE_SECS - 1)
            .unwrap_or_else(|e| panic!("{name}: rejected inside the tolerance: {e}"));
        let err = fx
            .verify_at(&pem, exp + EXPECTED_SKEW_TOLERANCE_SECS + 1)
            .expect_err("past exp plus the tolerance the file must be refused");
        assert!(
            matches!(err, CheckoutError::Expired { exp: e } if e == exp),
            "{name}: {err:?}"
        );
    }
    assert!(checked > 0, "no fixture carried an exp claim");
}

#[test]
fn a_retired_or_mismatched_alg_is_refused_although_the_signature_is_genuine() {
    for (name, fx) in manifest() {
        let other_mode = if fx.encrypted {
            "base64+ml-dsa-87"
        } else {
            "aes-256-gcm+ml-dsa-87"
        };
        for alg in [
            "base64+ecdsa-p384-sha384",
            "aes-256-gcm+ecdsa-p384-sha384",
            "base64+ed25519+v2",
            "aes-256-gcm+ed25519+v2",
            "base64+ml-dsa-87+v2",
            "ml-dsa-87",
        ] {
            let pem = repack(&fx.pem(), "MACHINE FILE", |c| c["alg"] = alg.into());
            let err = fx.verify_at(&pem, AT_FIXTURE_ISSUE_TIME).unwrap_err();
            assert!(
                matches!(&err, CheckoutError::UnsupportedAlgorithm(got) if got == alg),
                "{name} with {alg}: {err:?}"
            );
        }
        // The other, still-supported mode: the file is not that shape, so it
        // must not verify either way round. `nonce.cipher` is not one base64
        // string; a plain file read as encrypted needs the licence key that a
        // plain fixture does not carry.
        let pem = repack(&fx.pem(), "MACHINE FILE", |c| c["alg"] = other_mode.into());
        let err = fx.verify_at(&pem, AT_FIXTURE_ISSUE_TIME).unwrap_err();
        if fx.encrypted {
            assert!(
                matches!(err, CheckoutError::InvalidBase64),
                "{name} under {other_mode}: {err:?}"
            );
        } else {
            assert!(fx.license_key.is_none(), "{name}");
            assert!(
                matches!(err, CheckoutError::LicenseKeyMissing),
                "{name} under {other_mode}: {err:?}"
            );
        }
    }
}

#[test]
fn a_server_machine_file_is_refused_by_the_licence_file_verifier() {
    for (name, fx) in manifest() {
        let pem = fx.pem();
        // Its real label: refused at the label.
        assert!(
            matches!(
                verify_license_file_at(
                    &pem,
                    &fx.pubkey(),
                    fx.license_key.as_deref(),
                    AT_FIXTURE_ISSUE_TIME
                ),
                Err(CheckoutError::MalformedPem)
            ),
            "{name}"
        );
        // Relabelled as a licence file: the licence context does not verify a
        // machine-file signature.
        let relabelled = repack(&pem, "LICENSE FILE", |_| {});
        let outcome = verify_license_file_at(
            &relabelled,
            &fx.pubkey(),
            fx.license_key.as_deref(),
            AT_FIXTURE_ISSUE_TIME,
        );
        assert!(
            matches!(
                outcome,
                Err(CheckoutError::Crypto(CryptoError::VerificationFailed))
            ),
            "{name}: {outcome:?}"
        );
    }
}

#[test]
fn a_wrong_fingerprint_or_licence_key_does_not_decrypt() {
    for (name, fx) in manifest().into_iter().filter(|(_, f)| f.encrypted) {
        let pem = fx.pem();
        for (key, fp) in [
            (fx.license_key.as_deref(), "another-fingerprint"),
            (Some("ANOTHER-LICENSE-KEY"), fx.fingerprint.as_str()),
        ] {
            let outcome =
                verify_machine_file_at(&pem, &fx.pubkey(), key, Some(fp), AT_FIXTURE_ISSUE_TIME);
            assert!(
                matches!(
                    outcome,
                    Err(CheckoutError::Crypto(CryptoError::DecryptionFailed))
                ),
                "{name}: {outcome:?}"
            );
        }
    }
}
