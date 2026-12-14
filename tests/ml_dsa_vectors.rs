//! The Tamga API's ML-DSA-87 conformance vectors (`ml_dsa_vectors.json`), run
//! end to end through every verifier this crate has, plus the negative cases the
//! migration calls for: every `wrong_context` certificate, a genuine file of
//! one kind handed to the verifier of the other (with and without a forged
//! `BEGIN` label), tampered message, tampered signature, wrong key, a
//! 4626/4628-byte signature, a classical key, and an unknown or retired `alg`.
//!
//! ML-DSA signing is randomised, so the vectors are verify-only: nothing here
//! compares a freshly produced signature with a committed one. The
//! offline-proof and signed-response vector files are run case by case in
//! `proof_v3.rs` and `response_signing.rs`; this file pins that the copies
//! embedded in `ml_dsa_vectors.json` verify too.

mod common;

use base64::Engine as _;
use common::Signer1;
use tamga::checkout::key_set::SigningKeySet;
use tamga::checkout::license_file::{verify_license_file_at, verify_license_file_with_key_set_at};
use tamga::checkout::machine_file::{verify_machine_file_at, verify_machine_file_with_key_set_at};
use tamga::crypto::ml_dsa::{self, Context, PublicKey};
use tamga::error::{CheckoutError, CryptoError, ProofError};
use tamga::proof_v3::{verify_offline_proof_v3, ExpectedProofV3, MaxAge};
use tamga::response_signature::{verify_response_signature, ResponseSignatureError};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const LICENSE_FRAME: (&str, &str) = ("-----BEGIN LICENSE FILE-----", "-----END LICENSE FILE-----");
const MACHINE_FRAME: (&str, &str) = ("-----BEGIN MACHINE FILE-----", "-----END MACHINE FILE-----");
/// Inside the vectors' validity window (`iat` 1764460800, `exp` 1796083200).
const NOW: i64 = 1_764_460_800 + 3600;
const P384_SPKI: &str = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEsUZdpBw+vgFGosH2a7JOgU4qw6mT1s5pVXZ/jj+Tcb4QkzMuVQcB/fyuqs2uvkG+H2Bp4MJiFnMAmzq2cuRTPWk6706j8XbZ0USRQS3jr89R8zDEIEFjnVOkvlGrFvqw";
const ED25519_SPKI: &str = "MCowBQYDK2VwAyEAopAdLG3v33VRxRyLll26zCQEkDcg/HN0jHlvaU/hrr4=";

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/ml-dsa/ml_dsa_vectors.json")).unwrap()
}

fn spki_b64(v: &serde_json::Value) -> &str {
    v["key"]["public_key_spki_b64"].as_str().unwrap()
}

fn public_key(v: &serde_json::Value) -> PublicKey {
    PublicKey::from_base64(spki_b64(v)).unwrap()
}

fn key_set(v: &serde_json::Value) -> SigningKeySet {
    SigningKeySet::from_public_keys([spki_b64(v)]).unwrap()
}

fn other_key(v: &serde_json::Value) -> PublicKey {
    PublicKey::from_base64(v["other_public_key_spki_b64"].as_str().unwrap()).unwrap()
}

fn signer(v: &serde_json::Value) -> Signer1 {
    Signer1::from_pkcs8_b64(v["key"]["private_key_pkcs8_b64"].as_str().unwrap())
}

fn certificate(pem: &str) -> serde_json::Value {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    serde_json::from_slice(&B64.decode(body).unwrap()).unwrap()
}

/// Re-wraps a PEM after `edit` changed its `{enc, sig, alg}` certificate, in
/// `frame`, leaving everything else as the server wrote it.
fn rewrite(pem: &str, frame: (&str, &str), edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut cert = certificate(pem);
    edit(&mut cert);
    let body = B64.encode(serde_json::to_string(&cert).unwrap().as_bytes());
    format!("{}\n{body}\n{}", frame.0, frame.1)
}

/// The same certificate under another `BEGIN`/`END` label.
fn relabel(pem: &str, frame: (&str, &str)) -> String {
    rewrite(pem, frame, |_| {})
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    License,
    Machine,
}

impl Kind {
    fn frame(self) -> (&'static str, &'static str) {
        match self {
            Kind::License => LICENSE_FRAME,
            Kind::Machine => MACHINE_FRAME,
        }
    }
}

/// What each shared file is.
struct Artefact {
    name: &'static str,
    pem: String,
    kind: Kind,
    license_key: Option<String>,
    fingerprint: Option<String>,
}

/// The signed payload of a vector, parsed.
fn payload(case: &serde_json::Value) -> serde_json::Value {
    serde_json::from_str(case["payload_json"].as_str().unwrap()).unwrap()
}

fn artefacts(v: &serde_json::Value) -> Vec<Artefact> {
    let lic = &v["licence_file"];
    // A plain file is compared with the licence key or fingerprint the caller
    // holds, so the plain vectors are verified with the values they carry.
    let plain_key = payload(&lic["plain"])["data"]["attributes"]["key"]
        .as_str()
        .unwrap()
        .to_string();
    let fingerprint = payload(&v["machine_file"])["data"]["attributes"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    vec![
        Artefact {
            name: "licence (plain)",
            pem: lic["plain"]["certificate"].as_str().unwrap().into(),
            kind: Kind::License,
            license_key: Some(plain_key),
            fingerprint: None,
        },
        Artefact {
            name: "licence (encrypted)",
            pem: lic["encrypted"]["certificate"].as_str().unwrap().into(),
            kind: Kind::License,
            license_key: Some(lic["encrypted"]["license_key"].as_str().unwrap().into()),
            fingerprint: None,
        },
        Artefact {
            name: "machine",
            pem: v["machine_file"]["certificate"].as_str().unwrap().into(),
            kind: Kind::Machine,
            license_key: None,
            fingerprint: Some(fingerprint),
        },
    ]
}

/// Single-key and key-set verification of `pem` with the verifier of
/// `as_kind`, as error-only results.
fn run_as(
    as_kind: Kind,
    pem: &str,
    license_key: Option<&str>,
    fingerprint: Option<&str>,
    key: &PublicKey,
    keys: &SigningKeySet,
) -> [Result<(), CheckoutError>; 2] {
    match as_kind {
        Kind::Machine => [
            verify_machine_file_at(pem, key, license_key, fingerprint, NOW).map(|_| ()),
            verify_machine_file_with_key_set_at(pem, keys, license_key, fingerprint, NOW)
                .map(|_| ()),
        ],
        Kind::License => [
            verify_license_file_at(pem, key, license_key, NOW).map(|_| ()),
            verify_license_file_with_key_set_at(pem, keys, license_key, NOW).map(|_| ()),
        ],
    }
}

impl Artefact {
    fn run(
        &self,
        pem: &str,
        key: &PublicKey,
        keys: &SigningKeySet,
    ) -> [Result<(), CheckoutError>; 2] {
        run_as(
            self.kind,
            pem,
            self.license_key.as_deref(),
            self.fingerprint.as_deref(),
            key,
            keys,
        )
    }
}

/// The single-key verifier's signature failure, then the key set's, which
/// names the set's own kids.
fn are_signature_failures(outcomes: &[Result<(), CheckoutError>; 2], keys: &SigningKeySet) -> bool {
    matches!(
        outcomes[0],
        Err(CheckoutError::Crypto(CryptoError::VerificationFailed))
    ) && matches!(
        &outcomes[1],
        Err(CheckoutError::VerificationFailed { trusted_kids })
            if trusted_kids.iter().map(String::as_str).eq(keys.kids())
    )
}

// ── key ─────────────────────────────────────────────────────────────────────

#[test]
fn the_vector_key_and_kid_match_what_the_server_published() {
    let v = vectors();
    let key = public_key(&v);
    let kid = v["key"]["kid"].as_str().unwrap();
    assert_eq!(key.kid(), kid);
    assert_eq!(ml_dsa::key_id(key.to_spki_der()), kid);
    assert_eq!(key.to_spki_der().len(), 2614);
    assert_eq!(key_set(&v).kids().collect::<Vec<_>>(), [kid]);
    assert_eq!(signer(&v).pubkey_b64, spki_b64(&v));
}

#[test]
fn the_vector_context_strings_are_the_ones_this_crate_uses() {
    let v = vectors();
    for (name, ctx) in [
        ("license_file", Context::LicenseFile),
        ("machine_file", Context::MachineFile),
        ("offline_proof", Context::OfflineProof),
        ("validation_response", Context::ValidationResponse),
    ] {
        assert_eq!(v["contexts"][name].as_str().unwrap(), ctx.as_str());
    }
}

// ── the vectors verify ──────────────────────────────────────────────────────

#[test]
fn every_licence_and_machine_vector_verifies_end_to_end() {
    // The vectors carry every attribute the server serializes, so each one
    // passes the whole verify path: alg, signature, decryption, payload shape,
    // ids, licence key or fingerprint, iat/exp and licence state.
    let v = vectors();
    for a in artefacts(&v) {
        for outcome in a.run(&a.pem, &public_key(&v), &key_set(&v)) {
            outcome.unwrap_or_else(|e| panic!("{}: {e:?}", a.name));
        }
    }
}

#[test]
fn the_verified_vectors_carry_the_signed_ids_and_claims() {
    let v = vectors();
    let kid = v["key"]["kid"].as_str().unwrap();
    let lic = &v["licence_file"];
    for (case, key) in [
        (
            &lic["plain"],
            payload(&lic["plain"])["data"]["attributes"]["key"].clone(),
        ),
        (&lic["encrypted"], lic["encrypted"]["license_key"].clone()),
    ] {
        let signed = payload(case);
        let verified = verify_license_file_at(
            case["certificate"].as_str().unwrap(),
            &public_key(&v),
            key.as_str(),
            NOW,
        )
        .unwrap();
        assert_eq!(
            verified.license.id.to_string(),
            signed["data"]["id"].as_str().unwrap()
        );
        assert_eq!(verified.claims.kid, kid);
        assert_eq!(verified.claims.jti, signed["meta"]["jti"].as_str().unwrap());
        assert_eq!(verified.claims.exp, signed["meta"]["exp"].as_i64());
    }

    let signed = payload(&v["machine_file"]);
    let attrs = &signed["data"]["attributes"];
    let verified = verify_machine_file_at(
        v["machine_file"]["certificate"].as_str().unwrap(),
        &public_key(&v),
        None,
        attrs["fingerprint"].as_str(),
        NOW,
    )
    .unwrap();
    let id = |value: &serde_json::Value| value.as_str().unwrap().parse::<uuid::Uuid>().unwrap();
    assert_eq!(verified.machine.id, id(&signed["data"]["id"]));
    assert_eq!(
        verified.machine.attributes.license_id,
        Some(id(&attrs["license_id"]))
    );
    assert_eq!(
        verified.machine.attributes.policy_id,
        Some(id(&attrs["policy_id"]))
    );
    assert_eq!(verified.claims.kid, kid);
    assert_eq!(verified.claims.jti, signed["meta"]["jti"].as_str().unwrap());
}

#[test]
fn the_plain_vectors_are_bound_to_the_key_and_fingerprint_held() {
    let v = vectors();
    let lic = v["licence_file"]["plain"]["certificate"].as_str().unwrap();
    assert!(matches!(
        verify_license_file_at(lic, &public_key(&v), Some("ANOTHER-KEY"), NOW),
        Err(CheckoutError::LicenseKeyMismatch)
    ));
    let mach = v["machine_file"]["certificate"].as_str().unwrap();
    assert!(matches!(
        verify_machine_file_at(
            mach,
            &public_key(&v),
            None,
            Some("another-fingerprint"),
            NOW
        ),
        Err(CheckoutError::FingerprintMismatch)
    ));
}

#[test]
fn the_vector_signatures_verify_under_their_own_context_and_no_other() {
    let v = vectors();
    let key = public_key(&v);
    for a in artefacts(&v) {
        let cert = certificate(&a.pem);
        let enc = cert["enc"].as_str().unwrap();
        let sig = B64.decode(cert["sig"].as_str().unwrap()).unwrap();
        assert_eq!(sig.len(), ml_dsa::SIGNATURE_LEN);
        let own = match a.kind {
            Kind::License => Context::LicenseFile,
            Kind::Machine => Context::MachineFile,
        };
        for ctx in Context::ALL.iter().copied() {
            assert_eq!(
                ml_dsa::verify(&key, ctx, enc.as_bytes(), &sig).is_ok(),
                ctx == own,
                "{} under {ctx:?}",
                a.name
            );
        }
    }
}

#[test]
fn the_encrypted_licence_vector_needs_the_right_licence_key() {
    let v = vectors();
    let pem = v["licence_file"]["encrypted"]["certificate"]
        .as_str()
        .unwrap();
    assert!(matches!(
        verify_license_file_at(pem, &public_key(&v), Some("not-the-key"), NOW),
        Err(CheckoutError::Crypto(CryptoError::DecryptionFailed))
    ));
    assert!(matches!(
        verify_license_file_at(pem, &public_key(&v), None, NOW),
        Err(CheckoutError::LicenseKeyMissing)
    ));
}

/// The bindings of the vector file's offline proof, read from its payload.
fn expected_proof(v: &serde_json::Value) -> ExpectedProofV3 {
    let payload: serde_json::Value =
        serde_json::from_str(v["offline_proof"]["payload_json"].as_str().unwrap()).unwrap();
    let id = |p: &serde_json::Value| -> uuid::Uuid { p.as_str().unwrap().parse().unwrap() };
    ExpectedProofV3 {
        account_id: id(&payload["account"]["id"]),
        machine_id: id(&payload["machine"]["id"]),
        fingerprint: payload["machine"]["fingerprint"].as_str().unwrap().into(),
        license_id: Some(id(&payload["license"]["id"])),
        product_id: Some(id(&payload["license"]["product_id"])),
        dataset: Some(payload["dataset"].clone()),
    }
}

#[test]
fn the_offline_proof_vector_embedded_in_the_file_verifies() {
    let v = vectors();
    let case = &v["offline_proof"];
    let verified = verify_offline_proof_v3(
        case["proof"].as_str().unwrap(),
        &key_set(&v),
        &expected_proof(&v),
        MaxAge::Seconds(86_400),
        NOW,
    )
    .unwrap();
    assert_eq!(verified.kid, v["key"]["kid"].as_str().unwrap());
}

#[test]
fn the_signed_validation_vector_embedded_in_the_file_verifies() {
    let v = vectors();
    let case = &v["signed_validation"];
    let (request, response) = (&case["request"], &case["response"]);
    let accept = request["headers"]["Tamga-Accept-Signature"]
        .as_str()
        .unwrap();
    let nonce = accept
        .split("nonce=\"")
        .nth(1)
        .unwrap()
        .trim_end_matches('"');
    let verified = verify_response_signature(
        &key_set(&v),
        nonce,
        request["method"].as_str().unwrap(),
        request["path"].as_str().unwrap(),
        request["body"].as_str().map(str::as_bytes),
        response["status"].as_u64().unwrap() as u16,
        response["envelope"].as_str().unwrap().as_bytes(),
    )
    .unwrap();
    assert_eq!(verified.body, response["body"].as_str().unwrap().as_bytes());
}

// ── wrong context and cross-kind ─────────────────────────────────────────────

#[test]
fn every_wrong_context_certificate_is_rejected() {
    let v = vectors();
    let set = &v["wrong_context"];
    let mut seen = 0;
    for (name, pem) in set.as_object().unwrap() {
        // `description` is prose; the proofs and replies have their own tests.
        if matches!(
            name.as_str(),
            "description" | "offline_proofs" | "validation_responses"
        ) {
            continue;
        }
        let pem = pem.as_str().unwrap();
        let kind = if pem.starts_with(MACHINE_FRAME.0) {
            Kind::Machine
        } else {
            Kind::License
        };
        // The verifier of the kind its label claims, which is the only one a
        // caller would hand it to.
        let outcomes = run_as(kind, pem, None, None, &public_key(&v), &key_set(&v));
        assert!(
            are_signature_failures(&outcomes, &key_set(&v)),
            "{name} ({kind:?}): {outcomes:?}"
        );
        seen += 1;
    }
    assert_eq!(seen, 3, "the vector file's wrong_context set changed");
}

#[test]
fn every_wrong_context_offline_proof_is_a_signature_failure() {
    let v = vectors();
    let proofs = v["wrong_context"]["offline_proofs"].as_object().unwrap();
    assert!(
        !proofs.is_empty(),
        "no wrong-context proofs in the vector file"
    );
    for (name, proof) in proofs {
        // Every binding matches and the proof is in date: only the context is
        // wrong, so the signature check is what refuses it.
        let outcome = verify_offline_proof_v3(
            proof.as_str().unwrap(),
            &key_set(&v),
            &expected_proof(&v),
            MaxAge::Unlimited,
            NOW,
        );
        assert!(
            matches!(
                &outcome,
                Err(ProofError::VerificationFailed { trusted_kids })
                    if trusted_kids.iter().map(String::as_str).eq(key_set(&v).kids())
            ),
            "{name}: {outcome:?}"
        );
    }
}

#[test]
fn every_wrong_context_validation_response_fails_at_the_signature_step() {
    let v = vectors();
    let cases = v["wrong_context"]["validation_responses"]
        .as_array()
        .unwrap();
    assert!(
        !cases.is_empty(),
        "no wrong-context replies in the vector file"
    );
    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert_eq!(case["outcome"]["failed_step"], "signature", "{name}");
        let (request, response) = (&case["request"], &case["response"]);
        let accept = request["headers"]["Tamga-Accept-Signature"]
            .as_str()
            .unwrap();
        let nonce = accept
            .split("nonce=\"")
            .nth(1)
            .unwrap()
            .trim_end_matches('"');
        let status = response["status"]
            .as_u64()
            .or_else(|| response["status"].as_str()?.parse().ok())
            .unwrap() as u16;
        let outcome = verify_response_signature(
            &key_set(&v),
            nonce,
            request["method"].as_str().unwrap(),
            request["path"].as_str().unwrap(),
            request["body"].as_str().map(str::as_bytes),
            status,
            response["envelope"].as_str().unwrap().as_bytes(),
        );
        assert!(
            matches!(
                &outcome,
                Err(ResponseSignatureError::Invalid { reason })
                    if reason.contains("signature does not verify")
            ),
            "{name}: {outcome:?}"
        );
    }
}

#[test]
fn a_genuine_file_of_one_kind_is_refused_by_the_verifier_of_the_other() {
    let v = vectors();
    for a in artefacts(&v) {
        let other = match a.kind {
            Kind::License => Kind::Machine,
            Kind::Machine => Kind::License,
        };
        let lk = a.license_key.as_deref();
        // A fingerprint for the machine verifier, so an encrypted licence
        // reaches the signature check instead of stopping at the argument.
        let fp = (other == Kind::Machine).then_some("any-fingerprint");
        // Its own label: refused at the label, before any key work.
        for outcome in run_as(other, &a.pem, lk, fp, &public_key(&v), &key_set(&v)) {
            assert!(
                matches!(outcome, Err(CheckoutError::MalformedPem)),
                "{} as {other:?}: {outcome:?}",
                a.name
            );
        }
        // The label forged to match: the context is the verifier's, so the
        // genuine signature does not verify.
        let forged = relabel(&a.pem, other.frame());
        let outcomes = run_as(other, &forged, lk, fp, &public_key(&v), &key_set(&v));
        assert!(
            are_signature_failures(&outcomes, &key_set(&v)),
            "{} relabelled as {other:?}: {outcomes:?}",
            a.name
        );
    }
}

#[test]
fn a_file_re_signed_with_an_empty_or_foreign_context_is_rejected() {
    let v = vectors();
    let s = signer(&v);
    for a in artefacts(&v) {
        for ctx in [
            b"".as_slice(),
            b"tamga/offline-proof/v3",
            b"tamga/validation-response/v1",
            b"tamga/license-file/v2",
        ] {
            let pem = rewrite(&a.pem, a.kind.frame(), |cert| {
                let enc = cert["enc"].as_str().unwrap().to_string();
                cert["sig"] = B64
                    .encode(s.sign_with_context_bytes(ctx, enc.as_bytes()))
                    .into();
            });
            let outcomes = a.run(&pem, &public_key(&v), &key_set(&v));
            assert!(
                are_signature_failures(&outcomes, &key_set(&v)),
                "{}: {outcomes:?}",
                a.name
            );
        }
    }
}

// ── negative cases on files ─────────────────────────────────────────────────

#[test]
fn a_tampered_message_is_a_signature_failure() {
    // The signature covers the base64 `enc` string, so one changed character
    // of it must not verify, whatever it decodes to.
    let v = vectors();
    for a in artefacts(&v) {
        let pem = rewrite(&a.pem, a.kind.frame(), |cert| {
            let enc = cert["enc"].as_str().unwrap().to_string();
            let flipped = if enc.starts_with('A') { 'B' } else { 'A' };
            cert["enc"] = format!("{flipped}{}", &enc[1..]).into();
        });
        let outcomes = a.run(&pem, &public_key(&v), &key_set(&v));
        assert!(
            are_signature_failures(&outcomes, &key_set(&v)),
            "{}: {outcomes:?}",
            a.name
        );
    }
}

#[test]
fn a_tampered_signature_is_a_signature_failure() {
    let v = vectors();
    for a in artefacts(&v) {
        let pem = rewrite(&a.pem, a.kind.frame(), |cert| {
            let mut sig = B64.decode(cert["sig"].as_str().unwrap()).unwrap();
            sig[40] ^= 0x01;
            cert["sig"] = B64.encode(sig).into();
        });
        let outcomes = a.run(&pem, &public_key(&v), &key_set(&v));
        assert!(
            are_signature_failures(&outcomes, &key_set(&v)),
            "{}: {outcomes:?}",
            a.name
        );
    }
}

#[test]
fn another_accounts_key_does_not_verify_the_vectors() {
    let v = vectors();
    let other_set =
        SigningKeySet::from_public_keys([v["other_public_key_spki_b64"].as_str().unwrap()])
            .unwrap();
    for a in artefacts(&v) {
        // The file is never opened, so the error names only the set's own
        // kid, never the one the file claims.
        let outcomes = a.run(&a.pem, &other_key(&v), &other_set);
        assert!(
            are_signature_failures(&outcomes, &other_set),
            "{}: {outcomes:?}",
            a.name
        );
        let set_error = outcomes[1].as_ref().unwrap_err().to_string();
        assert!(
            !set_error.contains(v["key"]["kid"].as_str().unwrap()),
            "{set_error}"
        );
    }
}

#[test]
fn a_retired_key_still_verifies_files_and_offline_proofs() {
    // Files and proofs may predate a rotation, so a key the set marks retired
    // verifies them; only signed validation replies need the active key.
    let v = vectors();
    let retired =
        SigningKeySet::from_public_keys([v["other_public_key_spki_b64"].as_str().unwrap()])
            .unwrap()
            .with_retired_public_keys([spki_b64(&v)])
            .unwrap();
    assert!(retired
        .find_active(v["key"]["kid"].as_str().unwrap())
        .is_none());
    for a in artefacts(&v) {
        let [_, set] = a.run(&a.pem, &public_key(&v), &retired);
        set.unwrap_or_else(|e| panic!("{}: {e:?}", a.name));
    }
    verify_offline_proof_v3(
        v["offline_proof"]["proof"].as_str().unwrap(),
        &retired,
        &expected_proof(&v),
        MaxAge::Unlimited,
        NOW,
    )
    .unwrap();
}

#[test]
fn a_classical_key_cannot_be_constructed_at_all() {
    // There is no verifier to hand a P-384 or Ed25519 key to: it never becomes
    // a `PublicKey`, directly or through a key set.
    for spki in [P384_SPKI, ED25519_SPKI] {
        assert!(PublicKey::from_base64(spki).is_err(), "{spki}");
        assert!(SigningKeySet::from_public_keys([spki]).is_err(), "{spki}");
    }
}

#[test]
fn a_4626_or_4628_byte_signature_is_refused() {
    let v = vectors();
    for a in artefacts(&v) {
        for resize in [
            (|sig: &mut Vec<u8>| {
                sig.pop();
            }) as fn(&mut Vec<u8>),
            |sig: &mut Vec<u8>| sig.push(0),
        ] {
            let pem = rewrite(&a.pem, a.kind.frame(), |cert| {
                let mut sig = B64.decode(cert["sig"].as_str().unwrap()).unwrap();
                resize(&mut sig);
                assert!(sig.len() == 4626 || sig.len() == 4628);
                cert["sig"] = B64.encode(sig).into();
            });
            for outcome in a.run(&pem, &public_key(&v), &key_set(&v)) {
                assert!(
                    matches!(
                        outcome,
                        Err(CheckoutError::Crypto(CryptoError::InvalidSignature))
                    ),
                    "{}: {outcome:?}",
                    a.name
                );
            }
        }
    }
}

#[test]
fn an_unknown_or_retired_alg_is_refused_even_with_a_valid_signature() {
    let v = vectors();
    for a in artefacts(&v) {
        for alg in [
            "base64+ed25519+v2",
            "aes-256-gcm+ed25519+v2",
            "base64+ecdsa-p256+v2",
            "base64+rsa-pss-sha256+v2",
            "base64+rsa-sha256+v2",
            "base64+ecdsa-p384-sha384",
            "aes-256-gcm+ecdsa-p384-sha384",
            "base64+ml-dsa-87+v2",
            "base64+ml-dsa-65",
            "BASE64+ML-DSA-87",
            "base64+ml-dsa-87 ",
            "ml-dsa-87",
            "",
        ] {
            let pem = rewrite(&a.pem, a.kind.frame(), |cert| cert["alg"] = alg.into());
            for outcome in a.run(&pem, &public_key(&v), &key_set(&v)) {
                assert!(
                    matches!(&outcome, Err(CheckoutError::UnsupportedAlgorithm(got)) if got == alg),
                    "{} alg {alg:?}: {outcome:?}",
                    a.name
                );
            }
        }
    }
}

#[test]
fn the_vector_key_re_signs_a_modified_file_that_then_verifies() {
    // The converse of the tamper cases: the same edit, but signed. It proves
    // the tamper results above are down to the signature and not to the edit.
    let v = vectors();
    let s = signer(&v);
    let a = &artefacts(&v)[0];
    let pem = rewrite(&a.pem, a.kind.frame(), |cert| {
        let edited = v["licence_file"]["plain"]["payload_json"]
            .as_str()
            .unwrap()
            .replace("vector-jti-0001", "another-jti");
        let enc = B64.encode(edited);
        cert["sig"] = B64
            .encode(s.sign(Context::LicenseFile, enc.as_bytes()))
            .into();
        cert["enc"] = enc.into();
    });
    for outcome in a.run(&pem, &public_key(&v), &key_set(&v)) {
        outcome.unwrap_or_else(|e| panic!("re-signed file: {e:?}"));
    }
}
