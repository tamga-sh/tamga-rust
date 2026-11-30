//! Contract B6: secrets never print.

mod common;

use tamga::models::license::LicenseResource;
use tamga::response_signature::ResponseSigning;
use tamga::transport::{AuthTransport, BasicAuth};
use tamga::{Client, ClientConfig};

const SECRET: &str = "s3cr3t-VALUE-must-not-print";

fn every_transport() -> Vec<AuthTransport> {
    vec![
        AuthTransport::Bearer(SECRET.into()),
        AuthTransport::License(SECRET.into()),
        AuthTransport::Query(SECRET.into()),
        AuthTransport::Basic(BasicAuth::Token(SECRET.into())),
        AuthTransport::Basic(BasicAuth::LicenseKey(SECRET.into())),
        AuthTransport::Basic(BasicAuth::EmailPassword {
            email: "dev@example.com".into(),
            password: SECRET.into(),
        }),
    ]
}

fn assert_clean(printed: &str, what: &str) {
    assert!(
        !printed.contains(SECRET),
        "{what} printed the secret: {printed}"
    );
}

#[test]
fn auth_transports_and_basic_auth_redact_in_debug() {
    for auth in every_transport() {
        assert_clean(&format!("{auth:?}"), "AuthTransport {:?}");
        assert_clean(&format!("{auth:#?}"), "AuthTransport {:#?}");
        if let AuthTransport::Basic(basic) = &auth {
            assert_clean(&format!("{basic:?}"), "BasicAuth");
        }
    }
    let printed = format!(
        "{:?}",
        AuthTransport::Basic(BasicAuth::EmailPassword {
            email: "dev@example.com".into(),
            password: SECRET.into()
        })
    );
    assert!(
        printed.contains("dev@example.com") && printed.contains("***"),
        "{printed}"
    );
}

#[test]
fn the_config_the_builder_and_the_client_redact_in_debug() {
    for auth in every_transport() {
        let builder = ClientConfig::builder("acc", "api.tamga.sh").auth(auth);
        assert_clean(&format!("{builder:?}"), "ClientConfigBuilder");
        let config = builder
            .response_signing(ResponseSigning::new(Default::default(), true))
            .build();
        assert_clean(&format!("{config:?}"), "ClientConfig");
        assert_clean(&format!("{config:#?}"), "ClientConfig {:#?}");
        let client = Client::new(config).unwrap();
        assert_clean(&format!("{client:?}"), "Client");
    }
}

fn license() -> LicenseResource {
    serde_json::from_value(serde_json::json!({
        "type": "licenses", "id": "01926b3e-0000-7000-8000-000000000000",
        "attributes": {
            "name": "n", "key": SECRET, "status": "ACTIVE", "expiry": null,
            "suspended": false, "protected": false, "scheme": null, "encrypted": false,
            "strict": false, "floating": false, "max_machines": null, "max_users": null,
            "last_validated_at": null, "last_check_in_at": null, "last_check_out_at": null,
            "machines_count": 0, "metadata": {},
            "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
        }
    }))
    .unwrap()
}

#[test]
fn the_license_key_is_redacted_everywhere_a_license_is_debug_printed() {
    let license = license();
    assert_clean(&format!("{license:?}"), "LicenseResource");
    assert_clean(&format!("{:#?}", license.attributes), "LicenseAttributes");
    let result = tamga::models::validation::ValidationResult {
        license: license.clone(),
        meta: serde_json::from_value(serde_json::json!({
            "ts": "2026-01-01T00:00:00Z", "valid": true, "detail": "d", "code": "VALID"
        }))
        .unwrap(),
    };
    assert_clean(&format!("{result:?}"), "ValidationResult");
}

#[test]
fn verified_files_and_the_errors_that_carry_them_redact_the_key() {
    use common::*;
    use tamga::checkout::license_file::verify_license_file_with_key_set_options_at;
    use tamga::checkout::options::LicenseVerifyOptions;

    let signer = Signer1::new();
    let mut payload = license_payload(&signer.kid());
    payload["data"]["attributes"]["suspended"] = true.into();
    let pem = build_lic(&signer, &payload, false);
    let verify = |enforce| {
        verify_license_file_with_key_set_options_at(
            &pem,
            &signer.key_set(),
            Some(LICENSE_KEY),
            &LicenseVerifyOptions {
                enforce_license_state: enforce,
                ..Default::default()
            },
            NOW,
        )
    };

    let err = verify(true).unwrap_err();
    let printed = format!("{err:?} {err}");
    assert!(!printed.contains(LICENSE_KEY), "{printed}");

    let ok = verify(false).unwrap();
    let printed = format!("{ok:?} {ok:#?}");
    assert!(!printed.contains(LICENSE_KEY), "{printed}");
}

#[tokio::test]
async fn a_transport_error_with_query_auth_carries_no_credential() {
    // Nothing listens on port 1: the connection is refused, and reqwest
    // would print the full URL, `?token=...` included.
    let config = ClientConfig::builder("acc-123", "http://127.0.0.1:1")
        .auth(AuthTransport::Query(SECRET.into()))
        .max_retries(0)
        .build();
    let client = Client::new(config).unwrap();
    let err = client
        .quick_validate(uuid::Uuid::nil(), None)
        .await
        .unwrap_err();
    assert!(matches!(err, tamga::TamgaError::Http(_)), "{err:?}");
    let printed = format!("{err} | {err:?}");
    assert_clean(&printed, "the transport error");
    let mut source: Option<&dyn std::error::Error> = std::error::Error::source(&err);
    while let Some(inner) = source {
        assert_clean(
            &format!("{inner} {inner:?}"),
            "an error in the source chain",
        );
        source = inner.source();
    }
}

#[test]
fn http_errors_are_built_without_the_query_string() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(
            reqwest::Client::new()
                .get(format!(
                    "http://127.0.0.1:1/object?X-Amz-Signature={SECRET}"
                ))
                .send(),
        )
        .unwrap_err();
    assert!(
        format!("{err}").contains(SECRET),
        "premise: reqwest prints the URL"
    );
    assert_clean(
        &format!("{}", tamga::TamgaError::http(err)),
        "TamgaError::http",
    );
}

#[test]
fn the_checkout_envelope_does_not_print_the_certificate() {
    // A plain `.lic` carries the licence key, only base64-encoded.
    let file: tamga::checkout::license_file::LicenseFile =
        serde_json::from_value(serde_json::json!({
            "certificate": SECRET, "algorithm": "base64+ed25519+v2", "includes": [],
            "ttl": null, "expiry": null, "issued": "2026-01-01T00:00:00Z"
        }))
        .unwrap();
    assert_clean(&format!("{file:?}"), "LicenseFile");
}
