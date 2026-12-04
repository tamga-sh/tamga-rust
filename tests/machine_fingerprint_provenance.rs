//! The server's fingerprint provenance (`tamga-api` 0.5.2): the four read-only
//! machine attributes, the policy minimum, and the list filter.
//!
//! Every shape here is what the server's own serializers emit
//! (`machines/serializer.rs`, `policies/serializer.rs`, `list_machines.rs`),
//! plus the two shapes an SDK must keep decoding: a response from a server
//! that predates the attributes, and a strength level it does not know yet.

mod common;

use common::{build_mach, machine_payload, Signer1, FINGERPRINT, NOW};
use tamga::checkout::machine_file::verify_machine_file_with_key_set_options_at;
use tamga::checkout::options::MachineVerifyOptions;
use tamga::client::ListMachinesOptions;
use tamga::models::machine::FingerprintStrength;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn machine_json(provenance: serde_json::Value) -> serde_json::Value {
    let mut attributes = serde_json::json!({
        "fingerprint": "fp-abc123",
        "cores": null, "memory": null, "disk": null, "ip": null,
        "hostname": null, "platform": null, "name": null,
        "heartbeat_status": "ALIVE",
        "last_heartbeat_at": null, "next_heartbeat_at": null, "last_check_out_at": null,
        "metadata": {},
        "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
    });
    if let (Some(base), Some(extra)) = (attributes.as_object_mut(), provenance.as_object()) {
        base.extend(extra.clone());
    }
    serde_json::json!({
        "type": "machines",
        "id": uuid::Uuid::nil().to_string(),
        "attributes": attributes,
    })
}

fn policy_json(minimum: Option<serde_json::Value>) -> serde_json::Value {
    let mut attributes = serde_json::json!({
        "product_id": uuid::Uuid::from_u128(9).to_string(),
        "name": "Default", "duration": null, "strict": false, "floating": false,
        "scheme": null, "encrypted": false, "use_pool": false, "protected": false,
        "require_check_in": false, "check_in_interval": null,
        "check_in_interval_count": null, "require_heartbeat": false,
        "heartbeat_duration": null,
        "heartbeat_cull_strategy": "DEACTIVATE_DEAD",
        "heartbeat_resurrection_strategy": "NO_REVIVE",
        "machine_uniqueness_strategy": "UNIQUE_PER_LICENSE",
        "expiration_strategy": "RESTRICT_ACCESS", "expiration_basis": "FROM_CREATION",
        "renewal_basis": "FROM_EXPIRY", "authentication_strategy": "LICENSE",
        "overage_strategy": "NO_OVERAGE",
        "max_machines": null, "max_cores": null,
        "max_processes": null, "max_users": null, "metadata": {},
        "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
    });
    if let Some(value) = minimum {
        attributes["fingerprint_min_strength"] = value;
    }
    serde_json::json!({
        "type": "policies",
        "id": uuid::Uuid::from_u128(7).to_string(),
        "attributes": attributes,
    })
}

fn test_client(mock_server: &MockServer) -> Client {
    let config = ClientConfig::builder("acc-123", mock_server.uri())
        .auth(AuthTransport::License("lic-abc".to_string()))
        .build();
    Client::new(config).unwrap()
}

async fn get_machine_with(
    provenance: serde_json::Value,
) -> tamga::models::machine::MachineResource {
    let mock_server = MockServer::start().await;
    let machine_id = uuid::Uuid::nil();
    Mock::given(method("GET"))
        .and(path(format!("/v1/accounts/acc-123/machines/{machine_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": machine_json(provenance)
        })))
        .mount(&mock_server)
        .await;
    test_client(&mock_server)
        .get_machine(machine_id)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_machine_carries_the_servers_provenance_attributes() {
    let machine = get_machine_with(serde_json::json!({
        "fingerprint_scheme": "tamga-hw-v1",
        "fingerprint_source": "permanent-mac",
        "fingerprint_strength": "HARDWARE_WEAK",
        "fingerprint_below_minimum": true,
    }))
    .await;

    let a = machine.attributes;
    assert_eq!(a.fingerprint_scheme.as_deref(), Some("tamga-hw-v1"));
    assert_eq!(a.fingerprint_source.as_deref(), Some("permanent-mac"));
    assert_eq!(a.fingerprint_strength, FingerprintStrength::HardwareWeak);
    assert!(a.fingerprint_below_minimum);
}

#[tokio::test]
async fn every_strength_level_the_server_stores_decodes_to_its_own_variant() {
    for (wire, expected) in [
        ("HARDWARE", FingerprintStrength::Hardware),
        ("HARDWARE_WEAK", FingerprintStrength::HardwareWeak),
        ("OS_INSTALL", FingerprintStrength::OsInstall),
        ("CUSTOM", FingerprintStrength::Custom),
        ("UNREPORTED", FingerprintStrength::Unreported),
    ] {
        let machine = get_machine_with(serde_json::json!({
            "fingerprint_scheme": null, "fingerprint_source": null,
            "fingerprint_strength": wire, "fingerprint_below_minimum": false,
        }))
        .await;
        assert_eq!(machine.attributes.fingerprint_strength, expected, "{wire}");
        assert_eq!(expected.as_str(), wire, "as_str is the wire spelling");
    }
}

#[tokio::test]
async fn a_response_from_a_server_without_provenance_reads_as_unreported() {
    // The servers before 0.5.2 send none of the four attributes.
    let machine = get_machine_with(serde_json::json!({})).await;

    let a = machine.attributes;
    assert_eq!(a.fingerprint_scheme, None);
    assert_eq!(a.fingerprint_source, None);
    assert_eq!(a.fingerprint_strength, FingerprintStrength::Unreported);
    assert!(!a.fingerprint_below_minimum);
}

#[tokio::test]
async fn a_level_the_server_adds_later_keeps_its_string_and_does_not_break_the_machine() {
    let machine = get_machine_with(serde_json::json!({
        "fingerprint_scheme": "tamga-hw-v2",
        "fingerprint_source": "tpm-key",
        "fingerprint_strength": "HARDWARE_ATTESTED",
        "fingerprint_below_minimum": false,
    }))
    .await;

    assert_eq!(
        machine.attributes.fingerprint_strength,
        FingerprintStrength::Unknown("HARDWARE_ATTESTED".to_string())
    );
    assert_eq!(
        machine.attributes.fingerprint_strength.as_str(),
        "HARDWARE_ATTESTED"
    );
    // The machine is still a whole, usable resource.
    assert_eq!(machine.attributes.fingerprint, "fp-abc123");
    assert_eq!(
        machine.attributes.fingerprint_source.as_deref(),
        Some("tpm-key")
    );
}

#[test]
fn the_strength_serializes_as_its_wire_spelling() {
    for strength in [
        FingerprintStrength::Hardware,
        FingerprintStrength::HardwareWeak,
        FingerprintStrength::OsInstall,
        FingerprintStrength::Custom,
        FingerprintStrength::Unreported,
        FingerprintStrength::Unknown("FUTURE".to_string()),
    ] {
        let json = serde_json::to_string(&strength).unwrap();
        assert_eq!(json, format!("\"{}\"", strength.as_str()));
        let back: FingerprintStrength = serde_json::from_str(&json).unwrap();
        assert_eq!(back, strength);
    }
}

#[tokio::test]
async fn a_policy_reports_its_fingerprint_minimum_or_none() {
    for (wire, expected) in [
        (None, None),
        (Some(serde_json::Value::Null), None),
        (
            Some(serde_json::json!("HARDWARE")),
            Some(FingerprintStrength::Hardware),
        ),
        (
            Some(serde_json::json!("OS_INSTALL")),
            Some(FingerprintStrength::OsInstall),
        ),
        (
            Some(serde_json::json!("SOMETHING_NEW")),
            Some(FingerprintStrength::Unknown("SOMETHING_NEW".to_string())),
        ),
    ] {
        let mock_server = MockServer::start().await;
        let policy = policy_json(wire.clone());
        let policy_id = policy["id"].as_str().unwrap().to_string();
        Mock::given(method("GET"))
            .and(path(format!("/v1/accounts/acc-123/policies/{policy_id}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": policy })),
            )
            .mount(&mock_server)
            .await;

        let fetched = test_client(&mock_server)
            .get_policy(policy_id.parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            fetched.attributes.fingerprint_min_strength, expected,
            "wire {wire:?}"
        );
    }
}

#[tokio::test]
async fn the_list_filter_is_sent_as_one_comma_separated_value() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts/acc-123/machines"))
        .and(query_param(
            "filter[fingerprint_strength]",
            "HARDWARE_WEAK,OS_INSTALL,UNREPORTED",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [machine_json(serde_json::json!({
                "fingerprint_strength": "OS_INSTALL", "fingerprint_below_minimum": true,
            }))],
            "meta": { "page": { "number": 1, "size": 25, "total": 1, "totalPages": 1 } }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let page = test_client(&mock_server)
        .list_machines(ListMachinesOptions {
            fingerprint_strengths: vec![
                FingerprintStrength::HardwareWeak,
                FingerprintStrength::OsInstall,
                FingerprintStrength::Unreported,
            ],
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(page.items.len(), 1);
    assert_eq!(
        page.items[0].attributes.fingerprint_strength,
        FingerprintStrength::OsInstall
    );
}

#[tokio::test]
async fn no_strengths_means_no_filter_parameter() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts/acc-123/machines"))
        .respond_with(|request: &Request| {
            let has_filter = request
                .url
                .query_pairs()
                .any(|(key, _)| key.starts_with("filter[fingerprint_strength]"));
            assert!(
                !has_filter,
                "an empty list must send no filter: {}",
                request.url
            );
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [],
                "meta": { "page": { "number": 1, "size": 25, "total": 0, "totalPages": 0 } }
            }))
        })
        .expect(1)
        .mount(&mock_server)
        .await;

    let page = test_client(&mock_server)
        .list_machines(ListMachinesOptions::default())
        .await
        .unwrap();
    assert!(page.items.is_empty());
}

fn verified_machine(
    payload: &serde_json::Value,
    signer: &Signer1,
) -> tamga::models::machine::MachineResource {
    let pem = build_mach(signer, payload, false);
    verify_machine_file_with_key_set_options_at(
        &pem,
        &signer.key_set(),
        None,
        Some(FINGERPRINT),
        &MachineVerifyOptions::default(),
        NOW,
    )
    .expect("a machine file signed by the key set verifies")
    .machine
}

#[test]
fn a_signed_machine_file_carries_the_provenance_the_server_signed_into_it() {
    let signer = Signer1::new();
    let mut payload = machine_payload(&signer.kid());
    let attributes = &mut payload["data"]["attributes"];
    attributes["fingerprint_scheme"] = serde_json::json!("tamga-hw-v1");
    attributes["fingerprint_source"] = serde_json::json!("boot-disk-serial");
    attributes["fingerprint_strength"] = serde_json::json!("HARDWARE");
    attributes["fingerprint_below_minimum"] = serde_json::json!(false);

    let machine = verified_machine(&payload, &signer);

    assert_eq!(
        machine.attributes.fingerprint_source.as_deref(),
        Some("boot-disk-serial")
    );
    assert_eq!(
        machine.attributes.fingerprint_strength,
        FingerprintStrength::Hardware
    );
}

#[test]
fn a_machine_file_issued_before_provenance_still_verifies_and_reads_unreported() {
    let signer = Signer1::new();
    let machine = verified_machine(&machine_payload(&signer.kid()), &signer);

    assert_eq!(machine.attributes.fingerprint_scheme, None);
    assert_eq!(
        machine.attributes.fingerprint_strength,
        FingerprintStrength::Unreported
    );
    assert!(!machine.attributes.fingerprint_below_minimum);
}
