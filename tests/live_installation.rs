//! The integration group against a real server: activate with an installation
//! identity, two sequenced heartbeats, deactivate. It runs only when
//! `TAMGA_TEST_URL`, `TAMGA_TEST_ACCOUNT` and `TAMGA_TEST_LICENSE_KEY` are all
//! set, and then activates a new machine on that licence and deletes it again.
//! Without them the test does nothing and says so.

use tamga::installation::{HeartbeatSequenceStatus, InstallationIdentity};
use tamga::offline::MemoryStateBackend;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};

#[tokio::test]
async fn activate_beat_twice_deactivate() {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(url), Some(account), Some(key)) = (
        var("TAMGA_TEST_URL"),
        var("TAMGA_TEST_ACCOUNT"),
        var("TAMGA_TEST_LICENSE_KEY"),
    ) else {
        eprintln!(
            "live group not run: set TAMGA_TEST_URL, TAMGA_TEST_ACCOUNT and TAMGA_TEST_LICENSE_KEY"
        );
        return;
    };
    let config = ClientConfig::builder(account, url)
        .auth(AuthTransport::License(key.clone()))
        .build();
    let client = Client::new(config).unwrap();
    let identity = InstallationIdentity::load_or_create(MemoryStateBackend::default()).unwrap();

    let license_id = client.validate_by_key(&key, None).await.unwrap().license.id;
    client
        .activate_machine(license_id, &identity, Default::default(), None, false)
        .await
        .unwrap();
    let machine = client
        .find_machine_by_fingerprint(license_id, identity.fingerprint())
        .await
        .unwrap()
        .expect("the activated machine");

    // Asserted after the machine is gone, so a failing heartbeat leaves no seat taken.
    let first = client
        .ping_heartbeat_with_sequence(machine.id, &identity)
        .await;
    let second = client
        .ping_heartbeat_with_sequence(machine.id, &identity)
        .await;
    client.delete_machine(machine.id).await.unwrap();

    assert_eq!(
        first.unwrap().status,
        Some(HeartbeatSequenceStatus::Enrolled)
    );
    assert_eq!(second.unwrap().status, Some(HeartbeatSequenceStatus::Ok));
}
