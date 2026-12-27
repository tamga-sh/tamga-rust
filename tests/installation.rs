//! The environment header, the installation identity and the sequenced
//! heartbeat, asserted on the requests that reach a mock server.

use tamga::installation::{
    installation_fingerprint, HeartbeatSequenceStatus, InstallationError, InstallationIdentity,
};
use tamga::offline::{MemoryStateBackend, StateBackend, StateGuard};
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MACHINE: uuid::Uuid = uuid::Uuid::from_u128(2);
const OTHER_MACHINE: uuid::Uuid = uuid::Uuid::from_u128(3);
const LICENSE: uuid::Uuid = uuid::Uuid::from_u128(1);

fn client(server: &MockServer) -> Client {
    let config = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License("lic-abc".to_string()))
        .build();
    Client::new(config).unwrap()
}

fn machine() -> serde_json::Value {
    serde_json::json!({
        "type": "machines",
        "id": MACHINE.to_string(),
        "attributes": {
            "fingerprint": "f",
            "name": null, "ip": null, "hostname": null, "platform": null,
            "cores": null, "memory": null, "disk": null,
            "metadata": {},
            "heartbeat_status": "ALIVE",
            "next_heartbeat_at": null, "last_heartbeat_at": null,
            "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
        }
    })
}

async fn beats(server: &MockServer, sequence: &str, status: &str) {
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": machine(),
            "meta": { "sequence": sequence, "sequence_status": status },
        })))
        .up_to_n_times(1)
        .mount(server)
        .await;
}

async fn bodies(server: &MockServer) -> Vec<serde_json::Value> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null))
        .collect()
}

/// A backend that keeps its record in memory and can refuse to write.
#[derive(Default)]
struct Shared {
    inner: std::sync::Arc<MemoryStateBackend>,
    fail_store: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Shared {
    fn again(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            fail_store: self.fail_store.clone(),
        }
    }
}

impl StateBackend for Shared {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        if self.fail_store.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::other("disk full"));
        }
        self.inner.store(bytes)
    }
    fn lock(&self) -> std::io::Result<StateGuard<'_>> {
        self.inner.lock()
    }
}

#[test]
fn the_fingerprint_matches_the_shared_vector() {
    let id = uuid::Uuid::parse_str("2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00").unwrap();
    assert_eq!(
        installation_fingerprint(id),
        "2b573eac3c2c555872209a38c5f52d28c0d74ec4d040e8a855039484e0b4b186"
    );
}

#[test]
fn the_identity_is_created_once_and_reloaded() {
    let backend = Shared::default();
    let first = InstallationIdentity::load_or_create(backend.again()).unwrap();
    let second = InstallationIdentity::load_or_create(backend.again()).unwrap();
    assert_eq!(first.installation_id(), second.installation_id());
    assert_eq!(first.installation_id().get_version_num(), 4);
    assert_eq!(
        first.fingerprint(),
        installation_fingerprint(first.installation_id())
    );
}

#[test]
fn a_damaged_record_never_mints_a_new_identity() {
    let backend = Shared::default();
    backend.store(b"{}").unwrap();
    let err = InstallationIdentity::load_or_create(backend.again()).unwrap_err();
    assert!(matches!(err, InstallationError::Corrupt), "{err}");
    assert_eq!(backend.load().unwrap().unwrap(), b"{}");
}

#[test]
fn the_directory_form_keeps_its_record() {
    let dir = std::env::temp_dir().join(format!("tamga-identity-{}", uuid::Uuid::now_v7()));
    let first = InstallationIdentity::in_directory(&dir).unwrap();
    let second = InstallationIdentity::in_directory(&dir).unwrap();
    assert_eq!(first.installation_id(), second.installation_id());
    assert!(dir.join("installation-identity-rust-v1.bin").is_file());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn activation_claims_the_installation_scheme() {
    let server = MockServer::start().await;
    let identity = InstallationIdentity::load_or_create(Shared::default()).unwrap();

    // Only the create request matters here; it is answered with a refusal.
    let _ = client(&server)
        .activate_machine(LICENSE, &identity, Default::default(), None, false)
        .await;

    let sent = &bodies(&server).await[0]["data"]["attributes"];
    assert_eq!(sent["fingerprint"], identity.fingerprint());
    assert_eq!(
        sent["metadata"]["fingerprint"],
        serde_json::json!({ "scheme": "tamga-install-v1", "source": "installation-id" })
    );
}

#[tokio::test]
async fn the_heartbeat_sends_and_stores_the_sequence() {
    let server = MockServer::start().await;
    beats(&server, "s1", "ENROLLED").await;
    beats(&server, "s2", "OK").await;
    beats(&server, "o1", "SOMETHING_NEW").await;
    let backend = Shared::default();
    let identity = InstallationIdentity::load_or_create(backend.again()).unwrap();
    let client = client(&server);

    let first = client
        .ping_heartbeat_with_sequence(MACHINE, &identity)
        .await
        .unwrap();
    assert_eq!(first.status, Some(HeartbeatSequenceStatus::Enrolled));

    // Another handle over the same record, as after a restart of a component.
    let reopened = InstallationIdentity::load_or_create(backend.again()).unwrap();
    client
        .ping_heartbeat_with_sequence(MACHINE, &reopened)
        .await
        .unwrap();
    // Another machine must not be sent this one's sequence.
    let third = client
        .ping_heartbeat_with_sequence(OTHER_MACHINE, &identity)
        .await
        .unwrap();
    assert_eq!(
        third.status,
        Some(HeartbeatSequenceStatus::Unrecognized(
            "SOMETHING_NEW".into()
        ))
    );

    let sent = bodies(&server).await;
    assert!(sent[0]["meta"]["sequence"].is_null());
    assert_eq!(sent[1]["meta"]["sequence"], "s1");
    assert!(sent[2]["meta"]["sequence"].is_null());
    let boot = sent[0]["meta"]["boot"].as_str().unwrap();
    assert_eq!(boot.len(), 32);
    assert_eq!(sent[1]["meta"]["boot"], boot);
}

#[tokio::test]
async fn the_record_stays_locked_until_the_new_sequence_is_stored() {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(500))
                .set_body_json(serde_json::json!({
                    "data": machine(),
                    "meta": { "sequence": "s1", "sequence_status": "ENROLLED" },
                })),
        )
        .mount(&server)
        .await;
    let backend = Shared::default();
    let identity = InstallationIdentity::load_or_create(backend.again()).unwrap();
    let client = client(&server);

    let beat = client.ping_heartbeat_with_sequence(MACHINE, &identity);
    // Another process sharing the record, arriving while the request is out.
    let sharer = async {
        while server.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let other = backend.again();
        tokio::task::spawn_blocking(move || {
            let _guard = other.lock().unwrap();
            other.load().unwrap().unwrap()
        })
        .await
        .unwrap()
    };
    let (beat, seen) = tokio::join!(beat, sharer);

    beat.unwrap();
    let record: serde_json::Value = serde_json::from_slice(&seen).unwrap();
    assert_eq!(record["sequence"], "s1");
}

#[tokio::test]
async fn an_abandoned_heartbeat_releases_the_record() {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30)))
        .mount(&server)
        .await;
    let backend = Shared::default();
    let identity = InstallationIdentity::load_or_create(backend.again()).unwrap();
    let client = client(&server);

    let abandoned = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        client.ping_heartbeat_with_sequence(MACHINE, &identity),
    )
    .await;

    assert!(abandoned.is_err());
    let other = backend.again();
    tokio::task::spawn_blocking(move || drop(other.lock().unwrap()))
        .await
        .unwrap();
}

/// Its record is overwritten just after this process stored one.
#[derive(Default)]
struct Raced(MemoryStateBackend);

impl StateBackend for Raced {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.0.load()
    }
    fn store(&self, _: &[u8]) -> std::io::Result<()> {
        self.0
            .store(br#"{"v":1,"installation_id":"2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00"}"#)
    }
    fn lock(&self) -> std::io::Result<StateGuard<'_>> {
        Ok(StateGuard::none())
    }
}

#[test]
fn an_identity_lost_to_a_concurrent_create_is_adopted() {
    let identity = InstallationIdentity::load_or_create(Raced::default()).unwrap();
    assert_eq!(
        identity.installation_id().to_string(),
        "2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00"
    );
}

#[tokio::test]
async fn a_sequence_that_cannot_be_stored_is_reported_with_the_answer() {
    let server = MockServer::start().await;
    beats(&server, "s1", "ENROLLED").await;
    let backend = Shared::default();
    let identity = InstallationIdentity::load_or_create(backend.again()).unwrap();
    backend
        .fail_store
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let err = client(&server)
        .ping_heartbeat_with_sequence(MACHINE, &identity)
        .await
        .unwrap_err();

    match err {
        InstallationError::SequenceNotStored { heartbeat, .. } => {
            assert_eq!(heartbeat.machine.id, MACHINE);
        }
        other => panic!("{other}"),
    }
}

#[tokio::test]
async fn the_plain_heartbeat_still_has_no_body() {
    let server = MockServer::start().await;
    beats(&server, "s1", "ENROLLED").await;

    client(&server).ping_heartbeat(MACHINE).await.unwrap();

    assert!(server.received_requests().await.unwrap()[0].body.is_empty());
}

#[tokio::test]
async fn the_environment_header_is_sent_only_when_set() {
    let server = MockServer::start().await;
    let plain = client(&server);
    let scoped = client(&server).with_environment("sandbox");

    let _ = plain.ping_heartbeat(MACHINE).await;
    let _ = scoped.ping_heartbeat(MACHINE).await;
    let _ = scoped.with_environment("").ping_heartbeat(MACHINE).await;

    let sent = server.received_requests().await.unwrap();
    let header = |i: usize| {
        sent[i]
            .headers
            .get("Tamga-Environment")
            .map(|v| v.to_str().unwrap().to_owned())
    };
    assert_eq!(header(0), None);
    assert_eq!(header(1), Some("sandbox".to_owned()));
    assert_eq!(header(2), None);
}

#[tokio::test]
async fn every_sequence_status_is_typed() {
    use HeartbeatSequenceStatus as S;
    let server = MockServer::start().await;
    let expected = [
        ("DUPLICATE", S::Duplicate),
        ("REGRESSED", S::Regressed),
        ("UNKNOWN", S::Unknown),
        ("RESET", S::Reset),
    ];
    for (wire, _) in &expected {
        beats(&server, "s", wire).await;
    }
    let identity = InstallationIdentity::load_or_create(Shared::default()).unwrap();
    let client = client(&server);

    for (wire, status) in expected {
        let beat = client
            .ping_heartbeat_with_sequence(MACHINE, &identity)
            .await
            .unwrap();
        assert_eq!(beat.status, Some(status), "{wire}");
    }
}

#[tokio::test]
async fn an_answer_without_a_sequence_keeps_the_stored_one() {
    let server = MockServer::start().await;
    beats(&server, "s1", "ENROLLED").await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": machine() })),
        )
        .mount(&server)
        .await;
    let identity = InstallationIdentity::load_or_create(Shared::default()).unwrap();
    let client = client(&server);

    for _ in 0..3 {
        client
            .ping_heartbeat_with_sequence(MACHINE, &identity)
            .await
            .unwrap();
    }

    let sent = bodies(&server).await;
    assert_eq!(sent[1]["meta"]["sequence"], "s1");
    assert_eq!(sent[2]["meta"]["sequence"], "s1");
}

#[tokio::test]
async fn a_refused_heartbeat_is_an_api_error_and_stores_nothing() {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let backend = Shared::default();
    let identity = InstallationIdentity::load_or_create(backend.again()).unwrap();
    let before = backend.load().unwrap();

    let err = client(&server)
        .ping_heartbeat_with_sequence(MACHINE, &identity)
        .await
        .unwrap_err();

    assert!(matches!(err, InstallationError::Api(_)), "{err}");
    assert_eq!(backend.load().unwrap(), before);
}

#[tokio::test]
async fn an_oversized_sequence_is_not_stored() {
    let server = MockServer::start().await;
    beats(&server, &"s".repeat(129), "OK").await;
    let backend = Shared::default();
    let identity = InstallationIdentity::load_or_create(backend.again()).unwrap();
    let before = backend.load().unwrap();

    let err = client(&server)
        .ping_heartbeat_with_sequence(MACHINE, &identity)
        .await
        .unwrap_err();

    assert!(
        matches!(err, InstallationError::SequenceNotStored { .. }),
        "{err}"
    );
    assert_eq!(backend.load().unwrap(), before);
}

/// How a [`Faulty`] backend misbehaves once its fault is switched on.
#[derive(Clone, Copy)]
enum Fault {
    LockFails,
    LoadFails(std::io::ErrorKind),
    LockPanics,
    StorePanics,
}

#[derive(Default)]
struct Faulty {
    inner: MemoryStateBackend,
    fault: std::sync::Arc<std::sync::Mutex<Option<Fault>>>,
}

impl Faulty {
    fn fault(&self) -> Option<Fault> {
        *self.fault.lock().unwrap()
    }
}

impl StateBackend for Faulty {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        match self.fault() {
            Some(Fault::LoadFails(kind)) => Err(kind.into()),
            _ => self.inner.load(),
        }
    }
    fn store(&self, bytes: &[u8]) -> std::io::Result<()> {
        assert!(
            !matches!(self.fault(), Some(Fault::StorePanics)),
            "store panics"
        );
        self.inner.store(bytes)
    }
    fn lock(&self) -> std::io::Result<StateGuard<'_>> {
        match self.fault() {
            Some(Fault::LockFails) => Err(std::io::Error::other("no locks here")),
            Some(Fault::LockPanics) => panic!("lock panics"),
            _ => self.inner.lock(),
        }
    }
}

/// The error of a heartbeat over a backend that turns faulty after enrolment.
async fn beat_over(fault: Fault) -> (InstallationError, usize) {
    let server = MockServer::start().await;
    beats(&server, "s1", "ENROLLED").await;
    let backend = Faulty::default();
    let switch = backend.fault.clone();
    let identity = InstallationIdentity::load_or_create(backend).unwrap();
    *switch.lock().unwrap() = Some(fault);

    let err = client(&server)
        .ping_heartbeat_with_sequence(MACHINE, &identity)
        .await
        .unwrap_err();
    (err, bodies(&server).await.len())
}

#[tokio::test]
async fn a_record_that_cannot_be_read_sends_no_heartbeat() {
    use std::io::ErrorKind;
    for fault in [
        Fault::LockFails,
        Fault::LoadFails(ErrorKind::PermissionDenied),
        Fault::LockPanics,
    ] {
        let (err, sent) = beat_over(fault).await;
        assert!(matches!(err, InstallationError::Storage(_)), "{err}");
        assert_eq!(sent, 0);
    }
    let (err, sent) = beat_over(Fault::LoadFails(ErrorKind::InvalidData)).await;
    assert!(matches!(err, InstallationError::Corrupt), "{err}");
    assert_eq!(sent, 0);
}

#[tokio::test]
async fn a_store_that_panics_is_reported() {
    let (err, sent) = beat_over(Fault::StorePanics).await;
    assert!(
        matches!(err, InstallationError::SequenceNotStored { .. }),
        "{err}"
    );
    assert_eq!(sent, 1);
}

/// Accepts a write and keeps nothing.
struct Forgetful;

impl StateBackend for Forgetful {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn store(&self, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn lock(&self) -> std::io::Result<StateGuard<'_>> {
        Ok(StateGuard::none())
    }
}

#[test]
fn a_backend_that_keeps_nothing_is_refused() {
    let err = InstallationIdentity::load_or_create(Forgetful).unwrap_err();
    assert!(matches!(err, InstallationError::Storage(_)), "{err}");
}

#[test]
fn debug_shows_the_id_and_not_the_backend() {
    let identity = InstallationIdentity::load_or_create(Shared::default()).unwrap();
    let shown = format!("{identity:?}");
    assert!(shown.contains(&identity.installation_id().to_string()));
    assert!(!shown.contains("backend"));
}
