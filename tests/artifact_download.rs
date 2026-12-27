//! Verified artifact downloads against a mock API and storage host.

use tamga::error::ArtifactDownloadError as E;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

const ID: uuid::Uuid = uuid::Uuid::from_u128(7);

/// "tamga artifact payload\n" and its digests, from Python's hashlib.
const PAYLOAD: &[u8] = b"tamga artifact payload\n";
const SHA256_HEX: &str = "5a81a44adaa5d36701a16f0d1ffd0537240d290684f94dfcbb9c829bb25b206a";
const SHA256_B64: &str = "WoGkStql02cBoW8NH/0FNyQNKQaE+U38u5yCm7JbIGo=";
const SHA384_HEX: &str = "34fa35eeb1edebb567a2dce4c94248afc37d56ee85866043ec313a4653343bf5\
                          ce42e8f06f2e6d86f414978dcc7e3ed9";
const SHA512_B64: &str =
    "5yw32HFXvndhf8t/WTo5qYDswzinhM2/c0PILt4PqcrgC+k2MaiPB0aidDh0rdFdB1+uCSJZ0Hu4E3S91WGU0Q";

async fn run(
    checksum: Option<&str>,
    filesize: Option<i64>,
    storage: ResponseTemplate,
) -> (MockServer, Result<Vec<u8>, E>) {
    let server = MockServer::start().await;
    let url = format!("{}/blob?sig=secret", server.uri());
    Mock::given(path(format!(
        "/v1/accounts/acc-123/artifacts/{ID}/actions/download"
    )))
    .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "data": { "type": "artifacts", "id": ID.to_string(), "attributes": {
            "filename": "app.bin", "filetype": null, "filesize": filesize,
            "checksum": checksum, "platform": null, "arch": null, "signature": null,
            "status": "UPLOADED", "metadata": {}, "redirectUrl": url,
            "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
        }}
    })))
    .mount(&server)
    .await;
    Mock::given(path("/blob"))
        .respond_with(storage)
        .mount(&server)
        .await;

    let mut sink = Vec::new();
    let result = client(&server)
        .download_artifact_to(ID, None, &mut sink)
        .await
        .map(|_| sink);
    (server, result)
}

fn client(server: &MockServer) -> Client {
    let config = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License("lic-abc".to_string()))
        .build();
    Client::new(config).unwrap().with_environment("sandbox")
}

fn payload() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_bytes(PAYLOAD)
}

#[tokio::test]
async fn every_supported_digest_is_verified() {
    for checksum in [SHA256_HEX, SHA256_B64, SHA384_HEX, SHA512_B64] {
        let (server, result) = run(Some(checksum), Some(23), payload()).await;
        assert_eq!(result.unwrap(), PAYLOAD, "{checksum}");

        let blob = &server.received_requests().await.unwrap()[1];
        assert!(blob.headers.get("Authorization").is_none());
        assert!(blob.headers.get("Tamga-Environment").is_none());
    }
}

#[tokio::test]
async fn mismatches_are_typed() {
    let other = ResponseTemplate::new(200).set_body_bytes(&b"tamga artifact payloae\n"[..]);
    let (_, result) = run(Some(SHA256_HEX), Some(23), other).await;
    assert!(matches!(result, Err(E::ChecksumMismatch)));

    for size in [22, 24] {
        let (_, result) = run(Some(SHA256_HEX), Some(size), payload()).await;
        assert!(matches!(result, Err(E::SizeMismatch { .. })), "{size}");
    }
}

#[tokio::test]
async fn an_unverifiable_artifact_is_not_downloaded() {
    let sha1 = "c1dddf703c3efbba1b28a9e7b0f94d7382f625a9";
    for checksum in [None, Some(sha1), Some("not a checksum")] {
        let (server, result) = run(checksum, Some(23), payload()).await;
        assert!(
            matches!(result, Err(E::ChecksumUnavailable)),
            "{checksum:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_storage_refusal_or_redirect_is_not_the_artifact() {
    for status in [403, 302] {
        let storage = ResponseTemplate::new(status).insert_header("Location", "/elsewhere");
        let (server, result) = run(Some(SHA256_HEX), Some(23), storage).await;
        assert!(matches!(result, Err(E::StorageStatus { status: s }) if s == status));
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn the_file_appears_only_when_it_verifies() {
    let dir = std::env::temp_dir().join(format!("tamga-download-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("app.bin");
    std::fs::write(&target, "previous").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o750)).unwrap();
    }

    let (bad, _) = run(Some(SHA256_HEX), Some(23), ResponseTemplate::new(200)).await;
    let result = client(&bad)
        .download_artifact_to_path(ID, None, &target)
        .await;
    assert!(matches!(result, Err(E::SizeMismatch { .. })));
    assert_eq!(std::fs::read(&target).unwrap(), b"previous");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

    let (good, _) = run(Some(SHA256_HEX), Some(23), payload()).await;
    client(&good)
        .download_artifact_to_path(ID, None, &target)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), PAYLOAD);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o750);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
