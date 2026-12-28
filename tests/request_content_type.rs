//! A request without a body names no Content-Type: the server parses an
//! optional body that claims to be JSON and refuses an empty one.

use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig};
use wiremock::{MockServer, Request};

const ID: uuid::Uuid = uuid::Uuid::from_u128(1);

#[tokio::test]
async fn only_a_body_names_a_content_type() {
    let server = MockServer::start().await;
    let config = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License("lic-abc".to_string()))
        .build();
    let client = Client::new(config).unwrap();

    // The mock answers 404 to everything; only what was sent matters here.
    let _ = client.increment_entitlement_usage(ID, ID, None).await;
    let _ = client.decrement_entitlement_usage(ID, ID, None).await;
    let _ = client.reset_entitlement_usage(ID, ID).await;
    let _ = client.check_in(ID).await;
    let _ = client.ping_heartbeat(ID).await;
    let _ = client.increment_entitlement_usage(ID, ID, Some(2)).await;

    let sent = server.received_requests().await.unwrap();
    let content_type = |r: &Request| {
        r.headers
            .get("Content-Type")
            .map(|v| v.to_str().unwrap().to_owned())
    };
    assert_eq!(sent.len(), 6);
    for request in &sent[..5] {
        assert!(request.body.is_empty(), "{}", request.url);
        assert_eq!(content_type(request), None, "{}", request.url);
    }
    assert_eq!(
        content_type(&sent[5]).as_deref(),
        Some("application/vnd.api+json")
    );
}
