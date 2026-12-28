//! `list_releases` and `get_release`, and the refusals this crate has no typed
//! variant for.

use tamga::client::ListReleasesOptions;
use tamga::transport::AuthTransport;
use tamga::{Client, ClientConfig, TamgaError};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ID: uuid::Uuid = uuid::Uuid::from_u128(2);

fn client(server: &MockServer) -> Client {
    let config = ClientConfig::builder("acc-123", server.uri())
        .auth(AuthTransport::License("lic-abc".to_string()))
        .build();
    Client::new(config).unwrap()
}

fn release() -> serde_json::Value {
    serde_json::json!({
        "type": "releases",
        "id": ID.to_string(),
        "attributes": {
            "productId": uuid::Uuid::from_u128(1).to_string(),
            "name": null, "version": "1.3.0", "channel": "stable",
            "status": "PUBLISHED", "metadata": {},
            "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z",
        }
    })
}

#[tokio::test]
async fn releases_are_listed_with_their_filters_and_page() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/accounts/acc-123/releases"))
        .and(query_param("page[number]", "2"))
        .and(query_param("page[size]", "1"))
        .and(query_param(
            "filter[product]",
            uuid::Uuid::from_u128(1).to_string(),
        ))
        .and(query_param("filter[channel]", "stable"))
        .and(query_param("filter[status]", "PUBLISHED"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [release()],
            "meta": {"page": {"number": 2, "size": 1, "total": 3, "totalPages": 3}}
        })))
        .mount(&server)
        .await;

    let page = client(&server)
        .list_releases(ListReleasesOptions {
            product_id: Some(uuid::Uuid::from_u128(1)),
            channel: Some("stable".to_string()),
            status: Some("PUBLISHED".to_string()),
            page_number: Some(2),
            page_size: Some(1),
        })
        .await
        .unwrap();
    assert_eq!(page.items[0].attributes.version, "1.3.0");
    assert_eq!(page.page.total, 3);
    assert_eq!(page.next_page_number(), Some(3));
}

#[tokio::test]
async fn an_unfiltered_listing_sends_no_query_and_one_release_is_read() {
    let server = MockServer::start().await;
    Mock::given(path("/v1/accounts/acc-123/releases"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": [],
            "meta": {"page": {"number": 1, "size": 25, "total": 0, "totalPages": 0}}
        })))
        .mount(&server)
        .await;
    Mock::given(path(format!("/v1/accounts/acc-123/releases/{ID}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": release() })),
        )
        .mount(&server)
        .await;

    let page = client(&server)
        .list_releases(ListReleasesOptions::default())
        .await
        .unwrap();
    assert!(page.items.is_empty());
    assert_eq!(client(&server).get_release(ID).await.unwrap().id, ID);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests[0].url.query(), None);
}

#[tokio::test]
async fn refusals_without_a_variant_keep_status_code_and_detail() {
    for (status, code) in [
        (409, "ARTIFACT_NOT_READY"),
        (400, "INVALID_QUERY"),
        (400, "INVALID_PATH"),
        (400, "INVALID_REQUEST_BODY"),
        (415, "UNSUPPORTED_MEDIA_TYPE"),
        (422, "UNPROCESSABLE_BODY"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(serde_json::json!({
                    "errors": [{
                        "id": "e", "status": status.to_string(), "code": code,
                        "title": "t", "detail": "why",
                    }]
                })),
            )
            .mount(&server)
            .await;

        let listed = client(&server)
            .list_releases(ListReleasesOptions::default())
            .await
            .unwrap_err();
        let read = client(&server).get_release(ID).await.unwrap_err();
        for err in [listed, read] {
            assert_eq!(err.is_artifact_not_ready(), code == "ARTIFACT_NOT_READY");
            let TamgaError::Api(body) = err else {
                panic!("{code}: {err}");
            };
            assert_eq!(body.status, status.to_string());
            assert_eq!(body.code, code);
            assert_eq!(body.detail, "why");
        }
    }
}
