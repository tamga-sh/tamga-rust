//! Validation calls: product pinning, response-signature verification and
//! the client-side scope assertion, in one place so every validation endpoint
//! gets all three.

use crate::models::validation::{ScopeObject, ValidationCode, ValidationMeta, ValidationResult};
use crate::response_signature::{
    accept_signature_value, verify_response_signature, ResponseSignatureError, SignatureHeaders,
    ACCEPT_SIGNATURE_HEADER,
};
use crate::TamgaError;

use super::Client;

impl Client {
    /// `scope` with the client's pinned product merged in. An explicit
    /// `scope.product` wins.
    pub(super) fn effective_scope(&self, scope: Option<ScopeObject>) -> Option<ScopeObject> {
        match (self.config.product_id, scope) {
            (None, scope) => scope,
            (Some(product), None) => Some(ScopeObject {
                product: Some(product),
                ..Default::default()
            }),
            (Some(product), Some(mut scope)) => {
                scope.product.get_or_insert(product);
                Some(scope)
            }
        }
    }

    /// Sends a validation request and returns the reply body.
    ///
    /// With response signing configured the request carries
    /// `Tamga-Accept-Signature` with a fresh nonce and the reply is verified
    /// before its body is returned; a reply that fails never reaches the
    /// caller. A non-2xx reply is an ordinary API error.
    pub(super) async fn send_validation(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
        otp: Option<&str>,
        enveloped: bool,
    ) -> Result<Vec<u8>, TamgaError> {
        let mut builder = self.request(method.clone(), path, otp);
        if enveloped {
            builder = builder.header(reqwest::header::CONTENT_TYPE, "application/vnd.api+json");
        }
        // Serialised once: these exact bytes are hashed for the reply check and
        // sent. Nothing re-encodes or compresses them afterwards.
        let request_body: Option<Vec<u8>> = body.as_ref().map(serde_json::to_vec).transpose()?;
        if let Some(bytes) = &request_body {
            builder = builder.body(bytes.clone());
        }
        let signing = match self.config.response_signing.as_ref() {
            Some(signing) => Some((signing, signing.next_nonce()?)),
            None => None,
        };
        // The path the reply will be checked against, fixed before anything is
        // sent so an unusable URL fails without a round trip.
        let requested_path = match &signing {
            Some(_) => Some(self.requested_path(path)?),
            None => None,
        };
        if let Some((_, nonce)) = &signing {
            builder = builder.header(ACCEPT_SIGNATURE_HEADER, accept_signature_value(nonce));
            // A signed reply carries no content-coding, so its digest covers the
            // bytes received. Ask for exactly that, so a build in which another
            // crate has switched on reqwest's gzip/brotli/deflate does not
            // advertise them (reqwest would then decode before this check).
            builder = builder.header(reqwest::header::ACCEPT_ENCODING, "identity");
        }

        let response = self.send_with_retry(builder, &method, path).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.bytes().await?.to_vec();

        if let (Some((signing, nonce)), Some(requested_path)) = (signing, requested_path) {
            let verify = |require: bool| {
                verify_reply(
                    signing,
                    require,
                    &nonce,
                    method.as_str(),
                    &requested_path,
                    request_body.as_deref(),
                    status.as_u16(),
                    &headers,
                    &body,
                )
            };
            if status.is_success() {
                verify(signing.require)?;
            } else {
                // The server only guarantees a signature on 2xx, so `require`
                // does not apply here; but an error reply that does carry
                // signature headers has to verify, or it is a forgery.
                verify(false)?;
            }
        }
        if !status.is_success() {
            return Err(Self::api_error_from_parts(status, &headers, &body));
        }
        Ok(body)
    }

    /// The path this client requests for `path`, as the server sees it.
    fn requested_path(&self, path: &str) -> Result<String, TamgaError> {
        let url = format!("{}{path}", self.config.base_url());
        reqwest::Url::parse(&url)
            .map(|url| url.path().to_string())
            .map_err(|_| {
                ResponseSignatureError::Invalid {
                    reason: "request URL is not valid",
                }
                .into()
            })
    }

    /// Sends an enveloped validation request (`{data, meta}`).
    pub(super) async fn send_validation_result(
        &self,
        method: reqwest::Method,
        path: &str,
        body: serde_json::Value,
        otp: Option<&str>,
        scope: Option<&ScopeObject>,
    ) -> Result<ValidationResult, TamgaError> {
        #[derive(serde::Deserialize)]
        struct Envelope {
            data: crate::models::license::LicenseResource,
            meta: ValidationMeta,
        }
        let bytes = self
            .send_validation(method, path, Some(body), otp, true)
            .await?;
        let envelope: Envelope = serde_json::from_slice(&bytes)?;
        let mut result = ValidationResult {
            license: envelope.data,
            meta: envelope.meta,
        };
        if let Some(scope) = scope {
            result.assert_scope(scope);
        }
        Ok(result)
    }
}

/// Applies the `require` policy, then verifies whatever the reply carries.
#[allow(clippy::too_many_arguments)]
fn verify_reply(
    signing: &crate::response_signature::ResponseSigning,
    require: bool,
    nonce: &str,
    method: &str,
    requested_path: &str,
    request_body: Option<&[u8]>,
    status: u16,
    headers: &reqwest::header::HeaderMap,
    body: &[u8],
) -> Result<(), ResponseSignatureError> {
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let present = |name: &str| headers.contains_key(name);
    let any_present =
        present("content-digest") || present("signature-input") || present("signature");
    if !any_present {
        return if require {
            Err(ResponseSignatureError::Missing)
        } else {
            Ok(())
        };
    }
    verify_response_signature(
        &signing.key_set,
        nonce,
        method,
        requested_path,
        request_body,
        status,
        SignatureHeaders {
            content_digest: text("content-digest"),
            signature_input: text("signature-input"),
            signature: text("signature"),
        },
        body,
    )
    .map(|_| ())
}

/// Whether a verdict lets an activation stand: `VALID`, or
/// `HEARTBEAT_NOT_STARTED`, which a freshly created machine under a
/// heartbeat-requiring policy always reports.
pub(super) fn verdict_allows_activation(meta: &ValidationMeta) -> bool {
    (meta.valid && meta.code == ValidationCode::Valid)
        || meta.code == ValidationCode::HeartbeatNotStarted
}
