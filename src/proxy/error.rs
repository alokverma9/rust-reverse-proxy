//! Proxy error types, HTTP status mapping, and structured JSON error responses.

use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use serde::Serialize;
use thiserror::Error;

use crate::observability::request_id::RequestId;
use crate::proxy::client::{ClientError, ProxyBody};
use crate::proxy::outcome::Outcome;

/// Errors produced on the data-plane request path.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProxyError {
    /// Unsupported HTTP method (e.g. `CONNECT`).
    #[error("method not allowed")]
    MethodNotAllowed,

    /// Malformed request (e.g. invalid path or framing).
    #[error("bad request: {0}")]
    BadRequest(String),

    /// No configured route matched the request.
    #[error("no matching route")]
    NoRoute,

    /// Upstream pool has no eligible healthy backend.
    #[error("no healthy upstream backend available")]
    NoHealthyUpstream,

    /// Circuit breaker is open for the selected backend.
    #[error("upstream circuit breaker is open")]
    CircuitOpen,

    /// Request rejected by rate limiter.
    #[error("rate limit exceeded")]
    RateLimited,

    /// Request failed authentication.
    #[error("authentication required")]
    Unauthorized,

    /// Request body exceeded `max_request_body_bytes`.
    #[error("request body exceeds configured limit")]
    PayloadTooLarge,

    /// Request URI exceeded `max_uri_bytes`.
    #[error("request URI exceeds configured limit")]
    UriTooLong,

    /// Request headers exceeded `max_header_bytes`.
    #[error("request headers exceed configured limit")]
    RequestHeaderFieldsTooLarge,

    /// Upstream timed out before returning response headers.
    #[error("upstream request timed out")]
    UpstreamTimeout,

    /// Upstream connection, DNS, or protocol failure.
    #[error("upstream failure: {0}")]
    BadGateway(String),

    /// Unexpected internal proxy error.
    #[error("internal proxy error")]
    Internal,
}

impl From<ClientError> for ProxyError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::MethodNotAllowed => Self::MethodNotAllowed,
            ClientError::BodyTooLarge => Self::PayloadTooLarge,
            ClientError::ConnectTimeout | ClientError::ResponseHeaderTimeout => {
                Self::UpstreamTimeout
            }
            ClientError::Upstream(ref inner) if inner_is_timeout(inner) => Self::UpstreamTimeout,
            ClientError::InvalidBackendUrl { .. }
            | ClientError::InvalidUpstreamUri(_)
            | ClientError::Upstream(_)
            | ClientError::Tls(_)
            | ClientError::ResponseHeadersTooLarge => Self::BadGateway(err.to_string()),
        }
    }
}

fn inner_is_timeout(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<tokio::time::error::Elapsed>() {
            return true;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::TimedOut
        {
            return true;
        }
        cur = e.source();
    }
    false
}

impl ProxyError {
    /// Map this error to its HTTP status code.
    #[must_use]
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NoRoute => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UriTooLong => StatusCode::URI_TOO_LONG,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::RequestHeaderFieldsTooLarge => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Self::BadGateway(_) => StatusCode::BAD_GATEWAY,
            Self::NoHealthyUpstream | Self::CircuitOpen => StatusCode::SERVICE_UNAVAILABLE,
            Self::UpstreamTimeout => StatusCode::GATEWAY_TIMEOUT,
        }
    }

    /// Stable machine-readable error code for JSON error responses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::BadRequest(_) => "bad_request",
            Self::NoRoute => "no_route",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::PayloadTooLarge => "payload_too_large",
            Self::UriTooLong => "uri_too_long",
            Self::RateLimited => "rate_limited",
            Self::RequestHeaderFieldsTooLarge => "headers_too_large",
            Self::Internal => "internal_error",
            Self::BadGateway(_) => "bad_gateway",
            Self::NoHealthyUpstream => "no_healthy_upstream",
            Self::CircuitOpen => "circuit_open",
            Self::UpstreamTimeout => "upstream_timeout",
        }
    }

    /// Classify this error into a stable [`Outcome`] label for logs and metrics.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        match self {
            Self::Unauthorized => Outcome::Unauthorized,
            Self::BadRequest(_) => Outcome::BadRequest,
            Self::NoRoute => Outcome::NoRoute,
            Self::MethodNotAllowed => Outcome::MethodNotAllowed,
            Self::PayloadTooLarge => Outcome::BodyTooLarge,
            Self::UriTooLong => Outcome::UriTooLong,
            Self::RateLimited => Outcome::RateLimited,
            Self::RequestHeaderFieldsTooLarge => Outcome::HeadersTooLarge,
            Self::Internal => Outcome::Internal,
            Self::BadGateway(_) => Outcome::ConnectError,
            Self::NoHealthyUpstream | Self::CircuitOpen => Outcome::NoBackend,
            Self::UpstreamTimeout => Outcome::Timeout,
        }
    }

    /// Public-safe message returned in the JSON error body.
    ///
    /// Internal backend addresses and OS errors are intentionally omitted.
    #[must_use]
    pub const fn public_message(&self) -> &'static str {
        match self {
            Self::Unauthorized => "authentication required",
            Self::BadRequest(_) => "bad request",
            Self::NoRoute => "no matching route",
            Self::MethodNotAllowed => "method not allowed",
            Self::PayloadTooLarge => "request body exceeds configured limit",
            Self::UriTooLong => "request URI exceeds configured limit",
            Self::RateLimited => "rate limit exceeded",
            Self::RequestHeaderFieldsTooLarge => "request headers exceed configured limit",
            Self::Internal => "internal proxy error",
            Self::BadGateway(_) => "upstream connection or protocol error",
            Self::NoHealthyUpstream => "no healthy upstream backend available",
            Self::CircuitOpen => "upstream circuit breaker is open",
            Self::UpstreamTimeout => "upstream request timed out",
        }
    }

    /// Render this error as a structured JSON HTTP response with `X-Request-Id`.
    #[must_use]
    pub fn into_response(&self, request_id: &RequestId) -> Response<ProxyBody> {
        let envelope = ErrorEnvelope {
            error: ErrorDetail {
                code: self.code(),
                message: self.public_message(),
                request_id: request_id.as_str(),
            },
        };

        let body_bytes = serde_json::to_vec(&envelope).unwrap_or_else(|_| {
            br#"{"error":{"code":"internal_error","message":"internal proxy error"}}"#.to_vec()
        });

        let body: ProxyBody = Full::new(Bytes::from(body_bytes))
            .map_err(|never| match never {})
            .boxed();

        let mut resp = Response::new(body);
        *resp.status_mut() = self.status_code();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if matches!(
            self,
            Self::NoHealthyUpstream | Self::CircuitOpen | Self::RateLimited
        ) {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
        }
        request_id.apply_to_headers(resp.headers_mut());
        resp
    }
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorDetail<'a>,
}

#[derive(Serialize)]
struct ErrorDetail<'a> {
    code: &'a str,
    message: &'a str,
    request_id: &'a str,
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;
    use crate::observability::request_id::REQUEST_ID_HEADER;

    #[tokio::test]
    async fn renders_bad_gateway_json_without_leaking_internal_details() {
        let err = ProxyError::BadGateway("tcp connect 10.0.1.42:9000 refused".to_owned());
        let req_id = RequestId::generate();

        let resp = err.into_response(&req_id);
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers()
                .get(REQUEST_ID_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            req_id.as_str()
        );

        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["error"]["code"], "bad_gateway");
        assert_eq!(
            parsed["error"]["message"],
            "upstream connection or protocol error"
        );
        assert_eq!(parsed["error"]["request_id"], req_id.as_str());
        assert!(!String::from_utf8_lossy(&bytes).contains("10.0.1.42"));
    }

    #[test]
    fn maps_expected_status_codes() {
        assert_eq!(
            ProxyError::MethodNotAllowed.status_code(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(ProxyError::NoRoute.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(
            ProxyError::NoHealthyUpstream.status_code(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            ProxyError::UpstreamTimeout.status_code(),
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(
            ProxyError::RateLimited.status_code(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            ProxyError::Unauthorized.status_code(),
            StatusCode::UNAUTHORIZED
        );
    }
}
