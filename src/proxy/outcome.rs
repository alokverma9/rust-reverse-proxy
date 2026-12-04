//! Request outcome classification for structured access logs and Prometheus metrics.

use std::fmt;

/// High-level request outcome label used in access logs and `ferrogate_http_request_outcomes_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome {
    /// Upstream returned a response and the body completed cleanly.
    Ok,
    /// No route matched the request.
    NoRoute,
    /// Request failed authentication.
    Unauthorized,
    /// Request was rejected by rate limiting.
    RateLimited,
    /// Request body exceeded `max_request_body_bytes`.
    BodyTooLarge,
    /// Request headers exceeded `max_header_bytes` or count limits.
    HeadersTooLarge,
    /// Request URI exceeded `max_uri_bytes`.
    UriTooLong,
    /// Request was malformed or violated HTTP semantics.
    BadRequest,
    /// Unsupported HTTP method (e.g. `CONNECT`).
    MethodNotAllowed,
    /// No healthy or eligible backend was available.
    NoBackend,
    /// Connecting to the upstream backend failed.
    ConnectError,
    /// Upstream connect, response-header, idle, or total timeout elapsed.
    Timeout,
    /// Upstream returned a malformed response or failed mid-stream.
    ProtocolError,
    /// Client disconnected before the response body completed.
    ClientAbort,
    /// Unexpected internal proxy error.
    Internal,
}

impl Outcome {
    /// Stable lowercase metric/log label for this outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NoRoute => "no_route",
            Self::Unauthorized => "unauthorized",
            Self::RateLimited => "rate_limited",
            Self::BodyTooLarge => "body_too_large",
            Self::HeadersTooLarge => "headers_too_large",
            Self::UriTooLong => "uri_too_long",
            Self::BadRequest => "bad_request",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::NoBackend => "no_backend",
            Self::ConnectError => "connect_error",
            Self::Timeout => "timeout",
            Self::ProtocolError => "protocol_error",
            Self::ClientAbort => "client_abort",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
