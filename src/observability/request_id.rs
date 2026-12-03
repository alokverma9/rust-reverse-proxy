//! Request identifier validation and `UUIDv7` generation.

use std::fmt;
use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue};
use uuid::Uuid;

/// Standard header used to propagate and echo request identifiers.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

const MAX_REQUEST_ID_LEN: usize = 128;

/// Validated or generated request identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(Arc<str>);

impl RequestId {
    /// Extract a valid `X-Request-Id` from `headers`, or generate a new `UUIDv7`.
    #[must_use]
    pub fn from_headers_or_generate(headers: &HeaderMap) -> Self {
        if let Some(value) = headers.get(&REQUEST_ID_HEADER)
            && let Ok(s) = value.to_str()
            && is_valid_request_id(s)
        {
            return Self(Arc::from(s));
        }
        Self::generate()
    }

    /// Generate a new `UUIDv7` request identifier.
    #[must_use]
    pub fn generate() -> Self {
        Self(Arc::from(Uuid::now_v7().to_string()))
    }

    /// Return the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Convert the identifier into an HTTP [`HeaderValue`].
    ///
    /// Because all [`RequestId`] values are validated ASCII `[A-Za-z0-9._-]`,
    /// this conversion is infallible in practice.
    #[must_use]
    pub fn to_header_value(&self) -> Option<HeaderValue> {
        HeaderValue::from_str(&self.0).ok()
    }

    /// Set `X-Request-Id` on `headers` to this identifier.
    pub fn apply_to_headers(&self, headers: &mut HeaderMap) {
        if let Some(value) = self.to_header_value() {
            headers.insert(REQUEST_ID_HEADER, value);
        }
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for RequestId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Return `true` if `s` matches `[A-Za-z0-9._-]{1,128}`.
#[must_use]
pub fn is_valid_request_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_REQUEST_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_valid_inbound_request_id() {
        let mut headers = HeaderMap::new();
        headers.insert(REQUEST_ID_HEADER, HeaderValue::from_static("req-123_AB.01"));

        let id = RequestId::from_headers_or_generate(&headers);
        assert_eq!(id.as_str(), "req-123_AB.01");
    }

    #[test]
    fn preserves_boundary_lengths() {
        let one = "a";
        let max = "z".repeat(MAX_REQUEST_ID_LEN);
        assert!(is_valid_request_id(one));
        assert!(is_valid_request_id(&max));

        let mut headers = HeaderMap::new();
        headers.insert(REQUEST_ID_HEADER, HeaderValue::from_str(&max).unwrap());
        assert_eq!(RequestId::from_headers_or_generate(&headers).as_str(), max);
    }

    #[test]
    fn replaces_invalid_inbound_request_ids_with_uuid_v7() {
        let too_long = "a".repeat(MAX_REQUEST_ID_LEN + 1);
        let invalid_cases = ["", "bad space", "bad/slash", "bad@char", &too_long];

        for invalid in invalid_cases {
            let mut headers = HeaderMap::new();
            headers.insert(REQUEST_ID_HEADER, HeaderValue::from_str(invalid).unwrap());
            let id = RequestId::from_headers_or_generate(&headers);
            assert_ne!(id.as_str(), invalid);
            assert!(is_valid_request_id(id.as_str()));
            let parsed = Uuid::parse_str(id.as_str()).unwrap();
            assert_eq!(parsed.get_version_num(), 7);
        }
    }

    #[test]
    fn generates_uuid_v7_when_missing_and_applies_to_headers() {
        let req_headers = HeaderMap::new();
        let id = RequestId::from_headers_or_generate(&req_headers);
        let parsed = Uuid::parse_str(id.as_str()).unwrap();
        assert_eq!(parsed.get_version_num(), 7);

        let mut resp_headers = HeaderMap::new();
        id.apply_to_headers(&mut resp_headers);
        assert_eq!(
            resp_headers
                .get(REQUEST_ID_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            id.as_str()
        );
    }
}
