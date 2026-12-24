//! Canonical gRPC-to-HTTP status code mapping and `grpc-status` / `grpc-message`
//! header/trailer extraction.

use http::{HeaderMap, StatusCode};

/// Maps a canonical gRPC status code (`0..=16`) to an HTTP [`StatusCode`].
///
/// Follows standard HTTP/gRPC gateway conventions (e.g. `3 INVALID_ARGUMENT` -> `400`,
/// `5 NOT_FOUND` -> `404`, `7 PERMISSION_DENIED` -> `403`, `8 RESOURCE_EXHAUSTED` -> `429`,
/// `14 UNAVAILABLE` -> `503`, `16 UNAUTHENTICATED` -> `401`).
#[inline]
pub fn map_grpc_status_to_http(code: u32) -> StatusCode {
    match code {
        0 => StatusCode::OK,
        3 | 9 | 11 => StatusCode::BAD_REQUEST, // INVALID_ARGUMENT, FAILED_PRECONDITION, OUT_OF_RANGE
        4 => StatusCode::GATEWAY_TIMEOUT,      // DEADLINE_EXCEEDED
        5 => StatusCode::NOT_FOUND,            // NOT_FOUND
        6 | 10 => StatusCode::CONFLICT,        // ALREADY_EXISTS, ABORTED
        7 => StatusCode::FORBIDDEN,            // PERMISSION_DENIED
        8 => StatusCode::TOO_MANY_REQUESTS,    // RESOURCE_EXHAUSTED
        12 => StatusCode::NOT_IMPLEMENTED,     // UNIMPLEMENTED
        14 => StatusCode::SERVICE_UNAVAILABLE, // UNAVAILABLE
        16 => StatusCode::UNAUTHORIZED,        // UNAUTHENTICATED
        _ => StatusCode::BAD_GATEWAY,          // CANCELLED, UNKNOWN, INTERNAL, DATA_LOSS, etc.
    }
}

/// Extracts `(grpc_status_code, optional_decoded_grpc_message)` from an HTTP/2 header
/// or trailing header map.
///
/// Percent-encoded `grpc-message` values (per gRPC-over-HTTP2 spec) are decoded safely;
/// malformed escapes fall back to the raw header string.
pub fn extract_grpc_status(headers: &HeaderMap) -> Option<(u32, Option<String>)> {
    let code = headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())?;
    let message = headers
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .map(|raw| {
            urlencoding::decode(raw)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| raw.to_string())
        })
        .filter(|s| !s.is_empty());
    Some((code, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn test_map_grpc_status_codes() {
        assert_eq!(map_grpc_status_to_http(0), StatusCode::OK);
        assert_eq!(map_grpc_status_to_http(3), StatusCode::BAD_REQUEST);
        assert_eq!(map_grpc_status_to_http(4), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(map_grpc_status_to_http(5), StatusCode::NOT_FOUND);
        assert_eq!(map_grpc_status_to_http(6), StatusCode::CONFLICT);
        assert_eq!(map_grpc_status_to_http(7), StatusCode::FORBIDDEN);
        assert_eq!(map_grpc_status_to_http(8), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(map_grpc_status_to_http(12), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(map_grpc_status_to_http(14), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(map_grpc_status_to_http(16), StatusCode::UNAUTHORIZED);
        assert_eq!(map_grpc_status_to_http(13), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn test_extract_grpc_status_decodes_percent_encoded_message() {
        let mut headers = HeaderMap::new();
        headers.insert("grpc-status", HeaderValue::from_static("7"));
        headers.insert(
            "grpc-message",
            HeaderValue::from_static("access%20denied%20for%20tenant"),
        );

        let extracted = extract_grpc_status(&headers);
        assert_eq!(
            extracted,
            Some((7, Some("access denied for tenant".to_string())))
        );
    }
}
