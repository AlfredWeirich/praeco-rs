//! Zero-dependency networking, client IP canonicalization, forwarding header
//! parsing (`X-Forwarded-For`, RFC 7239 `Forwarded`), and control-character
//! sanitization utilities.
//!
//! All helpers in this module are always available, even with
//! `default-features = false`.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Canonicalizes a client IP address for rate-limiting and connection-tracking:
/// - IPv4 addresses remain unchanged.
/// - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are unwrapped to their IPv4 address.
/// - Loopback (`::1`) and unspecified (`::`) IPv6 addresses remain unchanged.
/// - All other IPv6 addresses are masked to their `/64` subnet prefix so that a single
///   residential/cloud `/64` allocation cannot bypass per-IP limits or exhaust rate-limit tables.
///
/// For a custom IPv6 subnet mask (e.g. `/48` or `/56`), see [`canonical_client_ip_with_prefix`].
pub fn canonical_client_ip(ip: IpAddr) -> IpAddr {
    canonical_client_ip_with_prefix(ip, 64)
}

/// Canonicalizes a client IP address using a configurable IPv6 subnet prefix length
/// (`ipv6_prefix_len`, clamped to `0..=128`):
/// - IPv4 addresses remain unchanged.
/// - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are unwrapped to their IPv4 address.
/// - Loopback (`::1`) and unspecified (`::`) IPv6 addresses remain unchanged.
/// - All other IPv6 addresses are masked to the top `ipv6_prefix_len` bits
///   (e.g. `48`, `56`, `64`, or `128` for no masking).
pub fn canonical_client_ip_with_prefix(ip: IpAddr, ipv6_prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(mapped_v4);
            }
            if v6.is_loopback() || v6.is_unspecified() {
                return IpAddr::V6(v6);
            }
            if ipv6_prefix_len >= 128 {
                return IpAddr::V6(v6);
            }
            if ipv6_prefix_len == 0 {
                return IpAddr::V6(Ipv6Addr::UNSPECIFIED);
            }
            let bits = u128::from(v6);
            let mask = !0u128 << (128 - u32::from(ipv6_prefix_len));
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their canonical
/// `IpAddr::V4` representation while preserving all 128 bits of native IPv6
/// addresses and leaving IPv4 addresses unchanged.
#[inline]
pub fn unwrap_ipv4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Returns `true` for `0.0.0.0`, `::`, and IPv4-mapped unspecified `::ffff:0.0.0.0`
/// (which `IpAddr::is_unspecified()` alone does not reject, yet [`unwrap_ipv4_mapped`]
/// and [`canonical_client_ip`] unwrap to `0.0.0.0`).
#[inline]
pub fn is_effectively_unspecified_ip(ip: IpAddr) -> bool {
    unwrap_ipv4_mapped(ip).is_unspecified()
}

/// Parses an IP address or socket address (including bracketed IPv6 like `[2001:db8::1]`
/// or `[2001:db8::1]:443` and IPv4 with port `198.51.100.7:54321`).
fn parse_ip_or_socket_addr(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    None
}

/// Extracts the client IP address from an `X-Forwarded-For` header value by
/// walking from the **right** and skipping `trusted_hops - 1` trusted proxy entries.
///
/// Reverse proxies append entries to the right of `X-Forwarded-For`, making the
/// leftmost entries client-controlled and easily spoofed. Walking from the right
/// ensures only entries appended by trusted proxies are honored.
///
/// Returns `None` if `trusted_hops == 0`, if the header has fewer than
/// `trusted_hops` entries, or if any of the `trusted_hops` rightmost entries cannot
/// be parsed as a valid non-unspecified bare `IpAddr` (`0.0.0.0`, `::`, or
/// `::ffff:0.0.0.0`). Validating every skipped trusted-proxy hop prevents empty or
/// malformed intermediate hops (e.g. `"10.0.0.1, , 198.51.100.7"`) from shifting the
/// hop count onto an attacker-spoofed entry, while untrusted garbage further to the
/// left is ignored.
///
/// To also accept entries containing optional port suffixes (e.g. `198.51.100.7:54321`
/// or `[2001:db8::1]:8443`), use [`client_ip_from_xff_with_port`].
pub fn client_ip_from_xff(header: &str, trusted_hops: usize) -> Option<IpAddr> {
    if trusted_hops == 0 {
        return None;
    }
    let mut selected = None;
    let mut count = 0usize;
    for raw in header.rsplit(',').take(trusted_hops) {
        let ip = raw
            .trim()
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| !is_effectively_unspecified_ip(*ip))?;
        selected = Some(ip);
        count += 1;
    }
    (count == trusted_hops).then_some(selected).flatten()
}

/// Extracts the client IP address from an `X-Forwarded-For` header value from the
/// **right** (identical hop semantics to [`client_ip_from_xff`]), additionally
/// accepting optional port suffixes and bracketed IPv6 literals such as
/// `198.51.100.7:54321`, `[2001:db8::1]`, or `[2001:db8::1]:8443`.
///
/// Returns `None` if `trusted_hops == 0`, if fewer than `trusted_hops` entries are
/// present, or if any of the `trusted_hops` rightmost entries cannot be parsed or
/// is unspecified (`0.0.0.0`, `::`, or `::ffff:0.0.0.0`).
pub fn client_ip_from_xff_with_port(header: &str, trusted_hops: usize) -> Option<IpAddr> {
    if trusted_hops == 0 {
        return None;
    }
    let mut selected = None;
    let mut count = 0usize;
    for raw in header.rsplit(',').take(trusted_hops) {
        let ip = parse_ip_or_socket_addr(raw).filter(|ip| !is_effectively_unspecified_ip(*ip))?;
        selected = Some(ip);
        count += 1;
    }
    (count == trusted_hops).then_some(selected).flatten()
}

/// Splits `input` by ASCII `delimiter` while ignoring delimiters inside double-quoted
/// RFC 7230/7239 strings (`"..."` with `\"` escapes).
///
/// Returns `None` if the input contains an unclosed quoted string.
fn split_quoted_aware(input: &str, delimiter: u8) -> Option<Vec<&str>> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match b {
                b'\\' => escaped = true,
                b'"' => in_quotes = false,
                _ => {}
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == delimiter {
            parts.push(&input[start..idx]);
            start = idx + 1;
        }
    }

    if in_quotes || escaped {
        return None;
    }
    parts.push(&input[start..]);
    Some(parts)
}

fn parse_forwarded_element_ip(element: &str) -> Option<IpAddr> {
    let trimmed = element.trim();
    if trimmed.is_empty() {
        return None;
    }
    let params = split_quoted_aware(trimmed, b';')?;

    let mut for_value: Option<&str> = None;
    for param in params {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let (key, value) = param.split_once('=')?;
        if key.trim().eq_ignore_ascii_case("for") {
            if for_value.is_some() {
                // Reject ambiguous duplicate `for=` keys in the same element.
                return None;
            }
            for_value = Some(value.trim());
        }
    }

    let raw_for = for_value?;
    let unquoted = if raw_for.starts_with('"') {
        raw_for.strip_prefix('"')?.strip_suffix('"')?
    } else {
        raw_for
    };

    parse_ip_or_socket_addr(unquoted).filter(|ip| !is_effectively_unspecified_ip(*ip))
}

/// Extracts the client IP address from an RFC 7239 `Forwarded` header value by
/// walking forwarded-elements from the **right** and selecting the `trusted_hops`-th
/// element.
///
/// Handles standard RFC 7239 syntax including case-insensitive `for=` keys,
/// quoted IPv6 literals with or without ports (e.g. `for="[2001:db8:cafe::17]:4711"`),
/// and IPv4 addresses with optional ports (`for=198.51.100.7:54321`).
///
/// Fails closed (returns `None`) if:
/// - `trusted_hops == 0` or the header has fewer than `trusted_hops` elements,
/// - any quoted string is malformed / unclosed,
/// - any of the `trusted_hops` rightmost elements is empty, has zero or multiple
///   `for=` parameters, or carries `"unknown"`, an obfuscated identifier (`_hidden`),
///   or an invalid/unspecified IP address.
pub fn client_ip_from_forwarded(header: &str, trusted_hops: usize) -> Option<IpAddr> {
    if trusted_hops == 0 || header.trim().is_empty() {
        return None;
    }

    let elements = split_quoted_aware(header, b',')?;
    if elements.len() < trusted_hops {
        return None;
    }

    let mut selected = None;
    for elem in elements.iter().rev().take(trusted_hops) {
        selected = Some(parse_forwarded_element_ip(elem)?);
    }
    selected
}

/// Sanitizes untrusted text for safe terminal output and structured logging by
/// replacing Unicode control characters (including ASCII `0x00..=0x1F`, `0x7F`,
/// ANSI/ESC sequences, and C1 control codes) with `U+FFFD` (``).
///
/// Returns a zero-copy [`Cow::Borrowed`] slice whenever `input` contains no
/// control characters.
pub fn sanitize_control_chars(input: &str) -> Cow<'_, str> {
    if !input.chars().any(char::is_control) {
        return Cow::Borrowed(input);
    }
    let sanitized: String = input
        .chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect();
    Cow::Owned(sanitized)
}

/// Escapes Unicode control characters (including ASCII `0x00..=0x1F`, `0x7F`,
/// ANSI/ESC sequences, and Unicode C1 control codes `U+0080..=U+009F`) into
/// printable log-safe escape sequences (`\n`, `\r`, `\t`, or `\u{...}`).
///
/// Returns a zero-copy [`Cow::Borrowed`] slice whenever `input` contains no
/// Unicode control characters.
pub fn escape_control_chars(input: &str) -> Cow<'_, str> {
    if !input.chars().any(char::is_control) {
        return Cow::Borrowed(input);
    }
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(&mut escaped, "\\u{{{:x}}}", c as u32);
            }
            c => escaped.push(c),
        }
    }
    Cow::Owned(escaped)
}

/// Compares two byte slices in constant time with respect to their contents
/// (when their lengths match) to mitigate timing side-channel leaks on tokens,
/// confirmation codes, and shared secrets.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Default maximum accepted `Bearer` token byte length (4 KiB), aligned with
/// `jwt::MAX_JWT_TOKEN_LEN`.
pub const MAX_BEARER_TOKEN_LEN: usize = 4096;

/// Extracts a `Bearer` token from an HTTP `Authorization` header value using
/// case-insensitive scheme matching per RFC 7235 with a caller-specified maximum
/// token byte length (`max_len`).
///
/// Returns `None` if the scheme is not `Bearer`, if the token is empty, contains
/// internal whitespace, or exceeds `max_len`.
///
/// For servers that distinguish between "no `Authorization` header" and "malformed
/// `Authorization` header" (e.g. optional-JWT routes that must still return `401` on
/// invalid credentials), check header presence before calling this helper.
pub fn extract_bearer_token_with_max_len(
    authorization_header: &str,
    max_len: usize,
) -> Option<&str> {
    let trimmed = authorization_header.trim();
    if trimmed.len() < 7 {
        return None;
    }
    let (scheme, rest) = trimmed.split_at(6);
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let token = rest.trim();
    if token.is_empty()
        || token.len() > max_len
        || token.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    Some(token)
}

/// Extracts a `Bearer` token from an HTTP `Authorization` header value using
/// case-insensitive scheme matching per RFC 7235 and the default
/// [`MAX_BEARER_TOKEN_LEN`] (4 KiB) cap.
///
/// Always available even with `default-features = false` (no `jsonwebtoken`
/// dependency required).
pub fn extract_bearer_token(authorization_header: &str) -> Option<&str> {
    extract_bearer_token_with_max_len(authorization_header, MAX_BEARER_TOKEN_LEN)
}

/// Applies `TCP_NODELAY` and optional OS-level TCP keep-alive probes (`time` and
/// optional `interval`) to any TCP socket convertible into a [`socket2::SockRef`]
/// (including both `std::net::TcpStream` and `tokio::net::TcpStream`).
///
/// Requires the optional `socket` Cargo feature (`socket2`, zero Tokio dependency).
///
/// # Errors
///
/// Returns an [`std::io::Error`] if `setsockopt` fails.
#[cfg(feature = "socket")]
pub fn configure_tcp_socket<'s>(
    socket: impl Into<socket2::SockRef<'s>>,
    nodelay: bool,
    keepalive_time: Option<std::time::Duration>,
    keepalive_interval: Option<std::time::Duration>,
) -> std::io::Result<()> {
    let sock_ref: socket2::SockRef<'s> = socket.into();
    sock_ref.set_tcp_nodelay(nodelay)?;
    if let Some(time) = keepalive_time {
        let mut keepalive = socket2::TcpKeepalive::new().with_time(time);
        if let Some(interval) = keepalive_interval {
            keepalive = keepalive.with_interval(interval);
        }
        sock_ref.set_tcp_keepalive(&keepalive)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_canonical_client_ip() {
        let ip4: IpAddr = "192.168.1.50".parse().unwrap();
        assert_eq!(canonical_client_ip(ip4), ip4);

        let ip4_mapped: IpAddr = "::ffff:192.168.1.50".parse().unwrap();
        assert_eq!(canonical_client_ip(ip4_mapped), ip4);

        let loopback6: IpAddr = "::1".parse().unwrap();
        assert_eq!(canonical_client_ip(loopback6), loopback6);

        let unspec6: IpAddr = "::".parse().unwrap();
        assert_eq!(canonical_client_ip(unspec6), unspec6);

        let ip6_a: IpAddr = "2001:db8:abcd:0012:0000:0000:0000:0001".parse().unwrap();
        let ip6_b: IpAddr = "2001:db8:abcd:0012:ffff:ffff:ffff:ffff".parse().unwrap();
        let ip6_masked: IpAddr = "2001:db8:abcd:0012::".parse().unwrap();
        assert_eq!(canonical_client_ip(ip6_a), ip6_masked);
        assert_eq!(canonical_client_ip(ip6_b), ip6_masked);
    }

    #[test]
    fn test_canonical_client_ip_with_prefix() {
        let ip6: IpAddr = "2001:db8:abcd:ef12:3456:789a:bcde:f012".parse().unwrap();

        assert_eq!(
            canonical_client_ip_with_prefix(ip6, 48),
            "2001:db8:abcd::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            canonical_client_ip_with_prefix(ip6, 56),
            "2001:db8:abcd:ef00::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            canonical_client_ip_with_prefix(ip6, 64),
            "2001:db8:abcd:ef12::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(canonical_client_ip_with_prefix(ip6, 128), ip6);
        assert_eq!(
            canonical_client_ip_with_prefix(ip6, 0),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );
        // Loopback and IPv4-mapped remain unaffected by prefix masking
        assert_eq!(
            canonical_client_ip_with_prefix("::1".parse().unwrap(), 48),
            "::1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            canonical_client_ip_with_prefix("::ffff:10.0.0.5".parse().unwrap(), 48),
            "10.0.0.5".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn test_client_ip_from_xff_right_to_left() {
        // 1 trusted hop: rightmost entry wins, spoofed leftmost is ignored
        assert_eq!(
            client_ip_from_xff("1.2.3.4, 198.51.100.7", 1),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );

        // 2 trusted hops: skips outermost proxy (10.0.0.1) and picks inner client
        assert_eq!(
            client_ip_from_xff("1.2.3.4, 198.51.100.7, 10.0.0.1", 2),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );

        // trusted_hops == 0 disables XFF extraction
        assert_eq!(client_ip_from_xff("198.51.100.7", 0), None);

        // Fewer entries than trusted_hops fails closed (no fallback to spoofed left)
        assert_eq!(client_ip_from_xff("1.2.3.4", 2), None);

        // Unspecified (including IPv4-mapped ::ffff:0.0.0.0) or invalid entries are rejected
        assert_eq!(client_ip_from_xff("1.2.3.4, 0.0.0.0", 1), None);
        assert_eq!(client_ip_from_xff("1.2.3.4, ::", 1), None);
        assert_eq!(client_ip_from_xff("1.2.3.4, ::ffff:0.0.0.0", 1), None);
        assert_eq!(client_ip_from_xff("1.2.3.4, garbage", 1), None);
        // Bare XFF rejects port suffixes
        assert_eq!(client_ip_from_xff("198.51.100.7:54321", 1), None);

        // Empty or malformed intermediate trusted hops fail closed (prevents hop-count shift),
        // while untrusted garbage further to the left is safely ignored.
        assert_eq!(client_ip_from_xff("10.0.0.1, , 198.51.100.7", 3), None);
        assert_eq!(client_ip_from_xff("10.0.0.1, bogus, 198.51.100.7", 3), None);
        assert_eq!(client_ip_from_xff("10.0.0.1, 0.0.0.0, 198.51.100.7", 3), None);
        assert_eq!(
            client_ip_from_xff("spoofed_garbage, 198.51.100.7, 10.0.0.1", 2),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );
    }

    #[test]
    fn test_client_ip_from_xff_with_port() {
        assert_eq!(
            client_ip_from_xff_with_port("1.2.3.4, 198.51.100.7:54321", 1),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );
        assert_eq!(
            client_ip_from_xff_with_port("1.2.3.4, [2001:db8::42]:8443, 10.0.0.1:443", 2),
            Some("2001:db8::42".parse().unwrap())
        );
        assert_eq!(
            client_ip_from_xff_with_port("[2001:db8::99]", 1),
            Some("2001:db8::99".parse().unwrap())
        );
        assert_eq!(client_ip_from_xff_with_port("0.0.0.0:1234", 1), None);
        assert_eq!(client_ip_from_xff_with_port("[::]:1234", 1), None);
        assert_eq!(client_ip_from_xff_with_port("[::ffff:0.0.0.0]:1234", 1), None);
        assert_eq!(client_ip_from_xff_with_port("::ffff:0.0.0.0", 1), None);
        assert_eq!(client_ip_from_xff_with_port("198.51.100.7", 0), None);
        assert_eq!(client_ip_from_xff_with_port("10.0.0.1, , 198.51.100.7:443", 3), None);
        assert_eq!(
            client_ip_from_xff_with_port("garbage, [2001:db8::42]:8443, 10.0.0.1:443", 2),
            Some("2001:db8::42".parse().unwrap())
        );
    }

    #[test]
    fn test_client_ip_from_forwarded_rfc7239() {
        assert_eq!(
            client_ip_from_forwarded("for=192.0.2.43, for=198.51.100.17;proto=https", 1),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 17)))
        );
        assert_eq!(
            client_ip_from_forwarded(
                r#"for=1.2.3.4, FOR="[2001:db8:cafe::17]:4711";proto=https;by=203.0.113.43, for=10.0.0.1"#,
                2
            ),
            Some("2001:db8:cafe::17".parse().unwrap())
        );
        assert_eq!(
            client_ip_from_forwarded(r#"for="[2001:db8::1]";ext="a,b;c""#, 1),
            Some("2001:db8::1".parse().unwrap())
        );
        assert_eq!(
            client_ip_from_forwarded(r#"for="198.51.100.7:54321""#, 1),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );

        // Fail-closed cases: obfuscated, unknown, duplicate `for=`, unclosed quote, unspecified, 0 hops
        assert_eq!(client_ip_from_forwarded("for=_hidden", 1), None);
        assert_eq!(client_ip_from_forwarded("for=unknown", 1), None);
        assert_eq!(
            client_ip_from_forwarded("for=198.51.100.7;for=192.0.2.1", 1),
            None
        );
        assert_eq!(client_ip_from_forwarded(r#"for="198.51.100.7"#, 1), None);
        assert_eq!(client_ip_from_forwarded("for=0.0.0.0", 1), None);
        assert_eq!(client_ip_from_forwarded(r#"for="[::ffff:0.0.0.0]:443""#, 1), None);
        assert_eq!(client_ip_from_forwarded("for=198.51.100.7", 0), None);
        assert_eq!(client_ip_from_forwarded("for=198.51.100.7", 2), None);
        assert_eq!(client_ip_from_forwarded("proto=https", 1), None);
        assert_eq!(
            client_ip_from_forwarded("for=10.0.0.1, , for=198.51.100.7", 3),
            None
        );
        assert_eq!(
            client_ip_from_forwarded("for=10.0.0.1, proto=https, for=198.51.100.7", 3),
            None
        );
        assert_eq!(
            client_ip_from_forwarded("for=garbage, for=198.51.100.7, for=10.0.0.1", 2),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );
    }

    #[test]
    fn test_sanitize_control_chars_zero_copy_and_escaping() {
        let clean = sanitize_control_chars("Operator-Role_1 (EU)");
        assert!(matches!(clean, Cow::Borrowed(_)));
        assert_eq!(clean, "Operator-Role_1 (EU)");

        let malicious = "role\x1b[31m_admin\r\n\x07";
        let sanitized = sanitize_control_chars(malicious);
        assert!(matches!(sanitized, Cow::Owned(_)));
        assert_eq!(sanitized, "role\u{FFFD}[31m_admin\u{FFFD}\u{FFFD}\u{FFFD}");

        // escape_control_chars: zero-copy on clean text, escapes ASCII & Unicode C1 controls
        let clean_esc = escape_control_chars("api.example.test");
        assert!(matches!(clean_esc, Cow::Borrowed(_)));
        assert_eq!(clean_esc, "api.example.test");

        let esc = escape_control_chars("a\nb\rc\td\x1b\u{0085}e");
        assert!(matches!(esc, Cow::Owned(_)));
        assert_eq!(esc, "a\\nb\\rc\\td\\u{1b}\\u{85}e");
    }

    #[test]
    fn test_unwrap_ipv4_mapped_and_effective_unspecified() {
        assert_eq!(
            unwrap_ipv4_mapped("::ffff:198.51.100.7".parse().unwrap()),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            unwrap_ipv4_mapped("2001:db8::1234:5678".parse().unwrap()),
            "2001:db8::1234:5678".parse::<IpAddr>().unwrap()
        );
        assert!(is_effectively_unspecified_ip("0.0.0.0".parse().unwrap()));
        assert!(is_effectively_unspecified_ip("::".parse().unwrap()));
        assert!(is_effectively_unspecified_ip("::ffff:0.0.0.0".parse().unwrap()));
        assert!(!is_effectively_unspecified_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_effectively_unspecified_ip("::1".parse().unwrap()));
    }

    #[test]
    fn test_constant_time_eq_and_core_bearer_extraction() {
        assert!(constant_time_eq(b"secret-123", b"secret-123"));
        assert!(!constant_time_eq(b"secret-123", b"secret-124"));
        assert!(!constant_time_eq(b"secret-123", b"secret-12"));
        assert!(constant_time_eq(b"", b""));

        assert_eq!(extract_bearer_token("Bearer tok.en.1"), Some("tok.en.1"));
        assert_eq!(extract_bearer_token("  bearer\ttok.en.1  "), Some("tok.en.1"));
        assert_eq!(extract_bearer_token("Basic abc"), None);
        assert_eq!(extract_bearer_token("Bearer a b"), None);
        assert_eq!(extract_bearer_token_with_max_len("Bearer 12345", 4), None);
        assert_eq!(extract_bearer_token_with_max_len("Bearer 1234", 4), Some("1234"));
    }

    #[cfg(feature = "socket")]
    #[test]
    fn test_configure_tcp_socket_applies_nodelay_and_keepalive() {
        use std::time::Duration;
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .expect("create TCP socket");
        configure_tcp_socket(
            &sock,
            true,
            Some(Duration::from_secs(30)),
            Some(Duration::from_secs(10)),
        )
        .expect("configure_tcp_socket should succeed");
        assert!(sock.tcp_nodelay().expect("query tcp_nodelay"));
        assert!(sock.keepalive().expect("query keepalive"));
    }
}
