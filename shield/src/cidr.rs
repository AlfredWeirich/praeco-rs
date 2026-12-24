//! Dual-stack IPv4/IPv6 CIDR access control (`deny`-before-`allow`), client IP
//! extraction (`SocketAddr`, right-to-left `X-Forwarded-For`, `X-Real-IP`), and
//! Tower IP filtering middleware.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use http::{HeaderMap, Request};

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4` while
/// preserving native IPv6 addresses unchanged.
pub use praeco_common::unwrap_ipv4_mapped;

/// Typed error returned when parsing an [`IpCidr`] string fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CidrParseError {
    /// Input CIDR string was empty or whitespace-only.
    #[error("CIDR string cannot be empty")]
    Empty,

    /// Input contained more than one `'/'` separator.
    #[error("Invalid CIDR '{input}': multiple '/' delimiters")]
    MultipleDelimiters {
        /// Original CIDR input string.
        input: String,
    },

    /// IP address portion failed to parse as IPv4 or IPv6.
    #[error("Invalid IP address in CIDR '{input}': {reason}")]
    InvalidAddress {
        /// Original CIDR input string.
        input: String,
        /// Underlying parser error description.
        reason: String,
    },

    /// Prefix length portion was not a valid integer.
    #[error("Invalid prefix length '{prefix}' in CIDR '{input}'")]
    InvalidPrefix {
        /// Original CIDR input string.
        input: String,
        /// Unparseable prefix token.
        prefix: String,
    },

    /// Prefix length exceeded the maximum bit width (`32` for IPv4, `128` for IPv6).
    #[error("Prefix length {prefix} out of range (0..={max}) in CIDR '{input}'")]
    PrefixOutOfRange {
        /// Original CIDR input string.
        input: String,
        /// Provided prefix length.
        prefix: u8,
        /// Maximum valid prefix length (`32` or `128`).
        max: u8,
    },
}

/// A pre-compiled IPv4 or IPv6 CIDR network range for `O(1)` bitwise matching.
///
/// Supports explicit prefix notation (e.g. `"10.0.0.0/8"`, `"2001:db8::/32"`) as well
/// as single-host notation without a slash (e.g. `"127.0.0.1"` -> `/32`, `"::1"` -> `/128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    /// IPv4 network prefix and bitmask.
    V4 {
        /// Pre-masked network address (`addr & mask`).
        network: u32,
        /// Bitmask with the leading `prefix_len` bits set to `1`.
        mask: u32,
        /// Prefix length in bits (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network prefix and bitmask.
    V6 {
        /// Pre-masked network address (`addr & mask`).
        network: u128,
        /// Bitmask with the leading `prefix_len` bits set to `1`.
        mask: u128,
        /// Prefix length in bits (`0..=128`).
        prefix_len: u8,
    },
}

impl IpCidr {
    /// Parses a CIDR string or single IP address into an [`IpCidr`].
    ///
    /// # Errors
    ///
    /// Returns a [`CidrParseError`] if the IP address is malformed, contains multiple
    /// `'/'` delimiters, or specifies an out-of-range prefix length.
    pub fn parse(input: &str) -> Result<Self, CidrParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(CidrParseError::Empty);
        }

        let (ip_part, prefix_part) = match trimmed.split_once('/') {
            Some((ip_s, pfx_s)) => {
                if pfx_s.contains('/') {
                    return Err(CidrParseError::MultipleDelimiters {
                        input: trimmed.to_string(),
                    });
                }
                (ip_s.trim(), Some(pfx_s.trim()))
            }
            None => (trimmed, None),
        };

        let raw_ip = ip_part
            .parse::<IpAddr>()
            .map_err(|e| CidrParseError::InvalidAddress {
                input: trimmed.to_string(),
                reason: e.to_string(),
            })?;

        // Canonicalize IPv4-mapped IPv6 addresses (e.g. "::ffff:10.0.0.1") when no IPv6-only
        // prefix (> 32) is specified, so rules written in mapped form still match IPv4 clients.
        let ip = match raw_ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => {
                if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    match prefix_part {
                        None => IpAddr::V4(mapped_v4),
                        Some(pfx_str) => {
                            let pfx = pfx_str.parse::<u8>().map_err(|_| {
                                CidrParseError::InvalidPrefix {
                                    input: trimmed.to_string(),
                                    prefix: pfx_str.to_string(),
                                }
                            })?;
                            if pfx <= 32 {
                                IpAddr::V4(mapped_v4)
                            } else if (96..=128).contains(&pfx) {
                                let v4_pfx = pfx - 96;
                                let mask = if v4_pfx == 0 {
                                    0u32
                                } else {
                                    !0u32 << (32 - v4_pfx)
                                };
                                let network = u32::from(mapped_v4) & mask;
                                return Ok(Self::V4 {
                                    network,
                                    mask,
                                    prefix_len: v4_pfx,
                                });
                            } else {
                                IpAddr::V6(v6)
                            }
                        }
                    }
                } else {
                    IpAddr::V6(v6)
                }
            }
        };

        match ip {
            IpAddr::V4(v4) => {
                let prefix_len = match prefix_part {
                    Some(s) => s.parse::<u8>().map_err(|_| CidrParseError::InvalidPrefix {
                        input: trimmed.to_string(),
                        prefix: s.to_string(),
                    })?,
                    None => 32,
                };
                if prefix_len > 32 {
                    return Err(CidrParseError::PrefixOutOfRange {
                        input: trimmed.to_string(),
                        prefix: prefix_len,
                        max: 32,
                    });
                }
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix_len)
                };
                let network = u32::from(v4) & mask;
                Ok(Self::V4 {
                    network,
                    mask,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len = match prefix_part {
                    Some(s) => s.parse::<u8>().map_err(|_| CidrParseError::InvalidPrefix {
                        input: trimmed.to_string(),
                        prefix: s.to_string(),
                    })?,
                    None => 128,
                };
                if prefix_len > 128 {
                    return Err(CidrParseError::PrefixOutOfRange {
                        input: trimmed.to_string(),
                        prefix: prefix_len,
                        max: 128,
                    });
                }
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                let network = u128::from(v6) & mask;
                Ok(Self::V6 {
                    network,
                    mask,
                    prefix_len,
                })
            }
        }
    }

    /// Checks whether `ip` falls within this CIDR range.
    ///
    /// Automatically unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to
    /// `IpAddr::V4(a.b.c.d)` before testing membership.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = unwrap_ipv4_mapped(ip);
        match (self, canonical) {
            (Self::V4 { network, mask, .. }, IpAddr::V4(v4)) => {
                (u32::from(v4) & *mask) == *network
            }
            (Self::V6 { network, mask, .. }, IpAddr::V6(v6)) => {
                (u128::from(v6) & *mask) == *network
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 {
                network,
                prefix_len,
                ..
            } => write!(f, "{}/{}", Ipv4Addr::from(*network), prefix_len),
            Self::V6 {
                network,
                prefix_len,
                ..
            } => write!(f, "{}/{}", Ipv6Addr::from(*network), prefix_len),
        }
    }
}

/// Reason why a client IP was denied by [`IpAccessPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IpFilterRejection {
    /// The client IP matched an explicit entry in `deny_cidrs`.
    DeniedByBlocklist {
        /// Canonical client IP address.
        client_ip: IpAddr,
        /// The matching blocklist CIDR entry.
        matched_cidr: IpCidr,
    },
    /// `allow_cidrs` is non-empty and the client IP did not match any allowed CIDR.
    NotInAllowlist {
        /// Canonical client IP address.
        client_ip: IpAddr,
    },
    /// `allow_cidrs` is non-empty, but the client IP could not be determined (fail-closed).
    MissingClientIp,
}

impl fmt::Display for IpFilterRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeniedByBlocklist {
                client_ip,
                matched_cidr,
            } => write!(
                f,
                "Client IP {client_ip} matched deny_cidrs rule {matched_cidr}"
            ),
            Self::NotInAllowlist { client_ip } => {
                write!(f, "Client IP {client_ip} is not in allow_cidrs")
            }
            Self::MissingClientIp => write!(
                f,
                "Client IP could not be determined while allow_cidrs is active (fail-closed)"
            ),
        }
    }
}

/// Pre-compiled IP access policy with strict `deny`-before-`allow` precedence and
/// fail-closed enforcement when an allowlist is active without a resolvable peer IP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpAccessPolicy {
    allow_cidrs: Vec<IpCidr>,
    deny_cidrs: Vec<IpCidr>,
}

impl IpAccessPolicy {
    /// Creates an [`IpAccessPolicy`] from pre-compiled CIDR vectors.
    pub fn new(allow_cidrs: Vec<IpCidr>, deny_cidrs: Vec<IpCidr>) -> Self {
        Self {
            allow_cidrs,
            deny_cidrs,
        }
    }

    /// Parses string slices of `allow` and `deny` CIDR rules into an [`IpAccessPolicy`].
    ///
    /// # Errors
    ///
    /// Returns the first [`CidrParseError`] encountered.
    pub fn from_cidr_strings<S: AsRef<str>>(
        allow: &[S],
        deny: &[S],
    ) -> Result<Self, CidrParseError> {
        let mut allow_cidrs = Vec::with_capacity(allow.len());
        for raw in allow {
            allow_cidrs.push(IpCidr::parse(raw.as_ref())?);
        }
        let mut deny_cidrs = Vec::with_capacity(deny.len());
        for raw in deny {
            deny_cidrs.push(IpCidr::parse(raw.as_ref())?);
        }
        Ok(Self {
            allow_cidrs,
            deny_cidrs,
        })
    }

    /// Returns the configured allowlist CIDRs.
    pub fn allow_cidrs(&self) -> &[IpCidr] {
        &self.allow_cidrs
    }

    /// Returns the configured blocklist CIDRs.
    pub fn deny_cidrs(&self) -> &[IpCidr] {
        &self.deny_cidrs
    }

    /// Evaluates `client_ip` against `deny_cidrs` first, then `allow_cidrs`.
    ///
    /// # Errors
    ///
    /// Returns an [`IpFilterRejection`] if the IP is blocked, outside an active allowlist,
    /// or missing while an allowlist is active.
    pub fn evaluate(&self, client_ip: Option<IpAddr>) -> Result<(), IpFilterRejection> {
        match client_ip {
            Some(ip) => {
                let ip = unwrap_ipv4_mapped(ip);

                for cidr in &self.deny_cidrs {
                    if cidr.contains(ip) {
                        return Err(IpFilterRejection::DeniedByBlocklist {
                            client_ip: ip,
                            matched_cidr: *cidr,
                        });
                    }
                }

                if !self.allow_cidrs.is_empty()
                    && !self.allow_cidrs.iter().any(|cidr| cidr.contains(ip))
                {
                    return Err(IpFilterRejection::NotInAllowlist { client_ip: ip });
                }

                Ok(())
            }
            None => {
                if !self.allow_cidrs.is_empty() {
                    Err(IpFilterRejection::MissingClientIp)
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// Extracts the client [`IpAddr`] from `X-Forwarded-For` (walking from the right by
/// `trusted_proxy_hops`, validating all `trusted_proxy_hops` rightmost hops so empty or
/// malformed intermediate entries cannot shift the hop count) or `X-Real-IP` when
/// `X-Forwarded-For` is absent.
///
/// Returns `None` if `trusted_proxy_hops == 0` or if the resolved address is unspecified
/// (including IPv4-mapped `::ffff:0.0.0.0`).
pub fn extract_forwarded_ip_from_headers(
    headers: &HeaderMap,
    trusted_proxy_hops: usize,
) -> Option<IpAddr> {
    if trusted_proxy_hops == 0 {
        return None;
    }

    if headers.contains_key("x-forwarded-for") {
        let mut remaining = trusted_proxy_hops;
        for val in headers.get_all("x-forwarded-for").iter().rev() {
            let Ok(s) = val.to_str() else {
                return None;
            };
            for part in s.rsplit(',') {
                let ip = part
                    .trim()
                    .parse::<IpAddr>()
                    .ok()
                    .map(unwrap_ipv4_mapped)
                    .filter(|ip| !ip.is_unspecified())?;
                if remaining == 1 {
                    return Some(ip);
                }
                remaining -= 1;
            }
        }
        return None;
    }

    if let Some(xrip) = headers.get_all("x-real-ip").iter().next_back()
        && let Ok(s) = xrip.to_str()
        && let Ok(ip) = s.trim().parse::<IpAddr>().map(unwrap_ipv4_mapped)
        && !ip.is_unspecified()
    {
        return Some(ip);
    }

    None
}

/// Extracts the client [`IpAddr`] from `req` using the default `trusted_proxy_hops = 1`.
///
/// 1. Inspects the peer [`SocketAddr`] extension (if present and non-unspecified).
/// 2. When absent/unspecified **and** `trust_forwarded_headers` is `true`, falls back to
///    [`extract_forwarded_ip_from_headers`].
pub fn extract_client_ip<ReqBody>(
    req: &Request<ReqBody>,
    trust_forwarded_headers: bool,
) -> Option<IpAddr> {
    extract_client_ip_with_hops(req, trust_forwarded_headers, 1)
}

/// Extracts the client [`IpAddr`] from `req` with an explicit `trusted_proxy_hops` count.
pub fn extract_client_ip_with_hops<ReqBody>(
    req: &Request<ReqBody>,
    trust_forwarded_headers: bool,
    trusted_proxy_hops: usize,
) -> Option<IpAddr> {
    if let Some(addr) = req.extensions().get::<SocketAddr>() {
        let ip = unwrap_ipv4_mapped(addr.ip());
        if !ip.is_unspecified() {
            return Some(ip);
        }
    }

    if trust_forwarded_headers {
        return extract_forwarded_ip_from_headers(req.headers(), trusted_proxy_hops)
            .map(unwrap_ipv4_mapped);
    }

    None
}

#[cfg(feature = "tower")]
mod tower_layer {
    use std::fmt;
    use std::future::Future;
    use std::net::IpAddr;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use http::{HeaderValue, Request, Response, StatusCode, header};
    use http_body::Body;
    use http_body_util::Full;
    use pin_project::pin_project;
    use tower::{Layer, Service};

    use super::{
        CidrParseError, IpAccessPolicy, IpFilterRejection, extract_client_ip_with_hops,
    };
    use crate::ShieldRespBody;
    use crate::observer::ShieldObserver;

    /// Tower [`Layer`] enforcing dual-stack CIDR allowlist/blocklist access control.
    #[derive(Clone)]
    pub struct IpFilterLayer {
        policy: Arc<IpAccessPolicy>,
        trust_forwarded_headers: bool,
        trusted_proxy_hops: usize,
        label: Arc<str>,
        observer: Option<Arc<dyn ShieldObserver>>,
    }

    impl fmt::Debug for IpFilterLayer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("IpFilterLayer")
                .field("policy", &self.policy)
                .field("trust_forwarded_headers", &self.trust_forwarded_headers)
                .field("trusted_proxy_hops", &self.trusted_proxy_hops)
                .field("label", &self.label)
                .finish()
        }
    }

    impl IpFilterLayer {
        /// Creates an [`IpFilterLayer`] from a pre-compiled [`IpAccessPolicy`].
        pub fn new(policy: IpAccessPolicy) -> Self {
            Self {
                policy: Arc::new(policy),
                trust_forwarded_headers: false,
                trusted_proxy_hops: 1,
                label: Arc::from("ip-filter"),
                observer: None,
            }
        }

        /// Parses `allow` and `deny` CIDR string lists into an [`IpFilterLayer`].
        ///
        /// # Errors
        ///
        /// Returns [`CidrParseError`] if any CIDR string is invalid.
        pub fn from_cidr_strings<S: AsRef<str>>(
            allow: &[S],
            deny: &[S],
        ) -> Result<Self, CidrParseError> {
            Ok(Self::new(IpAccessPolicy::from_cidr_strings(allow, deny)?))
        }

        /// Controls whether `X-Forwarded-For` and `X-Real-IP` headers are trusted when the
        /// underlying socket IP is absent or unspecified (`0.0.0.0` / `::`).
        pub fn with_trust_forwarded_headers(mut self, trust: bool) -> Self {
            self.trust_forwarded_headers = trust;
            self
        }

        /// Sets how many trusted proxy hops are skipped from the right of `X-Forwarded-For`
        /// (default: `1`; `0` ignores forwarded headers).
        pub fn with_trusted_proxy_hops(mut self, hops: usize) -> Self {
            self.trusted_proxy_hops = hops;
            self
        }

        /// Sets the context label emitted in security warning logs.
        pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
            self.label = label.into();
            self
        }

        /// Attaches an optional [`ShieldObserver`] invoked on blocked IPs.
        pub fn with_observer(mut self, observer: Arc<dyn ShieldObserver>) -> Self {
            self.observer = Some(observer);
            self
        }
    }

    impl<S> Layer<S> for IpFilterLayer {
        type Service = IpFilterService<S>;

        fn layer(&self, inner: S) -> Self::Service {
            IpFilterService {
                inner,
                policy: Arc::clone(&self.policy),
                trust_forwarded_headers: self.trust_forwarded_headers,
                trusted_proxy_hops: self.trusted_proxy_hops,
                label: Arc::clone(&self.label),
                observer: self.observer.clone(),
            }
        }
    }

    /// Tower [`Service`] produced by [`IpFilterLayer`].
    #[derive(Clone)]
    pub struct IpFilterService<S> {
        inner: S,
        policy: Arc<IpAccessPolicy>,
        trust_forwarded_headers: bool,
        trusted_proxy_hops: usize,
        label: Arc<str>,
        observer: Option<Arc<dyn ShieldObserver>>,
    }

    impl<S> IpFilterService<S> {
        /// Evaluates `client_ip` directly against the service's [`IpAccessPolicy`].
        ///
        /// # Errors
        ///
        /// Returns [`IpFilterRejection`] when access is denied.
        pub fn evaluate_ip(&self, client_ip: Option<IpAddr>) -> Result<(), IpFilterRejection> {
            self.policy.evaluate(client_ip)
        }
    }

    /// Zero-allocation future returned by [`IpFilterService`].
    #[pin_project(project = IpFilterFutureProj)]
    pub enum IpFilterFuture<F, RespBody> {
        /// Client IP passed policy evaluation and was delegated to the inner service.
        Allowed {
            /// Inner service future.
            #[pin]
            inner: F,
        },
        /// Client IP was rejected with `403 Forbidden`.
        Blocked {
            /// Ready `403 Forbidden` response.
            response: Option<Response<ShieldRespBody<RespBody>>>,
        },
    }

    impl<F, RespBody, E> Future for IpFilterFuture<F, RespBody>
    where
        F: Future<Output = Result<Response<RespBody>, E>>,
    {
        type Output = Result<Response<ShieldRespBody<RespBody>>, E>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            match self.project() {
                IpFilterFutureProj::Allowed { inner } => match inner.poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(resp)) => Poll::Ready(Ok(resp.map(ShieldRespBody::Allowed))),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                },
                IpFilterFutureProj::Blocked { response } => {
                    let resp = response.take().unwrap_or_else(build_forbidden_response);
                    Poll::Ready(Ok(resp))
                }
            }
        }
    }

    impl<S, ReqBody, RespBody> Service<Request<ReqBody>> for IpFilterService<S>
    where
        S: Service<Request<ReqBody>, Response = Response<RespBody>> + Clone + Send + 'static,
        S::Future: Send + 'static,
        S::Error: Send + 'static,
        ReqBody: Send + 'static,
        RespBody: Body<Data = Bytes> + Send + 'static,
    {
        type Response = Response<ShieldRespBody<RespBody>>;
        type Error = S::Error;
        type Future = IpFilterFuture<S::Future, RespBody>;

        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            self.inner.poll_ready(cx)
        }

        fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
            let client_ip = extract_client_ip_with_hops(
                &req,
                self.trust_forwarded_headers,
                self.trusted_proxy_hops,
            );

            match self.policy.evaluate(client_ip) {
                Ok(()) => IpFilterFuture::Allowed {
                    inner: self.inner.call(req),
                },
                Err(rejection) => {
                    if let Some(obs) = &self.observer {
                        obs.on_blocked_ip(&rejection);
                    }
                    tracing::warn!(
                        target: "security",
                        label = %self.label,
                        rejection = %rejection,
                        method = %req.method(),
                        path = %req.uri().path(),
                        "Blocked request with 403 Forbidden due to IP filter"
                    );
                    IpFilterFuture::Blocked {
                        response: Some(build_forbidden_response()),
                    }
                }
            }
        }
    }

    fn build_forbidden_response<RespBody>() -> Response<ShieldRespBody<RespBody>> {
        let mut resp = Response::new(ShieldRespBody::Rejected(Full::new(Bytes::from_static(
            b"Forbidden\n",
        ))));
        *resp.status_mut() = StatusCode::FORBIDDEN;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        resp
    }
}

#[cfg(feature = "tower")]
pub use tower_layer::{IpFilterFuture, IpFilterLayer, IpFilterService};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cidr_ipv4_ipv6_and_mapped_matching() {
        let cidr4 = IpCidr::parse("10.0.0.0/8").unwrap();
        assert!(cidr4.contains("10.20.30.40".parse().unwrap()));
        assert!(cidr4.contains("::ffff:10.20.30.40".parse().unwrap()));
        assert!(!cidr4.contains("11.0.0.1".parse().unwrap()));

        let cidr6 = IpCidr::parse("2001:db8:abcd::/48").unwrap();
        assert!(cidr6.contains("2001:db8:abcd:1::1".parse().unwrap()));
        assert!(!cidr6.contains("2001:db8:abce::1".parse().unwrap()));

        let mapped_rule = IpCidr::parse("::ffff:192.168.1.0/120").unwrap();
        assert!(mapped_rule.contains("192.168.1.55".parse().unwrap()));
        assert!(!mapped_rule.contains("192.168.2.55".parse().unwrap()));

        assert!(matches!(IpCidr::parse(""), Err(CidrParseError::Empty)));
        assert!(matches!(
            IpCidr::parse("10.0.0.0/33"),
            Err(CidrParseError::PrefixOutOfRange { max: 32, .. })
        ));
    }

    #[test]
    fn test_policy_deny_precedence_and_fail_closed() {
        let policy = IpAccessPolicy::from_cidr_strings(&["10.0.0.0/8"], &["10.99.0.0/16"]).unwrap();
        assert!(policy.evaluate(Some("10.1.2.3".parse().unwrap())).is_ok());
        assert!(matches!(
            policy.evaluate(Some("10.99.1.1".parse().unwrap())),
            Err(IpFilterRejection::DeniedByBlocklist { .. })
        ));
        assert!(matches!(
            policy.evaluate(Some("192.168.1.1".parse().unwrap())),
            Err(IpFilterRejection::NotInAllowlist { .. })
        ));
        assert_eq!(
            policy.evaluate(None),
            Err(IpFilterRejection::MissingClientIp)
        );
    }

    #[test]
    fn test_forwarded_header_extraction_fail_closed_hops() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "x-forwarded-for",
            http::HeaderValue::from_static("203.0.113.1, 198.51.100.42, 10.0.0.1"),
        );
        assert_eq!(
            extract_forwarded_ip_from_headers(&hdrs, 1),
            Some("10.0.0.1".parse().unwrap())
        );
        assert_eq!(
            extract_forwarded_ip_from_headers(&hdrs, 2),
            Some("198.51.100.42".parse().unwrap())
        );
        assert_eq!(extract_forwarded_ip_from_headers(&hdrs, 0), None);
    }
}
