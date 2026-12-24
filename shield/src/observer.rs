//! Lightweight observability hook trait for `praeco-shield` middleware.

use crate::cidr::IpFilterRejection;
use crate::path::PathSanitizeError;

/// Indicates at which stage a request was rejected for exceeding the payload limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PayloadRejectStage {
    /// Rejected immediately from a `Content-Length` header value exceeding `max_bytes`
    /// (or malformed / overflowing).
    Header,
    /// Rejected while streaming request body frames (cumulative HTTP cap or gRPC frame cap).
    Streaming,
}

/// Optional observer trait invoked by `praeco-shield` middleware layers when a request
/// is blocked or aborted by a security control.
///
/// All methods have default no-op implementations so callers only need to override the
/// counters or telemetry hooks they care about.
pub trait ShieldObserver: Send + Sync + 'static {
    /// Invoked when `PathSanitizerLayer` rejects a malformed or traversal URI (`400 Bad Request`).
    fn on_blocked_path(&self, _err: &PathSanitizeError) {}

    /// Invoked when `IpFilterLayer` rejects a client IP (`403 Forbidden`).
    fn on_blocked_ip(&self, _rejection: &IpFilterRejection) {}

    /// Invoked when `MaxPayloadLayer` rejects an oversized payload (`413 Payload Too Large`).
    fn on_payload_too_large(&self, _stage: PayloadRejectStage) {}

    /// Invoked when `BoundedDecompressionLayer` aborts a decompression bomb exceeding `max_bytes`.
    fn on_decompression_limit_exceeded(&self, _max_bytes: usize) {}
}

/// Default zero-cost [`ShieldObserver`] that ignores all events.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopObserver;

impl ShieldObserver for NoopObserver {}
