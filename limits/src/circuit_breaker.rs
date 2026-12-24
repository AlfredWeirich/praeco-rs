//! Lock-free 3-state circuit breaker (`Closed` → `Open` → `HalfOpen`), RAII single-probe
//! guard, atomic microsecond-precision EMA latency tracker, and optional HTTP/gRPC outlier
//! status classification.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const EMA_INITIALIZED_BIT: u64 = 1u64 << 63;
const MAX_EMA_US: u64 = u64::MAX >> 1;

/// Numeric representation of the 3 circuit breaker states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CircuitState {
    /// Normal operation: requests are routed freely.
    Closed = 0,
    /// Tripped / quarantined: excluded from routing until `cooldown_seconds` elapses.
    Open = 1,
    /// Recovery probe: cooldown elapsed and a single probe request tests recovery.
    HalfOpen = 2,
}

impl CircuitState {
    /// Converts a raw atomic `u8` value into a [`CircuitState`].
    #[inline]
    pub const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Open,
            2 => Self::HalfOpen,
            _ => Self::Closed,
        }
    }

    /// Returns a canonical lowercase string label (`"closed"`, `"open"`, `"half_open"`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

/// Lock-free microsecond-precision Exponential Moving Average (`alpha = 0.25`) packed
/// into a single `AtomicU64` with bit 63 marking initialization.
///
/// Storing microseconds prevents 0 ms integer-rounding decay on fast local backends from
/// collapsing the EMA prematurely and exaggerating subsequent latency spikes.
#[derive(Debug, Default)]
pub struct EmaLatency {
    packed_us: AtomicU64,
    last_ms: AtomicU64,
    ema_ms: AtomicU64,
}

impl EmaLatency {
    /// Creates an uninitialized [`EmaLatency`] tracker.
    pub const fn new() -> Self {
        Self {
            packed_us: AtomicU64::new(0),
            last_ms: AtomicU64::new(0),
            ema_ms: AtomicU64::new(0),
        }
    }

    /// Updates internal EMA state from a new millisecond observation `sample_ms` and returns
    /// the updated EMA in whole milliseconds.
    #[inline]
    pub fn record_ms(&self, sample_ms: u64) -> u64 {
        self.update_into(&self.last_ms, &self.ema_ms, sample_ms)
    }

    /// Updates both internal state and caller-supplied `last_ms` / `ema_ms` atomics
    /// (useful when embedding [`EmaLatency`] alongside public atomic telemetry fields).
    #[inline]
    pub fn update_into(&self, last_ms: &AtomicU64, ema_ms: &AtomicU64, sample_ms: u64) -> u64 {
        last_ms.store(sample_ms, Ordering::Relaxed);
        let sample_us = sample_ms.saturating_mul(1000).min(MAX_EMA_US);
        let mut prev = self.packed_us.load(Ordering::Relaxed);
        let out_ms = loop {
            let next_us = if prev & EMA_INITIALIZED_BIT == 0 {
                sample_us
            } else {
                let prev_us = prev & !EMA_INITIALIZED_BIT;
                (prev_us.saturating_mul(3).saturating_add(sample_us)) / 4
            };
            let next = EMA_INITIALIZED_BIT | next_us.min(MAX_EMA_US);
            match self.packed_us.compare_exchange_weak(
                prev,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break next_us / 1000,
                Err(actual) => prev = actual,
            }
        };
        ema_ms.store(out_ms, Ordering::Relaxed);
        out_ms
    }

    /// Returns the most recently recorded sample in milliseconds.
    #[inline]
    pub fn last_ms(&self) -> u64 {
        self.last_ms.load(Ordering::Relaxed)
    }

    /// Returns the current EMA latency in milliseconds (`0` before the first sample).
    #[inline]
    pub fn ema_ms(&self) -> u64 {
        self.ema_ms.load(Ordering::Relaxed)
    }
}

/// Lock-free atomic 3-state circuit breaker (`Closed` → `Open` → `HalfOpen`) with
/// single-probe thundering-herd prevention and monotonic epoch protection against stale
/// in-flight completions.
#[derive(Debug)]
pub struct CircuitBreaker {
    is_alive: AtomicBool,
    state: AtomicU8,
    epoch: AtomicU64,
    consecutive_failures: AtomicUsize,
    last_failure_unix: AtomicU64,
    half_open_probe_in_flight: AtomicBool,
    total_requests: AtomicU64,
    total_failures: AtomicU64,
    circuit_trips: AtomicU64,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl CircuitBreaker {
    /// Creates a healthy ([`CircuitState::Closed`]) circuit breaker.
    pub const fn new() -> Self {
        Self {
            is_alive: AtomicBool::new(true),
            state: AtomicU8::new(CircuitState::Closed as u8),
            epoch: AtomicU64::new(0),
            consecutive_failures: AtomicUsize::new(0),
            last_failure_unix: AtomicU64::new(0),
            half_open_probe_in_flight: AtomicBool::new(false),
            total_requests: AtomicU64::new(0),
            total_failures: AtomicU64::new(0),
            circuit_trips: AtomicU64::new(0),
        }
    }

    /// Returns the current [`CircuitState`].
    #[inline]
    pub fn state(&self) -> CircuitState {
        CircuitState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` when the breaker is [`CircuitState::Closed`].
    #[inline]
    pub fn is_alive(&self) -> bool {
        self.is_alive.load(Ordering::Acquire)
    }

    /// Returns the current monotonic state-transition epoch.
    #[inline]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Returns the number of consecutive failures observed since the last success or recovery.
    #[inline]
    pub fn consecutive_failures(&self) -> usize {
        self.consecutive_failures.load(Ordering::Acquire)
    }

    /// Returns the UNIX timestamp (seconds) of the last transition to `Open` (`0` if never/recovered).
    #[inline]
    pub fn last_failure_unix(&self) -> u64 {
        self.last_failure_unix.load(Ordering::Acquire)
    }

    /// Increments and returns the total dispatched request counter.
    #[inline]
    pub fn record_request(&self) -> u64 {
        self.total_requests.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Returns total recorded requests.
    #[inline]
    pub fn total_requests(&self) -> u64 {
        self.total_requests.load(Ordering::Relaxed)
    }

    /// Returns total recorded failures.
    #[inline]
    pub fn total_failures(&self) -> u64 {
        self.total_failures.load(Ordering::Relaxed)
    }

    /// Returns total times this breaker transitioned into [`CircuitState::Open`].
    #[inline]
    pub fn circuit_trips(&self) -> u64 {
        self.circuit_trips.load(Ordering::Relaxed)
    }

    /// Immediately trips the circuit to [`CircuitState::Open`], returning `true` if the
    /// breaker transitioned from a non-`Open` state.
    pub fn mark_open(&self) -> bool {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.total_failures.fetch_add(1, Ordering::Relaxed);
        let was_alive = self.is_alive.swap(false, Ordering::AcqRel);
        let prev_state = self.state.swap(CircuitState::Open as u8, Ordering::AcqRel);
        self.half_open_probe_in_flight
            .store(false, Ordering::Release);
        self.last_failure_unix
            .store(unix_now_secs(), Ordering::Release);

        let newly_tripped = was_alive || prev_state != CircuitState::Open as u8;
        if newly_tripped {
            self.circuit_trips.fetch_add(1, Ordering::Relaxed);
        }
        newly_tripped
    }

    /// Marks the circuit as recovered ([`CircuitState::Closed`]), resetting failure counters.
    /// Returns `true` if the breaker transitioned from a non-`Closed` state.
    pub fn mark_closed(&self) -> bool {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.consecutive_failures.store(0, Ordering::Release);
        self.half_open_probe_in_flight
            .store(false, Ordering::Release);
        let prev_state = self
            .state
            .swap(CircuitState::Closed as u8, Ordering::AcqRel);
        let was_alive = self.is_alive.swap(true, Ordering::AcqRel);
        self.last_failure_unix.store(0, Ordering::Release);
        !was_alive || prev_state != CircuitState::Closed as u8
    }

    /// Records a successful response: closes the circuit if `HalfOpen` and resets
    /// `consecutive_failures` if `Closed`. Never closes an `Open` circuit directly.
    #[inline]
    pub fn record_success(&self) {
        match self.state() {
            CircuitState::Open => {}
            CircuitState::HalfOpen => {
                let _ = self.mark_closed();
            }
            CircuitState::Closed => {
                if self.consecutive_failures.load(Ordering::Relaxed) > 0 {
                    self.consecutive_failures.store(0, Ordering::Release);
                }
            }
        }
    }

    /// Epoch-checked [`Self::record_success`] ignoring stale responses from an earlier epoch.
    #[inline]
    pub fn record_success_with_epoch(&self, expected_epoch: u64) {
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        self.record_success();
    }

    /// Records an upstream failure, tripping to `Open` when in `HalfOpen` or when
    /// `consecutive_failures >= failure_threshold.max(1)`. Returns `true` if tripped.
    pub fn record_failure(&self, failure_threshold: usize) -> bool {
        let failures = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
        let was_probe = self.half_open_probe_in_flight.swap(false, Ordering::AcqRel)
            || self.state() == CircuitState::HalfOpen;

        if was_probe || failures >= failure_threshold.max(1) {
            let _ = self.mark_open();
            true
        } else {
            self.total_failures.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Epoch-checked [`Self::record_failure`] preventing stale failures from aborting a
    /// newer `HalfOpen` probe.
    pub fn record_failure_with_epoch(&self, failure_threshold: usize, expected_epoch: u64) -> bool {
        if self.epoch.load(Ordering::Acquire) != expected_epoch
            && self.state() == CircuitState::HalfOpen
        {
            return false;
        }
        self.record_failure(failure_threshold)
    }

    /// Atomically transitions `Open → HalfOpen` if `cooldown_seconds` has elapsed since
    /// `last_failure_unix`, returning the new probe `epoch` to the single winning caller.
    pub fn try_enter_half_open_probe(&self, cooldown_seconds: u64) -> Option<u64> {
        if self.is_alive.load(Ordering::Acquire) {
            return None;
        }
        let last_fail = self.last_failure_unix.load(Ordering::Acquire);
        if last_fail == 0 || unix_now_secs() <= last_fail.saturating_add(cooldown_seconds) {
            return None;
        }

        if self
            .half_open_probe_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if self
                .state
                .compare_exchange(
                    CircuitState::Open as u8,
                    CircuitState::HalfOpen as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                let new_epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
                return Some(new_epoch);
            }
            self.half_open_probe_in_flight
                .store(false, Ordering::Release);
        }
        None
    }

    /// Acquires a [`CircuitProbeGuard`] for an outgoing request, automatically claiming
    /// the single `HalfOpen` probe slot if the circuit is `Open` and past `cooldown_seconds`.
    pub fn acquire_probe(&self, cooldown_seconds: u64) -> CircuitProbeGuard<'_> {
        if let Some(epoch) = self.try_enter_half_open_probe(cooldown_seconds) {
            CircuitProbeGuard {
                breaker: self,
                is_probe: true,
                captured_epoch: epoch,
                completed: false,
            }
        } else {
            CircuitProbeGuard {
                breaker: self,
                is_probe: false,
                captured_epoch: self.epoch(),
                completed: false,
            }
        }
    }
}

/// RAII guard for a `HalfOpen` probe request on a [`CircuitBreaker`].
///
/// If dropped before [`CircuitProbeGuard::complete`] is called (for example, if a client
/// disconnects mid-flight), automatically reverts `HalfOpen → Open` so the breaker can
/// never remain permanently wedged.
#[derive(Debug)]
pub struct CircuitProbeGuard<'a> {
    breaker: &'a CircuitBreaker,
    is_probe: bool,
    captured_epoch: u64,
    completed: bool,
}

impl CircuitProbeGuard<'_> {
    /// Returns `true` if this request won the single `HalfOpen` recovery probe slot.
    #[inline]
    pub fn is_probe(&self) -> bool {
        self.is_probe
    }

    /// Returns the monotonic epoch captured when this request started.
    #[inline]
    pub fn epoch(&self) -> u64 {
        self.captured_epoch
    }

    /// Marks the request as having reached a definitive outcome (`record_success` / `record_failure`).
    #[inline]
    pub fn complete(&mut self) {
        self.completed = true;
    }
}

impl Drop for CircuitProbeGuard<'_> {
    fn drop(&mut self) {
        if self.is_probe
            && !self.completed
            && self.breaker.epoch.load(Ordering::Acquire) == self.captured_epoch
            && self
                .breaker
                .state
                .compare_exchange(
                    CircuitState::HalfOpen as u8,
                    CircuitState::Open as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            self.breaker.epoch.fetch_add(1, Ordering::AcqRel);
            self.breaker
                .half_open_probe_in_flight
                .store(false, Ordering::Release);
        }
    }
}

/// Returns `true` if `status` indicates an upstream availability failure
/// (`502 Bad Gateway`, `503 Service Unavailable`, or `504 Gateway Timeout`).
///
/// Requires the `http-outlier` feature (enabled by default).
#[cfg(feature = "http-outlier")]
#[inline]
pub fn is_outlier_status(status: http::StatusCode) -> bool {
    matches!(
        status,
        http::StatusCode::BAD_GATEWAY
            | http::StatusCode::SERVICE_UNAVAILABLE
            | http::StatusCode::GATEWAY_TIMEOUT
    )
}

/// Returns `true` if a gRPC response indicates an upstream availability failure,
/// either via HTTP status (`502`/`503`/`504`) or an initial `grpc-status: 14` (`UNAVAILABLE`) header.
///
/// Requires the `http-outlier` feature (enabled by default).
#[cfg(feature = "http-outlier")]
#[inline]
pub fn is_grpc_outlier_response(status: http::StatusCode, headers: &http::HeaderMap) -> bool {
    if is_outlier_status(status) {
        return true;
    }
    headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim() == "14")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_circuit_breaker_lifecycle_and_probe_guard_abort_recovery() {
        let cb = CircuitBreaker::new();
        assert_eq!(cb.state(), CircuitState::Closed);
        assert!(cb.is_alive());

        // Threshold = 2: first failure stays Closed, second trips Open
        assert!(!cb.record_failure(2));
        assert_eq!(cb.state(), CircuitState::Closed);
        assert!(cb.record_failure(2));
        assert_eq!(cb.state(), CircuitState::Open);
        assert!(!cb.is_alive());
        assert_eq!(cb.circuit_trips(), 1);

        // Simulate elapsed cooldown by backdating last_failure_unix
        cb.last_failure_unix.store(1, Ordering::Release);

        // First caller wins HalfOpen probe; second concurrent caller cannot enter HalfOpen
        {
            let probe = cb.acquire_probe(10);
            assert!(probe.is_probe());
            assert_eq!(cb.state(), CircuitState::HalfOpen);
            assert!(cb.try_enter_half_open_probe(10).is_none());
            // Dropping `probe` without `complete()` reverts HalfOpen -> Open
        }
        assert_eq!(cb.state(), CircuitState::Open);

        // Next caller can now probe and recover the circuit on success
        let mut probe2 = cb.acquire_probe(10);
        assert!(probe2.is_probe());
        let ep = probe2.epoch();
        cb.record_success_with_epoch(ep);
        probe2.complete();
        assert_eq!(cb.state(), CircuitState::Closed);
        assert!(cb.is_alive());
    }

    #[test]
    fn test_ema_latency_initializes_without_zero_decay_bias() {
        let ema = EmaLatency::new();
        assert_eq!(ema.ema_ms(), 0);
        assert_eq!(ema.record_ms(100), 100);
        assert_eq!(ema.last_ms(), 100);
        // Second sample 20ms: (3 * 100 + 20) / 4 = 80ms
        assert_eq!(ema.record_ms(20), 80);
        assert_eq!(ema.ema_ms(), 80);
    }

    #[cfg(feature = "http-outlier")]
    #[test]
    fn test_http_and_grpc_outlier_detection() {
        assert!(is_outlier_status(http::StatusCode::BAD_GATEWAY));
        assert!(is_outlier_status(http::StatusCode::SERVICE_UNAVAILABLE));
        assert!(is_outlier_status(http::StatusCode::GATEWAY_TIMEOUT));
        assert!(!is_outlier_status(http::StatusCode::INTERNAL_SERVER_ERROR));

        let mut hdrs = http::HeaderMap::new();
        hdrs.insert("grpc-status", http::HeaderValue::from_static("14"));
        assert!(is_grpc_outlier_response(http::StatusCode::OK, &hdrs));
        hdrs.insert("grpc-status", http::HeaderValue::from_static("0"));
        assert!(!is_grpc_outlier_response(http::StatusCode::OK, &hdrs));
    }
}
