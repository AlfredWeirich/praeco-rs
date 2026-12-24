//! Lock-free 3-state circuit breaker, RAII `CircuitProbeGuard`, atomic EMA
//! latency tracking, and HTTP/gRPC outlier classification.
//!
//! Run with:
//! `cargo run -p praeco-limits --no-default-features --features "http-outlier" --example circuit_breaker`

use http::{HeaderMap, HeaderValue, StatusCode};
use praeco_limits::{CircuitBreaker, EmaLatency, is_grpc_outlier_response, is_outlier_status};

fn main() {
    let breaker = CircuitBreaker::new();
    let latency = EmaLatency::new();

    println!("Initial state: {:?}", breaker.state());
    println!(
        "HTTP 503 outlier={}, gRPC UNAVAILABLE outlier={}",
        is_outlier_status(StatusCode::SERVICE_UNAVAILABLE),
        {
            let mut hdrs = HeaderMap::new();
            hdrs.insert("grpc-status", HeaderValue::from_static("14"));
            is_grpc_outlier_response(StatusCode::OK, &hdrs)
        }
    );

    // Record 2 consecutive outlier failures (threshold = 2) -> trips to Open
    breaker.record_failure(2);
    let tripped = breaker.record_failure(2);
    println!(
        "Tripped={tripped}, state={:?}, trips={}",
        breaker.state(),
        breaker.circuit_trips()
    );

    // Track upstream response latency with microsecond-precision EMA
    for sample in [40u64, 20, 12, 16] {
        let ema = latency.record_ms(sample);
        println!("Observed {sample}ms -> EMA={ema}ms");
    }
}
