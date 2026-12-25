//! Demonstrates cancellation-safe `Singleflight` request coalescing across
//! concurrent tasks and leader-drop resilience.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use praeco_cache::Singleflight;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sf: Singleflight<&'static str, String> = Singleflight::new();
    let backend_calls = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for caller in 0..6 {
        let sf = sf.clone();
        let backend_calls = Arc::clone(&backend_calls);
        handles.push(tokio::spawn(async move {
            let (value, shared) = sf
                .work("GET /api/catalog", || {
                    let backend_calls = Arc::clone(&backend_calls);
                    async move {
                        let call_no = backend_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        format!("catalog-snapshot-#{call_no}")
                    }
                })
                .await?;
            Ok::<_, praeco_cache::FlightAborted>((caller, value, shared))
        }));
    }

    for handle in handles {
        let (caller, value, shared) = handle.await??;
        println!("caller={caller} value={value} coalesced_follower={shared}");
    }

    println!(
        "Total backend executions across 6 concurrent callers: {}",
        backend_calls.load(Ordering::SeqCst)
    );
    Ok(())
}

