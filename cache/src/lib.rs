#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! # `praeco-cache` — Cancellation-Safe Singleflight & O(1) Cache Generation Fences
//!
//! Protocol-agnostic, zero-HTTP async caching primitives extracted from the
//! [`praeco-rs`](https://github.com/AlfredWeirich/praeco-rs) reverse proxy and
//! API gateway:
//!
//! - [`singleflight`] — [`Singleflight`] coalesces concurrent async operations
//!   for identical keys so expensive backend/DB/cache-fill work executes only
//!   once per key, while remaining fully cancellation-safe when individual
//!   waiters drop and aborting the decoupled worker task once **all** waiters
//!   disconnect.
//! - [`generation`] — [`GenerationFences`] provides O(1), lock-free
//!   `(global_generation, namespace_generation)` invalidation tokens with a
//!   hard memory cap on tracked namespaces so untrusted namespace inputs cannot
//!   trigger unbounded heap growth.
//!
//! Both primitives are `Arc`-backed, cheaply cloneable across Tokio tasks, and
//! carry zero HTTP, Hyper, Tower, or cache-store dependencies.

pub mod generation;
pub mod singleflight;

pub use generation::{DEFAULT_MAX_TRACKED_NAMESPACES, GenerationFences, GenerationToken};
pub use singleflight::{CoalescedResult, FlightAborted, Singleflight};

#[cfg(test)]
mod error_trait_tests {
    fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn all_domain_errors_are_std_error_send_sync_static() {
        assert_error_bounds::<crate::FlightAborted>();
    }
}

