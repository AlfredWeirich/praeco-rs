# Changelog

All notable changes to `praeco-cache` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this crate follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added
- Initial standalone release extracted from `praeco-rs`:
  - `singleflight`: Cancellation-safe `Singleflight<K, T>` (`work`, `work_with_input`, `in_flight_count`, `is_empty`), `CoalescedResult<T, I>`, and typed `FlightAborted` (`thiserror::Error`).
  - `generation`: Lock-free O(1) `GenerationFences` (`current`, `invalidate_namespace`, `invalidate_all`, `tracked_namespaces`, `max_tracked_namespaces`) with strict atomically-reserved cardinality cap (`DEFAULT_MAX_TRACKED_NAMESPACES = 4096`).
  - Runnable examples: `singleflight_coalescing` and `generation_fences`.

