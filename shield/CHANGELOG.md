# Changelog

All notable changes to the `praeco-shield` crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0] - 2026-12-24

Initial standalone release extracted from `praeco-rs`.

### Added
* **RFC 3986 Path Canonicalization & Traversal Shield (`path`):**
  * Zero-allocation `sanitize_and_normalize_path_cow`, owned `sanitize_and_normalize_path`, `sanitize_and_normalize_uri`, and typed `PathSanitizeError` (`#[non_exhaustive]`).
  * Tower `PathSanitizerLayer` / `PathSanitizerService` / `PathSanitizerFuture` (`feature = "tower"`).
* **Dual-Stack IPv4/IPv6 CIDR Access Control (`cidr`):**
  * `O(1)` bitwise `IpCidr`, `CidrParseError` (`#[non_exhaustive]`), `IpAccessPolicy` (strict `deny`-before-`allow` and fail-closed on missing IP), `IpFilterRejection`, `extract_forwarded_ip_from_headers`, and `extract_client_ip` / `extract_client_ip_with_hops`.
  * Tower `IpFilterLayer` / `IpFilterService` / `IpFilterFuture` (`feature = "tower"`).
* **Two-Stage HTTP & gRPC Streaming Payload Limits (`payload`, `feature = "tower"`):**
  * Fail-closed `check_content_length_headers`, `GrpcStreamPolicy` (`Disabled`, `AllowPrefixes`, `AllowAnyGrpcContentType`), streaming `LimitedBody` (per-message + cumulative gRPC frame cap), `PayloadLimitError`, `PayloadBodyError`, `is_payload_limit_error`, and `MaxPayloadLayer` / `MaxPayloadService`.
* **Zip-Bomb Request Decompression Guard (`decompression`, `feature = "decompression"`):**
  * `LimitedReader` (`AsyncRead`), `DecompressionLimitExceeded`, `DecompressionBodyError`, `DecompressedReqBody`, `BoundedDecompressionLayer` / `BoundedDecompressionService` (Gzip & Brotli with native gRPC bypass), plus `accepts_coding` and `append_vary_accept_encoding`.
* **Pre-Parsed Security Headers & W3C Trace Context (`headers`):**
  * `SecurityHeadersConfig` (with optional `feature = "serde"`), `is_valid_w3c_traceparent`, `extract_valid_traceparent`, `is_grpc_content_type`, and (`feature = "tower"`) `SecurityHeadersLayer`, `TraceIdLayer`, and `generate_w3c_traceparent`.
* **Observability, Documentation & Runnable Examples (`observer`, `Readme.md`, `examples/*.rs`):**
  * `ShieldObserver` / `PayloadRejectStage` / `NoopObserver`, `[package.metadata.docs.rs]` with `all-features = true` and `doc_cfg`, plus 3 runnable Cargo examples.
