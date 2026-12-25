# Changelog

All notable changes to the `praeco-grpc-json` crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.0] - 2026-12-24

Initial standalone release unifying dynamic REST/JSON-to-gRPC transcoding and Server Reflection from `praeco-rs` and `praeco-reflection`.

### Added
* **Zero-Codegen JSON ↔ Protobuf gRPC Codec (`codec`, zero Tokio/Tonic):**
  * `parse_grpc_path`, `resolve_method`, `encode_json_to_grpc_frame` (enforcing `deserializer.end()` to reject trailing/smuggled JSON), `encode_json_to_grpc_frame_by_name`, `extract_grpc_frame`, `decode_grpc_frame_to_json`, `decode_grpc_frame_to_json_by_name`, and typed `TranscodeError` (`#[non_exhaustive]`).
* **Canonical gRPC ↔ HTTP Status Mapping (`status`, zero Tokio/Tonic):**
  * `map_grpc_status_to_http` (`0..=16`) and `extract_grpc_status` (percent-decoding `grpc-message`).
* **Dual-Version `v1` → `v1alpha` Server Reflection & TTL Cache (`reflection` feature):**
  * Single-stream `fetch_descriptor_pool` probing `grpc.reflection.v1` first with automatic `v1alpha` fallback on `UNIMPLEMENTED` (including `ErrorResponse`), fail-closed handling of early stream EOF and `ErrorResponse` payloads, IPv6 bracket stripping for TLS SNI (`https://[::1]:...`), and DoS bounds (`max_services`, `max_descriptor_files`).
  * Fail-closed TLS/mTLS `PemInput` (`Path` & `Bytes`), `ReflectionClientConfig`, `ReflectionVersionPolicy`, `ReflectionError` (`#[non_exhaustive]`), and stale-while-revalidate `ReflectionSchemaCache`.
* **Standalone Documentation & Runnable Examples (`Readme.md`, `examples/*.rs`):**
  * Enabled `[package.metadata.docs.rs]` with `all-features = true` and `doc_cfg`, and added 2 standalone Cargo examples.
