#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! # `praeco-grpc-json`
//!
//! Dynamic **REST/JSON-to-gRPC transcoding** and **dual-version (`v1` + `v1alpha`) gRPC Server
//! Reflection** library for Rust — invoke and translate arbitrary gRPC services using JSON without
//! compiling `.proto` stubs at build time.
//!
//! ## Core Capabilities
//!
//! - **Zero-Codegen JSON ↔ Protobuf gRPC Framing ([`codec`]):** Dynamically resolve
//!   `/<package>.<Service>/<Method>` paths against a `prost_reflect::DescriptorPool`, deserialize
//!   JSON directly into a `DynamicMessage`, emit 5-byte length-prefixed gRPC frames, validate and
//!   slice incoming gRPC response frames fail-closed (checking compression flag & bounds), and
//!   serialize Protobuf payloads back to JSON.
//! - **Canonical gRPC ↔ HTTP Status Mapping ([`status`]):** Map all canonical gRPC status codes
//!   (`0..=16`) to standard HTTP status codes (`map_grpc_status_to_http`) and decode
//!   percent-encoded `grpc-status` / `grpc-message` headers or HTTP/2 trailers (`extract_grpc_status`).
//! - **Dual-Version Server Reflection & Stale-While-Revalidate Cache (`reflection` feature):**
//!   Automatically probes `grpc.reflection.v1.ServerReflection` and falls back seamlessly to
//!   `grpc.reflection.v1alpha.ServerReflection` on `UNIMPLEMENTED` over a single reused
//!   bidirectional stream with DoS bounds (`max_services`, `max_descriptor_files`), fail-closed
//!   TLS/mTLS PEM loading (file path or in-memory bytes), and `ReflectionSchemaCache`.
//!
//! ## Feature Flags
//!
//! `default = ["reflection"]`
//!
//! - `default-features = false` — pure synchronous [`codec`] and [`status`] modules with **zero
//!   Tokio and zero Tonic dependencies**.
//! - `reflection` *(default)* — enables `ReflectionClientConfig`, `fetch_descriptor_pool`,
//!   `ReflectionSchemaCache`, and `CachedDescriptorPool`.

pub mod codec;
#[cfg(feature = "reflection")]
#[cfg_attr(docsrs, doc(cfg(feature = "reflection")))]
pub mod reflection;
pub mod status;

pub use codec::{
    TranscodeError, decode_grpc_frame_to_json, decode_grpc_frame_to_json_by_name,
    encode_json_to_grpc_frame, encode_json_to_grpc_frame_by_name, extract_grpc_frame,
    parse_grpc_path, resolve_method,
};
pub use status::{extract_grpc_status, map_grpc_status_to_http};

#[cfg(feature = "reflection")]
#[cfg_attr(docsrs, doc(cfg(feature = "reflection")))]
pub use reflection::{
    CachedDescriptorPool, DEFAULT_MAX_DESCRIPTOR_FILES, DEFAULT_MAX_REFLECTION_SERVICES,
    PemInput, ReflectionClientConfig, ReflectionError, ReflectionSchemaCache,
    ReflectionVersionPolicy, fetch_descriptor_pool,
};

pub use prost_reflect::DescriptorPool;

#[cfg(test)]
mod error_trait_tests {
    use super::*;

    fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn all_domain_errors_are_std_error_send_sync_static() {
        assert_error_bounds::<TranscodeError>();
        #[cfg(feature = "reflection")]
        assert_error_bounds::<ReflectionError>();
    }
}
