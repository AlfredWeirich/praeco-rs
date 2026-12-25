# `praeco-web`

[![Crates.io](https://img.shields.io/crates/v/praeco-web.svg)](https://crates.io/crates/praeco-web)
[![Docs.rs](https://docs.rs/praeco-web/badge.svg)](https://docs.rs/praeco-web)
[![License](https://img.shields.io/crates/l/praeco-web.svg)](https://github.com/AlfredWeirich/praeco-rs/blob/main/LICENSE-MIT)

Lightweight, zero-proxy-runtime HTTP handler SDK extracted from [`praeco-rs`](https://github.com/AlfredWeirich/praeco-rs): `matchit` radix [`WebRouter`], Axum-style typed extractors (`State`, `FromRef`, `Path`, `Query`, `Json`, `UserRoles`, `ClientOids`, `ClientSan`, `JwtClaims`), and single-source-of-truth WAF & RBAC rule generation.

### Who Should Use This — and What For?

- **Business-logic crates mounted inside `praeco-rs` hybrid gateways**: Write your HTTP endpoints, DTOs, state types, and RBAC/WAF route policies in a fast-compiling library crate that depends **only on `praeco-web`** — pulling **zero** `hyper`, `quinn`/`h3`, `tonic`/`prost`, `rustls`, `moka`, or `opentelemetry` — and pass the resulting `WebRouter` directly into `praeco_rs::ServiceRegistry::register_web(...)`.
- **Tower-native Rust microservices needing a tiny radix router**: Get `matchit` routing, automatic `405 Method Not Allowed` (`Allow` header), `0..=6` typed extractors, `State<S>` + `FromRef<T>` sub-state injection, and `BoxCloneSyncService` without buying into a full web framework runtime.
- **Custom middleware authors targeting Praeco**: Share the exact `http::Extensions` identity types (`UserRole`, `RoleVec`, `PemCertExtension`, `SanCertExtension`, `OidCertExtension`) and `AllowedPathes` WAF contract with `default-features = false`.

## Core Capabilities

| Module | Feature | Highlights |
|--------|---------|------------|
| `identity` | *(always)* | `UserRole`, stack-allocated `RoleVec<6>`, zero-copy `Arc`-backed `PemCertExtension`, `SanCertExtension`, `OidCertExtension`, and `extract_user_roles*` helpers. |
| `policy` | *(always)* | Declarative `AllowedPathes` per-method WAF allowlist structure. |
| `service` | *(always)* | `BoxCloneSyncService`, `BoxCloneSyncServiceExt` (`.boxed_clone_sync()`), and `CloneSyncService`. |
| `error` | *(always)* | Typed `WebError` (`#[non_exhaustive]`) preserving `PayloadTooLarge`, `DecompressionLimitExceeded`, and `ClientAborted` semantics, plus `WebBody` and `BoxedWebService` aliases. |
| `router` | `router` *(default)* | `WebRouter<S>`, `State<S>`, `FromRef<T>`, `Path<T>`, `PathParams`, `Query<T>`, `Json<T>`, `TraceId`, `UserRoles`, `ClientOids`, `ClientSan`, `IntoResponse`, `Rejection`, `ExtractError`, `allowed_pathes()`, `rbac_rules()`, `into_service()`, `into_mapped_service()`. |
| `router::JwtClaims` | `router` + `jwt` *(default)* | Extracts verified `praeco_common::Claims` from `http::Extensions` and falls back to `Claims.oids` in `ClientOids`. |

## Feature Flags

| Feature | Default | Enables |
|---------|---------|---------|
| `router` | **Yes** | `WebRouter`, extractors, `IntoResponse`, WAF/RBAC rule derivation (`matchit`, `regex`, `serde_json`, `serde_urlencoded`). |
| `jwt` | **Yes** | `JwtClaims` extractor and `Claims` re-export via `praeco-common/jwt`. |
| `default-features = false` | — | Lean core (`identity`, `policy`, `service`, `error`) with zero `matchit`, `regex`, or `praeco-common` dependencies. |

## Quickstart

```toml
[dependencies]
praeco-web = "0.1"
```

```rust
use std::sync::Arc;
use http::StatusCode;
use praeco_web::{Json, Path, Query, State, WebRouter};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Filter { tag: Option<String> }

#[derive(Serialize)]
struct Item { id: u64, tag: Option<String>, owner: String }

async fn get_item(
    State(owner): State<Arc<str>>,
    Path(id): Path<u64>,
    Query(Filter { tag }): Query<Filter>,
) -> (StatusCode, Json<Item>) {
    (StatusCode::OK, Json(Item { id, tag, owner: owner.to_string() }))
}

# fn main() -> Result<(), praeco_web::WebRouterError> {
let router = WebRouter::new()
    .get_with_roles("/items/{id}", &["Viewer", "Admin"], get_item)?
    .with_state(Arc::<str>::from("acme"));

let waf_allowlist = router.allowed_pathes();
let rbac_rules = router.rbac_rules();
let _tower_service = router.into_service();
assert!(!waf_allowlist.is_empty());
assert!(rbac_rules.contains_key("GET /items/*"));
# Ok(())
# }
```

## Runnable Examples

```bash
cargo run -p praeco-web --example stateful_web_router
cargo run -p praeco-web --example typed_extractors_and_rbac
```

## License

Dual-licensed under `MIT OR Apache-2.0`.

