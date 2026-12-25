# Changelog

All notable changes to `praeco-web` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this crate follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added
- Initial standalone release extracted from `praeco-rs`:
  - Core types (`default-features = false`, zero Tokio/tracing): `WebError`, `WebBody`, `BoxedWebService`, `MappedWebService`, `BoxCloneSyncService`, `BoxCloneSyncServiceExt`, `CloneSyncService`, `ServiceFn`, `service_fn`, `UserRole`, `RoleVec`, `PemCertExtension`, `SanCertExtension`, `OidCertExtension`, `extract_user_roles_from_extensions`, `extract_user_roles`, and `AllowedPathes`.
  - `router` feature: `WebRouter<S>`, `WebRouterError`, `State<S>`, `FromRef<T>`, `Path<T>`, `PathParams`, `Query<T>`, `Json<T>`, `TraceId`, `UserRoles`, `ClientOids`, `ClientSan`, `IntoResponse`, `Rejection`, `ExtractError`, `Handler` (0–6 extractors), automatic WAF/RBAC rule derivation (`allowed_pathes`, `rbac_rules`), `into_service`, and zero-double-box `into_mapped_service`.
  - `jwt` feature: `JwtClaims` extractor and `Claims` re-export via `praeco-common/jwt`.
  - Runnable examples: `stateful_web_router` and `typed_extractors_and_rbac`.

