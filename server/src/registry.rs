//! # Named In-Process Service Registry (`ServiceRegistry`)
//!
//! Allows applications embedding `praeco-rs` to register named in-process Tower
//! services ([`BoxedCloneService`]) or [`WebRouter`](crate::web::WebRouter) instances
//! and reference them declaratively from `Config.toml` via `service = "Web"`
//! (`web_handler = "<name>"`) or `backend_type = "web"` (`handler = "<name>"`).
//!
//! ## Performance & Hot-Path Guarantees
//!
//! - [`ServiceRegistry`] wraps an `Arc<HashMap<String, RegisteredService>>`:
//!   mutating at startup uses `Arc::make_mut` in-place with zero cloning when unshared,
//!   while cloning across reload loops and server tasks is a single `O(1)` atomic increment.
//! - Handler lookup occurs **exclusively during service-stack construction** (startup and
//!   `SIGHUP` dry-run validation), never on the per-request HTTP hot path.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use thiserror::Error;

use crate::{
    BoxedCloneService, SrvError,
    configuration::{AllowedPathes, UserRole},
};

/// Domain-specific error returned when registering handlers in a [`ServiceRegistry`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServiceRegistryError {
    /// Handler name was empty or consisted solely of whitespace.
    #[error("service handler name must not be empty or whitespace")]
    EmptyName,

    /// Handler name contained characters outside `[A-Za-z0-9_:-]`.
    #[error(
        "service handler '{0}' contains invalid characters (allowed: ASCII alphanumeric, '_', '-', ':')"
    )]
    InvalidName(String),

    /// Another service was already registered under the same name.
    #[error("service handler '{0}' is already registered")]
    DuplicateName(String),
}

impl From<ServiceRegistryError> for SrvError {
    fn from(err: ServiceRegistryError) -> Self {
        SrvError::Other(err.to_string())
    }
}

/// Validates a handler identifier (`[A-Za-z0-9_:-]`, non-empty).
pub(crate) fn validate_handler_name(name: &str) -> Result<(), ServiceRegistryError> {
    if name.trim().is_empty() {
        return Err(ServiceRegistryError::EmptyName);
    }
    let valid = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'));
    if !valid {
        return Err(ServiceRegistryError::InvalidName(name.to_owned()));
    }
    Ok(())
}

/// Checks whether an [`AllowedPathes`] structure carries at least one method rule map.
#[cfg(feature = "web")]
fn has_any_allowed_pathes(ap: &AllowedPathes) -> bool {
    ap.get.is_some()
        || ap.post.is_some()
        || ap.put.is_some()
        || ap.delete.is_some()
        || ap.patch.is_some()
        || ap.head.is_some()
}

/// A single named service entry stored inside a [`ServiceRegistry`].
///
/// Holds the type-erased [`BoxedCloneService`] alongside optional default
/// `Inspection` WAF allowlist rules ([`AllowedPathes`]) and `Rbac` role mappings
/// derived automatically when registered via [`ServiceRegistry::register_web`].
#[derive(Clone)]
pub struct RegisteredService {
    pub(crate) service: BoxedCloneService,
    pub(crate) default_allowed_pathes: Option<AllowedPathes>,
    pub(crate) default_rbac_rules: Option<HashMap<String, Vec<UserRole>>>,
}

impl RegisteredService {
    /// Borrows the underlying [`BoxedCloneService`].
    #[inline]
    pub fn service(&self) -> &BoxedCloneService {
        &self.service
    }

    /// Returns a cheap clone of the underlying [`BoxedCloneService`] ready to embed
    /// into a server stack or `RouterService` route entry.
    #[inline]
    pub fn cloned_service(&self) -> BoxedCloneService {
        self.service.clone()
    }

    /// Returns the optional default WAF allowlist rules associated with this handler.
    #[inline]
    pub fn default_allowed_pathes(&self) -> Option<&AllowedPathes> {
        self.default_allowed_pathes.as_ref()
    }

    /// Returns the optional default RBAC route rules associated with this handler.
    #[inline]
    pub fn default_rbac_rules(&self) -> Option<&HashMap<String, Vec<UserRole>>> {
        self.default_rbac_rules.as_ref()
    }
}

impl fmt::Debug for RegisteredService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredService")
            .field(
                "has_default_allowed_pathes",
                &self.default_allowed_pathes.is_some(),
            )
            .field("has_default_rbac_rules", &self.default_rbac_rules.is_some())
            .finish_non_exhaustive()
    }
}

/// Thread-safe, `Arc`-backed registry of named in-process services for hybrid
/// `Config.toml` + embedded Rust deployments.
#[derive(Clone, Default)]
pub struct ServiceRegistry {
    entries: Arc<HashMap<String, RegisteredService>>,
}

impl ServiceRegistry {
    /// Creates an empty [`ServiceRegistry`].
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a raw [`BoxedCloneService`] (such as a custom Tower service or
    /// Tonic gRPC router wrapped via [`crate::wrap_tonic_routes`]) under `name`
    /// without default WAF or RBAC rules.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceRegistryError::EmptyName`], [`ServiceRegistryError::InvalidName`],
    /// or [`ServiceRegistryError::DuplicateName`] if `name` is invalid or already present.
    pub fn register_service(
        &mut self,
        name: impl Into<String>,
        service: BoxedCloneService,
    ) -> Result<&mut Self, ServiceRegistryError> {
        self.register_service_with_rules(name, service, None, None)
    }

    /// Registers a [`BoxedCloneService`] under `name` together with optional default
    /// `Inspection` WAF allowlist and `Rbac` role rules.
    ///
    /// When `service = "Web"` references `name` in `Config.toml`, explicit
    /// `[Server.AllowedPathes]` and `[Server.rbac]` sections in `Config.toml` take
    /// precedence over these defaults; when omitted in `Config.toml`, these defaults
    /// are inherited automatically.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceRegistryError`] if `name` is empty, contains disallowed
    /// characters, or is already registered.
    pub fn register_service_with_rules(
        &mut self,
        name: impl Into<String>,
        service: BoxedCloneService,
        default_allowed_pathes: Option<AllowedPathes>,
        default_rbac_rules: Option<HashMap<String, Vec<UserRole>>>,
    ) -> Result<&mut Self, ServiceRegistryError> {
        let name = name.into();
        validate_handler_name(&name)?;

        if self.entries.contains_key(&name) {
            return Err(ServiceRegistryError::DuplicateName(name));
        }

        Arc::make_mut(&mut self.entries).insert(
            name,
            RegisteredService {
                service,
                default_allowed_pathes,
                default_rbac_rules,
            },
        );
        Ok(self)
    }

    /// Registers an ergonomic [`WebRouter`](crate::web::WebRouter) under `name`,
    /// automatically capturing its derived WAF allowlist (`router.allowed_pathes()`)
    /// and RBAC rules (`router.rbac_rules()`) alongside `router.into_service()`.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceRegistryError`] if `name` is empty, contains disallowed
    /// characters, or is already registered.
    #[cfg(feature = "web")]
    pub fn register_web(
        &mut self,
        name: impl Into<String>,
        router: crate::web::WebRouter,
    ) -> Result<&mut Self, ServiceRegistryError> {
        let allowed = router.allowed_pathes();
        let default_allowed_pathes = has_any_allowed_pathes(&allowed).then_some(allowed);
        let rbac = router.rbac_rules();
        let default_rbac_rules = (!rbac.is_empty()).then_some(rbac);

        self.register_service_with_rules(
            name,
            router.into_service(),
            default_allowed_pathes,
            default_rbac_rules,
        )
    }

    /// Looks up a registered service entry by exact `name`.
    #[inline]
    pub fn get(&self, name: &str) -> Option<&RegisteredService> {
        self.entries.get(name)
    }

    /// Returns `true` if a handler with `name` is registered.
    #[inline]
    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// Returns the number of registered handlers.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no handlers have been registered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns an iterator over all registered handler names.
    #[inline]
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Returns `true` if both registries share the exact same underlying `Arc` allocation.
    #[inline]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.entries, &other.entries)
    }
}

impl fmt::Debug for ServiceRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&str> = self.names().collect();
        names.sort_unstable();
        f.debug_struct("ServiceRegistry")
            .field("handlers", &names)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BoxCloneSyncServiceExt, ServiceRespBody, SrvBody, build_infallible_response};
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty, Full};
    use hyper::{Method, Request, Response, StatusCode};
    use tower::ServiceExt;

    fn dummy_box_service(tag: &'static [u8]) -> BoxedCloneService {
        tower::service_fn(move |_req: Request<SrvBody>| async move {
            let body = Full::new(Bytes::from_static(tag))
                .map_err(SrvError::from)
                .boxed();
            Ok::<Response<ServiceRespBody>, SrvError>(build_infallible_response(
                StatusCode::OK,
                None,
                body,
            ))
        })
        .boxed_clone_sync()
    }

    #[tokio::test]
    async fn test_register_service_lookup_invocation_and_arc_sharing() -> Result<(), SrvError> {
        let mut registry = ServiceRegistry::new();
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);

        registry
            .register_service("orders_v2", dummy_box_service(b"orders-ok"))?
            .register_service("users-api:internal", dummy_box_service(b"users-ok"))?;

        assert!(!registry.is_empty());
        assert_eq!(registry.len(), 2);
        assert!(registry.contains("orders_v2"));
        assert!(registry.contains("users-api:internal"));
        assert!(!registry.contains("missing"));

        let cloned = registry.clone();
        assert!(registry.ptr_eq(&cloned), "Clone must share underlying Arc");

        let entry = cloned.get("orders_v2").expect("orders_v2 must exist");
        assert!(entry.default_allowed_pathes().is_none());
        assert!(entry.default_rbac_rules().is_none());

        let req = Request::builder()
            .method(Method::GET)
            .uri("/test")
            .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())
            .unwrap();
        let resp = entry.cloned_service().oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], b"orders-ok");

        let dbg_str = format!("{registry:?}");
        assert!(dbg_str.contains("orders_v2"));
        assert!(dbg_str.contains("users-api:internal"));
        Ok(())
    }

    #[test]
    fn test_rejects_empty_whitespace_invalid_and_duplicate_names() {
        let mut registry = ServiceRegistry::new();

        assert_eq!(
            registry
                .register_service("", dummy_box_service(b"x"))
                .unwrap_err(),
            ServiceRegistryError::EmptyName
        );
        assert_eq!(
            registry
                .register_service("   \t\n ", dummy_box_service(b"x"))
                .unwrap_err(),
            ServiceRegistryError::EmptyName
        );

        for bad in ["bad name", "slash/name", "ctrl\nname", "semi;colon"] {
            assert_eq!(
                registry
                    .register_service(bad, dummy_box_service(b"x"))
                    .unwrap_err(),
                ServiceRegistryError::InvalidName(bad.to_string())
            );
        }

        registry
            .register_service("shop_web", dummy_box_service(b"1"))
            .expect("first registration succeeds");
        let dup_err = registry
            .register_service("shop_web", dummy_box_service(b"2"))
            .unwrap_err();
        assert_eq!(
            dup_err,
            ServiceRegistryError::DuplicateName("shop_web".to_string())
        );

        let srv_err: SrvError = dup_err.into();
        assert!(srv_err.to_string().contains("shop_web"));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn test_register_service_with_explicit_waf_and_rbac_rules() {
        let mut registry = ServiceRegistry::new();
        let mut get_map = HashMap::new();
        get_map.insert("/health".to_string(), vec!["^/health$".to_string()]);
        let allowed = AllowedPathes {
            get: Some(get_map),
            ..Default::default()
        };
        let mut rbac = HashMap::new();
        rbac.insert("GET /health".to_string(), vec![UserRole("*".to_string())]);

        registry
            .register_service_with_rules(
                "custom_svc",
                dummy_box_service(b"ok"),
                Some(allowed),
                Some(rbac),
            )
            .expect("registration with rules succeeds");

        let entry = registry.get("custom_svc").expect("entry exists");
        assert!(entry.default_allowed_pathes().is_some());
        assert_eq!(
            entry
                .default_rbac_rules()
                .and_then(|m| m.get("GET /health"))
                .map(Vec::len),
            Some(1)
        );
    }

    #[cfg(feature = "web")]
    #[tokio::test]
    async fn test_register_web_captures_waf_rbac_and_serves_requests() -> Result<(), SrvError> {
        use crate::web::{Json, Path, WebRouter};
        use serde::Serialize;

        #[derive(Serialize)]
        struct ItemOut {
            id: u64,
        }

        async fn get_item(Path(id): Path<u64>) -> Json<ItemOut> {
            Json(ItemOut { id })
        }

        let router = WebRouter::new()
            .get_with_waf_and_roles(
                "/api/orders/{id}",
                "/api/orders/*",
                "^/api/orders/[0-9]+$",
                &["Admin", "Viewer"],
                get_item,
            )
            .expect("valid route");

        let mut registry = ServiceRegistry::new();
        registry.register_web("new_orders", router)?;

        // Duplicate name via register_web must also fail closed
        let dup_router = WebRouter::new();
        assert_eq!(
            registry.register_web("new_orders", dup_router).unwrap_err(),
            ServiceRegistryError::DuplicateName("new_orders".to_string())
        );

        // Empty WebRouter produces None for both default_allowed_pathes and default_rbac_rules
        registry.register_web("empty_web", WebRouter::new())?;
        let empty_entry = registry.get("empty_web").expect("empty_web exists");
        assert!(empty_entry.default_allowed_pathes().is_none());
        assert!(empty_entry.default_rbac_rules().is_none());

        let entry = registry.get("new_orders").expect("new_orders exists");
        let waf = entry
            .default_allowed_pathes()
            .expect("WAF rules captured from WebRouter");
        assert_eq!(
            waf.get.as_ref().and_then(|m| m.get("/api/orders/*")),
            Some(&vec!["^/api/orders/[0-9]+$".to_string()])
        );
        let rbac = entry
            .default_rbac_rules()
            .expect("RBAC rules captured from WebRouter");
        assert_eq!(
            rbac.get("GET /api/orders/*"),
            Some(&vec![
                UserRole("Admin".to_string()),
                UserRole("Viewer".to_string()),
            ])
        );

        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/orders/42")
            .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())
            .unwrap();
        let resp = entry.cloned_service().oneshot(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], br#"{"id":42}"#);

        Ok(())
    }
}
