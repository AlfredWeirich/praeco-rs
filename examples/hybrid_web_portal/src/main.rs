#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! # Hybrid `Config.toml` + Embedded Rust Web Portal Example
//!
//! Demonstrates how a custom Rust application registers an in-process [`WebRouter`] handler
//! in a [`ServiceRegistry`] and delegates listener management, TLS/mTLS, `SIGHUP` hot-reloads,
//! WAF/RBAC enforcement, static SPA hosting, edge redirects, mocks, caching, and `/_admin`
//! telemetry to a declarative [`Config.toml`](../Config.toml) via [`praeco_rs::run_cli_with_registry`].

use std::sync::Arc;

use hyper::StatusCode;
use praeco_rs::ServiceRegistry;
use praeco_rs::web::{Json, Path, Query, TraceId, UserRoles, WebRouter};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

#[derive(Clone, Debug, Serialize)]
struct Order {
    id: u64,
    item: String,
    currency: String,
    amount_cents: u64,
}

#[derive(Debug, Deserialize)]
struct OrdersQuery {
    currency: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateOrder {
    item: String,
    currency: String,
    amount_cents: u64,
}

fn seeded_orders() -> Arc<RwLock<Vec<Order>>> {
    Arc::new(RwLock::new(vec![
        Order {
            id: 1,
            item: "Gateway Appliance".to_string(),
            currency: "EUR".to_string(),
            amount_cents: 129_900,
        },
        Order {
            id: 2,
            item: "HSM Key Module".to_string(),
            currency: "USD".to_string(),
            amount_cents: 49_500,
        },
    ]))
}

/// Builds the [`ServiceRegistry`] containing the in-process `"orders_api"` [`WebRouter`].
fn build_registry() -> anyhow::Result<ServiceRegistry> {
    let store_list = seeded_orders();
    let store_get = Arc::clone(&store_list);
    let store_create = Arc::clone(&store_list);

    let orders_router = WebRouter::new()
        .get(
            "/api/orders",
            move |Query(q): Query<OrdersQuery>, roles: UserRoles, TraceId(trace_id): TraceId| {
                let store = Arc::clone(&store_list);
                async move {
                    let orders = store.read().await;
                    let filtered: Vec<Order> = orders
                        .iter()
                        .filter(|o| {
                            q.currency
                                .as_deref()
                                .is_none_or(|c| o.currency.eq_ignore_ascii_case(c))
                        })
                        .cloned()
                        .collect();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "source": "in_process_rust",
                            "orders": filtered,
                            "roles": roles.as_slice().iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
                            "trace_id": trace_id,
                        })),
                    )
                }
            },
        )?
        .get(
            "/api/orders/{id}",
            move |Path(id): Path<u64>, TraceId(trace_id): TraceId| {
                let store = Arc::clone(&store_get);
                async move {
                    let orders = store.read().await;
                    match orders.iter().find(|o| o.id == id).cloned() {
                        Some(order) => (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "source": "in_process_rust",
                                "order": order,
                                "trace_id": trace_id,
                            })),
                        ),
                        None => (
                            StatusCode::NOT_FOUND,
                            Json(serde_json::json!({
                                "error": "Order not found",
                                "id": id,
                            })),
                        ),
                    }
                }
            },
        )?
        .post(
            "/api/orders",
            move |TraceId(trace_id): TraceId, Json(payload): Json<CreateOrder>| {
                let store = Arc::clone(&store_create);
                async move {
                    let mut orders = store.write().await;
                    let next_id = orders.iter().map(|o| o.id).max().unwrap_or(0) + 1;
                    let created = Order {
                        id: next_id,
                        item: payload.item,
                        currency: payload.currency,
                        amount_cents: payload.amount_cents,
                    };
                    orders.push(created.clone());
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "created": created,
                            "trace_id": trace_id,
                        })),
                    )
                }
            },
        )?;

    let mut registry = ServiceRegistry::new();
    registry.register_web("orders_api", orders_router)?;
    Ok(registry)
}

fn main() -> anyhow::Result<()> {
    // Allow running `cargo run -p hybrid_web_portal` from either workspace root or crate dir.
    if std::env::args_os().nth(1).is_none() && !std::path::Path::new("Config.toml").exists() {
        std::env::set_current_dir(env!("CARGO_MANIFEST_DIR"))?;
    }
    let registry = build_registry()?;
    praeco_rs::run_cli_with_registry(registry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty, Full};
    use hyper::{Method, Request, StatusCode, header};
    use praeco_rs::{
        SrvBody, SrvError, build_service_stack_with_registry,
        configuration::{Config, RoleVec, UserRole},
        configure_global_response_cache,
    };
    use tower::ServiceExt;

    fn make_req(method: Method, uri: &str, body: Option<&'static [u8]>) -> Request<SrvBody> {
        let srv_body = match body {
            Some(b) => Full::new(Bytes::from_static(b))
                .map_err(SrvError::from)
                .boxed(),
            None => Empty::<Bytes>::new().map_err(SrvError::from).boxed(),
        };
        Request::builder()
            .method(method)
            .uri(uri)
            .body(srv_body)
            .expect("valid request")
    }

    #[tokio::test]
    async fn test_hybrid_web_portal_config_and_all_routes() -> anyhow::Result<()> {
        praeco_rs::middleware::admin::init_process_start_time();
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        std::env::set_current_dir(manifest_dir)?;

        let registry = build_registry()?;
        let config = Config::load_with_registry("Config.toml", Some(&registry))?;
        configure_global_response_cache(config.cache.as_ref());

        let srv_cfg = Arc::new(
            config
                .servers
                .first()
                .expect("hybrid_web_portal server configured")
                .clone(),
        );
        let stack = build_service_stack_with_registry(&srv_cfg, &registry)?;

        // 1. Static SPA root + client-side fallback `/orders` + asset `/app.js`
        let r_root = stack.clone().oneshot(make_req(Method::GET, "/", None)).await?;
        assert_eq!(r_root.status(), StatusCode::OK);
        let b_root = r_root.into_body().collect().await?.to_bytes();
        assert!(String::from_utf8_lossy(&b_root).contains("Praeco Hybrid Web Portal"));

        let r_spa = stack
            .clone()
            .oneshot(make_req(Method::GET, "/orders/42", None))
            .await?;
        assert_eq!(r_spa.status(), StatusCode::OK);

        let r_js = stack
            .clone()
            .oneshot(make_req(Method::GET, "/app.js", None))
            .await?;
        assert_eq!(r_js.status(), StatusCode::OK);
        assert_eq!(r_js.headers().get("x-praeco-cache").unwrap(), "MISS");

        // 2. Edge redirect /old -> 301 Location: /orders
        let r_old = stack
            .clone()
            .oneshot(make_req(Method::GET, "/old", None))
            .await?;
        assert_eq!(r_old.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            r_old.headers().get(header::LOCATION).unwrap(),
            "/orders"
        );

        // 3. Declarative mock stub
        let r_stub = stack
            .clone()
            .oneshot(make_req(Method::GET, "/stub", None))
            .await?;
        assert_eq!(r_stub.status(), StatusCode::OK);
        let stub_json: serde_json::Value =
            serde_json::from_slice(&r_stub.into_body().collect().await?.to_bytes())?;
        assert_eq!(stub_json["mode"], "mock");

        // 4. WebRouter API + Cache (MISS -> HIT -> POST invalidation -> MISS)
        let r_orders_1 = stack
            .clone()
            .oneshot(make_req(Method::GET, "/api/orders?currency=EUR", None))
            .await?;
        assert_eq!(r_orders_1.status(), StatusCode::OK);
        assert_eq!(r_orders_1.headers().get("x-praeco-cache").unwrap(), "MISS");
        let orders_1: serde_json::Value =
            serde_json::from_slice(&r_orders_1.into_body().collect().await?.to_bytes())?;
        assert_eq!(orders_1["source"], "in_process_rust");
        assert_eq!(orders_1["orders"].as_array().unwrap().len(), 1);

        let r_orders_hit = stack
            .clone()
            .oneshot(make_req(Method::GET, "/api/orders?currency=EUR", None))
            .await?;
        assert_eq!(r_orders_hit.status(), StatusCode::OK);
        assert_eq!(r_orders_hit.headers().get("x-praeco-cache").unwrap(), "HIT");

        let r_post = stack
            .clone()
            .oneshot(make_req(
                Method::POST,
                "/api/orders",
                Some(br#"{"item":"TLS Token","currency":"EUR","amount_cents":9900}"#),
            ))
            .await?;
        assert_eq!(r_post.status(), StatusCode::CREATED);
        let _ = r_post.into_body().collect().await?;

        let r_orders_after = stack
            .clone()
            .oneshot(make_req(Method::GET, "/api/orders?currency=EUR", None))
            .await?;
        assert_eq!(r_orders_after.status(), StatusCode::OK);
        assert_eq!(r_orders_after.headers().get("x-praeco-cache").unwrap(), "MISS");
        let orders_after: serde_json::Value =
            serde_json::from_slice(&r_orders_after.into_body().collect().await?.to_bytes())?;
        assert_eq!(orders_after["orders"].as_array().unwrap().len(), 2);

        // 5. Inspection WAF rejects unlisted path (403 Forbidden)
        let r_waf = stack
            .clone()
            .oneshot(make_req(Method::GET, "/unlisted", None))
            .await?;
        assert_eq!(r_waf.status(), StatusCode::FORBIDDEN);

        // 6. RBAC guards /_admin/status (403 anonymous, 200 Admin listing all 5 local routes)
        let r_admin_anon = stack
            .clone()
            .oneshot(make_req(Method::GET, "/_admin/status", None))
            .await?;
        assert_eq!(r_admin_anon.status(), StatusCode::FORBIDDEN);

        let mut admin_roles = RoleVec::<6>::new();
        admin_roles.push(UserRole("Admin".to_string()));
        let mut req_admin = make_req(Method::GET, "/_admin/status", None);
        req_admin.extensions_mut().insert(Arc::new(admin_roles));
        let r_admin_ok = stack.oneshot(req_admin).await?;
        assert_eq!(r_admin_ok.status(), StatusCode::OK);
        let status_json: serde_json::Value =
            serde_json::from_slice(&r_admin_ok.into_body().collect().await?.to_bytes())?;
        let portal_routes = status_json["servers"][0]["routes"].as_array().unwrap();
        assert_eq!(portal_routes.len(), 5);

        Ok(())
    }
}
