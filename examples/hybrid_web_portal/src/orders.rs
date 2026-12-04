//! In-process Rust `orders` API module mounted under `/api/orders` via [`praeco_rs::ServiceRegistry`].
//!
//! Because `examples/hybrid_web_portal/Config.toml` sets `strip_prefix = false` under
//! `[Server.ReverseRoutes."/api/orders/"]`, the [`WebRouter`] built by [`router`] receives
//! the full `/api/orders...` request paths directly.

use std::sync::Arc;

use hyper::StatusCode;
use praeco_rs::web::{Json, Path, Query, State, TraceId, UserRoles, WebRouter};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

/// Shared, thread-safe in-memory order store passed to endpoint handlers via [`State`].
///
/// Wrapping the store in `Arc<RwLock<_>>` lets concurrent `GET` handlers acquire shared
/// read locks in parallel while `POST /api/orders` acquires an exclusive write lock, and
/// keeps per-request `State<OrderStore>` cloning an `O(1)` atomic reference-count bump.
pub(crate) type OrderStore = Arc<RwLock<Vec<Order>>>;

/// Domain model representing a single order stored in the in-memory example store.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Order {
    /// Unique, monotonically increasing order identifier.
    pub(crate) id: u64,
    /// Tenant identifier owning this order (e.g. `"acme"`, `"globex"`).
    pub(crate) tenant: String,
    /// Human-readable product or service name.
    pub(crate) item: String,
    /// ISO-4217 currency code (e.g. `"EUR"`, `"USD"`).
    pub(crate) currency: String,
    /// Price in minor currency units (cents) to avoid floating-point rounding issues.
    pub(crate) amount_cents: u64,
}

/// Query parameters accepted by `GET /api/orders`.
///
/// Demonstrates combining a **mandatory** query parameter (`tenant`) with multiple
/// **optional** filters (`currency`, `min_amount`) in arbitrary order. Praeco's
/// `Inspection` WAF layer in `Config.toml` validates allowed parameter names, value
/// formats, and presence of `tenant` at the edge (`403 Forbidden`), while
/// [`Query<OrdersQuery>`] enforces the Rust types (`400 Bad Request` when `Inspection`
/// is disabled or relaxed).
#[derive(Debug, Deserialize)]
struct OrdersQuery {
    /// Mandatory tenant identifier (e.g. `?tenant=acme`).
    tenant: String,
    /// Optional case-insensitive currency filter (`EUR` or `USD`).
    currency: Option<String>,
    /// Optional minimum order amount in cents (e.g. `&min_amount=50000`).
    min_amount: Option<u64>,
}

/// Default tenant used when `POST /api/orders` omits the `"tenant"` field.
fn default_tenant() -> String {
    "acme".to_string()
}

/// JSON request payload expected by `POST /api/orders`.
#[derive(Debug, Deserialize)]
struct CreateOrder {
    /// Tenant identifier (defaults to `"acme"` if omitted).
    #[serde(default = "default_tenant")]
    tenant: String,
    /// Product or service name for the new order.
    item: String,
    /// Currency code for the order amount.
    currency: String,
    /// Order amount in minor units (cents).
    amount_cents: u64,
}

/// Creates the initial thread-safe, in-memory order store pre-populated with sample data.
pub(crate) fn seeded_orders() -> OrderStore {
    Arc::new(RwLock::new(vec![
        Order {
            id: 1,
            tenant: "acme".to_string(),
            item: "Gateway Appliance".to_string(),
            currency: "EUR".to_string(),
            amount_cents: 129_900,
        },
        Order {
            id: 2,
            tenant: "acme".to_string(),
            item: "HSM Key Module".to_string(),
            currency: "USD".to_string(),
            amount_cents: 49_500,
        },
        Order {
            id: 3,
            tenant: "globex".to_string(),
            item: "Edge Relay License".to_string(),
            currency: "EUR".to_string(),
            amount_cents: 25_000,
        },
    ]))
}

/// `GET /api/orders` — lists orders for the mandatory `?tenant=` (with optional
/// `&currency=` and `&min_amount=` filters) and echoes Praeco's injected
/// [`UserRoles`] and [`TraceId`] extensions.
async fn list_orders(
    State(store): State<OrderStore>,
    Query(q): Query<OrdersQuery>,
    roles: UserRoles,
    TraceId(trace_id): TraceId,
) -> (StatusCode, Json<serde_json::Value>) {
    let orders = store.read().await;
    let filtered: Vec<Order> = orders
        .iter()
        .filter(|o| o.tenant.eq_ignore_ascii_case(&q.tenant))
        .filter(|o| {
            q.currency
                .as_deref()
                .is_none_or(|c| o.currency.eq_ignore_ascii_case(c))
        })
        .filter(|o| q.min_amount.is_none_or(|min| o.amount_cents >= min))
        .cloned()
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "source": "in_process_rust",
            "tenant": q.tenant,
            "orders": filtered,
            // Demonstrate zero-hop access to Praeco's upstream RBAC & TraceId extensions.
            "roles": roles.as_slice().iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
            "trace_id": trace_id,
        })),
    )
}

/// `GET /api/orders/{id}` — returns a single order by numeric `id`, or `404 Not Found`.
async fn get_order(
    State(store): State<OrderStore>,
    Path(id): Path<u64>,
    TraceId(trace_id): TraceId,
) -> (StatusCode, Json<serde_json::Value>) {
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

/// `POST /api/orders` — appends a new [`Order`] and returns `201 Created`.
async fn create_order(
    State(store): State<OrderStore>,
    TraceId(trace_id): TraceId,
    Json(payload): Json<CreateOrder>,
) -> (StatusCode, Json<serde_json::Value>) {
    let mut orders = store.write().await;
    let next_id = orders.iter().map(|o| o.id).max().unwrap_or(0) + 1;
    let created = Order {
        id: next_id,
        tenant: payload.tenant,
        item: payload.item,
        currency: payload.currency,
        amount_cents: payload.amount_cents,
    };
    orders.push(created.clone());
    // No manual cache purge here: returning 201 Created causes Praeco's outer
    // `CacheLayer` (`InvalidateOnSuccessBody`) to bump `"hybrid_portal"` once this
    // JSON body finishes streaming cleanly to EOF.
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "created": created,
            "trace_id": trace_id,
        })),
    )
}

/// Builds the state-bound [`WebRouter`] exposing all `/api/orders` endpoints.
///
/// # Endpoints registered
/// - [`list_orders`] (`GET /api/orders`)
/// - [`get_order`] (`GET /api/orders/{id}`)
/// - [`create_order`] (`POST /api/orders`)
pub(crate) fn router() -> anyhow::Result<WebRouter> {
    Ok(WebRouter::new()
        .get("/api/orders", list_orders)?
        .get("/api/orders/{id}", get_order)?
        .post("/api/orders", create_order)?
        .with_state(seeded_orders()))
}
