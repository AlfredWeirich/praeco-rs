# Praeco Web & Hybrid Application Guide (`ReadmeWeb.md`)

Dieser Leitfaden dokumentiert die **implementierte** Web-, Router- und `ServiceRegistry`-Architektur von `praeco-rs` (siehe technischen Implementierungsplan in [WebBackend.md](WebBackend.md) sowie das ausführbare Workspace-Beispiel in [`examples/hybrid_web_portal`](examples/hybrid_web_portal/src/main.rs)).

Mit `ServiceRegistry`, `WebRouter<S = ()>` (`State<S>`, `FromRef<T>`) und den deklarativen lokalen `Router`-Backends lässt sich `praeco-rs` als **statischer Edge-Webserver**, als **eigenständiges Rust-Web-Framework** oder als **Hybrid-Portal (Strangler-Fig)** in einem einzigen Prozess betreiben — immer geschützt durch Praecos kompletten Zero-Trust-Stack (TLS 1.3, HTTP/1.1, HTTP/2, HTTP/3/QUIC, Yamux-Relay-Tunnel, `IpFilter`, `PathSanitizer`, `Inspection`-WAF, Ed25519-JWT/mTLS-OID-`Rbac`, `RateLimiter`, Kompression, L1/Dragonfly-L2-`Cache` und `SIGHUP`-Dry-Run-Hot-Reload).

---

## Inhaltsverzeichnis

1. [Betriebsmodi & Architektur im Überblick](#1-betriebsmodi--architektur-im-überblick)
2. [Schritt für Schritt: Eigene Router bauen und in `praeco-rs` einbinden](#2-schritt-für-schritt-eigene-router-bauen-und-in-praeco-rs-einbinden)
3. [State-Management im Detail: Getrennte States vs. Geteilter Zustand](#3-state-management-im-detail-getrennte-states-vs-geteilter-zustand)
   - [3.1 Warum Compile-Time-State (`WebRouter<S = ()>`) statt `Extensions`?](#31-warum-compile-time-state-webrouters---statt-extensions)
   - [3.2 Fall 1: Komplett getrennte States (Regelfall)](#32-fall-1-komplett-getrennte-states-regelfall)
   - [3.3 Fall 2: Geteilter Zustand zwischen mehreren Routern (Variante A & `FromRef`)](#33-fall-2-geteilter-zustand-zwischen-mehreren-routern-variante-a--fromref)
   - [3.4 Sonderfälle: Zustandslose Routen mischen & Parameter-Reihenfolge](#34-sonderfälle-zustandslose-routen-mischen--parameter-reihenfolge)
4. [Deklarative Edge-Backends ohne eigenen Rust-Code (`static_files`, `redirect`, `mock`)](#4-deklarative-edge-backends-ohne-eigenen-rust-code-static_files-redirect-mock)
5. [Request-Datenfluss & Automatische Cache-Invalidierung](#5-request-datenfluss--automatische-cache-invalidierung)
6. [Kompakte API- & Konfigurationsreferenz](#6-kompakte-api---konfigurationsreferenz)

---

## 1. Betriebsmodi & Architektur im Überblick

| Modus | Eigener Rust-Code nötig? | `Config.toml` & `SIGHUP`? | Einsatzfall & Beispiel |
| :--- | :---: | :---: | :--- |
| **1. Deklarativer Edge-Webserver**<br>`service = "Router"` mit `static_files`, `redirect`, `mock`, `admin` | Nein *(Standard-Binary `praeco-rs`)* | Ja | SPA/Frontend unter `/`, Edge-Redirects, statische JSON-Mocks und API-Proxying (`/api/*`) über **einen** Port/SNI-Tunnel. |
| **2. Reiner Rust-Web-/gRPC-Service**<br>`service = "Web"` + `ServiceRegistry` | Ja *(eigenes Binary-Crate)* | Ja | Eigenständiger Rust-Microservice (`WebRouter` oder `BoxedCloneService`/Tonic) mit automatischer WAF-/RBAC-Vererbung aus dem Router. |
| **3. Hybrid-Portal / Strangler-Fig**<br>`service = "Router"` + `backend_type = "web"` | Ja *(eigenes Binary-Crate)* | Ja | Mehrere In-Process-Rust-Router (`/api/orders/`, `/api/amounts/`), SPA (`/`), Redirects, Legacy-Upstreams (`/api/`) und `/_admin` auf **einer** Domain. Siehe [`examples/hybrid_web_portal`](examples/hybrid_web_portal/src/main.rs). |
| **4. Rein programmatisch ohne TOML**<br>`default-features = false, features = ["web"]` | Ja | Nein | Eingebetteter Server rein in Rust (`build_service_stack_with_base` + `start_single_server`). Siehe [`examples/https_web_server`](examples/https_web_server/src/main.rs). |

```mermaid
flowchart LR
    Client["Browser / Mobile / gRPC Client"] --> Listener["Dual-Stack HTTPS (H1/H2) + H3 / Yamux Tunnel"]
    Listener --> Pipeline["Praeco Middleware Pipeline (TraceId → IpFilter → PathSanitizer → Inspection → JwtAuth → Rbac → Compression → Cache L1/L2)"]
    Pipeline --> Mode{"Server service = ?"}
    Mode -- "service = 'Web'" --> RegSrv["Registered WebRouter<()> / BoxedCloneService (0 Network Hops)"]
    RegSrv --> App["async fn Handler + State<S> / FromRef<T>"]
    Mode -- "service = 'Router'" --> Matchit["RouterService (matchit Longest-Prefix)"]
    Matchit -- "'/api/orders/*' (web)" --> RegOrders["orders_router.with_state(...)"]
    Matchit -- "'/api/amounts/*' (web)" --> RegAmounts["amount_router.with_state(...)"]
    RegOrders --> App
    RegAmounts --> App
    Matchit -- "'/' (static_files)" --> Static["ServeDir + optional SPA index.html"]
    Matchit -- "'/old' (redirect)" --> Redirect["301/302/307/308 Edge Redirect"]
    Matchit -- "'/stub' (mock)" --> Mock["Preloaded Static JSON/Text Bytes"]
    Matchit -- "'/api/*' (rest/grpc/aggregate)" --> Upstream["Upstream HTTP / gRPC Backend Pool"]
    Matchit -- "'/_admin' (admin)" --> Admin["Admin /status & /metrics"]
```

---

## 2. Schritt für Schritt: Eigene Router bauen und in `praeco-rs` einbinden

### Schritt 1: Eigenes Binary-Crate anlegen (`Cargo.toml`)

Dein Projekt bindet `praeco-rs` als Library ein. Für volle `Config.toml`-CLI- und `SIGHUP`-Orchestrierung aktivierst du `["cli", "web"]` (optional `"cache-l2-dragonfly"` für Redis/Dragonfly-L2-Cache). Wenn du eine eigene Tokio-Runtime mitbringst und auf CLI-Argumentparsing/OTLP-Exporte verzichten willst, nutzt du `default-features = false, features = ["web"]` und rufst `run_with_config_and_registry` oder `run_servers_with_registry` selbst auf.

```toml
[package]
name = "mein-portal"
version = "0.1.0"
edition = "2024"

[dependencies]
anyhow = "1"
hyper = { version = "1", features = ["http1", "http2"] }
praeco-rs = { path = "../praeco/server", features = ["cli", "web"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "sync"] }
```

### Schritt 2: Endpunkte als reine `async fn` mit Extraktoren schreiben

In [`praeco_rs::web`](server/src/web.rs) schreiben sich Endpunkte als ganz normale `async fn` (oder Closures) mit **0 bis 6 Extraktor-Parametern**:

- **Nicht-Body-Extraktoren (`FromRequestParts`):** `State<S>`, `Path<T>`, `PathParams`, `Query<T>`, `TraceId`, `UserRoles`, `ClientOids`, `ClientSan`, `JwtClaims`.
- **Body-Extraktoren (`FromRequest`):** `Json<T>` und `Request<SrvBody>` lesen bzw. übernehmen den Request-Body und müssen bei mehreren Parametern zwingend als **letztes Argument** stehen.
  - Alle `FromRequestParts`-Typen implementieren zusätzlich auch `FromRequest` — deshalb darf z. B. `TraceId` oder `State<S>` an erster, mittlerer **oder** letzter Stelle stehen.
- **Rückgabetyp (`IntoResponse`):** `Json<T>`, `(StatusCode, T)`, `String`, `&'static str`, `StatusCode`, `Response<ServiceRespBody>`, `Result<T, E>` (`Ok`/`Err` jeweils `IntoResponse`).

```rust
// src/orders.rs
use std::sync::Arc;
use hyper::StatusCode;
use praeco_rs::web::{Json, Path, Query, State, TraceId, UserRoles, WebRouter};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

#[derive(Clone, Debug, Serialize)]
pub struct Order {
    pub id: u64,
    pub item: String,
    pub currency: String,
    pub amount_cents: u64,
}

pub type OrderStore = Arc<RwLock<Vec<Order>>>;

#[derive(Debug, Deserialize)]
pub struct OrdersQuery {
    pub currency: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateOrder {
    pub item: String,
    pub currency: String,
    pub amount_cents: u64,
}

async fn list_orders(
    State(store): State<OrderStore>,
    Query(q): Query<OrdersQuery>,
    roles: UserRoles,
    TraceId(trace_id): TraceId,
) -> (StatusCode, Json<serde_json::Value>) {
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
            "orders": filtered,
            "roles": roles.as_slice().iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
            "trace_id": trace_id,
        })),
    )
}

async fn get_order(
    State(store): State<OrderStore>,
    Path(id): Path<u64>,
    TraceId(trace_id): TraceId,
) -> (StatusCode, Json<serde_json::Value>) {
    let orders = store.read().await;
    match orders.iter().find(|o| o.id == id).cloned() {
        Some(order) => (
            StatusCode::OK,
            Json(serde_json::json!({ "order": order, "trace_id": trace_id })),
        ),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Order not found", "id": id })),
        ),
    }
}

async fn create_order(
    State(store): State<OrderStore>,
    TraceId(trace_id): TraceId,
    Json(payload): Json<CreateOrder>, // Body-Extractor immer zuletzt!
) -> (StatusCode, Json<serde_json::Value>) {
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
        Json(serde_json::json!({ "created": created, "trace_id": trace_id })),
    )
}
```

### Schritt 3: `WebRouter` zusammenbauen und State binden

Hier gibt es zwei bewährte Muster — je nachdem, ob WAF & RBAC in `Config.toml` oder direkt im Rust-Router stehen:

1. **Schlankes Routing (wie in [`examples/hybrid_web_portal/src/main.rs`](examples/hybrid_web_portal/src/main.rs) bei `service = "Router"`):**
   Weil bei `service = "Router"` ohnehin **alle** Routen (`static_files`, `redirect`, `mock`, `web`, `admin`, Proxy-Upstreams) gemeinsam in `Config.toml` unter `[Server.AllowedPathes]` und `[Server.rbac]` abgesichert werden, reichen schlicht `.get(...)` und `.post(...)` plus `.with_state(...)`:

```rust
pub fn build_orders_router(store: OrderStore) -> anyhow::Result<WebRouter> {
    Ok(WebRouter::new()
        .get("/api/orders", list_orders)?
        .get("/api/orders/{id}", get_order)?
        .post("/api/orders", create_order)?
        .with_state(store))
}
```

2. **Router mit eingebetteten WAF- & RBAC-Defaults (für `service = "Web"` oder ohne `Config.toml`):**
   Betreibst du den Router als eigenen Server (`service = "Web"` ohne `[Server.AllowedPathes]`/`[Server.rbac]` in `Config.toml` — dann übernimmt `ServerConfig::finalize_with_registry` in [`server/src/configuration/mod.rs`](server/src/configuration/mod.rs) diese Regeln automatisch) oder rein in Rust ohne TOML (wie in [`examples/https_web_server/src/main.rs`](examples/https_web_server/src/main.rs)), deklarierst du Query-Regexes und Rollen per `*_with_waf_and_roles` bzw. `*_with_roles`:

```rust
pub fn build_orders_router_with_rules(store: OrderStore) -> anyhow::Result<WebRouter> {
    Ok(WebRouter::new()
        .get_with_waf_and_roles(
            "/api/orders",
            "/api/orders",
            r"^/api/orders(?:\?currency=(?:EUR|USD))?$",
            &["*"],
            list_orders,
        )?
        .get_with_waf_and_roles(
            "/api/orders/{id}",
            "/api/orders/*",
            r"^/api/orders/[0-9]+$",
            &["*"],
            get_order,
        )?
        .post_with_roles("/api/orders", &["Admin"], create_order)?
        .with_state(store))
}
```

*(Mit `.with_state(store)` wird in beiden Fällen aus `WebRouter<OrderStore>` ein nach außen abgeschlossener `WebRouter<()>`.)*

### Schritt 4: Router in `ServiceRegistry` registrieren und Runtime starten (`src/main.rs`)

[`ServiceRegistry`](server/src/registry.rs) verknüpft jeden Router über einen eindeutigen ASCII-Namen (`[A-Za-z0-9_:-]`) mit `Config.toml`. Leere oder doppelte Namen sowie unerlaubte Zeichen werden beim Start fail-closed abgewiesen (`ServiceRegistryError`).

- **`register_web(name, router)`** *(Feature `web`)*: Registriert einen `WebRouter<()>` inkl. seiner gesammelten `allowed_pathes()` und `rbac_rules()`.
- **`register_service(name, svc)`** / **`register_service_with_rules(...)`**: Registriert jeden beliebigen Tower-Service oder eingebetteten Tonic-gRPC-Router (`praeco_rs::wrap_tonic_routes(...)`).

> [!IMPORTANT]
> **Zero-Overhead auf dem Hot-Path:** Die `ServiceRegistry` wird **ausschließlich** beim Laden der Konfiguration (Start und `SIGHUP`-Dry-Run) abgefragt. Im fertigen Server-Stack und in `RouterService` liegen fertig geklonte `BoxedCloneService`-Handles — zur Request-Laufzeit gibt es keinen Namen-Lookup.

```rust
// src/main.rs
mod orders;

use std::sync::Arc;
use praeco_rs::{ServiceRegistry, run_cli_with_registry};
use tokio::sync::RwLock;

fn main() -> anyhow::Result<()> {
    let store: orders::OrderStore = Arc::new(RwLock::new(Vec::new()));

    let mut registry = ServiceRegistry::new();
    registry.register_web("orders_api", orders::build_orders_router(store)?)?;

    // Übernimmt CLI-Pfad (Default: Config.toml), aws-lc-rs, Tokio-Runtime, Tracing/OTLP,
    // L1/L2-Cache, dual-stack Listener / Relay-Tunnel und SIGHUP-Dry-Run-Hot-Reloads:
    run_cli_with_registry(registry)
}
```

### Schritt 5: In `Config.toml` einhängen (zwei Varianten)

#### Variante A — Als dedizierter Server (`service = "Web"`)

Ideal, wenn ein Listener ausschließlich deinen Rust-Router bereitstellt:
- Ist `[Server.AllowedPathes]` in `Config.toml` **nicht** gesetzt, erbt der Server bei aktivem `"Inspection"`-Layer automatisch die Regeln aus `orders_router.allowed_pathes()`.
- Ist `[Server.rbac]` in `Config.toml` **nicht** gesetzt, erbt der Server bei aktivem `"Rbac"`-Layer automatisch die Regeln aus `orders_router.rbac_rules()`.
- Sobald `[Server.AllowedPathes]` oder `[Server.rbac]` in `Config.toml` definiert sind, **überschreibt** `Config.toml` die Router-Defaults (Ops-Override via `SIGHUP` ohne Neukompilieren).

```toml
[[Server]]
name = "orders_service"
ip = "127.0.0.1"
port = 8443
protocol = "https"
authentication = "OptionalJwt"
service = "Web"
web_handler = "orders_api"
enabled = true

[Server.server_certs]
ssl_certificate = "server_certs/self_signed/praeco_public.pem"
ssl_certificate_key = "server_certs/self_signed/praeco_public.key"

[Server.Layers]
enabled = ["TraceId", "Logger", "PathSanitizer", "Inspection", "JwtAuth", "Rbac", "Compression", "Cache"]

[Server.Layers.JWT]
jwt_public_keys = ["jwt_creator/public_key.pem"]
expected_issuer = "praeco-idp"
expected_audience = "orders"
optional = true
```

#### Variante B — Als Route in einem `Router` (`service = "Router"` + `backend_type = "web"`)

Ideal für Portale (SPA + API + Mocks + Redirects) oder schrittweise **Strangler-Fig-Migrationen**:
- **`matchit` Longest-Prefix:** `[Server.ReverseRoutes."/api/orders/"]` schlägt einen kürzeren Legacy-Proxy `[Server.ReverseRoutes."/api/"]`.
- **Slash-Grenz-Matching:** `"/api/orders/"` matcht automatisch sowohl `"/api/orders"` als auch `"/api/orders/..."`.
- **`strip_prefix`:** Bei `backend_type = "web"` ist `strip_prefix = false` der Default (dein `WebRouter` sieht `/api/orders/42` wie registriert). Setzt du `strip_prefix = true`, wird das Präfix abgeschnitten (leerer Rest → `"/"`, Query-String bleibt erhalten), sodass wiederverwendbare Sub-Router unter beliebigen Pfaden (z. B. `/v1/orders` und `/v2/orders`) gemountet werden können.
- **`[Server.RouterParams]` optional:** Besteht der `Router` ausschließlich aus lokalen Routen (`web`, `static_files`, `redirect`, `mock`, `admin`) ohne `rest`/`grpc`/`aggregate`-Upstreams, kannst du `[Server.RouterParams]` komplett weglassen.
- **`Authorization`, `Cookie` & Extensions bleiben vollständig erhalten:** Anders als bei HTTP-Upstreams läuft `prepare_proxy_headers` vor lokalen `web`-Routen **nicht**.

```toml
[[Server]]
name = "portal"
ip = "127.0.0.1"
port = 8080
protocol = "http"
authentication = "None"
service = "Router"
enabled = true

[Server.Layers]
enabled = ["TraceId", "Logger", "PathSanitizer", "Inspection", "Rbac", "Compression", "Cache"]

[Server.rbac]
"GET /*" = ["*"]
"POST /api/orders" = ["Admin"]
"GET /_admin" = ["Admin"]
"GET /_admin/*" = ["Admin"]

[Server.ReverseRoutes."/"]
backend_type = "static_files"
root_dir = "public"
spa_fallback = true

[Server.ReverseRoutes."/api/orders/"]
backend_type = "web"
handler = "orders_api"
strip_prefix = false

[Server.ReverseRoutes."/api/"]
backend_type = "rest"
upstreams = ["http://127.0.0.1:9000"]

[Server.ReverseRoutes."/_admin"]
backend_type = "admin"

[Server.RouterParams]
protocol = "http"
authentication = "None"
```

### Schritt 6: Deterministisch testen (In-Process ohne Port-Bindung) & `SIGHUP` nutzen

Du kannst deine komplette `Config.toml` + `ServiceRegistry` + `WebRouter` im Unit-/Integrationstest ohne echte Netzwerk-Sockets gegen [`build_service_stack_with_registry`](server/src/stack.rs) testen (genau so wie in [`examples/hybrid_web_portal/src/main.rs`](examples/hybrid_web_portal/src/main.rs)):

```rust
let mut registry = ServiceRegistry::new();
registry.register_web("orders_api", build_orders_router(store)?)?;

let config = praeco_rs::configuration::Config::load_with_registry("Config.toml", Some(&registry))?;
praeco_rs::configure_global_response_cache(config.cache.as_ref());

let srv_cfg = std::sync::Arc::new(config.servers[0].clone());
let stack = praeco_rs::build_service_stack_with_registry(&srv_cfg, &registry)?;
// Jetzt mit tower::ServiceExt::oneshot(req) alle Routen inkl. WAF, RBAC & Cache prüfen!
```

Und im laufenden Betrieb prüft `kill -HUP <pid>` zuerst per **Dry-Run** alle `Config.toml`-Werte sowie ob jeder referenzierte `web_handler`/`handler` in derselben `Arc<ServiceRegistry>` existiert. Bei einem Tippfehler bricht der Reload fail-closed ab und der bestehende Traffic läuft unterbrechungsfrei weiter.

---

## 3. State-Management im Detail: Getrennte States vs. Geteilter Zustand

### 3.1 Warum Compile-Time-State (`WebRouter<S = ()>`) statt `Extensions`?

`WebRouter<S = ()>` verankert den State-Typ `S` direkt im Typ-System:

1. **Zero-Lookup pro Request:** `State<S>` macht kein `HashMap<TypeId, ...>`-Lookup in `req.extensions()`. Stattdessen wird `state.clone()` direkt an die Handler-Closure gereicht — bei `Arc<T>` ist das genau **ein atomares Refcount-Inkrement (`O(1)`)**.
2. **Kein vergessenes `.with_state(...)` in Produktion:** Sowohl [`WebRouter::into_service()`](web/src/router.rs) / [`WebRouterExt::into_srv_service()`](server/src/web.rs) als auch [`ServiceRegistry::register_web(...)`](server/src/registry.rs) akzeptieren **ausschließlich `WebRouter<()>`**. Verlangt auch nur ein Handler `State<MyState>` und du vergisst `.with_state(my_state)`, schlägt bereits `cargo build` fehl — nicht erst der produktive Request mit `500 Internal Server Error`.
3. **Radix-Trees bleiben unberührt:** Intern speichert `WebRouter<S>` in `matchit::Router<usize>` nur Handler-Indizes. Der Aufruf `.with_state(state)` verschiebt `routes`, `waf_rules` und `rbac_rules` ohne Neuaufbau in `WebRouter<()>`.
4. **Thread-sichere Architektur-Muster für `S`:**
   - **Nur lesend / Pools:** `#[derive(Clone)] struct AppState { pool: PgPool, issuer: Arc<str> }` direkt übergeben (oder `Arc<AppState>`).
   - **Laufzeit-Zustand mit Mutationen:** `type OrderStore = Arc<tokio::sync::RwLock<Vec<Order>>>;` (wie in [`examples/hybrid_web_portal`](examples/hybrid_web_portal/src/main.rs)), `Arc<DashMap<K, V>>`, `Arc<AtomicU64>` oder ein `otp-actor`-Channel-Handle. **Wichtig:** Wenn du schreibende Handler hast, steckt das `Arc` um das `RwLock`/den Store — ohne `Arc` hätte jede gebundene Kopie oder jede weitere Router-Instanz ihren eigenen unabhängigen Vektor.

---

### 3.2 Fall 1: Komplett getrennte States (Regelfall)

Das ist der Normalfall für modular getrennte Fach-Router (z. B. `orders_router` und `amount_router`):

- Jeder `WebRouter` bekommt **seinen eigenen State-Typ** per `.with_state(...)`.
- Weil `.with_state(state)` den Typ-Parameter `S` eliminiert und in beiden Fällen **`WebRouter<()>`** zurückgibt, nimmt `ServiceRegistry` beliebig viele Router mit völlig unterschiedlichen State-Typen auf.
- Die Router können sich gegenseitig weder lesen noch sperren — ideale Domain-Isolation.

```rust
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use hyper::StatusCode;
use praeco_rs::{ServiceRegistry, run_cli_with_registry};
use praeco_rs::web::{Json, State, WebRouter};
use tokio::sync::RwLock;

// ── Domäne 1: Orders (eigener State-Typ `OrderStore`) ────────────────────────
type OrderStore = Arc<RwLock<Vec<String>>>;

async fn list_orders(State(orders): State<OrderStore>) -> (StatusCode, Json<Vec<String>>) {
    let items = orders.read().await.clone();
    (StatusCode::OK, Json(items))
}

// ── Domäne 2: Amounts / Abrechnung (völlig eigener State-Typ `AmountLedger`) ─
#[derive(Clone)]
struct AmountLedger {
    currency: &'static str,
    total_cents: Arc<AtomicU64>,
}

async fn get_total_amount(State(ledger): State<AmountLedger>) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "currency": ledger.currency,
            "total_cents": ledger.total_cents.load(Ordering::Relaxed),
        })),
    )
}

fn main() -> anyhow::Result<()> {
    let orders_state: OrderStore = Arc::new(RwLock::new(vec!["Gateway Appliance".into()]));
    let amount_state = AmountLedger {
        currency: "EUR",
        total_cents: Arc::new(AtomicU64::new(129_900)),
    };

    // Router 1 hat ausschließlich OrderStore -> WebRouter<()>
    let orders_router: WebRouter = WebRouter::new()
        .get("/api/orders", list_orders)?
        .with_state(orders_state);

    // Router 2 hat ausschließlich AmountLedger -> ebenfalls WebRouter<()>
    let amount_router: WebRouter = WebRouter::new()
        .get("/api/amounts", get_total_amount)?
        .with_state(amount_state);

    let mut registry = ServiceRegistry::new();
    registry.register_web("orders_api", orders_router)?;
    registry.register_web("amount_api", amount_router)?;

    run_cli_with_registry(registry)
}
```

In `Config.toml` werden beide unter demselben Server eingehängt:

```toml
[Server.ReverseRoutes."/api/orders/"]
backend_type = "web"
handler = "orders_api"

[Server.ReverseRoutes."/api/amounts/"]
backend_type = "web"
handler = "amount_api"
```

---

### 3.3 Fall 2: Geteilter Zustand zwischen mehreren Routern (Variante A & `FromRef`)

Sobald `amount_router` auch auf Live-Daten von `orders_router` zugreifen soll (z. B. um aus allen Bestellungen dynamisch Umsatz und Mehrwertsteuer zu berechnen) oder beide denselben Datenbank-Pool / Actor nutzen, gibt es zwei saubere Wege:

#### Variante A — Gemeinsame `Arc`-Handles direkt übergeben

Wenn nur ein einzelnes Handle (z. B. `Arc<RwLock<Vec<Order>>>` oder ein `PgPool`) geteilt wird, reicht `Arc::clone(&store)` in beiden `.with_state(...)`-Aufrufen:

```rust
let shared_orders: OrderStore = Arc::new(RwLock::new(Vec::new()));

let orders_router = WebRouter::new()
    .get("/api/orders", list_orders)?
    .post("/api/orders", create_order)?
    .with_state(Arc::clone(&shared_orders));

let amount_router = WebRouter::new()
    .get("/api/amounts/summary", summarize_orders)? // State(store): State<OrderStore>
    .with_state(shared_orders);
```

- **Vorteil:** Minimaler Code für kleine/einfache Apps.
- **Nachteil bei Wachstum:** Sobald `amount_router` zusätzlich eigene Konfiguration (`AmountConfig`) braucht und `orders_router` z. B. einen `AuditLogger`, müsste ohne `FromRef` jeder Handler entweder den gesamten Riesen-`AppState` kennen oder ein maßgeschneidertes State-Struct pro Router von Hand verdrahtet werden.

#### Variante B — Zusammensetzbarer `PortalState` mit `FromRef<T>` *(empfohlen)*

Mit [`FromRef<T>`](server/src/web.rs) definierst du **einen** gemeinsamen `PortalState`, gibst ihn beiden Routern per `.with_state(portal_state.clone())` mit, aber jeder Handler extrahiert per `State<SubState>` **nur genau die State-Slices, die er wirklich braucht** (auch mehrere `State<...>` in derselben `async fn`!).

> [!TIP]
> Für den äußeren State selbst existiert bereits das Blanket-Impl `impl<T: Clone> FromRef<T> for T`. Ein Handler kann daher bei Bedarf weiterhin `State(all): State<PortalState>` anfordern, während spezialisierte Handler schlank bei `State<OrderStore>` oder `State<AmountConfig>` bleiben.

```rust
use std::sync::Arc;
use hyper::StatusCode;
use praeco_rs::ServiceRegistry;
use praeco_rs::web::{FromRef, Json, Query, State, TraceId, WebRouter};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

#[derive(Clone, Debug, Serialize)]
struct Order {
    id: u64,
    item: String,
    currency: String,
    amount_cents: u64,
}

type OrderStore = Arc<RwLock<Vec<Order>>>;

#[derive(Clone)]
struct AmountConfig {
    tax_bps: u64, // z. B. 1900 = 19,00 % MwSt.
    default_currency: &'static str,
}

// ── Gemeinsamer App-State für alle Router des Portals ────────────────────────
#[derive(Clone)]
struct PortalState {
    orders: OrderStore,
    amounts: AmountConfig,
}

impl FromRef<PortalState> for OrderStore {
    fn from_ref(state: &PortalState) -> Self {
        Arc::clone(&state.orders) // O(1) Arc::clone -> beide Router teilen denselben RwLock!
    }
}

impl FromRef<PortalState> for AmountConfig {
    fn from_ref(state: &PortalState) -> Self {
        state.amounts.clone()
    }
}

#[derive(Deserialize)]
struct CreateOrder {
    item: String,
    currency: String,
    amount_cents: u64,
}

// ── Handler von `orders_router`: sieht NUR `OrderStore` ──────────────────────
async fn list_orders(
    State(store): State<OrderStore>,
    TraceId(trace_id): TraceId,
) -> (StatusCode, Json<serde_json::Value>) {
    let orders = store.read().await;
    (
        StatusCode::OK,
        Json(serde_json::json!({ "orders": *orders, "trace_id": trace_id })),
    )
}

async fn create_order(
    State(store): State<OrderStore>,
    Json(payload): Json<CreateOrder>,
) -> (StatusCode, Json<Order>) {
    let mut orders = store.write().await;
    let created = Order {
        id: (orders.len() as u64) + 1,
        item: payload.item,
        currency: payload.currency,
        amount_cents: payload.amount_cents,
    };
    orders.push(created.clone());
    (StatusCode::CREATED, Json(created))
}

// ── Handler von `amount_router`: kombiniert `AmountConfig` UND `OrderStore` ─
async fn summarize_amounts(
    State(cfg): State<AmountConfig>,
    State(store): State<OrderStore>,
    Query(filter): Query<std::collections::HashMap<String, String>>,
) -> (StatusCode, Json<serde_json::Value>) {
    let target_currency = filter
        .get("currency")
        .map(String::as_str)
        .unwrap_or(cfg.default_currency);

    let orders = store.read().await;
    let net_cents: u64 = orders
        .iter()
        .filter(|o| o.currency.eq_ignore_ascii_case(target_currency))
        .map(|o| o.amount_cents)
        .sum();
    let tax_cents = net_cents * cfg.tax_bps / 10_000;

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "currency": target_currency,
            "net_cents": net_cents,
            "tax_cents": tax_cents,
            "gross_cents": net_cents + tax_cents,
        })),
    )
}

fn build_portal_registry() -> anyhow::Result<ServiceRegistry> {
    let portal_state = PortalState {
        orders: Arc::new(RwLock::new(vec![Order {
            id: 1,
            item: "Gateway Appliance".into(),
            currency: "EUR".into(),
            amount_cents: 100_000,
        }])),
        amounts: AmountConfig {
            tax_bps: 1900,
            default_currency: "EUR",
        },
    };

    // Beide Router bekommen denselben `PortalState`:
    let orders_router = WebRouter::new()
        .get("/api/orders", list_orders)?
        .post("/api/orders", create_order)?
        .with_state(portal_state.clone());

    let amount_router = WebRouter::new()
        .get("/api/amounts/summary", summarize_amounts)?
        .with_state(portal_state);

    let mut registry = ServiceRegistry::new();
    registry.register_web("orders_api", orders_router)?;
    registry.register_web("amount_api", amount_router)?;
    Ok(registry)
}
```

**Vorteile von Variante B:**
- **Live konsistent:** Schreibt `POST /api/orders` eine neue Bestellung in `orders_router`, liefert der nächste `GET /api/amounts/summary` auf `amount_router` sofort die neue Summe.
- **Saubere Entkopplung:** `list_orders` kennt weder `AmountConfig` noch den gesamten `PortalState`; in Unit-Tests genügt ein nackter `OrderStore`.
- **Unabhängige Konfiguration in `Config.toml`:** `orders_api` und `amount_api` können getrennt gecacht, rate-limitiert, via RBAC geschützt oder per Strangler-Fig schrittweise aktiviert werden.

---

### 3.4 Sonderfälle: Zustandslose Routen mischen & Parameter-Reihenfolge

1. **Zustandslose Handler auf einem `WebRouter<S>`:**
   Ein Handler ohne `State<S>`-Parameter (z. B. `async fn ping() -> &'static str { "pong" }`) erfüllt automatisch `Handler<(), S>` für jeden Zustandstyp `S`. Du kannst also zustandslose Routen sowohl **vor** `.with_state(state)` als auch **danach** auf dem entstandenen `WebRouter<()>` registrieren:
   ```rust
   let router: WebRouter = WebRouter::new()
       .get("/api/orders", list_orders)?     // nutzt State<OrderStore>
       .get("/api/ping", ping)?              // zustandslos vor with_state
       .with_state(store)                    // -> WebRouter<()>
       .get("/api/version", version)?;       // zustandslos nach with_state
   ```
2. **`State<S>` an beliebiger Argument-Position:**
   Weil `State<InnerState>` sowohl `FromRequestParts<OuterState>` als auch `FromRequest<OuterState>` implementiert, funktionieren alle Positionen — vorausgesetzt `Json<T>` / `Request<SrvBody>` bleibt als letztes Argument:
   - Allein: `async fn a(State(s): State<Store>) -> ...`
   - Am Anfang: `async fn b(State(s): State<Store>, Path(id): Path<u64>, Json(p): Json<Dto>) -> ...`
   - In der Mitte: `async fn c(Path(id): Path<u64>, State(s): State<Store>, Json(p): Json<Dto>) -> ...`
   - Ganz am Ende: `async fn d(TraceId(tid): TraceId, State(s): State<Store>) -> ...`

---

## 4. Deklarative Edge-Backends ohne eigenen Rust-Code (`static_files`, `redirect`, `mock`)

Nutzt du das Standard-Binary `praeco-rs` (oder zusätzlich in deinem Hybrid-Binary), lassen sich lokale Endpunkte komplett deklarativ in `[Server.ReverseRoutes.*]` definieren — inklusive optionalem Verzicht auf `[Server.RouterParams]`, solange keine Netzwerk-Upstreams (`rest`, `grpc_*`, `aggregate`) definiert sind:

```toml
[[Server]]
name = "edge_web"
ip = "0.0.0.0"
port = 8443
protocol = "https"
authentication = "None"
service = "Router"
enabled = true

[Server.server_certs]
ssl_certificate = "server_certs/self_signed/praeco_public.pem"
ssl_certificate_key = "server_certs/self_signed/praeco_public.key"

[Server.Layers]
enabled = ["TraceId", "Logger", "PathSanitizer", "Compression", "Cache"]

[Server.Layers.Cache.rules."GET /app.js"]
ttl_seconds = 60
scope = "public"

# 1. SPA / statische Assets (`strip_prefix = true` als Default)
[Server.ReverseRoutes."/"]
backend_type = "static_files"
root_dir = "./public"
spa_fallback = true
index_file = "index.html"

# 2. Kanten-Redirect (`301`/`302`/`307`/`308`, CRLF- & Open-Redirect-geprüft)
[Server.ReverseRoutes."/old-docs"]
backend_type = "redirect"
redirect_target = "/docs"
redirect_status = 301
preserve_path = false

# 3. Statischer Mock aus RAM (`Bytes`, alternativ `mock_body_file`)
[Server.ReverseRoutes."/api/feature-flags"]
backend_type = "mock"
mock_status = 200
mock_content_type = "application/json"
mock_body = '{"new_checkout":true,"beta_banner":false}'

# 4. Echter Upstream für alle übrigen /api/*-Aufrufe
[Server.ReverseRoutes."/api/"]
backend_type = "rest"
upstreams = ["http://127.0.0.1:8080"]

[Server.RouterParams]
protocol = "http"
authentication = "None"
```

---

## 5. Request-Datenfluss & Automatische Cache-Invalidierung

```mermaid
sequenceDiagram
    participant C as Browser / Client
    participant P as Praeco Pipeline (WAF, JWT/mTLS, RBAC)
    participant Cache as CacheLayer (L1 moka + Dragonfly L2)
    participant R as RouterService (matchit)
    participant W as WebRouter ("orders_api")

    C->>P: GET /api/orders?currency=EUR
    P->>P: PathSanitizer + Inspection + JwtAuth + Rbac
    alt Unbekannter Pfad oder fehlende Rolle
        P-->>C: 403 Forbidden (Handler wird nie aufgerufen)
    else Autorisiert
        P->>Cache: Cache-Lookup im Namespace "hybrid_portal"
        alt HIT / HIT-L2
            Cache-->>C: 200 OK (direkt aus RAM / Dragonfly, 0 Handler-Aufrufe)
        else MISS
            Cache->>R: Weiterleiten (Extensions: UserRoles, Claims, TraceId bleiben erhalten)
            R->>W: Direkter In-Process-Aufruf (0 Socket-Hops)
            W->>W: State(OrderStore).clone() in O(1)
            W-->>Cache: 200 OK Json
            Cache-->>C: 200 OK (komprimiert & im Cache gespeichert)
        end
    end

    C->>Cache: POST /api/orders (Invalidierungsregel ["hybrid_portal"])
    Cache->>R: CacheFuture::Invalidate -> Weiterleiten an WebRouter
    W-->>Cache: 201 Created (Json Body)
    Cache->>Cache: InvalidateOnSuccessBody wartet auf fehlerfreies Stream-EOF -> O(1) Generation-Bump (+ L2 Pub/Sub)
    Cache-->>C: 201 Created (nächstes GET /api/orders liefert wieder MISS)
```

- **Kein Cache-Code im Handler nötig:** `create_order` gibt schlicht `(StatusCode::CREATED, Json(...))` zurück. Praecos `CacheLayer` prüft anhand von `[Server.Layers.Cache.invalidations]` (`"POST /api/orders" = ["hybrid_portal"]`), ob der HTTP-Status `2xx` ist und der Response-Body **ohne Stream-Fehler bis EOF** gesendet wurde (`InvalidateOnSuccessBody`), und inkrementiert erst dann atomar in **O(1)** den Generationszähler des Namespace in jedem `CacheKey`.

---

## 6. Kompakte API- & Konfigurationsreferenz

### A. Extraktoren in `praeco_rs::web` (0 bis 6 Argumente pro Handler)

| Extraktor | Trait | Quelle / Voraussetzung | Hinweis zur Position |
| :--- | :--- | :--- | :--- |
| `State<T>` | `FromRequestParts` + `FromRequest` | Gebundener Router-State `S` über `T: FromRef<S>` | **Beliebig** (vorn, Mitte oder hinten) |
| `Path<T>` | `FromRequestParts` + `FromRequest` | Einzelner `matchit`-Platzhalter (`{id}`), `T: FromStr` | Vor Body-Extraktor oder allein/hinten |
| `PathParams` | `FromRequestParts` + `FromRequest` | Alle `matchit`-Platzhalter als Key-Value-Map | Vor Body-Extraktor oder allein/hinten |
| `Query<T>` | `FromRequestParts` + `FromRequest` | URL-Query-String via `serde_urlencoded` | Vor Body-Extraktor oder allein/hinten |
| `TraceId` | `FromRequestParts` + `FromRequest` | Header `x-trace-id` von `TraceIdLayer` | Vor Body-Extraktor oder allein/hinten |
| `UserRoles` | `FromRequestParts` + `FromRequest` | Aufgelöste Rollen aus mTLS oder JWT in `Extensions` | Vor Body-Extraktor oder allein/hinten |
| `JwtClaims` | `FromRequestParts` + `FromRequest` | Verifizierte `Claims` aus `JwtAuthLayer` in `Extensions` | Vor Body-Extraktor oder allein/hinten |
| `ClientSan` | `FromRequestParts` + `FromRequest` | mTLS Subject Alternative Name aus `Extensions` | Vor Body-Extraktor oder allein/hinten |
| `ClientOids` | `FromRequestParts` + `FromRequest` | Rohe X.509-OIDs (mTLS oder JWT) aus `Extensions` | Vor Body-Extraktor oder allein/hinten |
| `Json<T>` | `FromRequest` *(+ `IntoResponse`)* | Request-Body als JSON via `serde_json` | **Zwingend letztes Argument** |
| `Request<WebBody>` | `FromRequest` | Roher HTTP-Request inkl. Body (`praeco_web::WebBody`) | **Zwingend letztes Argument** |

### B. `WebRouter<S = ()>` & `ServiceRegistry`-APIs

| Typ / Funktion | Zweck |
| :--- | :--- |
| `WebRouter::new()` | Erstellt leeren Router (`WebRouter<S>`). |
| `.get` / `.post` / `.put` / `.delete` / `.patch` / `.route` | Registriert Route mit automatisch abgeleiteter WAF-Regel. |
| `.get_with_waf`, `.post_with_waf`, `.route_with_waf` | Registriert Route mit expliziter WAF-Allowlist-Regex (`waf_key`, `waf_regex`). |
| `.get_with_roles`, `.post_with_roles`, `.put_with_roles`, `.delete_with_roles`, `.patch_with_roles`, `.route_with_roles` | Registriert Route + RBAC-Rollen (`&["Admin", ...]`) + Auto-WAF-Regel. |
| `.get_with_waf_and_roles`, `.post_with_waf_and_roles`, `.route_with_waf_and_roles` | Registriert Route + explizite WAF-Regex + RBAC-Rollen. |
| `.with_state(state: S) -> WebRouter<()>` | Bindet gemeinsamen State compile-time-sicher an alle Routen dieses Routers. |
| `.allowed_pathes(&self)` / `.rbac_rules(&self)` | Exportiert abgeleitete `[Server.AllowedPathes]` bzw. `[Server.rbac]`. |
| `.into_service(self) -> BoxedWebService` | Wandelt `WebRouter<()>` in einen eigenständigen Tower-`BoxedWebService` (`praeco-web`) um. |
| `.into_srv_service(self) -> BoxedCloneService` *(via `praeco_rs::web::WebRouterExt`)* | Wandelt `WebRouter<()>` in einen `praeco_rs::BoxedCloneService` um (z. B. für `build_service_stack_with_base`). |
| `ServiceRegistry::register_web(&mut self, name, router: WebRouter)` | Registriert `WebRouter<()>` inkl. Standard-WAF/-RBAC-Regeln unter `name`. |
| `ServiceRegistry::register_service(&mut self, name, svc)` / `register_service_with_rules(...)` | Registriert beliebigen Tower- oder Tonic-gRPC-`BoxedCloneService`. |
| `run_cli_with_registry(registry)` *(Feature `cli`)* | Komplette CLI-/Logging-/Listener-/Shutdown- & `SIGHUP`-Dry-Run-Orchestrierung. |
| `run_with_config_and_registry(config, config_path, registry)` / `run_servers_with_registry(config, &registry, cancel_token)` | Programmatische Lifecycle-Einstiegspunkte ohne `cli`-Feature. |

### C. `Config.toml`-Schlüssel für lokale & hybride Backends

| Ort | Schlüssel | Werte / Default | Wirkung |
| :--- | :--- | :--- | :--- |
| `[[Server]]` | `service = "Web"` | + `web_handler = "<name>"` | Bindet den Server komplett an einen `ServiceRegistry`-Eintrag (inkl. Auto-WAF/-RBAC bei Weglassen in TOML). |
| `[Server.ReverseRoutes.*]` | `backend_type = "web"` | `handler = "<name>"`<br>`strip_prefix = false` | Routet passenden Pfad in-process an `ServiceRegistry` (erhält `Authorization`, `Cookie` & alle `Extensions`). |
| `[Server.ReverseRoutes.*]` | `backend_type = "static_files"` *(Alias `"static"`)* | `root_dir = "..."`<br>`spa_fallback = false`<br>`index_file = "index.html"`<br>`strip_prefix = true` | Liefert statische Dateien / SPAs direkt von Platte (mit `PathSanitizer` + `ServeDir`). |
| `[Server.ReverseRoutes.*]` | `backend_type = "redirect"` | `redirect_target = "..."`<br>`redirect_status = 308`<br>`preserve_path = false` | Kanten-Redirect (`301`/`302`/`307`/`308`, CRLF- & Open-Redirect-validiert). |
| `[Server.ReverseRoutes.*]` | `backend_type = "mock"` *(Alias `"stub"`)* | `mock_status = 200`<br>`mock_content_type = "application/json"`<br>`mock_body` / `mock_body_file` | Statische Antwort aus `Bytes` (`mock_body` und `mock_body_file` schließen sich gegenseitig aus). |
| `[Server.RouterParams]` | *(ganze Sektion)* | optional bei rein lokalen Routern | Kann entfallen, solange keine `rest`/`grpc_*`/`aggregate`-Route existiert. |
