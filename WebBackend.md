# Implementierungsplan: Hybrid `Web`-Backend (`ServiceRegistry`) & Deklarative Router-Backends

**Stand:** 01.12.2026  
**Status:** In Umsetzung auf Branch `feat/web-backend` (**Alle Schritte 1–7 abgeschlossen**; Roadmap-Punkte 1 & 4 aus [Readme.md](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/Readme.md#L125-L140))  
**Neue externe Crate-Dependencies:** `0` (nutzt ausschließlich bestehende Workspace-Crates: `tower`, `tower-http`, `matchit`, `hyper`, `bytes`, `arc-swap`)  
**Bezug im Code:**
- Web-Router & Extraktoren: [server/src/web.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/web.rs)
- Konfiguration & Route-Parsing: [server/src/configuration/mod.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/configuration/mod.rs)
- Stack-Aufbau: [server/src/stack.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/stack.rs)
- Reverse-Proxy Router: [server/src/middleware/router/mod.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/middleware/router/mod.rs)
- Server-Lifecycle & `SIGHUP`: [server/src/server.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/server.rs) & [server/src/runner.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/runner.rs)
- Admin-Telemetry: [server/src/middleware/admin.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/middleware/admin.rs)

---

## 1. Zielsetzung & Motivation

Aktuell existieren in `praeco-rs` zwei getrennte Betriebsarten:
1. **Deklarativer Gateway-Modus (`Config.toml`):** Volle Infrastruktur (`includes`, `SIGHUP`-Hot-Reload, TLS/mTLS/CRL, Relay-Tunnel, `Rbac`, `Inspection`-WAF, L1+Dragonfly-L2-`Cache`, `Admin` `/status` & `/metrics`), aber `StaticFiles` kann nicht als Teil-Route in einem `Router` gemountet werden, Edge-Redirects/Mocks fehlen, und eigene Rust-Handler lassen sich nicht einbinden.
2. **Programmatischer Library-Modus (`examples/https_web_server`):** Typsichere Rust-Endpunkte mit `WebRouter` (`Path`, `Query`, `Json`, `UserRoles`, `JwtClaims`, `TraceId`), erfordert jedoch eigenen `bootstrap.rs`-Code und verzichtet auf `Config.toml`, `includes`, `SIGHUP`-Reload und gemischte Reverse-Proxy-Routen.

Dieser Plan führt beide Welten **ohne neue Dependencies** zusammen:
- **Teil A (Variante 1 – Hybrid `ServiceRegistry` & `Web`-Backend):** Eigene Rust-Binaries registrieren benannte `WebRouter`- oder beliebige Tower/Tonic-`BoxedCloneService`-Instanzen in einer `ServiceRegistry` und starten die reguläre `Config.toml`-Engine. In `Config.toml` können diese Handler entweder als ganzer Server (`service = "Web"`) oder als einzelne Route innerhalb eines `Router` (`backend_type = "web"`, *Strangler-Fig-Pattern*) geschaltet werden.
- **Teil B (Variante 2 – Deklarative `Router`-Backends):** Das Standard-Binary `praeco-rs` erhält zusätzlich die lokalen Route-Typen `backend_type = "static_files"`, `"redirect"` und `"mock"` direkt in `[Server.ReverseRoutes.*]`, sodass SPA-Hosting (`/`), API-Routing (`/api/*`) und Redirects über **einen** Port, ein Zertifikat, einen SNI-Tunnel und denselben Security-/Cache-Stack laufen.

---

## 2. Zielarchitektur

```mermaid
flowchart LR
    Client["Browser / Mobile / gRPC Client"] --> Listener["Dual-Stack HTTPS (H1/H2) + H3 / Yamux Tunnel"]
    Listener --> Pipeline["Praeco Middleware Pipeline (TraceId → IpFilter → PathSanitizer → Inspection → JwtAuth → Rbac → Compression → Cache L1/L2 → ConcurrencyLimit)"]
    Pipeline --> Mode{"Server service = ?"}
    Mode -- "service = 'Web'" --> RegSrv["Registered WebRouter (ganzer Server, 0 Network Hops)"]
    RegSrv --> AppHandlers["Deine async Rust-Handler im selben Prozess (z. B. get_user, create_order → DB / otp-actor)"]
    Mode -- "service = 'Router'" --> Matchit["RouterService (matchit Longest-Prefix)"]
    Matchit -- "'/api/orders/*' (web)" --> RegRoute["Registered WebRouter ('new_orders')"]
    RegRoute --> AppHandlers
    Matchit -- "'/' (static_files)" --> Static["ServeDir + optional SPA index.html"]
    Matchit -- "'/old/*' (redirect)" --> Redirect["301/302/307/308 Edge Redirect"]
    Matchit -- "'/stub/*' (mock)" --> Mock["Preloaded Static JSON/Text Response"]
    Matchit -- "'/api/*' (rest / grpc / aggregate)" --> Upstream["Upstream HTTP / gRPC Backend Pool"]
    Matchit -- "'/_admin' (admin)" --> Admin["Admin /status & /metrics"]
```

---

## 3. Komponenten-Design im Detail

### 3.1 `ServiceRegistry` (`server/src/registry.rs`)

Eine schlanke, klonbare, nach dem Start unveränderliche Registry (`Arc<ServiceRegistry>`), die sowohl mit als auch ohne Cargo-Feature `web` kompiliert:

```rust
pub struct RegisteredService {
    pub(crate) service: BoxedCloneService,
    pub(crate) default_allowed_pathes: Option<AllowedPathes>,
    pub(crate) default_rbac_rules: Option<HashMap<String, Vec<UserRole>>>,
}

#[derive(Clone, Default)]
pub struct ServiceRegistry {
    entries: Arc<HashMap<String, RegisteredService>>,
}
```

**Öffentliche API (Re-Export in `praeco_rs`):**
- `ServiceRegistry::new() -> Self`
- `register_service(&mut self, name: impl Into<String>, svc: BoxedCloneService) -> Result<&mut Self, SrvError>`  
  *(Erlaubt beliebige Tower-Services sowie eingebettete Tonic-gRPC-Services über `wrap_tonic_routes`; lehnt leere oder doppelte Namen fail-closed ab.)*
- `#[cfg(feature = "web")] register_web(&mut self, name: impl Into<String>, router: WebRouter) -> Result<&mut Self, SrvError>`  
  *(Speichert `router.allowed_pathes()`, `router.rbac_rules()` und `router.into_service()`.)*
- `get(&self, name: &str) -> Option<&RegisteredService>` / `contains(&self, name: &str) -> bool` / `names(&self) -> impl Iterator<Item = &str>`

> [!IMPORTANT]
> **Zero-Overhead im Hot-Path:** `ServiceRegistry` wird **nur beim Aufbau des Service-Stacks** (Start & `SIGHUP`) abgefragt. Die gefundene `BoxedCloneService`-Instanz wird direkt in den Server-Stack bzw. in `ParsedRoute` geclont – zur HTTP-Request-Laufzeit findet **kein** `HashMap`-String-Lookup nach dem Handler-Namen statt.

---

### 3.2 Erweiterung des Konfigurationsschemas (`server/src/configuration/mod.rs`)

#### A. Server-Ebene (`ServiceType::Web`)
- `ServiceType` erhält die neue Variante `Web`.
- `ServerConfig` erhält `pub web_handler: Option<String>` (`#[serde(default)]`).
- **Regel-Vererbung & Vorrang (`finalize_with_registry`):**
  1. Ist `service = "Web"`, muss `web_handler` gesetzt und in `ServiceRegistry` vorhanden sein (sonst Fail-Closed-Fehler beim Start / `SIGHUP`-Dry-Run).
  2. Ist `"Inspection"` in `[Server.Layers].enabled` aktiv und `[Server.AllowedPathes]` in `Config.toml` **nicht** gesetzt, übernimmt `ServerConfig` automatisch `default_allowed_pathes` des registrierten `WebRouter`. Ist `[Server.AllowedPathes]` in `Config.toml` gesetzt, hat `Config.toml` Vorrang (Ops-Override per `SIGHUP`).
  3. Analog für `"Rbac"`: Ist `[Server.rbac]` in `Config.toml` **nicht** gesetzt, wird `default_rbac_rules` aus dem `WebRouter` übernommen (sofern nicht leer); ist `[Server.rbac]` gesetzt, hat `Config.toml` Vorrang.

#### B. Routen-Ebene (`RouteBackendType` in `[Server.ReverseRoutes."<prefix>"]`)
`RouteBackendType` wird erweitert um:
- `Web` (`backend_type = "web"`)
- `StaticFiles` (`backend_type = "static_files"`, Alias `"static"`)
- `Redirect` (`backend_type = "redirect"`)
- `Mock` (`backend_type = "mock"`, Alias `"stub"`)

Neue optionale Felder auf `RouteConfig` (`#[serde(deny_unknown_fields)]` bleibt strikt aktiv):

| `backend_type` | Felder in `[Server.ReverseRoutes."<prefix>"]` | Validierung (Fail-Closed bei Start / `SIGHUP`) |
| :--- | :--- | :--- |
| `"web"` | `handler: String`<br>`strip_prefix: bool` *(Default: `false`)* | `handler` nicht leer & in `ServiceRegistry` registriert; `upstreams` und `targets` müssen leer sein. |
| `"static_files"` | `root_dir: String`<br>`spa_fallback: bool` *(Default: `false`)*<br>`index_file: String` *(Default: `"index.html"`)*<br>`strip_prefix: bool` *(Default: `true`)* | `root_dir` nicht leer; `index_file` darf kein `/`, `\` oder `..` enthalten; `upstreams` und `targets` leer. |
| `"redirect"` | `redirect_target: String`<br>`redirect_status: u16` *(Default: `308`)*<br>`preserve_path: bool` *(Default: `false`)* | `redirect_status` muss `301`, `302`, `307` oder `308` sein; `redirect_target` nicht leer, keine Steuerzeichen (`\r`, `\n`, `\0`), muss mit `/` oder `http://` / `https://` beginnen (`HeaderValue::from_str`-geprüft); `upstreams` leer. |
| `"mock"` | `mock_status: u16` *(Default: `200`)*<br>`mock_content_type: String` *(Default: `"application/json"`)*<br>`mock_body: Option<String>`<br>`mock_body_file: Option<String>` | Gültiger `StatusCode` (`100..=599`); gültiger `HeaderValue` für `mock_content_type`; `mock_body` und `mock_body_file` schließen sich gegenseitig aus (`mock_body_file` wird beim `finalize` einmalig in `Bytes` eingelesen); `upstreams` leer. |

#### C. Optionale `[Server.RouterParams]` bei rein lokalen Routen
Besitzt ein `service = "Router"` ausschließlich lokale Routen (`web`, `static_files`, `redirect`, `mock`, `admin`) und keine Netzwerk-Upstreams (`rest`, `grpc_passthrough`, `grpc_transcoding`, `aggregate`), ist `[Server.RouterParams]` optional und fällt intern auf `RouterParams::default()` zurück. Sobald mindestens eine Netzwerk-Upstream-Route existiert, bleibt `[Server.RouterParams]` wie bisher Pflicht.

---

### 3.3 Request-Verarbeitung & `strip_prefix` im `RouterService` (`server/src/middleware/router/mod.rs`)

1. **Vorab gebundene lokale Handler in `RouterService`:**
   `ParsedRoute` (bzw. ein interner `CompiledRouteEntry` im `matchit::Router`) hält für lokale Routen direkt ein vorgefertigtes Enum:
   ```rust
   pub(crate) enum LocalRouteHandler {
       Web { service: BoxedCloneService, strip_prefix: bool },
       StaticFiles { service: BoxedCloneService, strip_prefix: bool },
       Redirect { status: StatusCode, target: String, static_location: Option<HeaderValue>, preserve_path: bool },
       Mock { status: StatusCode, content_type: HeaderValue, body: Bytes },
   }
   ```
2. **Vollständiger Erhalt aller Request-Extensions für `backend_type = "web"`:**
   - Anders als bei HTTP-Upstream-Proxying wird der `Request<SrvBody>` (inkl. `SocketAddr`, `Vec<UserRole>`, `ClientCertOids`, `ClientSan`, `Claims`, `TraceId` in `req.extensions()`) **direkt** an den registrierten `BoxedCloneService` übergeben.
   - Dadurch funktionieren sämtliche Extraktoren aus `praeco_rs::web` (`UserRoles`, `JwtClaims`, `ClientSan`, `ClientOids`, `TraceId`, `Path`, `Query`, `Json`) identisch bei `service = "Web"` und `backend_type = "web"`.
3. **Sicheres `strip_prefix`:**
   - Ist `strip_prefix = false` (Default bei `web`), sieht der `WebRouter` den vollen Originalpfad (z. B. `/api/orders/42`, passend zu `.get("/api/orders/{id}", ...)`).
   - Ist `strip_prefix = true` (Default bei `static_files`, optional bei `web`), wird `route.prefix` vom kanonisierten `uri.path()` abgeschnitten (leerer Rest wird zu `"/"`, führendes `'/'` garantiert, Query-String bleibt erhalten). So kann z. B. `[Server.ReverseRoutes."/assets/"] root_dir = "./public"` die Anfrage `/assets/app.js` direkt auf `./public/app.js` abbilden oder ein generischer `WebRouter` (`.get("/{id}", ...)`) unter beliebigen Präfixen wiederverwendet werden.
4. **Fix in `is_route_healthy` (`router/mod.rs`):**
   `RouteBackendType::Admin | RouteBackendType::Web | RouteBackendType::StaticFiles | RouteBackendType::Redirect | RouteBackendType::Mock` gelten in `is_route_healthy` immer als verfügbar (`true`), sodass `GET /health` auf einem Server ohne externe Upstreams korrekt `200 OK` (`{"score": 100, ...}`) liefert.

---

### 3.4 Gemeinsamer Runtime- & `SIGHUP`-Einstiegspunkt (`runner.rs` & `server.rs`)

Um **null duplizierten Lifecycle-Code** zwischen dem Standard-Binary `praeco-rs` und eingebetteten Apps zu haben:
1. Die bestehende Mission-Control-Schleife aus [server/src/server.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/server.rs#L153-L420) (`ActiveServer`, `spawn_server`, `SIGHUP` Dry-Run + `ArcSwap`-Swap + geordnetes Socket-Draining, `SIGTERM`/`Ctrl-C` Shutdown, L1/L2-Cache-Reconcile & Shutdown) zieht in eine öffentliche Funktion in `runner.rs` um:
   - `pub async fn run_with_config_and_registry(config: Arc<Config>, config_path: impl Into<String>, registry: ServiceRegistry) -> Result<(), anyhow::Error>`
   - `#[cfg(feature = "cli")] pub fn run_cli_with_registry(registry: ServiceRegistry) -> Result<(), anyhow::Error>` (inkl. CLI-Arg-Parsing, `aws-lc-rs`-Init, `Config::init_with_registry`, Tokio-Worker-Threads, `setup_tracing` + OTLP-Flush).
2. `server/src/server.rs` schrumpft auf den `#[global_allocator]` (`MiMalloc`) plus `fn main() -> Result<(), Error> { praeco_rs::run_cli_with_registry(ServiceRegistry::new()) }`.
3. **`SIGHUP`-Dry-Run-Garantie:** Beim Neuladen der `Config.toml` validiert der Dry-Run jeden `service = "Web"` und jede `backend_type = "web"`-Route gegen dieselbe `Arc<ServiceRegistry>`. Tippfehler in `handler = "..."` oder ungültige Redirect-/Mock-/StaticFiles-Parameter brechen den Reload verlustfrei ab; die laufenden Verbindungen und bisherigen Stacks bleiben zu 100 % aktiv.

---

### 3.5 Admin-Telemetry (`/status` & `/metrics` in `server/src/middleware/admin.rs`)

- In `/status` (`.servers[*].routes[*]`) wird für lokale Routen der jeweilige `backend_type` (`"web"`, `"static_files"`, `"redirect"`, `"mock"`, `"admin"`) ausgegeben; `upstreams` bleibt dort leer `[]`, ohne falsche tote Upstream-Metriken in `/metrics` (`praeco_upstream_alive`) zu emittieren.
- Server-weite Request-, Block-, Latenz- und Cache-Metriken (`praeco_server_requests_total`, `praeco_server_cache_requests_total`, …) zählen `service = "Web"` und lokale Router-Routen automatisch mit, weil der Telemetrie-Wrapper in `stack.rs` außen um den Base-Service liegt.

---

## 4. Sicherheits-Invarianten (Zero-Trust Checkliste)

- **S-01 (Kein Bypass der Security-Layer):** Sowohl `service = "Web"` als auch `backend_type = "web" | "static_files" | "redirect" | "mock"` sitzen **hinter** der gesamten Middleware-Pipeline (`IpFilter` → `PathSanitizer` → `Decompression` → `MaxPayload` → `Inspection` → `Cors` → `JwtAuth` → `Rbac` → `RateLimiter` → `Compression` → `Cache` → `ConcurrencyLimit`). Kein Request erreicht einen Handler ungeprüft.
- **S-02 (Fail-Closed bei fehlendem Handler / fehlendem RBAC & WAF):** Fehlt ein in `Config.toml` referenzierter `web_handler` / `handler` in der `ServiceRegistry`, schlägt der Start bzw. `SIGHUP`-Dry-Run hart fehl. Ist `Inspection` oder `Rbac` aktiviert und weder in `Config.toml` noch im `WebRouter` eine Regel hinterlegt, greift wie gewohnt Default-Deny (`403 Forbidden` bzw. Startfehler bei leerem `Rbac`).
- **S-03 (Header-Injection-Schutz bei `redirect`):** `redirect_target` wird beim Laden gegen `\r`, `\n`, `\0` sowie unzulässige Schemata (`javascript:`, `data:`, `//evil.com` protokollrelative Open-Redirects!) geprüft: erlaubt sind ausschließlich Pfade beginnend mit genau einem `'/'` (nicht `"//"`) oder explizite `http://`- / `https://`-URLs. Bei `preserve_path = true` wird nur der bereits durch `sanitize_and_normalize_uri` kanonisierte Pfad angehängt.
- **S-04 (Path-Traversal-Schutz bei `static_files`):** Läuft erstens durch `PathSanitizerLayer` + `RouterService::sanitize_and_normalize_uri` (`400 Bad Request` auf `..`, `%2e%2e`, `\`, `;`, Null-Bytes) und zweitens durch `tower_http::services::ServeDir` (verhindert Ausbruch aus `root_dir`).
- **S-05 (Kein `.unwrap()` / `.expect()` im Produktionscode):** Durchgängige Fehlerweitergabe über `Result<_, Error>` / `SrvError` gemäß Workspace-Lint `deny(clippy::unwrap_used, clippy::expect_used)`.

---

## 5. Konfigurationsbeispiele (Ziel-Syntax)

### Beispiel A: Strangler-Fig-Portal (SPA + Redirect + In-Process-Rust-WebRouter + Legacy-Proxy + Cache)
```toml
[cache]
enabled = true
expose_cache_header = true

[[Server]]
name = "portal_gateway"
ip = "127.0.0.1"
port = 8443
protocol = "https"
authentication = "OptionalJwt"
service = "Router"
enabled = true

[Server.server_certs]
ssl_certificate = "server_certs/self_signed/praeco_public.pem"
ssl_certificate_key = "server_certs/self_signed/praeco_public.key"

[Server.Layers]
enabled = ["TraceId", "Logger", "PathSanitizer", "JwtAuth", "Rbac", "Compression", "Cache"]

[Server.Layers.JWT]
jwt_public_keys = ["certs/idp_public.pem"]
expected_issuer = "praeco-idp"
expected_audience = "portal"
optional = true

[Server.rbac]
"GET /*" = ["*"]
"GET /api/orders/*" = ["Admin", "Viewer"]
"POST /api/orders/*" = ["Admin"]
"GET /_admin/*" = ["Admin"]

[Server.Layers.Cache]
namespace = "portal"

[Server.Layers.Cache.rules."GET /api/orders/*"]
ttl_seconds = 30
scope = "per_role"

[Server.Layers.Cache.invalidations]
"POST /api/orders/*" = ["portal"]

# 1. SPA-Frontend direkt von Platte (Variante 2)
[Server.ReverseRoutes."/"]
backend_type = "static_files"
root_dir = "./frontend/dist"
spa_fallback = true

# 2. Kanten-Redirect ohne Backend-Aufruf (Variante 2)
[Server.ReverseRoutes."/old-orders"]
backend_type = "redirect"
redirect_target = "/orders"
redirect_status = 301

# 3. Neuer In-Process-Rust-Handler aus ServiceRegistry (Variante 1 – längerer Präfix gewinnt!)
[Server.ReverseRoutes."/api/orders/"]
backend_type = "web"
handler = "new_orders"
strip_prefix = false

# 4. Bestehendes Alt-Backend für alle noch nicht migrierten /api/*-Endpunkte
[Server.ReverseRoutes."/api/"]
backend_type = "rest"
upstreams = ["http://127.0.0.1:8080"]

# 5. Admin-Status & Prometheus-Metriken
[Server.ReverseRoutes."/_admin"]
backend_type = "admin"

[Server.RouterParams]
protocol = "http"
authentication = "None"
```

### Beispiel B: Reiner Embedded-Web-Server über `Config.toml` (`service = "Web"`)
```toml
[[Server]]
name = "orders_service"
ip = "127.0.0.1"
port = 8443
protocol = "https"
authentication = "None"
service = "Web"
web_handler = "new_orders"        # übernimmt automatisch WAF + RBAC aus WebRouter, falls unten weggelassen!
enabled = true

[Server.server_certs]
ssl_certificate = "server_certs/self_signed/praeco_public.pem"
ssl_certificate_key = "server_certs/self_signed/praeco_public.key"

[Server.Layers]
enabled = ["TraceId", "PathSanitizer", "Inspection", "Rbac", "Compression"]
```

---

## 6. Schritt-für-Schritt-Umsetzungsplan

### Schritt 1: `ServiceRegistry` (`server/src/registry.rs`) *( ✅ abgeschlossen)*
- **Dateien:** [server/src/registry.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/registry.rs), Re-Exports in [server/src/lib.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/lib.rs).
- **Umgesetzt:** `ServiceRegistry`, `RegisteredService`, `ServiceRegistryError` (`thiserror`, `EmptyName` / `InvalidName` / `DuplicateName`), `register_service`, `register_service_with_rules`, `#[cfg(feature = "web")] register_web` (übernimmt abgeleitete WAF-`AllowedPathes` und `Rbac`-Regeln aus `WebRouter`), Introspection-Helfer (`get`, `contains`, `len`, `is_empty`, `names`, `ptr_eq`).
- **Verifiziert:** `cargo test -p praeco-rs --lib registry` (**3 passed, 0 failed**), `cargo test -p praeco-rs --features web --lib registry` (**4 passed, 0 failed**), `cargo check` (`default`, `--no-default-features`, `--features "web,cache-l2-chaos"`) sowie `cargo clippy -- -D warnings` (Workspace Default & `--features "web,cache-l2-chaos"`) grün.

### Schritt 2: Konfigurationsschema & Fail-Closed-Validierung (`configuration/mod.rs`) *( ✅ abgeschlossen)*
- **Dateien:** [configuration/mod.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/configuration/mod.rs), [configuration/tests.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/configuration/tests.rs), [registry.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/registry.rs), [stack.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/stack.rs), [router/mod.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/middleware/router/mod.rs).
- **Umgesetzt:**
  - `ServiceType::Web` + `ServerConfig::web_handler`, `RouteBackendType::{Web, StaticFiles, Redirect, Mock}` (`is_local_backend()`), `ParsedLocalBackend` auf `ParsedRoute`, 12 neue optionale Felder auf `RouteConfig` und `Default` für `RouterParams`.
  - `Config::load_with_registry`, `Config::init_with_registry`, `ServerConfig::finalize_with_registry` und `init_parsed_routes_with_registry` (bestehende APIs delegieren mit `None`), Regel-Vererbung (`AllowedPathes` / `rbac`) aus `WebRouter` mit `Config.toml`-Override, optionale `RouterParams` für rein lokale Router sowie Fail-Closed-Validierung (`S-02` fehlende/unregistrierte Handler, `S-03` Redirect-Status & CRLF/Open-Redirect-Prüfung, `S-04` `index_file`-Traversal & `mock`-Validierung).
  - Vorbereitende Exhaustive-Match-Updates in `stack.rs`, `router/mod.rs` (`is_route_healthy` für lokale Routen + vorläufige `NOT_IMPLEMENTED`-Arms für Schritt 3/4) sowie Test-Fixtures (`admin.rs`, `aggregator/tests.rs`).
- **Verifiziert:** `cargo test -p praeco-rs --features web --lib configuration::tests` (**39 passed, 0 failed** inkl. 4 neuen `T-02`-Suites), `cargo check` (`default`, `--no-default-features`, `--features "web,cache-l2-chaos"`) und `cargo clippy -- -D warnings` (Workspace Default & `--features "web,cache-l2-chaos"`) grün.

### Schritt 3: Stack-Anbindung & `RouterService` für `Web` (`stack.rs` & `router/mod.rs`) *( ✅ abgeschlossen)*
- **Dateien:** [server/src/stack.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/stack.rs), [server/src/middleware/router/mod.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/middleware/router/mod.rs), [server/src/lib.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/lib.rs), [server/tests/integration_tests.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/tests/integration_tests.rs).
- **Umgesetzt:**
  - `build_builtin_base_service` + `build_service_stack_with_registry` (sowie `#[cfg(feature = "cache-l2-dragonfly")] build_service_stack_with_registry_and_cache`) in `stack.rs` und Re-Exports in `lib.rs`; bestehende `build_service_stack` / `build_service_stack_with_cache` delegieren mit `None`.
  - `ServiceType::Web` löst `web_handler` einmalig beim Stack-Bau Fail-Closed aus der `ServiceRegistry` auf.
  - `RouterService::new_with_registry` (`RouterService::new` delegiert mit `None`) kompiliert `RouteBackendType::Web` einmalig zu `LocalRouteHandler::Web` (0 Registry-Lookups pro Request), ergänzt Slash-Grenz-Gegenstücke (`"/api/orders/"` ↔ `"/api/orders"`), und `RouterService::call` dispatcht lokale `Web`-Routen **vor** `prepare_proxy_headers` inkl. `strip_route_prefix_uri` sowie Erhalt aller Original-Header (`Authorization`) und Request-Extensions (`UserRoles`, `JwtClaims`, `ClientSan`, `ClientOids`, `TraceId`).
- **Verifiziert:** `cargo test -p praeco-rs --features web --lib middleware::router` (**76 passed, 0 failed**, davon **8 passed** direkt in `middleware::router::tests`), `cargo test -p praeco-rs --features "web,cache-l2-dragonfly" --test integration_tests web` (**3 passed, 0 failed** inkl. `ServiceType::Web`-WAF/RBAC-Vererbung & Strangler-Fig-Longest-Prefix-Test), sowie `cargo check` (`default`, `--no-default-features`, `--features "web,cache-l2-chaos"`) und `cargo clippy -- -D warnings` (Workspace Default & `--features "web,cache-l2-chaos"`) grün.

### Schritt 4: Deklarative `Router`-Backends (`static_files`, `redirect`, `mock`) *( ✅ abgeschlossen)*
- **Dateien:** [server/src/middleware/router/local_backends.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/middleware/router/local_backends.rs) *(neu)*, [server/src/middleware/router/mod.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/middleware/router/mod.rs), [server/src/stack.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/stack.rs), [server/tests/integration_tests.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/tests/integration_tests.rs).
- **Umgesetzt:**
  - Gemeinsamer Helper `build_static_files_service` in `stack.rs` für `ServeDir` + optionalem `ServeFile`-SPA-Fallback (`ServiceType::StaticFiles` und `RouteBackendType::StaticFiles`).
  - Neues Modul `local_backends.rs` mit vollständigem `LocalRouteHandler` (`Web`, `StaticFiles`, `Redirect`, `Mock`), `compile_local_route_handler` (einmalig beim Start/`SIGHUP`) und `dispatch_local_route` (vor `prepare_proxy_headers`):
    - `static_files`: `strip_prefix`, `spa_fallback`, benutzerdefinierte `index_file`-Unterstützung (`append_custom_index_uri`) und Traversal-Abwehr (`S-04`).
    - `redirect`: `301`/`302`/`307`/`308` mit vorvalidiertem `static_location` bzw. `build_preserved_redirect_location` inkl. Query-Merge und Schutz vor protokollrelativen Open-Redirects (`S-03`).
    - `mock`: vorab in `Bytes` geladene Antworten inkl. `Content-Length`, `Content-Type` und leerem Body bei `HEAD`.
- **Verifiziert:**
  - `cargo test -p praeco-rs --features web --lib middleware::router::local_backends` (**4 passed, 0 failed** für `T-03`: `static_files`, `redirect`, `mock`, `health`).
  - `cargo test -p praeco-rs --features web --lib middleware::router` (**80 passed, 0 failed**).
  - Integrationstests (`--features "web,cache-l2-dragonfly"`): `test_unified_hybrid_router_combines_all_six_backend_types` (**T-04**, **1 passed**), `test_l1_l2_cache_and_compression_in_front_of_web_and_static_files_over_duplex` (**T-05**, **1 passed** über HTTP/1.1 `gzip` + HTTP/2 `br` + `InMemoryL2Cluster`-Invalidierung), sowie `test_service_type_web_*` und `test_router_strangler_fig_web_*` (je **1 passed**).
  - `cargo check` (`--workspace --tests`, `--no-default-features`, `--features "web,cache-l2-chaos"`) und `cargo clippy -- -D warnings` (Workspace & `--features "web,cache-l2-chaos"`) grün.

### Schritt 5: Gemeinsame Runtime (`run_with_config_and_registry`), `SIGHUP` & Admin `/status` *( ✅ abgeschlossen)*
- **Dateien:** [server/src/runner.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/runner.rs), [server/src/server.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/server.rs), [server/src/middleware/admin.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/middleware/admin.rs), [server/src/configuration/mod.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/configuration/mod.rs), [server/src/lib.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/lib.rs), [server/tests/integration_tests.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/tests/integration_tests.rs).
- **Umgesetzt:**
  - `run_servers_with_registry`, `run_with_config_and_registry`, `run_with_config_registry_and_signals` sowie `#[cfg(feature = "cli")] run_cli_with_registry` / `setup_tracing` in `runner.rs` (und Re-Exports in `lib.rs`); `apply_config_reload` lädt per `Config::load_with_registry(..., Some(registry))` und führt Fail-Closed-Dry-Runs vor `ArcSwap`-Hot-Swap durch (`S-02`).
  - `server/src/server.rs` auf den schlanken Einstiegspunkt `praeco_rs::run_cli_with_registry(praeco_rs::ServiceRegistry::new())` reduziert; `spawn_router_health_checks_in` überspringt unnötige TLS-Client-Pools bei rein lokalen/passiven Routern.
  - `RouteBackendType::as_str()` in `configuration/mod.rs` und saubere Darstellung in `admin.rs`: `AdminServerStatus.web_handler`, `AdminRouteStatus.handler`, kanonische `backend_type`-Strings (`"web"`, `"static_files"`, `"redirect"`, `"mock"`, `"admin"`), `strategy: "Local"` und leere `upstreams: []` ohne Geister-Serien in Prometheus `/metrics`.
- **Verifiziert:**
  - `cargo test -p praeco-rs --features web --lib middleware::admin` (**12 passed, 0 failed**, inkl. `test_admin_status_and_metrics_report_local_routes_without_ghost_upstreams`).
  - `cargo test -p praeco-rs --lib runner::tests::test_dual_fmt_layers` (**1 passed, 0 failed**).
  - Integrationstests (`--features "web,cache-l2-dragonfly"`): `test_live_reload_strangler_fig_switch_fail_closed_dry_run_and_rollback` (**T-06**, **1 passed**: Live-Switch `rest` → `web`, `/_admin/status`, Fail-Closed-Dry-Run bei `missing_handler`, Rollback `web` → `rest`) sowie `test_unified_hybrid_router_combines_all_six_backend_types` (**1 passed**).
  - `cargo check` (`--workspace --tests`, `--no-default-features`, `--features "web,cache-l2-chaos"`) und `cargo clippy -- -D warnings` (Workspace Default & `--features "web,cache-l2-chaos"`) grün.

### Schritt 6: Beispiel-Crate `examples/hybrid_web_portal` & Dokumentation *( ✅ abgeschlossen)*
- **Dateien:** [Cargo.toml](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/Cargo.toml), [examples/hybrid_web_portal/](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/examples/hybrid_web_portal/src/main.rs) ([Cargo.toml](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/examples/hybrid_web_portal/Cargo.toml), [Config.toml](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/examples/hybrid_web_portal/Config.toml), [public/index.html](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/examples/hybrid_web_portal/public/index.html), [public/app.js](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/examples/hybrid_web_portal/public/app.js)), [Config.md](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/Config.md), [Readme.md](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/Readme.md), [server/CHANGELOG.md](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/CHANGELOG.md).
- **Umgesetzt:**
  - Neue Workspace-Beispiel-Crate `examples/hybrid_web_portal` (`0` neue Dependencies), die auf einem Port `/` (`static_files` + `spa_fallback`), `/old` (`redirect` 301), `/stub` (`mock`), `/api/orders/` (`backend_type = "web"` → `WebRouter` über `ServiceRegistry` + `run_cli_with_registry`) und `/_admin` (`admin`) hinter `Inspection`, `Rbac`, `Compression` und `Cache` (inkl. `POST`-Invalidierung) betreibt.
  - Dokumentation aller neuen Parameter & Sicherheitsinvarianten (`service = "Web"`, `web_handler`, `backend_type = "web" | "static_files" | "redirect" | "mock"`, optionales `[Server.RouterParams]`) in `Config.md`, Aktualisierung von Features, API-Einstiegspunkten & Roadmap (Punkte 1 & 4 als `✅ Implemented`) plus `hybrid_web_portal`-Quickstart in `Readme.md`, sowie `[Unreleased]`-Eintrag in `server/CHANGELOG.md`.
- **Verifiziert:**
  - `cargo check --workspace --tests`, `cargo check -p praeco-rs --tests --no-default-features`, `cargo check -p praeco-rs --tests --features "web,cache-l2-chaos"` → **exit 0**.
  - `cargo clippy --workspace --all-targets -- -D warnings` & `cargo clippy -p praeco-rs --all-targets --features "web,cache-l2-chaos" -- -D warnings` → **exit 0**.
  - `cargo test -p hybrid_web_portal` (**T-07**, **1 passed, 0 failed**), `cargo test -p https_web_server` (**2 passed, 0 failed**).
  - `cargo test -p praeco-rs --features "web,cache-l2-chaos" --lib` (**335 passed, 0 failed**).
  - `cargo test -p praeco-rs --features "web,cache-l2-dragonfly" --test integration_tests` (**23 passed, 0 failed**).

### Schritt 7: Compile-Time-sicherer App-State (`State<S>`, `FromRef<T>` & `WebRouter::with_state`) *( ✅ abgeschlossen)*
- **Dateien:** [server/src/web.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/src/web.rs), [examples/hybrid_web_portal/src/main.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/examples/hybrid_web_portal/src/main.rs), [server/tests/integration_tests.rs](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/tests/integration_tests.rs), [WebBackend.md](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/WebBackend.md), [ReadmeWeb.md](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/ReadmeWeb.md), [Readme.md](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/Readme.md), [examples/https_web_server/README.md](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/examples/https_web_server/README.md), [server/CHANGELOG.md](file:///Users/fredi/Data/Projekte/Rust/260225_Tower_Hyper_Rustls_refactor_client_gprc/server/CHANGELOG.md).
- **Umgesetzt:**
  - `FromRef<T>` (inkl. Blanket-Impl `impl<T: Clone> FromRef<T> for T`) und `State<S>` (`FromRequestParts<OuterState>` & `FromRequest<OuterState>`, in jeder Parameterposition nutzbar) in `server/src/web.rs`.
  - `FromRequestParts<S = ()>`, `FromRequest<S = ()>` und `Handler<T, S = ()>` (erweitert auf `0..=6` Extraktoren) sowie `WebRouter<S = ()>` mit `matchit::Router<usize>` + `.with_state(state: S) -> WebRouter<()>` (bindet State compile-time-sicher per `Arc`-Clone ohne Umbau von Radix-Trees/WAF/RBAC; 100 % abwärtskompatibel zu zustandslosen `WebRouter`-Aufrufern und `ServiceRegistry::register_web`).
  - Refactoring von `examples/hybrid_web_portal/src/main.rs` auf reine top-level `async fn`-Handler (`list_orders`, `get_order`, `create_order`) mit `State<OrderStore>` + `.with_state(seeded_orders())`.
  - Neue Unit-Tests (`test_state_extractor_positions_and_stateless_coexistence`, `test_from_ref_substate_extraction`), `State<S>`-Doctest sowie Integrationstest `test_service_registry_stateful_web_router_with_from_ref` (`service = "Web"` & `backend_type = "web"`).
- **Verifiziert:**
  - `cargo check --workspace --tests`, `cargo check -p praeco-rs --tests --no-default-features`, `cargo check -p praeco-rs --tests --features "web,cache-l2-chaos"` → **exit 0**.
  - `cargo clippy --workspace --all-targets -- -D warnings` & `cargo clippy -p praeco-rs --all-targets --features "web,cache-l2-chaos" -- -D warnings` → **exit 0**.
  - `cargo doc --workspace --no-deps` & `cargo doc -p praeco-rs --features "web,cache-l2-chaos" --no-deps` → **exit 0** (`0` Rustdoc-Warnings in `server/src/web.rs` und `examples/hybrid_web_portal`).
  - `cargo test -p praeco-rs --features web --doc` → **2 passed, 0 failed** (`web::Query`, `web::State`).
  - `cargo test -p hybrid_web_portal` (**1 passed, 0 failed**), `cargo test -p https_web_server` (**2 passed, 0 failed**).
  - `cargo test -p praeco-rs --features "web,cache-l2-chaos" --lib` → **337 passed, 0 failed** (inkl. `web::tests`: **4 passed**).
  - `cargo test -p praeco-rs --features "web,cache-l2-dragonfly" --test integration_tests` → **24 passed, 0 failed** (inkl. **T-08** `test_service_registry_stateful_web_router_with_from_ref`).

---

## 7. Teststrategie & Vollständige Testmatrix

Alle neuen Funktionen werden auf fünf Ebenen abgesichert – komplett ohne externe Container im Standard-`cargo test`:

| # | Test-Ebene & Datei | Feature-Kombination | Konkrete Testfälle (Positiv + Negativ / Security) |
| :--- | :--- | :--- | :--- |
| **T-01** | **Registry Unit-Tests**<br>`server/src/registry.rs` | Default **&** `--features web` | - `register_service` & `register_web` speichern Handler + abgeleitete WAF-/RBAC-Regeln korrekt.<br>- Doppelte oder leere Handler-Namen liefern deterministischen `Err` (kein Panic).<br>- Kompilierbarkeit ohne `web`-Feature (`--no-default-features`) sichergestellt. |
| **T-02** | **Config- & Security-Validierung**<br>`server/src/configuration/tests.rs` | Default **&** `--features web` | - `service = "Web"` ohne `web_handler` oder mit unbekanntem Handler → Fail-Closed `Err`.<br>- `service = "Web"` erbt `AllowedPathes` & `rbac` aus `WebRouter`, lässt sich aber durch explizite `[Server.AllowedPathes]` / `[Server.rbac]` in `Config.toml` überschreiben.<br>- `backend_type = "web"` mit unbekanntem `handler` oder gesetzten `upstreams` → `Err`.<br>- `backend_type = "redirect"` lehnt ungültige Statuscodes (`200`, `404`), CRLF (`\r\n`), protokollrelative Open-Redirects (`"//evil.example"`) und `javascript:`-Ziele beim Laden ab (`S-03`).<br>- `backend_type = "static_files"` lehnt leeres `root_dir` und `index_file = "../secret"` ab (`S-04`).<br>- `backend_type = "mock"` lehnt gleichzeitiges `mock_body` + `mock_body_file` sowie ungültigen Content-Type ab.<br>- `service = "Router"` ohne Netzwerk-Upstreams funktioniert **ohne** `[Server.RouterParams]`; mit `rest`-Route ohne `RouterParams` greift weiterhin die bestehende Prüfung. |
| **T-03** | **Lokale Router-Backends & Path-Safety**<br>`server/src/middleware/router/mod.rs` | `--features web` | - `static_files`: liefert existierende Datei (`200`), bei `spa_fallback = true` unbekannten Subpfad → `index.html`, bei `spa_fallback = false` → `404`; `strip_prefix = true` unter `/assets/` mappt `/assets/app.js` → `<root>/app.js`; Traversal-Versuche `/assets/..%2fCargo.toml` werden mit `400 Bad Request` geblockt (`S-04`).<br>- `redirect`: `301`/`302`/`307`/`308` setzen exakten `Location`-Header; `preserve_path = true` mappt `/v1/users?active=1` → `/v2/users?active=1`.<br>- `mock`: liefert exakten Status, `Content-Type` und Body (inline & aus Datei).<br>- `GET /health` auf rein lokalem Router liefert `200 OK` (`score: 100`) statt `503`. |
| **T-04** | **Strangler-Fig & Extraktoren**<br>`server/tests/integration_tests.rs` | `--features web` | - Ein einziger `Router`-Stack kombiniert `/` (`static_files`), `/old` (`redirect`), `/stub` (`mock`), `/api/orders/` (`web` Handler `"new_orders"`), `/api/` (`rest` Mock-Upstream) und `/_admin` (`admin`).<br>- Longest-Prefix-Beweis: `GET /api/orders/42` landet im In-Process-Rust-`WebRouter` (`0` Upstream-Hits!), `GET /api/users/7` landet im `rest`-Upstream (`1` Upstream-Hit).<br>- `strip_prefix = false` vs. `strip_prefix = true` mit `Path<u64>`, `Query<T>`, `Json<T>`, `UserRoles`, `JwtClaims`, `ClientSan` und `TraceId`.<br>- `Rbac` und `Inspection` vor `backend_type = "web"` blocken unautorisierte Rollen / unerlaubte Query-Strings mit `403 Forbidden` (`S-01`). |
| **T-05** | **L1 + L2 Cache vor `Web` & `StaticFiles`**<br>`server/tests/integration_tests.rs` | `--features "web,cache-l2-dragonfly"` | - Zwei Nodes über `InMemoryL2Cluster`: `GET /api/orders/42` auf Node A ruft den Rust-`WebRouter` genau 1× auf (`MISS`), Node B antwortet aus L2 (`HIT-L2`) ohne Handler-Aufruf.<br>- `POST /api/orders/create` auf `backend_type = "web"` triggert deklarative `[Server.Layers.Cache.invalidations]` und invalidiert Node A + Node B.<br>- `Compression` (`gzip`/`br`) + `Cache` vor `static_files` und `web` über echte HTTP/1.1- und HTTP/2-`tokio::io::duplex`-Verbindungen. |
| **T-06** | **`SIGHUP`-Reload & Admin `/status`**<br>`server/tests/integration_tests.rs` & `admin.rs` | `--features web` | - Live-Stack-Reload (Strangler-Fig-Umschaltung): Route `/api/orders/` wechselt im Betrieb von `rest` → `web` und per Rollback zurück `web` → `rest` via `ArcSwap`.<br>- Fehlerhafter `SIGHUP`-Dry-Run mit unbekanntem `handler = "missing"` wird abgelehnt; bestehender Stack bedient Requests unterbrechungsfrei weiter (`S-02`).<br>- `/status` listet `web`/`static_files`/`redirect`/`mock`-Routen korrekt auf; `/metrics` enthält keine fehlerhaften leeren Upstream-Serien. |
| **T-07** | **End-to-End Beispiel-Crate**<br>`examples/hybrid_web_portal` | Workspace-Crate | - Eigene Integrationstests in `examples/hybrid_web_portal` (`cargo test -p hybrid_web_portal`), analog zu `examples/https_web_server`, die die reale `Config.toml` des Beispiels laden und alle Routen durchtesten. |
| **T-08** | **App-State & `FromRef`-Extraktoren**<br>`server/src/web.rs` & `server/tests/integration_tests.rs` | `--features web` | - `State<S>` in Allein-, Erst- (inkl. 5-Argument-Signatur), Mittel- und Letztposition mit geteilter Zustandsmutation, koexistierenden zustandslosen Routen sowie Chaining nach `.with_state(...)`.<br>- `FromRef<T>`-Substate-Extraktion (`CompositeState` → `State<DbConfig>`, `State<MetricsCounter>`).<br>- `test_service_registry_stateful_web_router_with_from_ref`: End-to-End-Test über `ServiceRegistry` für `service = "Web"` (inkl. vererbter WAF-/RBAC-Regeln) und `backend_type = "web"` im `Router`. |

---

## 8. Verifikations-Kommandos pro Schritt (Qualitätssicherung)

```bash
# 1. Schnelle Typ- & Feature-Matrix-Prüfung
cargo check --workspace --tests
cargo check -p praeco-rs --tests --no-default-features
cargo check -p praeco-rs --tests --features "web,cache-l2-chaos"

# 2. Strenger Linter über alle Feature-Kombinationen (0 Warnings, kein unwrap/expect in src/)
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p praeco-rs --all-targets --features "web,cache-l2-chaos" -- -D warnings

# 3. Gezielte & vollständige Testläufe
cargo test -p praeco-rs --features "web,cache-l2-chaos" --lib
cargo test -p praeco-rs --features "web,cache-l2-dragonfly" --test integration_tests
cargo test -p https_web_server
cargo test -p hybrid_web_portal
```
