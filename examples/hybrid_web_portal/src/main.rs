#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! # Hybrid `Config.toml` + Embedded Rust Web Portal Example
//!
//! Demonstrates how a custom Rust application registers an in-process [`praeco_rs::web::WebRouter`]
//! handler in a [`ServiceRegistry`] and delegates listener management, TLS/mTLS, `SIGHUP`
//! hot-reloads, WAF/RBAC enforcement, static SPA hosting, edge redirects, mocks, caching, and
//! `/_admin` telemetry to a declarative [`Config.toml`](../Config.toml) via
//! [`praeco_rs::run_cli_with_registry`].
//!
//! ## Projektstruktur
//! - `src/main.rs`: Minimaler Praeco-Einstieg (`build_registry` + `run_cli_with_registry`)
//! - `src/orders.rs`: Domänenmodelle und Endpunkt-Handler (`GET /api/orders`, `GET /api/orders/{id}`, `POST /api/orders`)
//! - `src/tests.rs`: In-Process-Integrationstests (Full-Stack + `Query`-Extraktor)
//!
//! ## Interaktives Testen
//!
//! ### 1. Server starten
//! Vom Workspace-Root aus (nutzt automatisch `examples/hybrid_web_portal/Config.toml`):
//! ```bash
//! cargo run -p hybrid_web_portal
//! ```
//! Optional mit explizitem Config-Pfad:
//! ```bash
//! cargo run -p hybrid_web_portal -- examples/hybrid_web_portal/Config.toml
//! ```
//! Der Server lauscht anschließend parallel auf:
//! - `http://127.0.0.1:8080` (HTTP/1.1 & h2c)
//! - `https://127.0.0.1:8443` (Dual-Stack HTTPS: HTTP/1.1 + HTTP/2 auf TCP sowie **HTTP/3/QUIC auf UDP**, inkl. `Alt-Svc`)
//!
//! *(Hinweis: Der HTTPS-Listener nutzt `server_certs/self_signed/praeco_public.{pem,key}`; falls noch nicht vorhanden, einmalig `./server_certs/self_signed/create_self_signed.sh` ausführen.)*
//!
//! ### 2. Im Browser testen (SPA UI)
//! Öffne `http://127.0.0.1:8080/` oder `https://127.0.0.1:8443/` im Browser (bzw. `/orders` für
//! das SPA-Fallback-Routing).
//!
//! ### 3. Mit `curl` & `praeco-client` (HTTP/1.1, HTTP/2 & HTTP/3) im zweiten Terminal testen
//! ```bash
//! # 1) Statische SPA-Startseite & SPA-Fallback (`static_files`)
//! curl -i http://127.0.0.1:8080/
//! curl -i http://127.0.0.1:8080/orders
//!
//! # 2) Edge-Redirect 301 (`redirect`)
//! curl -i http://127.0.0.1:8080/old
//!
//! # 3) Deklarativer JSON-Mock (`mock`)
//! curl -i http://127.0.0.1:8080/stub
//!
//! # 4) In-Process Rust WebRouter (`web`) + L1-Cache (1. Aufruf MISS, 2. Aufruf HIT im Header `x-praeco-cache`)
//! #    Pflichtparameter `tenant` (z. B. `acme` oder `globex`) + optionale Filter in beliebiger Reihenfolge:
//! curl -i "http://127.0.0.1:8080/api/orders?tenant=acme"
//! curl -i "http://127.0.0.1:8080/api/orders?tenant=acme"
//!
//! # 5) Mehrere Query-Parameter (Pflicht: `tenant`; optional: `currency=EUR|USD`, `min_amount=<cents>`) & Einzelabruf
//! curl -i "http://127.0.0.1:8080/api/orders?tenant=acme&currency=EUR"
//! curl -i "http://127.0.0.1:8080/api/orders?currency=EUR&min_amount=100000&tenant=acme"
//! curl -i http://127.0.0.1:8080/api/orders/1
//!
//! # 6) HTTPS (HTTP/2) & HTTP/3 (QUIC) auf Port 8443 — teilt sich den Cache-Namespace `hybrid_portal` mit Port 8080!
//! curl -i --http2 --cacert server_certs/self_signed/public_ca.pem \
//!   "https://127.0.0.1:8443/api/orders?tenant=acme"
//!
//! # HTTP/3 via eingebautem `praeco-client` (funktioniert auch unter macOS ohne Homebrew-curl):
//! RUST_LOG=client=trace cargo run -p praeco-client --bin client -- \
//!   -s https -v h3 \
//!   --ca server_certs/self_signed/public_ca.pem \
//!   -u 127.0.0.1:8443 \
//!   -p "/api/orders?tenant=acme" \
//!   -i 1
//!
//! # Alternativ HTTP/3 via Homebrew-curl (`brew install curl`):
//! /opt/homebrew/opt/curl/bin/curl -i --http3-only --cacert server_certs/self_signed/public_ca.pem \
//!   "https://127.0.0.1:8443/api/orders?tenant=acme"
//!
//! # 7) Neue Bestellung anlegen (POST invalidiert den Cache-Namespace `hybrid_portal` auf HTTP & HTTPS)
//! curl -i -X POST http://127.0.0.1:8080/api/orders \
//!   -H "Content-Type: application/json" \
//!   -d '{"tenant":"acme","item":"Edge Sensor","currency":"EUR","amount_cents":19900}'
//!
//! # Danach liefert GET /api/orders wieder `x-praeco-cache: MISS` inkl. der neuen Bestellung:
//! curl -i "http://127.0.0.1:8080/api/orders?tenant=acme"
//!
//! # 8) Security-Checks: WAF (`Inspection`) & RBAC (ohne Admin-Rolle -> 403 Forbidden)
//! curl -i http://127.0.0.1:8080/api/orders                                   # fehlendes Pflichtfeld `tenant` -> 403
//! curl -i "http://127.0.0.1:8080/api/orders?tenant=acme&currency=INVALID"    # ungültige Währung -> 403
//! curl -i "http://127.0.0.1:8080/api/orders?tenant=acme&unknown=1"           # unbekannter Parameter -> 403
//! curl -i http://127.0.0.1:8080/_admin/status
//! ```
//!
//! ### 4. Hot-Reload (`SIGHUP`) & automatisierter Integrationstest
//! ```bash
//! # Laufenden Prozess bei geänderter Config.toml neu laden:
//! pkill -HUP -f hybrid_web_portal
//!
//! # Automatisierten Full-Stack-Test ausführen:
//! cargo test -p hybrid_web_portal
//! ```

mod orders;
#[cfg(test)]
mod tests;

use praeco_rs::ServiceRegistry;

/// Builds the [`ServiceRegistry`] containing the in-process `"orders_api"` router.
///
/// The registered name `"orders_api"` must match `handler = "orders_api"` in
/// `examples/hybrid_web_portal/Config.toml` under `[Server.ReverseRoutes."/api/orders/"]`.
///
/// # How Automatic Cache Invalidation Works
/// Notice that the Rust handlers in [`orders`] contain **no cache-invalidation code** at all:
/// 1. `Config.toml` enables `"Cache"` with `namespace = "hybrid_portal"`, caches
///    `GET /api/orders*`, and declares `"POST /api/orders" = ["hybrid_portal"]`
///    under `[Server.Layers.Cache.invalidations]`.
/// 2. On `POST /api/orders`, Praeco's outer `CacheLayer` matches that invalidation
///    rule before calling `orders_api` and wraps the call in `CacheFuture::Invalidate`.
/// 3. Once the handler returns HTTP `2xx` (`201 Created`) and the response body
///    finishes streaming cleanly to EOF without transport/stream errors
///    (`InvalidateOnSuccessBody`), Praeco atomically increments `"hybrid_portal"`'s
///    O(1) `CacheKey` generation counter (and broadcasts via Dragonfly Pub/Sub when L2 is enabled).
pub(crate) fn build_registry() -> anyhow::Result<ServiceRegistry> {
    let mut registry = ServiceRegistry::new();
    // Register the WebRouter once at startup; Praeco validates the name during config load
    // and on every subsequent SIGHUP hot-reload.
    registry.register_web("orders_api", orders::router()?)?;
    Ok(registry)
}

/// Binary entry point: registers in-process web handlers and hands lifecycle control to Praeco.
///
/// When invoked without an explicit config argument (`cargo run -p hybrid_web_portal`),
/// always switches the working directory to this example crate's manifest directory so it
/// loads `examples/hybrid_web_portal/Config.toml` (and resolves `root_dir = "public"`) instead
/// of accidentally picking up a `Config.toml` in the workspace root.
fn main() -> anyhow::Result<()> {
    if std::env::args_os().nth(1).is_none() {
        std::env::set_current_dir(env!("CARGO_MANIFEST_DIR"))?;
    }
    let registry = build_registry()?;
    praeco_rs::run_cli_with_registry(registry)
}
