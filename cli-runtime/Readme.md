# `praeco-cli-runtime`

Shared CLI observability and graceful shutdown bootstrap for [`praeco-rs`](https://github.com/AlfredWeirich/praeco-rs) and `praeco-relay-server` binaries.

### Who Should Use This — and What For?

- **Praeco workspace binaries (`praeco-rs` CLI mode, `praeco-relay-server`, and hybrid Rust apps built on `praeco-rs`)**: Share one hardened implementation of dual stdout + daily rolling file logging, OpenTelemetry OTLP gRPC export, silent `NoSubscriber` mode, and `SIGINT`/`SIGTERM` signal waiting without repeating ~150 lines of subscriber boilerplate.
- **Rust daemons combining `tracing-subscriber`, `tracing-appender`, and `opentelemetry-otlp`**: Avoid the classic `tracing-subscriber` pitfall where two `fmt::Layer`s sharing `DefaultFields` leak ANSI escape codes into log files and record span fields twice (`FileFormatFields`).

## Core Capabilities

- **Collision-free dual stdout + file layers (`FileFormatFields`)** — Uses a dedicated `FormatFields` newtype on the rolling file layer so `FormattedFields<FileFormatFields>` never collides with stdout's `FormattedFields<DefaultFields>`, preventing ANSI color escapes in log files and duplicate `Span::record` values.
- **Zero-overhead silent mode** — When `log_stdout = false`, `log_dir = None`, and `enable_otlp = false`, installs `tracing::subscriber::NoSubscriber` instead of an unfiltered `Registry`.
- **Composable custom filters (`init_tracing_with_filter`)** — Allows `praeco-rs` to layer `PerServerLogFilter` on top of `EnvFilter` while `praeco-relay-server` calls `init_tracing` directly.
- **OpenTelemetry OTLP gRPC export** — Configures `AlwaysOn` vs. `ParentBased(TraceIdRatioBased)` sampling, batch export, and optional W3C `TraceContextPropagator` registration, returning `TracingGuards` with deterministic `.shutdown()`.
- **Graceful OS signal waiting (`wait_for_shutdown_signal`)** — Listens for `SIGINT` (`Ctrl+C`) and `SIGTERM` on Unix (or `Ctrl+C` on non-Unix).

## Usage

```rust,no_run
use praeco_cli_runtime::{TracingBootstrapConfig, init_tracing, wait_for_shutdown_signal};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let cfg = TracingBootstrapConfig::new("praeco-relay", "relay")
    .with_log_dir(Some("/var/log/praeco"))
    .with_log_stdout(true)
    .with_otlp(false, "http://localhost:4317", "info", 1.0);

let guards = init_tracing(&cfg)?;
wait_for_shutdown_signal("Relay Server").await?;
guards.shutdown();
# Ok(())
# }
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
