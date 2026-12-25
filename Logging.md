# Praeco Logging & Tracing Guide

This guide summarizes all output channels, log-level controls, precedence rules, `SIGHUP` hot-reload behavior, and common deployment recipes for **`praeco-rs`** and **`praeco-relay-server`**.

---

## 1. Output Channels (Sinks)

Praeco uses a composite `tracing_subscriber::Registry` where each output sink is attached conditionally as an `Option<Layer>`:

| Channel | Configuration Key | Default | Notes |
| :--- | :--- | :--- | :--- |
| **Terminal (`stdout`)** | `log_stdout` (`Config.toml` & `RelayConfig.toml`) | `true` | ANSI-colored output (`with_ansi(true)`). Set to `false` to remove `stdout_layer` completely (zero ANSI formatting and zero stdout I/O). |
| **Daily Rolling File** | `log_dir` (`Config.toml` & `RelayConfig.toml`) | `None` (disabled) | Non-blocking background writer (`WorkerGuard`), daily rotation (`praeco.YYYY-MM-DD.log` / `relay.YYYY-MM-DD.log`), plain text (`with_ansi(false)`, isolated `FileFormatFields` so no ANSI escapes or duplicate fields leak). |
| **OpenTelemetry (OTLP)** | `enable_opentelemetry` (`Config.toml` & `RelayConfig.toml`) | `false` | Exports spans and in-span events to Jaeger/OTLP (`jaeger_endpoint`) using `otel_log_level` and `otel_sample_ratio`. |

### Completely Silent Mode (`NoSubscriber`)
When **all three sinks are disabled** (`log_stdout = false`, `log_dir` omitted, `enable_opentelemetry = false`), both `praeco-rs` and `praeco-relay-server` install `tracing::subscriber::NoSubscriber` instead of an empty `Registry`:
- All `tracing` callsites cache `Interest::never()` globally (**0 ns, zero span-slab allocations**).
- Lock-free operational metrics (`ServerMetrics`, Admin `/status`, Prometheus `/metrics`, security block counters, and `praeco::tls` PQC/classical handshake counters) and `TraceIdLayer` W3C `traceparent` header propagation **continue working unconditionally**.

---

## 2. All 6 Ways to Configure Log Levels

| # | Mechanism | Location | Applies To | Live `SIGHUP` Reload? |
| :--- | :--- | :--- | :--- | :---: |
| **1** | **`RUST_LOG`** env var | Shell / systemd | `stdout` & `file_layer` (`praeco-rs` + `praeco-relay-server`); **highest global ceiling** | No (startup) |
| **2** | **`-l` / `--log-level <LEVEL>`** | `./start_praeco.sh`, `./start_relay.sh` | Wrapper that sets `RUST_LOG` for `praeco_rs` / `praeco_relay_server`, the extracted `praeco_*` workspace library targets, and `praeco::tls=<LEVEL>` | No (startup) |
| **3** | **Global `log_level`** (`trace`\|`debug`\|`info`\|`warn`\|`warning`\|`error`\|`off`) | Root `Config.toml` (`praeco-rs`) | Global fallback for `stdout` & `file_layer` **when `RUST_LOG` is unset** (default `"info"`); also inherited by `[[Server]]` blocks without their own `log_level` | Partial *(per-server inheritance updates live; global `EnvFilter` is startup-only)* |
| **4** | **Per-Server `[[Server]].log_level`** | `Config.toml` / `conf.d/*.toml` (`praeco-rs`) | All server-scoped events (access logs, `TraceLayer`, `praeco::tls` handshakes) for that server via `PerServerLogFilter` | **Yes** |
| **5** | **Per-Layer `[Server.Layers.Logger].level`** *(alias `log_level`)* | `Config.toml` / `conf.d/*.toml` (`praeco-rs`) | HTTP access logs emitted by that server's `"Logger"` middleware layer only (overrides `[[Server]].log_level` for access logs; requires `"Logger"` in `enabled`) | **Yes** |
| **6** | **OpenTelemetry `otel_log_level`** *(full `EnvFilter` syntax)* | Root `Config.toml` & `RelayConfig.toml` | **OTLP export only** (default `"info"`), independent of `RUST_LOG` and `[[Server]].log_level` | No (startup) |

### Precedence Rules
1. **Global Ceiling (`stdout` + `file_layer`):** `RUST_LOG` takes precedence over root `Config.log_level`. If neither is set, the default is `"info"`.
2. **Per-Server Narrowing:** `[[Server]].log_level` and `[Server.Layers.Logger].level` can only **restrict** events further below the global ceiling (e.g. global `info`, noisy server `warn` or `off`). They cannot emit `debug`/`trace` events if `RUST_LOG` / root `log_level` is `info`.
3. **Isolation in `includes`:** Global keys (`log_stdout`, `log_dir`, `log_level`, `otel_log_level`) inside `conf.d/*.toml` files are ignored with a warning; they must be set in the root `Config.toml`.

---

## 3. Target-Specific Filtering (`praeco::tls`)

All negotiated TLS, mTLS, and QUIC/HTTP/3 handshake logs across `praeco-rs`, `praeco-relay-server`, `praeco-client`, and `praeco-common` use the dedicated tracing target **`praeco::tls`**:

```bash
# Mute TLS/QUIC handshake logs in high-load production while keeping normal info logs:
RUST_LOG="info,praeco::tls=warn" praeco-rs

# Show only TLS/QUIC handshake negotiations (e.g. verify X25519MLKEM768 / pqc=true):
RUST_LOG="warn,praeco::tls=info" praeco-rs
```

Muting `praeco::tls` triggers a zero-cost `tracing::enabled!` fast path while `ServerMetrics` PQC/classical/resumed handshake counters in `/status` and `/metrics` keep counting unconditionally.

---

## 4. OpenTelemetry (`otel_log_level` & `otel_sample_ratio`)

- `telemetry_layer` uses its own `EnvFilter::new(otel_log_level)` (default `"info"` → exports `INFO`, `WARN`, `ERROR`; drops `DEBUG` and `TRACE`).
- Setting `RUST_LOG=debug` on the shell affects only `stdout` and `file_layer`—it will **not** accidentally flood Jaeger/OTLP with debug spans.
- **Important note on `otel_log_level = "warn"`:** Praeco's HTTP request root spans (`info_span!("request", ...)` in `TraceLayer` and `info_span!("trace_id", ...)` in `TraceIdLayer`) are created at level **`INFO`**. Setting `otel_log_level = "warn"` filters out those root spans. To reduce OTLP volume while preserving full HTTP request traces, keep `praeco_rs` at `info` (e.g. `otel_log_level = "warn,praeco_rs=info"`) and tune **`otel_sample_ratio`** (e.g. `0.05` or `0.1`).

---

## 5. `SIGHUP` Hot-Reload Summary

| Setting | Hot-Reloadable via `SIGHUP`? | Behavior on Change |
| :--- | :---: | :--- |
| `[[Server]].log_level` | **Yes** | Updated atomically via lock-free `ServerMetrics` gates. |
| `[Server.Layers.Logger].level` | **Yes** | Applied immediately when the rebuilt service stack swaps via `ArcSwap`. |
| `log_stdout`, `log_dir` | **No** *(startup-only)* | Logs a `warn!` noting that a process restart is required. |
| `RUST_LOG`, global `EnvFilter`, `enable_opentelemetry`, `otel_log_level` | **No** *(startup-only)* | Global `tracing` subscriber is initialized once at process start. |

---

## 6. Deployment Recipes

### File-Only Production Daemon (No Terminal ANSI Output)
```toml
log_dir = "/var/log/praeco"
log_stdout = false
log_level = "info"
```

### OTLP-Only (No Stdout, No Local Log Files)
```toml
log_stdout = false
enable_opentelemetry = true
jaeger_endpoint = "http://127.0.0.1:4317"
otel_log_level = "warn,praeco_rs=info"
otel_sample_ratio = 0.1
```

### Completely Silent (`NoSubscriber`, 0-ns Tracing Overhead, Metrics Still Active)
```toml
log_stdout = false
enable_opentelemetry = false
# log_dir omitted
```

### Quiet a High-Volume Server While Keeping Warnings & Errors
```toml
[[Server]]
name = "high_volume_proxy"
log_level = "warn"   # Suppresses INFO access & praeco::tls logs for this server (SIGHUP-reloadable)
# ...
[Server.Layers]
enabled = ["Logger", "Compression"]
[Server.Layers.Logger]
level = "error"      # Even stricter override for HTTP access logs only
```

---

## See Also
- **[Config.md](Config.md#log-directory--stdout-toggle-log_dir-log_stdout)** — Exhaustive parameter reference for `Config.toml` and `RelayConfig.toml`.
- **[opentelemetrie.md](opentelemetrie.md)** — Deep-dive into OpenTelemetry (OTLP), Jaeger, and W3C `traceparent` propagation.
