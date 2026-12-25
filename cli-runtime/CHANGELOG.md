# Changelog

All notable changes to `praeco-cli-runtime` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this crate follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added
- Initial release of `praeco-cli-runtime` deduplicating CLI observability and signal handling between `praeco-rs` and `praeco-relay-server`:
  - `FileFormatFields` newtype preventing ANSI escape leaks and duplicate span-field recording between stdout and daily rolling file layers.
  - `TracingBootstrapConfig`, `TracingGuards`, `init_tracing`, and `init_tracing_with_filter` with automatic `NoSubscriber` silent-mode fast path and OpenTelemetry OTLP gRPC export (`AlwaysOn` vs. `ParentBased(TraceIdRatioBased)` sampling + optional W3C `TraceContextPropagator`).
  - `wait_for_shutdown_signal` for graceful `SIGINT`/`SIGTERM` shutdown.
  - Typed `CliRuntimeError` (`#[non_exhaustive]`).
