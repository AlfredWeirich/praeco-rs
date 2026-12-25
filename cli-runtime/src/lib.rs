#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! # `praeco-cli-runtime` — Shared CLI Observability & Lifecycle Bootstrap
//!
//! Shared CLI process bootstrap used by `praeco-rs` and `praeco-relay-server`:
//!
//! - **Collision-free dual stdout + rolling file logging** via [`FileFormatFields`]
//!   so `stdout_layer` and `file_layer` never share `FormattedFields<DefaultFields>`
//!   span extensions (preventing ANSI escape leaks into log files and duplicate
//!   `Span::record` values).
//! - **Zero-overhead silent mode**: when stdout, file logging, and OTLP are all
//!   disabled, installs [`tracing::subscriber::NoSubscriber`] instead of an
//!   unfiltered empty [`Registry`].
//! - **OpenTelemetry OTLP gRPC export** with configurable `AlwaysOn` vs.
//!   `ParentBased(TraceIdRatioBased)` sampling and optional W3C TraceContext
//!   propagator registration.
//! - **Graceful OS shutdown handling** (`SIGINT` / `SIGTERM` on Unix, `Ctrl+C`
//!   on non-Unix) via [`wait_for_shutdown_signal`].

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig as _;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use thiserror::Error;
use tracing::info;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::FilterExt as _;
use tracing_subscriber::layer::{Filter, SubscriberExt as _};
use tracing_subscriber::{EnvFilter, Layer as _, Registry, fmt};

/// Typed errors returned during CLI tracing or OS signal initialization.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CliRuntimeError {
    /// Failed to build the OpenTelemetry OTLP gRPC span exporter.
    #[error("failed to initialize OTLP span exporter: {source}")]
    OtlpExporter {
        /// Underlying exporter initialization error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Failed to initialize the daily rolling file appender in `dir`.
    #[error("failed to initialize rolling file appender in '{dir}': {source}")]
    FileAppender {
        /// Target log directory path.
        dir: String,
        /// Underlying rolling appender error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Failed to register the global `tracing` subscriber (for example if one
    /// was already installed in the current process).
    #[error("failed to set global tracing subscriber: {0}")]
    SetGlobalSubscriber(#[from] tracing::subscriber::SetGlobalDefaultError),

    /// Failed to register an OS shutdown signal handler.
    #[error("failed to register OS shutdown signal handler: {source}")]
    SignalHandler {
        /// Underlying I/O error from the Tokio signal subsystem.
        #[source]
        source: std::io::Error,
    },
}

/// Distinct [`fmt::FormatFields`] newtype for the file `fmt::Layer`.
///
/// Using a separate type from [`fmt::format::DefaultFields`] ensures that the
/// file layer's `FormattedFields<FileFormatFields>` span extension does not
/// collide with `stdout_layer`'s `FormattedFields<DefaultFields>` (which
/// otherwise causes `on_record` to append recorded fields twice and leaks ANSI
/// escape sequences into plain-text log files).
#[derive(Default)]
pub struct FileFormatFields(fmt::format::DefaultFields);

impl<'writer> fmt::FormatFields<'writer> for FileFormatFields {
    fn format_fields<R: tracing_subscriber::field::RecordFields>(
        &self,
        writer: fmt::format::Writer<'writer>,
        fields: R,
    ) -> std::fmt::Result {
        self.0.format_fields(writer, fields)
    }
}

/// Configuration for initializing stdout, rolling file, and OpenTelemetry OTLP
/// tracing via [`init_tracing`] or [`init_tracing_with_filter`].
#[derive(Debug, Clone)]
pub struct TracingBootstrapConfig<'a> {
    /// OpenTelemetry `service.name` resource and tracer scope (e.g. `"praeco-rs"`).
    pub service_name: &'a str,
    /// Filename prefix for daily rolling log files (e.g. `"praeco"` -> `praeco.YYYY-MM-DD.log`).
    pub file_prefix: &'a str,
    /// Optional directory for daily rolling file logs.
    pub log_dir: Option<&'a str>,
    /// Whether ANSI-formatted console logging to stdout is enabled.
    pub log_stdout: bool,
    /// Default [`EnvFilter`] directive used when `RUST_LOG` is not set.
    pub default_directive: &'a str,
    /// Whether OpenTelemetry OTLP gRPC span export is enabled.
    pub enable_otlp: bool,
    /// OTLP gRPC endpoint URL (default `"http://localhost:4317"`).
    pub otlp_endpoint: &'a str,
    /// [`EnvFilter`] directive applied to the OpenTelemetry tracing layer.
    pub otel_log_level: &'a str,
    /// Trace sampling ratio in `[0.0, 1.0]` (`1.0` selects [`Sampler::AlwaysOn`]).
    pub otel_sample_ratio: f64,
    /// Whether to install the global W3C `TraceContextPropagator` when OTLP is active.
    pub set_w3c_propagator: bool,
}

impl<'a> TracingBootstrapConfig<'a> {
    /// Creates a configuration with safe defaults (stdout enabled at `"info"`,
    /// no file logging, OTLP disabled, W3C propagator disabled).
    #[must_use]
    pub const fn new(service_name: &'a str, file_prefix: &'a str) -> Self {
        Self {
            service_name,
            file_prefix,
            log_dir: None,
            log_stdout: true,
            default_directive: "info",
            enable_otlp: false,
            otlp_endpoint: "http://localhost:4317",
            otel_log_level: "info",
            otel_sample_ratio: 1.0,
            set_w3c_propagator: false,
        }
    }

    /// Sets the optional rolling file log directory.
    #[must_use]
    pub const fn with_log_dir(mut self, log_dir: Option<&'a str>) -> Self {
        self.log_dir = log_dir;
        self
    }

    /// Enables or disables stdout console logging.
    #[must_use]
    pub const fn with_log_stdout(mut self, log_stdout: bool) -> Self {
        self.log_stdout = log_stdout;
        self
    }

    /// Sets the fallback `EnvFilter` directive when `RUST_LOG` is unset.
    #[must_use]
    pub const fn with_default_directive(mut self, directive: &'a str) -> Self {
        self.default_directive = directive;
        self
    }

    /// Configures OpenTelemetry OTLP gRPC span export.
    #[must_use]
    pub const fn with_otlp(
        mut self,
        enabled: bool,
        endpoint: &'a str,
        otel_log_level: &'a str,
        sample_ratio: f64,
    ) -> Self {
        self.enable_otlp = enabled;
        self.otlp_endpoint = endpoint;
        self.otel_log_level = otel_log_level;
        self.otel_sample_ratio = sample_ratio;
        self
    }

    /// Controls whether the global W3C `TraceContextPropagator` is installed
    /// when OTLP export is enabled.
    #[must_use]
    pub const fn with_w3c_propagator(mut self, enabled: bool) -> Self {
        self.set_w3c_propagator = enabled;
        self
    }
}

/// Active tracing background guards returned by [`init_tracing`] and
/// [`init_tracing_with_filter`].
///
/// Keep this value alive for the lifetime of the process so non-blocking file
/// logs and batched OpenTelemetry spans are flushed cleanly on shutdown.
pub struct TracingGuards {
    file_guard: Option<WorkerGuard>,
    tracer_provider: Option<SdkTracerProvider>,
}

impl TracingGuards {
    /// Returns `true` if a non-blocking rolling file appender guard is active.
    #[must_use]
    pub fn has_file_guard(&self) -> bool {
        self.file_guard.is_some()
    }

    /// Returns `true` if an OpenTelemetry [`SdkTracerProvider`] is active.
    #[must_use]
    pub fn has_tracer_provider(&self) -> bool {
        self.tracer_provider.is_some()
    }

    /// Consumes the guard bundle and returns its underlying `(WorkerGuard, SdkTracerProvider)` tuple.
    #[must_use]
    pub fn into_parts(self) -> (Option<WorkerGuard>, Option<SdkTracerProvider>) {
        (self.file_guard, self.tracer_provider)
    }

    /// Flushes and shuts down the active OpenTelemetry tracer provider (if any)
    /// and flushes the non-blocking file appender guard on drop.
    pub fn shutdown(self) {
        if let Some(provider) = self.tracer_provider {
            let _ = provider.shutdown();
        }
        drop(self.file_guard);
    }
}

/// Builds the OpenTelemetry [`Sampler`] for `sample_ratio`.
#[must_use]
fn build_sampler(sample_ratio: f64) -> Sampler {
    if (sample_ratio - 1.0).abs() < f64::EPSILON {
        Sampler::AlwaysOn
    } else {
        Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(sample_ratio)))
    }
}

type BoxedRegistryLayer = Box<dyn tracing_subscriber::Layer<Registry> + Send + Sync>;

/// Builds the optional OpenTelemetry OTLP layer and [`SdkTracerProvider`].
fn build_otlp_layer(
    cfg: &TracingBootstrapConfig<'_>,
) -> Result<(Option<BoxedRegistryLayer>, Option<SdkTracerProvider>), CliRuntimeError> {
    if !cfg.enable_otlp {
        return Ok((None, None));
    }

    let sampler = build_sampler(cfg.otel_sample_ratio);
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(cfg.otlp_endpoint)
        .build()
        .map_err(|source| CliRuntimeError::OtlpExporter {
            source: Box::new(source),
        })?;

    let resource = Resource::builder()
        .with_service_name(cfg.service_name.to_owned())
        .build();

    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_sampler(sampler)
        .with_resource(resource)
        .build();

    opentelemetry::global::set_tracer_provider(provider.clone());
    if cfg.set_w3c_propagator {
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
    }

    let tracer = provider.tracer(cfg.service_name.to_owned());
    let telemetry_filter = EnvFilter::new(cfg.otel_log_level);
    let layer = tracing_opentelemetry::layer()
        .with_tracer(tracer)
        .with_filter(telemetry_filter)
        .boxed();

    Ok((Some(layer), Some(provider)))
}

/// Builds the optional rolling file appender and non-blocking writer guard.
fn build_rolling_file_writer(
    dir: &str,
    file_prefix: &str,
) -> Result<(tracing_appender::non_blocking::NonBlocking, WorkerGuard), CliRuntimeError> {
    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(file_prefix)
        .filename_suffix("log")
        .build(dir)
        .map_err(|source| CliRuntimeError::FileAppender {
            dir: dir.to_owned(),
            source: Box::new(source),
        })?;

    Ok(tracing_appender::non_blocking(appender))
}

/// Initializes the global `tracing` subscriber using [`EnvFilter`] on stdout and
/// optional daily rolling file logs, plus optional OpenTelemetry OTLP export.
///
/// When all three sinks are disabled (`log_stdout = false`, `log_dir = None`,
/// `enable_otlp = false`), installs [`tracing::subscriber::NoSubscriber`] so all
/// callsites cache `Interest::never()` with zero span-slab allocations.
///
/// # Errors
///
/// Returns [`CliRuntimeError`] if the OTLP exporter, rolling file appender, or
/// global subscriber registration fails.
pub fn init_tracing(cfg: &TracingBootstrapConfig<'_>) -> Result<TracingGuards, CliRuntimeError> {
    let mut layers: Vec<BoxedRegistryLayer> = Vec::new();
    let (telemetry_layer, tracer_provider) = build_otlp_layer(cfg)?;
    if let Some(layer) = telemetry_layer {
        layers.push(layer);
    }

    if cfg.log_stdout {
        let console_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(cfg.default_directive));
        layers.push(fmt::layer().with_ansi(true).with_filter(console_filter).boxed());
    }

    let file_guard = if let Some(dir) = cfg.log_dir {
        let (non_blocking_appender, guard) = build_rolling_file_writer(dir, cfg.file_prefix)?;
        let file_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(cfg.default_directive));
        layers.push(
            fmt::layer()
                .fmt_fields(FileFormatFields::default())
                .with_ansi(false)
                .with_writer(non_blocking_appender)
                .with_filter(file_filter)
                .boxed(),
        );
        Some(guard)
    } else {
        None
    };

    if layers.is_empty() {
        tracing::subscriber::set_global_default(tracing::subscriber::NoSubscriber::default())?;
        return Ok(TracingGuards {
            file_guard: None,
            tracer_provider: None,
        });
    }

    let subscriber = Registry::default().with(layers);
    tracing::subscriber::set_global_default(subscriber)?;

    Ok(TracingGuards {
        file_guard,
        tracer_provider,
    })
}

/// Initializes the global `tracing` subscriber like [`init_tracing`], composing
/// `extra_filter` (via [`tracing_subscriber::filter::FilterExt::and`]) onto both the stdout and rolling file
/// [`EnvFilter`] layers.
///
/// Used by `praeco-rs` to enforce dynamic per-server `log_level` overrides on
/// top of the global `RUST_LOG` / `Config.log_level` filter.
///
/// # Errors
///
/// Returns [`CliRuntimeError`] if the OTLP exporter, rolling file appender, or
/// global subscriber registration fails.
pub fn init_tracing_with_filter<F>(
    cfg: &TracingBootstrapConfig<'_>,
    extra_filter: F,
) -> Result<TracingGuards, CliRuntimeError>
where
    F: Filter<Registry> + Clone + Send + Sync + 'static,
{
    let mut layers: Vec<BoxedRegistryLayer> = Vec::new();
    let (telemetry_layer, tracer_provider) = build_otlp_layer(cfg)?;
    if let Some(layer) = telemetry_layer {
        layers.push(layer);
    }

    if cfg.log_stdout {
        let console_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(cfg.default_directive))
            .and(extra_filter.clone());
        layers.push(fmt::layer().with_ansi(true).with_filter(console_filter).boxed());
    }

    let file_guard = if let Some(dir) = cfg.log_dir {
        let (non_blocking_appender, guard) = build_rolling_file_writer(dir, cfg.file_prefix)?;
        let file_filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(cfg.default_directive))
            .and(extra_filter);
        layers.push(
            fmt::layer()
                .fmt_fields(FileFormatFields::default())
                .with_ansi(false)
                .with_writer(non_blocking_appender)
                .with_filter(file_filter)
                .boxed(),
        );
        Some(guard)
    } else {
        None
    };

    if layers.is_empty() {
        tracing::subscriber::set_global_default(tracing::subscriber::NoSubscriber::default())?;
        return Ok(TracingGuards {
            file_guard: None,
            tracer_provider: None,
        });
    }

    let subscriber = Registry::default().with(layers);
    tracing::subscriber::set_global_default(subscriber)?;

    Ok(TracingGuards {
        file_guard,
        tracer_provider,
    })
}

/// Waits for an OS termination signal (`SIGINT` / `SIGTERM` on Unix, `Ctrl+C` on
/// non-Unix platforms) and logs a graceful shutdown message naming `service_label`.
///
/// # Errors
///
/// Returns [`CliRuntimeError::SignalHandler`] if the OS signal handler cannot be
/// registered.
#[cfg(unix)]
pub async fn wait_for_shutdown_signal(service_label: &str) -> Result<(), CliRuntimeError> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|source| CliRuntimeError::SignalHandler { source })?;

    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res.map_err(|source| CliRuntimeError::SignalHandler { source })?;
            info!("Received SIGINT (Ctrl+C). Shutting down {service_label}...");
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM. Shutting down {service_label}...");
        }
    }
    Ok(())
}

/// Waits for an OS termination signal (`Ctrl+C`) and logs a graceful shutdown
/// message naming `service_label`.
///
/// # Errors
///
/// Returns [`CliRuntimeError::SignalHandler`] if the `Ctrl+C` handler fails.
#[cfg(not(unix))]
pub async fn wait_for_shutdown_signal(service_label: &str) -> Result<(), CliRuntimeError> {
    tokio::signal::ctrl_c()
        .await
        .map_err(|source| CliRuntimeError::SignalHandler { source })?;
    info!("Shutdown signal received. Shutting down {service_label}...");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl SharedWriter {
        fn into_string(self) -> Result<String, Box<dyn std::error::Error>> {
            let bytes = self
                .0
                .lock()
                .map_err(|_| "SharedWriter mutex poisoned")?
                .clone();
            Ok(String::from_utf8(bytes)?)
        }
    }

    impl io::Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut guard = self
                .0
                .lock()
                .map_err(|_| io::Error::other("SharedWriter mutex poisoned"))?;
            guard.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> fmt::MakeWriter<'a> for SharedWriter {
        type Writer = SharedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn test_dual_fmt_layers_do_not_leak_ansi_or_duplicate_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let stdout_buf = SharedWriter::default();
        let file_buf = SharedWriter::default();

        let stdout_layer = fmt::layer().with_ansi(true).with_writer(stdout_buf.clone());
        let file_layer = fmt::layer()
            .fmt_fields(FileFormatFields::default())
            .with_ansi(false)
            .with_writer(file_buf.clone());

        let subscriber = Registry::default().with(stdout_layer).with(file_layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "cli_runtime_request",
                sni = "demo.example.test",
                route = tracing::field::Empty
            );
            let _enter = span.enter();
            tracing::Span::current().record("route", "primary-tunnel");
            tracing::info!("relayed stream");
        });

        let stdout_out = stdout_buf.into_string()?;
        let file_out = file_buf.into_string()?;

        assert_eq!(stdout_out.matches("primary-tunnel").count(), 1);
        assert_eq!(file_out.matches("route=").count(), 1);
        assert_eq!(file_out.matches("primary-tunnel").count(), 1);
        assert!(
            !file_out.contains('\x1b'),
            "file log must not contain ANSI escapes: {file_out}"
        );
        Ok(())
    }

    #[test]
    fn test_file_only_and_silent_subscribers_when_stdout_disabled()
    -> Result<(), Box<dyn std::error::Error>> {
        let stdout_buf = SharedWriter::default();
        let file_buf = SharedWriter::default();
        let log_stdout = false;

        let stdout_layer =
            log_stdout.then(|| fmt::layer().with_ansi(true).with_writer(stdout_buf.clone()));
        let file_layer = Some(
            fmt::layer()
                .fmt_fields(FileFormatFields::default())
                .with_ansi(false)
                .with_writer(file_buf.clone()),
        );

        let subscriber = Registry::default().with(stdout_layer).with(file_layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(sni = "silent.example.test", "file-only event");
        });

        assert!(
            stdout_buf.into_string()?.is_empty(),
            "stdout must receive nothing when log_stdout = false"
        );
        let file_out = file_buf.into_string()?;
        assert!(file_out.contains("file-only event"), "file: {file_out}");
        assert!(
            !file_out.contains('\x1b'),
            "file log must not contain ANSI escapes: {file_out}"
        );

        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            let span = tracing::info_span!("silent_span");
            assert!(span.is_disabled());
            assert!(!tracing::enabled!(tracing::Level::ERROR));
        });
        Ok(())
    }

    #[test]
    fn test_bootstrap_config_builder_and_sampler_selection() {
        let cfg = TracingBootstrapConfig::new("praeco-rs", "praeco")
            .with_log_dir(Some("/var/log/praeco"))
            .with_log_stdout(false)
            .with_default_directive("warn")
            .with_otlp(true, "http://127.0.0.1:4317", "debug", 0.25)
            .with_w3c_propagator(true);

        assert_eq!(cfg.service_name, "praeco-rs");
        assert_eq!(cfg.file_prefix, "praeco");
        assert_eq!(cfg.log_dir, Some("/var/log/praeco"));
        assert!(!cfg.log_stdout);
        assert_eq!(cfg.default_directive, "warn");
        assert!(cfg.enable_otlp);
        assert_eq!(cfg.otlp_endpoint, "http://127.0.0.1:4317");
        assert_eq!(cfg.otel_log_level, "debug");
        assert!((cfg.otel_sample_ratio - 0.25).abs() < f64::EPSILON);
        assert!(cfg.set_w3c_propagator);

        assert!(matches!(build_sampler(1.0), Sampler::AlwaysOn));
        assert!(matches!(build_sampler(0.5), Sampler::ParentBased(_)));
    }
}

#[cfg(test)]
mod error_trait_tests {
    fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn all_domain_errors_are_std_error_send_sync_static() {
        assert_error_bounds::<crate::CliRuntimeError>();
    }
}
