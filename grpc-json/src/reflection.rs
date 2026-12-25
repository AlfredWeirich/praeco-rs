//! Dual-version (`grpc.reflection.v1` with automatic `v1alpha` fallback) gRPC Server
//! Reflection discovery client and thread-safe TTL / stale-while-revalidate schema cache.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::Uri;
use prost::Message;
use prost_reflect::DescriptorPool;
use tokio::sync::{Mutex, RwLock};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
use tonic_reflection::pb::v1 as refl_v1;
use tonic_reflection::pb::v1alpha as refl_v1alpha;

/// Default maximum number of services accepted from a single gRPC reflection endpoint.
pub const DEFAULT_MAX_REFLECTION_SERVICES: usize = 256;

/// Default maximum number of distinct `FileDescriptorProto` files accepted from a single
/// gRPC reflection endpoint.
pub const DEFAULT_MAX_DESCRIPTOR_FILES: usize = 1024;

const REFLECTION_CHANNEL_CAPACITY: usize = 16;

/// Source for a TLS CA certificate, client certificate, or client private key in PEM format.
#[derive(Debug, Clone)]
pub enum PemInput {
    /// Load PEM bytes from a filesystem path on demand.
    Path(PathBuf),
    /// Use pre-loaded in-memory PEM bytes (e.g. Kubernetes Secrets, Vault, env vars).
    Bytes(Vec<u8>),
}

impl PemInput {
    /// Creates a [`PemInput::Path`] from any path-like value.
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self::Path(path.into())
    }

    /// Creates a [`PemInput::Bytes`] from an owned byte buffer.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(bytes.into())
    }

    async fn load(&self, label: &'static str) -> Result<Vec<u8>, ReflectionError> {
        match self {
            Self::Path(path) => {
                let bytes = tokio::fs::read(path).await.map_err(|source| {
                    ReflectionError::PemRead {
                        label,
                        path: path.display().to_string(),
                        source,
                    }
                })?;
                if bytes.is_empty() {
                    return Err(ReflectionError::EmptyPem {
                        label,
                        location: path.display().to_string(),
                    });
                }
                Ok(bytes)
            }
            Self::Bytes(bytes) => {
                if bytes.is_empty() {
                    return Err(ReflectionError::EmptyPem {
                        label,
                        location: "<in-memory>".to_string(),
                    });
                }
                Ok(bytes.clone())
            }
        }
    }
}

/// Controls which gRPC Server Reflection protocol version(s) [`fetch_descriptor_pool`] probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReflectionVersionPolicy {
    /// Probe `grpc.reflection.v1.ServerReflection` first and fall back to
    /// `grpc.reflection.v1alpha.ServerReflection` if the server returns `UNIMPLEMENTED`.
    #[default]
    V1WithV1AlphaFallback,
    /// Only use `grpc.reflection.v1.ServerReflection`.
    V1Only,
    /// Only use `grpc.reflection.v1alpha.ServerReflection`.
    V1AlphaOnly,
}

/// Configuration for connecting to an upstream gRPC Server Reflection endpoint.
#[derive(Debug, Clone)]
pub struct ReflectionClientConfig {
    /// TCP/TLS connect timeout (default: 5 seconds).
    pub connect_timeout: Duration,
    /// Per-RPC timeout for reflection stream operations (default: 10 seconds).
    pub request_timeout: Duration,
    /// Optional TCP keepalive interval (default: `Some(60s)`).
    pub tcp_keepalive: Option<Duration>,
    /// Optional HTTP/2 keepalive interval (default: `Some(30s)`).
    pub http2_keepalive_interval: Option<Duration>,
    /// Optional custom root CA PEM used for `https://` reflection targets.
    pub root_ca: Option<PemInput>,
    /// Optional mTLS client identity `(client_cert_pem, client_key_pem)`.
    pub client_identity: Option<(PemInput, PemInput)>,
    /// Optional TLS SNI / domain override (defaults to the target URI host).
    pub domain_name: Option<String>,
    /// Reflection protocol version probing policy (default: `V1WithV1AlphaFallback`).
    pub version_policy: ReflectionVersionPolicy,
    /// Upper bound on discovered services (default: `256`).
    pub max_services: usize,
    /// Upper bound on deduplicated `FileDescriptorProto` files (default: `1024`).
    pub max_descriptor_files: usize,
}

impl Default for ReflectionClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            tcp_keepalive: Some(Duration::from_secs(60)),
            http2_keepalive_interval: Some(Duration::from_secs(30)),
            root_ca: None,
            client_identity: None,
            domain_name: None,
            version_policy: ReflectionVersionPolicy::V1WithV1AlphaFallback,
            max_services: DEFAULT_MAX_REFLECTION_SERVICES,
            max_descriptor_files: DEFAULT_MAX_DESCRIPTOR_FILES,
        }
    }
}

/// Typed domain error returned by gRPC Server Reflection discovery and TLS setup.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReflectionError {
    /// Failed to construct a valid Tonic endpoint URI.
    #[error("Invalid gRPC reflection endpoint '{target}': {reason}")]
    InvalidEndpoint {
        /// Target URI string.
        target: String,
        /// Underlying parser/transport error.
        reason: String,
    },

    /// Failed to read a configured PEM file from disk.
    #[error("Failed to read {label} '{path}': {source}")]
    PemRead {
        /// Human-readable description of the PEM artifact.
        label: &'static str,
        /// Filesystem path that failed to read.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Configured PEM file or slice was empty.
    #[error("{label} '{location}' is empty")]
    EmptyPem {
        /// Human-readable description of the PEM artifact.
        label: &'static str,
        /// Path or `<in-memory>`.
        location: String,
    },

    /// Failed to configure TLS or connect to the upstream gRPC endpoint.
    #[error("gRPC reflection transport error: {0}")]
    Transport(#[from] tonic::transport::Error),

    /// Upstream gRPC Server Reflection RPC returned a non-OK status.
    #[error("gRPC reflection RPC failed: {0}")]
    RpcStatus(#[from] tonic::Status),

    /// Internal channel closed unexpectedly while driving a bidirectional reflection stream.
    #[error("gRPC reflection request stream closed unexpectedly")]
    StreamClosed,

    /// Upstream advertised more services than `max_services`.
    #[error("gRPC reflection returned too many services ({count} > max {max})")]
    TooManyServices {
        /// Number of services advertised by the server.
        count: usize,
        /// Configured upper bound.
        max: usize,
    },

    /// Upstream returned more unique `FileDescriptorProto` files than `max_descriptor_files`.
    #[error("gRPC reflection exceeded maximum descriptor file limit ({max})")]
    TooManyDescriptorFiles {
        /// Configured upper bound.
        max: usize,
    },

    /// Failed to decode a `FileDescriptorProto` returned by reflection.
    #[error("Failed to decode FileDescriptorProto: {0}")]
    DescriptorDecode(#[from] prost::DecodeError),

    /// Failed to register a decoded `FileDescriptorProto` in [`DescriptorPool`].
    #[error("Failed to add FileDescriptorProto to DescriptorPool: {0}")]
    DescriptorPool(#[from] prost_reflect::DescriptorError),
}

async fn connect_reflection_channel(
    backend_uri: &Uri,
    config: &ReflectionClientConfig,
) -> Result<Channel, ReflectionError> {
    let host = backend_uri.host().unwrap_or("localhost");
    let scheme = backend_uri.scheme_str().unwrap_or("http");
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = backend_uri.port_u16().unwrap_or(default_port);

    let target = format!("{scheme}://{host}:{port}");
    let mut endpoint = Channel::from_shared(target.clone())
        .map_err(|e| ReflectionError::InvalidEndpoint {
            target: target.clone(),
            reason: e.to_string(),
        })?
        .connect_timeout(config.connect_timeout)
        .timeout(config.request_timeout);

    if let Some(ka) = config.tcp_keepalive {
        endpoint = endpoint.tcp_keepalive(Some(ka));
    }
    if let Some(h2_ka) = config.http2_keepalive_interval {
        endpoint = endpoint.http2_keep_alive_interval(h2_ka);
    }

    if scheme == "https" {
        let default_domain = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let domain = config.domain_name.as_deref().unwrap_or(default_domain);
        let mut tls = ClientTlsConfig::new().domain_name(domain);

        if let Some(ca_input) = &config.root_ca {
            let pem = ca_input.load("root CA certificate").await?;
            tls = tls.ca_certificate(Certificate::from_pem(pem));
        }

        if let Some((cert_input, key_input)) = &config.client_identity {
            let cert_pem = cert_input.load("client certificate").await?;
            let key_pem = key_input.load("client key").await?;
            tls = tls.identity(Identity::from_pem(cert_pem, key_pem));
        }

        endpoint = endpoint.tls_config(tls)?;
    }

    Ok(endpoint.connect().await?)
}

async fn fetch_via_v1(
    channel: Channel,
    max_services: usize,
    max_descriptor_files: usize,
) -> Result<Arc<DescriptorPool>, ReflectionError> {
    let mut client = refl_v1::server_reflection_client::ServerReflectionClient::new(channel);
    let (tx, rx) = tokio::sync::mpsc::channel(REFLECTION_CHANNEL_CAPACITY);

    tx.send(refl_v1::ServerReflectionRequest {
        host: String::new(),
        message_request: Some(refl_v1::server_reflection_request::MessageRequest::ListServices(
            String::new(),
        )),
    })
    .await
    .map_err(|_| ReflectionError::StreamClosed)?;

    let response = client
        .server_reflection_info(tonic::Request::new(ReceiverStream::new(rx)))
        .await?;
    let mut response_stream = response.into_inner();

    let mut services = Vec::new();
    let mut seen_services = HashSet::new();

    let Some(res) = response_stream.message().await? else {
        return Err(ReflectionError::StreamClosed);
    };
    match res.message_response {
        Some(refl_v1::server_reflection_response::MessageResponse::ListServicesResponse(
            list_res,
        )) => {
            if list_res.service.len() > max_services {
                return Err(ReflectionError::TooManyServices {
                    count: list_res.service.len(),
                    max: max_services,
                });
            }
            for svc in list_res.service {
                if !svc.name.starts_with("grpc.reflection") && seen_services.insert(svc.name.clone())
                {
                    services.push(svc.name);
                }
            }
        }
        Some(refl_v1::server_reflection_response::MessageResponse::ErrorResponse(err)) => {
            return Err(ReflectionError::RpcStatus(tonic::Status::new(
                tonic::Code::from_i32(err.error_code),
                err.error_message,
            )));
        }
        _ => return Err(ReflectionError::StreamClosed),
    }

    let mut pool = DescriptorPool::new();
    let mut seen_files: HashSet<Vec<u8>> = HashSet::new();

    for service_name in services {
        tx.send(refl_v1::ServerReflectionRequest {
            host: String::new(),
            message_request: Some(
                refl_v1::server_reflection_request::MessageRequest::FileContainingSymbol(
                    service_name,
                ),
            ),
        })
        .await
        .map_err(|_| ReflectionError::StreamClosed)?;

        let Some(res) = response_stream.message().await? else {
            return Err(ReflectionError::StreamClosed);
        };
        match res.message_response {
            Some(
                refl_v1::server_reflection_response::MessageResponse::FileDescriptorResponse(
                    fd_res,
                ),
            ) => {
                for fd_bytes in fd_res.file_descriptor_proto {
                    let raw_slice: &[u8] = fd_bytes.as_ref();
                    if seen_files.contains(raw_slice) {
                        continue;
                    }
                    if seen_files.len() >= max_descriptor_files {
                        return Err(ReflectionError::TooManyDescriptorFiles {
                            max: max_descriptor_files,
                        });
                    }
                    seen_files.insert(raw_slice.to_vec());
                    let fd_proto =
                        prost_reflect::prost_types::FileDescriptorProto::decode(raw_slice)?;
                    pool.add_file_descriptor_proto(fd_proto)?;
                }
            }
            Some(refl_v1::server_reflection_response::MessageResponse::ErrorResponse(err)) => {
                return Err(ReflectionError::RpcStatus(tonic::Status::new(
                    tonic::Code::from_i32(err.error_code),
                    err.error_message,
                )));
            }
            _ => return Err(ReflectionError::StreamClosed),
        }
    }
    drop(tx);

    Ok(Arc::new(pool))
}

async fn fetch_via_v1alpha(
    channel: Channel,
    max_services: usize,
    max_descriptor_files: usize,
) -> Result<Arc<DescriptorPool>, ReflectionError> {
    let mut client = refl_v1alpha::server_reflection_client::ServerReflectionClient::new(channel);
    let (tx, rx) = tokio::sync::mpsc::channel(REFLECTION_CHANNEL_CAPACITY);

    tx.send(refl_v1alpha::ServerReflectionRequest {
        host: String::new(),
        message_request: Some(
            refl_v1alpha::server_reflection_request::MessageRequest::ListServices(String::new()),
        ),
    })
    .await
    .map_err(|_| ReflectionError::StreamClosed)?;

    let response = client
        .server_reflection_info(tonic::Request::new(ReceiverStream::new(rx)))
        .await?;
    let mut response_stream = response.into_inner();

    let mut services = Vec::new();
    let mut seen_services = HashSet::new();

    let Some(res) = response_stream.message().await? else {
        return Err(ReflectionError::StreamClosed);
    };
    match res.message_response {
        Some(
            refl_v1alpha::server_reflection_response::MessageResponse::ListServicesResponse(
                list_res,
            ),
        ) => {
            if list_res.service.len() > max_services {
                return Err(ReflectionError::TooManyServices {
                    count: list_res.service.len(),
                    max: max_services,
                });
            }
            for svc in list_res.service {
                if !svc.name.starts_with("grpc.reflection") && seen_services.insert(svc.name.clone())
                {
                    services.push(svc.name);
                }
            }
        }
        Some(refl_v1alpha::server_reflection_response::MessageResponse::ErrorResponse(err)) => {
            return Err(ReflectionError::RpcStatus(tonic::Status::new(
                tonic::Code::from_i32(err.error_code),
                err.error_message,
            )));
        }
        _ => return Err(ReflectionError::StreamClosed),
    }

    let mut pool = DescriptorPool::new();
    let mut seen_files: HashSet<Vec<u8>> = HashSet::new();

    for service_name in services {
        tx.send(refl_v1alpha::ServerReflectionRequest {
            host: String::new(),
            message_request: Some(
                refl_v1alpha::server_reflection_request::MessageRequest::FileContainingSymbol(
                    service_name,
                ),
            ),
        })
        .await
        .map_err(|_| ReflectionError::StreamClosed)?;

        let Some(res) = response_stream.message().await? else {
            return Err(ReflectionError::StreamClosed);
        };
        match res.message_response {
            Some(
                refl_v1alpha::server_reflection_response::MessageResponse::FileDescriptorResponse(
                    fd_res,
                ),
            ) => {
                for fd_bytes in fd_res.file_descriptor_proto {
                    let raw_slice: &[u8] = fd_bytes.as_ref();
                    if seen_files.contains(raw_slice) {
                        continue;
                    }
                    if seen_files.len() >= max_descriptor_files {
                        return Err(ReflectionError::TooManyDescriptorFiles {
                            max: max_descriptor_files,
                        });
                    }
                    seen_files.insert(raw_slice.to_vec());
                    let fd_proto =
                        prost_reflect::prost_types::FileDescriptorProto::decode(raw_slice)?;
                    pool.add_file_descriptor_proto(fd_proto)?;
                }
            }
            Some(
                refl_v1alpha::server_reflection_response::MessageResponse::ErrorResponse(err),
            ) => {
                return Err(ReflectionError::RpcStatus(tonic::Status::new(
                    tonic::Code::from_i32(err.error_code),
                    err.error_message,
                )));
            }
            _ => return Err(ReflectionError::StreamClosed),
        }
    }
    drop(tx);

    Ok(Arc::new(pool))
}

/// Connects to `backend_uri` and fetches a complete [`DescriptorPool`] via gRPC Server
/// Reflection (`grpc.reflection.v1` with automatic `v1alpha` fallback by default).
///
/// # Errors
///
/// Returns a [`ReflectionError`] if PEM loading, TLS setup, connection, reflection RPC,
/// DoS limit checks, or Protobuf descriptor decoding fails.
pub async fn fetch_descriptor_pool(
    backend_uri: &Uri,
    config: &ReflectionClientConfig,
) -> Result<Arc<DescriptorPool>, ReflectionError> {
    let channel = connect_reflection_channel(backend_uri, config).await?;
    let max_services = config.max_services.max(1);
    let max_files = config.max_descriptor_files.max(1);

    match config.version_policy {
        ReflectionVersionPolicy::V1Only => fetch_via_v1(channel, max_services, max_files).await,
        ReflectionVersionPolicy::V1AlphaOnly => {
            fetch_via_v1alpha(channel, max_services, max_files).await
        }
        ReflectionVersionPolicy::V1WithV1AlphaFallback => {
            match fetch_via_v1(channel.clone(), max_services, max_files).await {
                Ok(pool) => Ok(pool),
                Err(ReflectionError::RpcStatus(status))
                    if status.code() == tonic::Code::Unimplemented =>
                {
                    tracing::debug!(
                        target = %backend_uri,
                        "gRPC reflection v1 returned UNIMPLEMENTED; falling back to v1alpha"
                    );
                    fetch_via_v1alpha(channel, max_services, max_files).await
                }
                Err(other) => Err(other),
            }
        }
    }
}

/// Cached [`DescriptorPool`] snapshot with creation timestamp for TTL checks.
#[derive(Debug, Clone)]
pub struct CachedDescriptorPool {
    /// Compiled Protobuf schema pool.
    pub pool: Arc<DescriptorPool>,
    /// Timestamp when the pool was fetched or seeded.
    pub created_at: Instant,
}

/// Thread-safe gRPC Server Reflection schema cache supporting TTL expiration,
/// single-flight refresh locking, and *stale-while-revalidate* resilience on transient
/// upstream reflection failures.
#[derive(Debug)]
pub struct ReflectionSchemaCache {
    ttl: Duration,
    cached: RwLock<Option<CachedDescriptorPool>>,
    refresh_lock: Mutex<()>,
}

impl ReflectionSchemaCache {
    /// Creates an empty [`ReflectionSchemaCache`] with the given `ttl`.
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            cached: RwLock::new(None),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Creates a [`ReflectionSchemaCache`] pre-seeded with an existing [`DescriptorPool`].
    pub fn with_seed(ttl: Duration, pool: Arc<DescriptorPool>) -> Self {
        Self {
            ttl,
            cached: RwLock::new(Some(CachedDescriptorPool {
                pool,
                created_at: Instant::now(),
            })),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Returns a fresh [`DescriptorPool`], refreshing from `backend_uri` when empty or expired.
    ///
    /// - **Fast path:** Lock-free read when the cached pool is within `ttl`.
    /// - **Stale-while-revalidate:** When expired and a stale pool is available, concurrent
    ///   callers immediately receive the stale pool instead of blocking behind the refresh lock,
    ///   and if the refresh RPC fails, the stale pool is returned cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`ReflectionError`] only when no cached/stale pool exists and fetching fails.
    pub async fn get_or_refresh(
        &self,
        backend_uri: &Uri,
        config: &ReflectionClientConfig,
    ) -> Result<Arc<DescriptorPool>, ReflectionError> {
        let stale_pool = {
            let guard = self.cached.read().await;
            if let Some(entry) = &*guard {
                if entry.created_at.elapsed() < self.ttl {
                    return Ok(Arc::clone(&entry.pool));
                }
                Some(Arc::clone(&entry.pool))
            } else {
                None
            }
        };

        let fetch_guard_opt = if stale_pool.is_some() {
            self.refresh_lock.try_lock().ok()
        } else {
            Some(self.refresh_lock.lock().await)
        };

        if let Some(_fetch_guard) = fetch_guard_opt {
            {
                let guard = self.cached.read().await;
                if let Some(entry) = &*guard
                    && entry.created_at.elapsed() < self.ttl
                {
                    return Ok(Arc::clone(&entry.pool));
                }
            }

            match fetch_descriptor_pool(backend_uri, config).await {
                Ok(new_pool) => {
                    let mut write_guard = self.cached.write().await;
                    *write_guard = Some(CachedDescriptorPool {
                        pool: Arc::clone(&new_pool),
                        created_at: Instant::now(),
                    });
                    Ok(new_pool)
                }
                Err(err) => {
                    if let Some(stale) = stale_pool {
                        tracing::warn!(
                            target = %backend_uri,
                            error = %err,
                            "Using stale gRPC reflection schema after upstream refresh failure"
                        );
                        Ok(stale)
                    } else {
                        Err(err)
                    }
                }
            }
        } else if let Some(stale) = stale_pool {
            Ok(stale)
        } else {
            fetch_descriptor_pool(backend_uri, config).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_fetch_descriptor_pool_fail_closed_missing_ca_and_empty_pem() {
        let uri: Uri = "https://127.0.0.1:50051".parse().unwrap();

        let cfg_missing = ReflectionClientConfig {
            root_ca: Some(PemInput::from_path("/nonexistent/ca_file_99999.pem")),
            ..Default::default()
        };
        let err = fetch_descriptor_pool(&uri, &cfg_missing).await.unwrap_err();
        assert!(matches!(
            err,
            ReflectionError::PemRead {
                label: "root CA certificate",
                ..
            }
        ));

        let cfg_empty = ReflectionClientConfig {
            root_ca: Some(PemInput::from_bytes(Vec::new())),
            ..Default::default()
        };
        let err_empty = fetch_descriptor_pool(&uri, &cfg_empty).await.unwrap_err();
        assert!(matches!(
            err_empty,
            ReflectionError::EmptyPem {
                label: "root CA certificate",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn test_reflection_schema_cache_returns_seeded_and_falls_back_to_stale() {
        let seed = Arc::new(DescriptorPool::new());
        let cache = ReflectionSchemaCache::with_seed(Duration::from_secs(60), Arc::clone(&seed));
        let uri: Uri = "http://127.0.0.1:1".parse().unwrap();
        let cfg = ReflectionClientConfig {
            connect_timeout: Duration::from_millis(50),
            request_timeout: Duration::from_millis(50),
            ..Default::default()
        };

        // Fast path returns seeded pool without network call
        let got = cache.get_or_refresh(&uri, &cfg).await.unwrap();
        assert!(Arc::ptr_eq(&got, &seed));

        // Zero TTL forces refresh attempt against closed port -> falls back to stale pool cleanly
        let stale_cache = ReflectionSchemaCache::with_seed(Duration::ZERO, Arc::clone(&seed));
        let fallback = stale_cache.get_or_refresh(&uri, &cfg).await.unwrap();
        assert!(Arc::ptr_eq(&fallback, &seed));
    }

    #[tokio::test]
    async fn test_reflection_error_response_triggers_v1_to_v1alpha_fallback() {
        use tokio_stream::StreamExt;
        use tonic::transport::Server;

        struct V1UnimplementedError;
        #[tonic::async_trait]
        impl refl_v1::server_reflection_server::ServerReflection for V1UnimplementedError {
            type ServerReflectionInfoStream = tokio_stream::wrappers::ReceiverStream<
                Result<refl_v1::ServerReflectionResponse, tonic::Status>,
            >;

            async fn server_reflection_info(
                &self,
                request: tonic::Request<tonic::Streaming<refl_v1::ServerReflectionRequest>>,
            ) -> Result<tonic::Response<Self::ServerReflectionInfoStream>, tonic::Status> {
                let mut inbound = request.into_inner();
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                tokio::spawn(async move {
                    if inbound.next().await.is_some() {
                        let _ = tx
                            .send(Ok(refl_v1::ServerReflectionResponse {
                                valid_host: String::new(),
                                original_request: None,
                                message_response: Some(
                                    refl_v1::server_reflection_response::MessageResponse::ErrorResponse(
                                        refl_v1::ErrorResponse {
                                            error_code: tonic::Code::Unimplemented as i32,
                                            error_message: "v1 disabled".to_string(),
                                        },
                                    ),
                                ),
                            }))
                            .await;
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }
        }

        struct V1AlphaOk;
        #[tonic::async_trait]
        impl refl_v1alpha::server_reflection_server::ServerReflection for V1AlphaOk {
            type ServerReflectionInfoStream = tokio_stream::wrappers::ReceiverStream<
                Result<refl_v1alpha::ServerReflectionResponse, tonic::Status>,
            >;

            async fn server_reflection_info(
                &self,
                request: tonic::Request<tonic::Streaming<refl_v1alpha::ServerReflectionRequest>>,
            ) -> Result<tonic::Response<Self::ServerReflectionInfoStream>, tonic::Status> {
                let mut inbound = request.into_inner();
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                tokio::spawn(async move {
                    if let Some(Ok(req)) = inbound.next().await {
                        let msg = match req.message_request {
                            Some(refl_v1alpha::server_reflection_request::MessageRequest::ListServices(_)) => {
                                refl_v1alpha::server_reflection_response::MessageResponse::ListServicesResponse(
                                    refl_v1alpha::ListServiceResponse {
                                        service: vec![refl_v1alpha::ServiceResponse {
                                            name: "demo.AlphaSvc".to_string(),
                                        }],
                                    },
                                )
                            }
                            _ => return,
                        };
                        let _ = tx
                            .send(Ok(refl_v1alpha::ServerReflectionResponse {
                                valid_host: String::new(),
                                original_request: None,
                                message_response: Some(msg),
                            }))
                            .await;
                    }
                    if inbound.next().await.is_some() {
                        let file = prost_reflect::prost_types::FileDescriptorProto {
                            name: Some("alpha.proto".into()),
                            package: Some("demo".into()),
                            syntax: Some("proto3".into()),
                            service: vec![prost_reflect::prost_types::ServiceDescriptorProto {
                                name: Some("AlphaSvc".into()),
                                ..Default::default()
                            }],
                            ..Default::default()
                        };
                        let _ = tx
                            .send(Ok(refl_v1alpha::ServerReflectionResponse {
                                valid_host: String::new(),
                                original_request: None,
                                message_response: Some(
                                    refl_v1alpha::server_reflection_response::MessageResponse::FileDescriptorResponse(
                                        refl_v1alpha::FileDescriptorResponse {
                                            file_descriptor_proto: vec![file.encode_to_vec()],
                                        },
                                    ),
                                ),
                            }))
                            .await;
                    }
                });
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(
                    refl_v1::server_reflection_server::ServerReflectionServer::new(
                        V1UnimplementedError,
                    ),
                )
                .add_service(
                    refl_v1alpha::server_reflection_server::ServerReflectionServer::new(V1AlphaOk),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        let uri: Uri = format!("http://{addr}").parse().unwrap();
        let cfg = ReflectionClientConfig {
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let pool = fetch_descriptor_pool(&uri, &cfg).await.unwrap();
        assert!(pool.get_service_by_name("demo.AlphaSvc").is_some());
        server.abort();
    }
}
