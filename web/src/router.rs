//! Composable HTTP router ([`WebRouter`]), Axum-style typed extractors, and
//! automatic WAF/RBAC rule derivation.
//!
//! ## Highlights
//!
//! - **Composable handlers:** Write plain `async fn`s accepting 0–6 extractors
//!   ([`State<S>`], [`Query<T>`], [`Path<T>`], [`PathParams`], [`Json<T>`], [`TraceId`],
//!   [`UserRoles`], [`ClientOids`], [`ClientSan`], `JwtClaims` *(feature `jwt`)*, or raw
//!   `Request<WebBody>`) and returning any [`IntoResponse`] value (`Json<T>`,
//!   `String`, `&'static str`, `StatusCode`, `(StatusCode, T)`, `Result<T, E>`, ...).
//! - **Compile-time-safe app state (`State<S>`, `FromRef<T>`):** Attach shared
//!   state once via [`WebRouter::with_state`] so pure `async fn` handlers receive
//!   cloned sub-states with zero per-request `Extensions` / `TypeId` overhead.
//! - **Single source of truth for WAF & RBAC rules:** Every registered route records
//!   its allowlist rule automatically (or via `*_with_waf`) in [`WebRouter::allowed_pathes`],
//!   and routes registered with `*_with_roles` populate [`WebRouter::rbac_rules`].

use std::collections::HashMap;
use std::fmt::Display;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use serde::{Serialize, de::DeserializeOwned};

#[cfg(feature = "jwt")]
use common::Claims;

use crate::error::{BoxedWebService, MappedWebService, WebBody, WebError};
use crate::identity::{
    OidCertExtension, SanCertExtension, UserRole, extract_user_roles_from_extensions,
};
use crate::policy::AllowedPathes;
use crate::service::BoxCloneSyncServiceExt;

type BoxHandlerFuture = Pin<Box<dyn Future<Output = Result<Response<WebBody>, WebError>> + Send>>;
type BoxedStatefulHandler<S> = Arc<dyn Fn(Request<WebBody>, S) -> BoxHandlerFuture + Send + Sync>;

/// Boxed future returned by asynchronous request extractors ([`FromRequest`]).
pub type BoxExtractFuture<T> = Pin<Box<dyn Future<Output = Result<T, ExtractError>> + Send>>;

/// Errors returned when constructing or registering routes on a [`WebRouter`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WebRouterError {
    /// Failed to insert a route pattern into the underlying `matchit` radix tree.
    #[error("invalid route '{path}': {source}")]
    InvalidRoute {
        /// The route path that failed validation.
        path: String,
        /// Underlying `matchit` error.
        #[source]
        source: matchit::InsertError,
    },
}

// ============================================================================
//  Rejections & Responses
// ============================================================================

/// HTTP error response returned when a request extractor rejects client input.
#[derive(Debug, Clone)]
pub struct Rejection {
    status: StatusCode,
    message: String,
}

impl Rejection {
    /// Creates a new rejection with the given HTTP status code and plain-text message.
    #[must_use]
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    /// Returns the HTTP status code of this rejection.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the plain-text rejection message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Error produced during request extraction.
///
/// Separates client-facing HTTP [`Rejection`]s (e.g. `400 Bad Request`) from
/// transport/middleware [`WebError`]s (e.g. `413 Payload Too Large`).
#[derive(Debug)]
pub enum ExtractError {
    /// Client-facing HTTP rejection converted directly into a response.
    Rejection(Rejection),
    /// Server/transport error propagated back up the Tower stack.
    Server(WebError),
}

impl From<Rejection> for ExtractError {
    fn from(value: Rejection) -> Self {
        Self::Rejection(value)
    }
}

impl From<WebError> for ExtractError {
    fn from(value: WebError) -> Self {
        Self::Server(value)
    }
}

/// Converts a handler's return value into an HTTP response.
pub trait IntoResponse {
    /// Converts `self` into a [`Response<WebBody>`] or propagates a [`WebError`].
    fn into_response(self) -> Result<Response<WebBody>, WebError>;
}

impl IntoResponse for Response<WebBody> {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        Ok(self)
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        Err(self)
    }
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        text_response(self.status, self.message)
    }
}

impl IntoResponse for ExtractError {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        match self {
            Self::Rejection(r) => r.into_response(),
            Self::Server(e) => Err(e),
        }
    }
}

impl IntoResponse for &'static str {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        text_response(StatusCode::OK, Bytes::from_static(self.as_bytes()))
    }
}

impl IntoResponse for String {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        text_response(StatusCode::OK, self)
    }
}

impl IntoResponse for StatusCode {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        let body = Empty::<Bytes>::new().map_err(WebError::from).boxed();
        Response::builder()
            .status(self)
            .body(body)
            .map_err(|e| WebError::Other(e.to_string()))
    }
}

impl<T: IntoResponse> IntoResponse for (StatusCode, T) {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        let mut resp = self.1.into_response()?;
        *resp.status_mut() = self.0;
        Ok(resp)
    }
}

impl<T: IntoResponse, E: IntoResponse> IntoResponse for Result<T, E> {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        match self {
            Ok(v) => v.into_response(),
            Err(e) => e.into_response(),
        }
    }
}

/// Builds a plain-text HTTP response without panicking.
///
/// # Errors
///
/// Returns [`WebError::Other`] if HTTP response construction fails.
pub fn text_response(
    status: StatusCode,
    body: impl Into<Bytes>,
) -> Result<Response<WebBody>, WebError> {
    let boxed = Full::new(body.into()).map_err(WebError::from).boxed();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(boxed)
        .map_err(|e| WebError::Other(e.to_string()))
}

/// Builds a JSON HTTP response from any `serde::Serialize` payload.
///
/// # Errors
///
/// Returns [`WebError::Other`] if JSON serialization or response construction fails.
pub fn json_response<T: Serialize>(
    status: StatusCode,
    payload: &T,
) -> Result<Response<WebBody>, WebError> {
    let bytes = serde_json::to_vec(payload).map_err(|e| WebError::Other(e.to_string()))?;
    let boxed = Full::new(Bytes::from(bytes))
        .map_err(WebError::from)
        .boxed();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(boxed)
        .map_err(|e| WebError::Other(e.to_string()))
}

fn build_text_response_with_header(
    status: StatusCode,
    body: &'static str,
    header_name: header::HeaderName,
    header_val: &str,
) -> Result<Response<WebBody>, WebError> {
    let boxed = Full::new(Bytes::from_static(body.as_bytes()))
        .map_err(WebError::from)
        .boxed();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header_name, header_val)
        .body(boxed)
        .map_err(|e| WebError::Other(e.to_string()))
}

// ============================================================================
//  Request Extractors
// ============================================================================

/// Extracts a typed value from the non-body parts of an incoming request
/// (URI, query string, headers, extensions) or shared router state `S`
/// without consuming the body.
pub trait FromRequestParts<S = ()>: Sized {
    /// Extracts `Self` from `req` and `state`, or returns a [`Rejection`].
    fn from_request_parts(req: &Request<WebBody>, state: &S) -> Result<Self, Rejection>;
}

/// Extracts a typed value from an incoming request (and shared router state `S`),
/// optionally consuming the body.
///
/// Always placed as the **last** argument in multi-argument handlers.
pub trait FromRequest<S = ()>: Sized {
    /// Asynchronously extracts `Self` from `req` and `state`.
    fn from_request(req: Request<WebBody>, state: &S) -> BoxExtractFuture<Self>;
}

impl<S> FromRequest<S> for Request<WebBody> {
    fn from_request(req: Request<WebBody>, _state: &S) -> BoxExtractFuture<Self> {
        Box::pin(std::future::ready(Ok(req)))
    }
}

/// Extracts a sub-state `Self` from a reference to outer router state `T`.
///
/// Implemented automatically for every `T: Clone` (`FromRef<T> for T`), enabling
/// handlers to request either the full router state via [`State<AppState>`] or a
/// narrower sub-state via `impl FromRef<AppState> for SubState`.
pub trait FromRef<T> {
    /// Derives `Self` from a shared reference to `input`.
    fn from_ref(input: &T) -> Self;
}

impl<T: Clone> FromRef<T> for T {
    fn from_ref(input: &T) -> Self {
        input.clone()
    }
}

/// Extractor injecting compile-time-verified shared application state `S`
/// bound via [`WebRouter::with_state`].
///
/// Wrap heavy resources (connection pools, `RwLock` stores, config structs) in
/// [`Arc`] so each request performs a single `O(1)` atomic increment without
/// `TypeId` or `http::Extensions` lookups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State<S>(pub S);

impl<InnerState, OuterState> FromRequestParts<OuterState> for State<InnerState>
where
    InnerState: FromRef<OuterState>,
{
    fn from_request_parts(
        _req: &Request<WebBody>,
        state: &OuterState,
    ) -> Result<Self, Rejection> {
        Ok(Self(InnerState::from_ref(state)))
    }
}

impl<InnerState, OuterState> FromRequest<OuterState> for State<InnerState>
where
    InnerState: FromRef<OuterState> + Send + 'static,
{
    fn from_request(req: Request<WebBody>, state: &OuterState) -> BoxExtractFuture<Self> {
        let res = <Self as FromRequestParts<OuterState>>::from_request_parts(&req, state)
            .map_err(ExtractError::from);
        Box::pin(std::future::ready(res))
    }
}

/// Path parameters captured by `matchit` (e.g. `{id}`) and attached to
/// `req.extensions()` before the endpoint handler is invoked.
#[derive(Clone, Debug, Default)]
pub struct PathParams(HashMap<String, String>);

impl PathParams {
    /// Returns the captured parameter value for `key`, if present.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    /// Returns the number of captured path parameters.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if no path parameters were captured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<S> FromRequestParts<S> for PathParams {
    fn from_request_parts(req: &Request<WebBody>, _state: &S) -> Result<Self, Rejection> {
        Ok(req.extensions().get::<Self>().cloned().unwrap_or_default())
    }
}

impl<S> FromRequest<S> for PathParams {
    fn from_request(req: Request<WebBody>, state: &S) -> BoxExtractFuture<Self> {
        let res = <Self as FromRequestParts<S>>::from_request_parts(&req, state)
            .map_err(ExtractError::from);
        Box::pin(std::future::ready(res))
    }
}

/// Extractor for a single typed path parameter (e.g. `"/users/{id}"` -> `Path<String>` or `Path<u64>`).
///
/// For routes with multiple path parameters, use [`PathParams`] instead.
#[derive(Clone, Debug)]
pub struct Path<T>(pub T);

impl<T, S> FromRequestParts<S> for Path<T>
where
    T: FromStr,
    T::Err: Display,
{
    fn from_request_parts(req: &Request<WebBody>, _state: &S) -> Result<Self, Rejection> {
        let Some(params) = req.extensions().get::<PathParams>() else {
            return Err(Rejection::new(
                StatusCode::BAD_REQUEST,
                "Missing path parameters\n",
            ));
        };

        if params.0.len() != 1 {
            return Err(Rejection::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "Path<T> expects exactly 1 path parameter, found {} (use PathParams for multi-parameter routes)\n",
                    params.0.len()
                ),
            ));
        }

        let Some((key, raw)) = params.0.iter().next() else {
            return Err(Rejection::new(
                StatusCode::BAD_REQUEST,
                "Missing path parameter\n",
            ));
        };

        raw.parse::<T>().map(Path).map_err(|err| {
            Rejection::new(
                StatusCode::BAD_REQUEST,
                format!("Invalid path parameter '{key}': {err}\n"),
            )
        })
    }
}

impl<T, S> FromRequest<S> for Path<T>
where
    T: FromStr + Send + 'static,
    T::Err: Display,
{
    fn from_request(req: Request<WebBody>, state: &S) -> BoxExtractFuture<Self> {
        let res = <Self as FromRequestParts<S>>::from_request_parts(&req, state)
            .map_err(ExtractError::from);
        Box::pin(std::future::ready(res))
    }
}

/// Extractor that deserializes URL query parameters (`?key=value&...`) via
/// `serde_urlencoded` into any `serde::Deserialize` struct.
///
/// Combine with Rust struct destructuring in the handler signature to inject
/// fields directly as typed local variables without procedural macros:
///
/// ```rust
/// # use praeco_web::Query;
/// # use serde::Deserialize;
/// #[derive(Deserialize)]
/// struct GreetQuery { user_name: String, age: Option<u8> }
///
/// async fn greet(Query(GreetQuery { user_name, age }): Query<GreetQuery>) -> String {
///     format!("Hello {user_name} ({age:?})")
/// }
/// ```
#[derive(Clone, Debug)]
pub struct Query<T>(pub T);

impl<T: DeserializeOwned, S> FromRequestParts<S> for Query<T> {
    fn from_request_parts(req: &Request<WebBody>, _state: &S) -> Result<Self, Rejection> {
        let raw_query = req.uri().query().unwrap_or("");
        serde_urlencoded::from_str(raw_query)
            .map(Query)
            .map_err(|err| {
                Rejection::new(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid query parameters: {err}\n"),
                )
            })
    }
}

impl<T: DeserializeOwned + Send + 'static, S> FromRequest<S> for Query<T> {
    fn from_request(req: Request<WebBody>, state: &S) -> BoxExtractFuture<Self> {
        let res = <Self as FromRequestParts<S>>::from_request_parts(&req, state)
            .map_err(ExtractError::from);
        Box::pin(std::future::ready(res))
    }
}

/// Extractor for the `x-trace-id` header propagated by Praeco's `TraceId` layer.
#[derive(Clone, Debug)]
pub struct TraceId(pub Option<String>);

impl<S> FromRequestParts<S> for TraceId {
    fn from_request_parts(req: &Request<WebBody>, _state: &S) -> Result<Self, Rejection> {
        let value = req
            .headers()
            .get("x-trace-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok(Self(value))
    }
}

impl<S> FromRequest<S> for TraceId {
    fn from_request(req: Request<WebBody>, state: &S) -> BoxExtractFuture<Self> {
        let res = <Self as FromRequestParts<S>>::from_request_parts(&req, state)
            .map_err(ExtractError::from);
        Box::pin(std::future::ready(res))
    }
}

/// Extractor for resolved [`UserRole`]s injected by mTLS or JWT authentication middleware.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserRoles(pub Vec<UserRole>);

impl UserRoles {
    /// Returns the extracted roles as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[UserRole] {
        &self.0
    }

    /// Returns `true` if the caller holds the specified role name.
    #[must_use]
    pub fn has_role(&self, role: &str) -> bool {
        self.0.iter().any(|r| r.0 == role)
    }
}

impl<S> FromRequestParts<S> for UserRoles {
    fn from_request_parts(req: &Request<WebBody>, _state: &S) -> Result<Self, Rejection> {
        let roles = extract_user_roles_from_extensions(req.extensions())
            .map(<[UserRole]>::to_vec)
            .unwrap_or_default();
        Ok(Self(roles))
    }
}

impl<S> FromRequest<S> for UserRoles {
    fn from_request(req: Request<WebBody>, state: &S) -> BoxExtractFuture<Self> {
        let res = <Self as FromRequestParts<S>>::from_request_parts(&req, state)
            .map_err(ExtractError::from);
        Box::pin(std::future::ready(res))
    }
}

/// Extractor for raw OID suffixes from either an mTLS client certificate
/// ([`OidCertExtension`]) or verified JWT `Claims` *(feature `jwt`)*.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientOids(pub Vec<String>);

impl<S> FromRequestParts<S> for ClientOids {
    fn from_request_parts(req: &Request<WebBody>, _state: &S) -> Result<Self, Rejection> {
        let from_cert = req
            .extensions()
            .get::<OidCertExtension>()
            .map(|ext| ext.0.as_ref().clone());

        #[cfg(feature = "jwt")]
        let oids = from_cert
            .or_else(|| {
                req.extensions()
                    .get::<Claims>()
                    .map(|claims| claims.oids.clone())
            })
            .unwrap_or_default();

        #[cfg(not(feature = "jwt"))]
        let oids = from_cert.unwrap_or_default();

        Ok(Self(oids))
    }
}

impl<S> FromRequest<S> for ClientOids {
    fn from_request(req: Request<WebBody>, state: &S) -> BoxExtractFuture<Self> {
        let res = <Self as FromRequestParts<S>>::from_request_parts(&req, state)
            .map_err(ExtractError::from);
        Box::pin(std::future::ready(res))
    }
}

/// Extractor for the client certificate's Subject Alternative Name (SAN) injected on mTLS connections.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientSan(pub Option<String>);

impl<S> FromRequestParts<S> for ClientSan {
    fn from_request_parts(req: &Request<WebBody>, _state: &S) -> Result<Self, Rejection> {
        let san = req
            .extensions()
            .get::<SanCertExtension>()
            .map(|ext| ext.as_ref().to_owned());
        Ok(Self(san))
    }
}

impl<S> FromRequest<S> for ClientSan {
    fn from_request(req: Request<WebBody>, state: &S) -> BoxExtractFuture<Self> {
        let res = <Self as FromRequestParts<S>>::from_request_parts(&req, state)
            .map_err(ExtractError::from);
        Box::pin(std::future::ready(res))
    }
}

/// Extractor for verified JWT [`Claims`] injected by JWT authentication middleware.
#[cfg(feature = "jwt")]
#[cfg_attr(docsrs, doc(cfg(feature = "jwt")))]
#[derive(Clone, Debug, Default)]
pub struct JwtClaims(pub Option<Claims>);

#[cfg(feature = "jwt")]
impl<S> FromRequestParts<S> for JwtClaims {
    fn from_request_parts(req: &Request<WebBody>, _state: &S) -> Result<Self, Rejection> {
        Ok(Self(req.extensions().get::<Claims>().cloned()))
    }
}

#[cfg(feature = "jwt")]
impl<S> FromRequest<S> for JwtClaims {
    fn from_request(req: Request<WebBody>, state: &S) -> BoxExtractFuture<Self> {
        let res = <Self as FromRequestParts<S>>::from_request_parts(&req, state)
            .map_err(ExtractError::from);
        Box::pin(std::future::ready(res))
    }
}

/// JSON wrapper serving as both a **request body extractor** ([`FromRequest`])
/// and a **response type** ([`IntoResponse`]).
///
/// As a request extractor, reads the body (bounded by upstream `MaxPayload` and
/// `Decompression` layers) and deserializes JSON with `serde_json`, returning
/// `400 Bad Request` for malformed JSON.
#[derive(Clone, Debug)]
pub struct Json<T>(pub T);

impl<T: DeserializeOwned + Send + 'static, S> FromRequest<S> for Json<T> {
    fn from_request(req: Request<WebBody>, _state: &S) -> BoxExtractFuture<Self> {
        Box::pin(async move {
            let body_bytes = req.collect().await.map_err(ExtractError::Server)?.to_bytes();
            serde_json::from_slice(&body_bytes).map(Json).map_err(|err| {
                ExtractError::Rejection(Rejection::new(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid JSON payload: {err}\n"),
                ))
            })
        })
    }
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Result<Response<WebBody>, WebError> {
        json_response(StatusCode::OK, &self.0)
    }
}

// ============================================================================
//  Handler Trait (0..=6 Extractors)
// ============================================================================

/// Trait implemented by async endpoint handlers accepting 0–6 extractors and
/// returning any [`IntoResponse`] value.
pub trait Handler<T, S = ()>: Send + Sync + 'static {
    /// Runs request extraction, invokes the handler with `state`, and converts its result into a response.
    fn call(&self, req: Request<WebBody>, state: S) -> BoxHandlerFuture;
}

impl<F, Fut, Res, S> Handler<(), S> for F
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse,
    S: Send + 'static,
{
    fn call(&self, _req: Request<WebBody>, _state: S) -> BoxHandlerFuture {
        let fut = self();
        Box::pin(async move { fut.await.into_response() })
    }
}

macro_rules! impl_handler {
    ( [$($part:ident : $part_var:ident),*], $last:ident : $last_var:ident ) => {
        impl<F, Fut, Res, S, $($part,)* $last> Handler<($($part,)* $last,), S> for F
        where
            F: Fn($($part,)* $last) -> Fut + Send + Sync + Clone + 'static,
            Fut: Future<Output = Res> + Send + 'static,
            Res: IntoResponse,
            S: Send + Sync + 'static,
            $($part: FromRequestParts<S> + Send + 'static,)*
            $last: FromRequest<S> + Send + 'static,
        {
            fn call(&self, req: Request<WebBody>, state: S) -> BoxHandlerFuture {
                $(
                    let $part_var = match $part::from_request_parts(&req, &state) {
                        Ok(val) => val,
                        Err(rejection) => return Box::pin(async move { rejection.into_response() }),
                    };
                )*
                let handler = self.clone();
                Box::pin(async move {
                    let $last_var = match $last::from_request(req, &state).await {
                        Ok(val) => val,
                        Err(err) => return err.into_response(),
                    };
                    handler($($part_var,)* $last_var).await.into_response()
                })
            }
        }
    };
}

impl_handler!([], T1: t1);
impl_handler!([T1: t1], T2: t2);
impl_handler!([T1: t1, T2: t2], T3: t3);
impl_handler!([T1: t1, T2: t2, T3: t3], T4: t4);
impl_handler!([T1: t1, T2: t2, T3: t3, T4: t4], T5: t5);
impl_handler!([T1: t1, T2: t2, T3: t3, T4: t4, T5: t5], T6: t6);

// ============================================================================
//  WebRouter
// ============================================================================

/// Method-aware HTTP router that compiles into a [`BoxedWebService`] (or any
/// mapped Tower service via [`Self::into_mapped_service`]) and tracks WAF
/// allowlist rules and RBAC route policies.
///
/// The optional type parameter `S` (default `()`) tracks shared router state at
/// compile time. Call [`Self::with_state`] to bind `S` and convert `WebRouter<S>`
/// into a [`WebRouter<()>`] ready for [`Self::into_service`] or registration in
/// a Praeco `ServiceRegistry`.
pub struct WebRouter<S = ()> {
    routes: HashMap<Method, matchit::Router<usize>>,
    handlers: Vec<BoxedStatefulHandler<S>>,
    waf_rules: HashMap<Method, HashMap<String, Vec<String>>>,
    rbac_rules: HashMap<String, Vec<UserRole>>,
}

impl<S> Clone for WebRouter<S> {
    fn clone(&self) -> Self {
        Self {
            routes: self.routes.clone(),
            handlers: self.handlers.clone(),
            waf_rules: self.waf_rules.clone(),
            rbac_rules: self.rbac_rules.clone(),
        }
    }
}

impl<S> Default for WebRouter<S> {
    fn default() -> Self {
        Self {
            routes: HashMap::new(),
            handlers: Vec::new(),
            waf_rules: HashMap::new(),
            rbac_rules: HashMap::new(),
        }
    }
}

impl<S> WebRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Creates an empty router.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a handler for `method` and `path` and derives a default WAF
    /// allowlist rule for [`Self::allowed_pathes`].
    ///
    /// - Static paths (e.g. `"/healthz"`) get an exact anchored regex (`"^/healthz$"`).
    /// - Paths containing `matchit` placeholders (`{id}` / `{*rest}`) get a prefix
    ///   key and non-empty segment regex. For stricter validation or query-string
    ///   rules, prefer [`Self::route_with_waf`] / [`Self::get_with_waf`].
    ///
    /// # Errors
    ///
    /// Returns [`WebRouterError::InvalidRoute`] if `path` conflicts with an existing
    /// route or violates `matchit` syntax.
    pub fn route<H, T>(
        self,
        method: Method,
        path: &str,
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        let (waf_key, waf_regex) = derive_default_waf_rule(path);
        self.route_with_waf(method, path, &waf_key, &waf_regex, handler)
    }

    /// Registers a handler for `method` and `path` together with an explicit
    /// `Inspection`-layer WAF allowlist entry (`waf_key` -> `waf_regex`).
    ///
    /// # Errors
    ///
    /// Returns [`WebRouterError::InvalidRoute`] if `path` is invalid or conflicts.
    pub fn route_with_waf<H, T>(
        self,
        method: Method,
        path: &str,
        waf_key: &str,
        waf_regex: &str,
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.register_route(method, path, waf_key, waf_regex, None, handler)
    }

    /// Registers a handler for `method` and `path` with an auto-derived WAF rule
    /// and a declarative RBAC rule (`roles`, e.g. `&["Admin"]` or `&["*"]`) for [`Self::rbac_rules`].
    ///
    /// # Errors
    ///
    /// Returns [`WebRouterError::InvalidRoute`] if `path` is invalid or conflicts.
    pub fn route_with_roles<H, T>(
        self,
        method: Method,
        path: &str,
        roles: &[&str],
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        let (waf_key, waf_regex) = derive_default_waf_rule(path);
        self.register_route(method, path, &waf_key, &waf_regex, Some(roles), handler)
    }

    /// Registers a handler for `method` and `path` with an explicit WAF allowlist entry
    /// and declarative RBAC roles (`roles`) for [`Self::rbac_rules`].
    ///
    /// # Errors
    ///
    /// Returns [`WebRouterError::InvalidRoute`] if `path` is invalid or conflicts.
    pub fn route_with_waf_and_roles<H, T>(
        self,
        method: Method,
        path: &str,
        waf_key: &str,
        waf_regex: &str,
        roles: &[&str],
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.register_route(method, path, waf_key, waf_regex, Some(roles), handler)
    }

    fn register_route<H, T>(
        mut self,
        method: Method,
        path: &str,
        waf_key: &str,
        waf_regex: &str,
        roles: Option<&[&str]>,
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        let route_id = self.handlers.len();
        self.routes
            .entry(method.clone())
            .or_default()
            .insert(path, route_id)
            .map_err(|source| WebRouterError::InvalidRoute {
                path: path.to_owned(),
                source,
            })?;
        let boxed: BoxedStatefulHandler<S> = Arc::new(move |req, state| handler.call(req, state));
        self.handlers.push(boxed);

        self.waf_rules
            .entry(method.clone())
            .or_default()
            .entry(waf_key.to_owned())
            .or_default()
            .push(waf_regex.to_owned());

        if let Some(allowed) = roles {
            let rbac_key = derive_rbac_key(&method, path);
            let mapped = allowed.iter().map(|r| UserRole((*r).to_owned())).collect();
            self.rbac_rules.insert(rbac_key, mapped);
        }

        Ok(self)
    }

    /// Shorthand for registering a `GET` route with an auto-derived WAF rule.
    pub fn get<H, T>(self, path: &str, handler: H) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route(Method::GET, path, handler)
    }

    /// Shorthand for registering a `GET` route with an explicit WAF rule.
    pub fn get_with_waf<H, T>(
        self,
        path: &str,
        waf_key: &str,
        waf_regex: &str,
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route_with_waf(Method::GET, path, waf_key, waf_regex, handler)
    }

    /// Shorthand for registering a `GET` route with an auto-derived WAF rule and RBAC roles.
    pub fn get_with_roles<H, T>(
        self,
        path: &str,
        roles: &[&str],
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route_with_roles(Method::GET, path, roles, handler)
    }

    /// Shorthand for registering a `GET` route with an explicit WAF rule and RBAC roles.
    pub fn get_with_waf_and_roles<H, T>(
        self,
        path: &str,
        waf_key: &str,
        waf_regex: &str,
        roles: &[&str],
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route_with_waf_and_roles(Method::GET, path, waf_key, waf_regex, roles, handler)
    }

    /// Shorthand for registering a `POST` route with an auto-derived WAF rule.
    pub fn post<H, T>(self, path: &str, handler: H) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route(Method::POST, path, handler)
    }

    /// Shorthand for registering a `POST` route with an explicit WAF rule.
    pub fn post_with_waf<H, T>(
        self,
        path: &str,
        waf_key: &str,
        waf_regex: &str,
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route_with_waf(Method::POST, path, waf_key, waf_regex, handler)
    }

    /// Shorthand for registering a `POST` route with an auto-derived WAF rule and RBAC roles.
    pub fn post_with_roles<H, T>(
        self,
        path: &str,
        roles: &[&str],
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route_with_roles(Method::POST, path, roles, handler)
    }

    /// Shorthand for registering a `POST` route with an explicit WAF rule and RBAC roles.
    pub fn post_with_waf_and_roles<H, T>(
        self,
        path: &str,
        waf_key: &str,
        waf_regex: &str,
        roles: &[&str],
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route_with_waf_and_roles(Method::POST, path, waf_key, waf_regex, roles, handler)
    }

    /// Shorthand for registering a `PUT` route with an auto-derived WAF rule.
    pub fn put<H, T>(self, path: &str, handler: H) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route(Method::PUT, path, handler)
    }

    /// Shorthand for registering a `PUT` route with an auto-derived WAF rule and RBAC roles.
    pub fn put_with_roles<H, T>(
        self,
        path: &str,
        roles: &[&str],
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route_with_roles(Method::PUT, path, roles, handler)
    }

    /// Shorthand for registering a `DELETE` route with an auto-derived WAF rule.
    pub fn delete<H, T>(self, path: &str, handler: H) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route(Method::DELETE, path, handler)
    }

    /// Shorthand for registering a `DELETE` route with an auto-derived WAF rule and RBAC roles.
    pub fn delete_with_roles<H, T>(
        self,
        path: &str,
        roles: &[&str],
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route_with_roles(Method::DELETE, path, roles, handler)
    }

    /// Shorthand for registering a `PATCH` route with an auto-derived WAF rule.
    pub fn patch<H, T>(self, path: &str, handler: H) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route(Method::PATCH, path, handler)
    }

    /// Shorthand for registering a `PATCH` route with an auto-derived WAF rule and RBAC roles.
    pub fn patch_with_roles<H, T>(
        self,
        path: &str,
        roles: &[&str],
        handler: H,
    ) -> Result<Self, WebRouterError>
    where
        H: Handler<T, S>,
    {
        self.route_with_roles(Method::PATCH, path, roles, handler)
    }

    /// Binds shared application state `state` to all routes registered on this router
    /// at compile time and returns a stateless [`WebRouter<()>`] ready for
    /// [`Self::into_service`] or [`Self::into_mapped_service`].
    ///
    /// Wrap non-trivial state in [`Arc`] so each request performs a single `O(1)` atomic
    /// reference-count increment without cloning underlying pools or data structures.
    /// The underlying `matchit` radix trees, WAF allowlists, and RBAC rules are moved
    /// without rebuilding.
    #[must_use]
    pub fn with_state(self, state: S) -> WebRouter<()> {
        let handlers = self
            .handlers
            .into_iter()
            .map(|handler| {
                let st = state.clone();
                let bound: BoxedStatefulHandler<()> =
                    Arc::new(move |req, ()| handler(req, st.clone()));
                bound
            })
            .collect();

        WebRouter {
            routes: self.routes,
            handlers,
            waf_rules: self.waf_rules,
            rbac_rules: self.rbac_rules,
        }
    }
}

impl<S> WebRouter<S> {
    /// Builds an [`AllowedPathes`] WAF allowlist covering all routes registered
    /// on this router.
    #[must_use]
    pub fn allowed_pathes(&self) -> AllowedPathes {
        AllowedPathes {
            get: self.waf_rules.get(&Method::GET).cloned(),
            post: self.waf_rules.get(&Method::POST).cloned(),
            put: self.waf_rules.get(&Method::PUT).cloned(),
            delete: self.waf_rules.get(&Method::DELETE).cloned(),
            patch: self.waf_rules.get(&Method::PATCH).cloned(),
            head: self.waf_rules.get(&Method::HEAD).cloned(),
        }
    }

    /// Builds a method-aware RBAC rule map (`"METHOD /path"` -> `Vec<UserRole>`) from all
    /// routes registered via `*_with_roles` (fail-closed for any route without an RBAC entry).
    #[must_use]
    pub fn rbac_rules(&self) -> HashMap<String, Vec<UserRole>> {
        self.rbac_rules.clone()
    }
}

impl WebRouter<()> {
    /// Converts this router into a standalone [`BoxedWebService`].
    #[must_use]
    pub fn into_service(self) -> BoxedWebService {
        let routes = Arc::new(self.routes);
        let handlers = Arc::new(self.handlers);
        tower::service_fn(move |mut req: Request<WebBody>| {
            let routes = Arc::clone(&routes);
            let handlers = Arc::clone(&handlers);
            async move {
                let matched_route = routes
                    .get(req.method())
                    .and_then(|router| router.at(req.uri().path()).ok())
                    .map(|matched| {
                        let params: HashMap<String, String> = matched
                            .params
                            .iter()
                            .map(|(k, v)| (k.to_owned(), v.to_owned()))
                            .collect();
                        (*matched.value, params)
                    });

                if let Some((route_id, params)) = matched_route {
                    let Some(handler) = handlers.get(route_id).cloned() else {
                        return text_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Internal Server Error\n",
                        );
                    };
                    req.extensions_mut().insert(PathParams(params));
                    return handler(req, ()).await;
                }

                // Check if another HTTP method matches the same path -> 405 Method Not Allowed
                let method = req.method();
                let path = req.uri().path();
                let mut allowed: Vec<&str> = routes
                    .iter()
                    .filter(|(m, _)| *m != method)
                    .filter_map(|(m, router)| router.at(path).ok().map(|_| m.as_str()))
                    .collect();

                if !allowed.is_empty() {
                    allowed.sort_unstable();
                    let allow_header = allowed.join(", ");
                    return build_text_response_with_header(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "Method Not Allowed\n",
                        header::ALLOW,
                        &allow_header,
                    );
                }

                text_response(StatusCode::NOT_FOUND, "Not Found\n")
            }
        })
        .boxed_clone_sync()
    }

    /// Converts this router into a [`MappedWebService<E>`] operating on a host's
    /// custom body error type `E` (such as `praeco_rs::SrvError`), mapping incoming
    /// body errors via `map_in` and outgoing body/service errors via `map_out`.
    #[must_use]
    pub fn into_mapped_service<E, FIn, FOut>(
        self,
        map_in: FIn,
        map_out: FOut,
    ) -> MappedWebService<E>
    where
        E: Send + Sync + 'static,
        FIn: Fn(E) -> WebError + Copy + Send + Sync + 'static,
        FOut: Fn(WebError) -> E + Copy + Send + Sync + 'static,
    {
        use tower::ServiceExt as _;

        let inner = self.into_service();
        tower::service_fn(move |req: Request<BoxBody<Bytes, E>>| {
            let svc = inner.clone();
            async move {
                let mapped_req = req.map(move |body| body.map_err(map_in).boxed());
                let resp = svc.oneshot(mapped_req).await.map_err(map_out)?;
                Ok(resp.map(move |body| body.map_err(map_out).boxed()))
            }
        })
        .boxed_clone_sync()
    }
}

/// Derives a method-scoped RBAC key (e.g. `"GET /healthz"` or `"DELETE /users/*"`) from a `matchit` route.
fn derive_rbac_key(method: &Method, path: &str) -> String {
    match path.find('{') {
        Some(first_brace) => format!("{} {}*", method.as_str(), &path[..first_brace]),
        None => format!("{} {}", method.as_str(), path),
    }
}

/// Derives a default `(waf_key, waf_regex)` pair from a `matchit` route pattern.
fn derive_default_waf_rule(path: &str) -> (String, String) {
    let Some(first_brace) = path.find('{') else {
        return (path.to_owned(), format!("^{}$", regex::escape(path)));
    };

    let waf_key = format!("{}*", &path[..first_brace]);
    let mut pattern = String::from("^");
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        pattern.push_str(&regex::escape(&rest[..open]));
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            pattern.push_str(&regex::escape(&rest[open..]));
            rest = "";
            break;
        };
        let placeholder = &after_open[..close];
        if placeholder.starts_with('*') {
            pattern.push_str(".+");
        } else {
            pattern.push_str("[^/]+");
        }
        rest = &after_open[close + 1..];
    }
    pattern.push_str(&regex::escape(rest));
    pattern.push('$');

    (waf_key, pattern)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "jwt")]
    use crate::identity::RoleVec;
    use serde::Deserialize;
    use tower::ServiceExt;

    fn make_req(method: Method, uri: &str, body: Option<&'static [u8]>) -> Request<WebBody> {
        let web_body = match body {
            Some(bytes) => Full::new(Bytes::from_static(bytes))
                .map_err(WebError::from)
                .boxed(),
            None => Empty::<Bytes>::new().map_err(WebError::from).boxed(),
        };
        Request::builder()
            .method(method)
            .uri(uri)
            .body(web_body)
            .expect("valid request")
    }

    #[derive(Deserialize)]
    struct ItemQuery {
        name: String,
        count: Option<u32>,
    }

    #[derive(Deserialize, Serialize)]
    struct EchoBody {
        msg: String,
    }

    #[tokio::test]
    async fn test_extractors_and_into_response() -> Result<(), Box<dyn std::error::Error>> {
        async fn ping() -> &'static str {
            "pong"
        }

        async fn get_item(
            Path(id): Path<u64>,
            Query(ItemQuery { name, count }): Query<ItemQuery>,
        ) -> String {
            format!("{id}:{name}:{}", count.unwrap_or(0))
        }

        async fn echo(Json(body): Json<EchoBody>) -> (StatusCode, Json<EchoBody>) {
            (StatusCode::CREATED, Json(body))
        }

        let router = WebRouter::new()
            .get("/ping", ping)?
            .get("/items/{id}", get_item)?
            .post("/echo", echo)?;

        let allowed = router.allowed_pathes();
        assert!(!allowed.is_empty());
        assert!(allowed.get.as_ref().is_some_and(|m| m.contains_key("/ping")));
        assert!(
            allowed
                .get
                .as_ref()
                .is_some_and(|m| m.contains_key("/items/*"))
        );
        assert!(
            allowed
                .post
                .as_ref()
                .is_some_and(|m| m.contains_key("/echo"))
        );

        let svc = router.into_service();

        let res = svc.clone().oneshot(make_req(Method::GET, "/ping", None)).await?;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.collect().await?.to_bytes(), Bytes::from_static(b"pong"));

        let res = svc
            .clone()
            .oneshot(make_req(Method::GET, "/items/7?name=widget&count=3", None))
            .await?;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.collect().await?.to_bytes(),
            Bytes::from_static(b"7:widget:3")
        );

        let res = svc
            .clone()
            .oneshot(make_req(Method::GET, "/items/not-a-number?name=widget", None))
            .await?;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let res = svc
            .clone()
            .oneshot(make_req(Method::POST, "/echo", Some(br#"{"msg":"hi"}"#)))
            .await?;
        assert_eq!(res.status(), StatusCode::CREATED);
        let parsed: serde_json::Value = serde_json::from_slice(&res.collect().await?.to_bytes())?;
        assert_eq!(parsed["msg"], "hi");

        let res = svc
            .clone()
            .oneshot(make_req(Method::POST, "/echo", Some(b"not-json")))
            .await?;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Method mismatch on an existing route path returns 405 with sorted Allow header
        let res_405 = svc
            .clone()
            .oneshot(make_req(Method::DELETE, "/ping", None))
            .await?;
        assert_eq!(res_405.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            res_405
                .headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("GET")
        );

        let res_404 = svc.oneshot(make_req(Method::GET, "/missing", None)).await?;
        assert_eq!(res_404.status(), StatusCode::NOT_FOUND);

        Ok(())
    }

    #[cfg(feature = "jwt")]
    #[tokio::test]
    async fn test_auth_extractors_and_rbac_rules_generation()
    -> Result<(), Box<dyn std::error::Error>> {
        async fn whoami(
            UserRoles(roles): UserRoles,
            ClientOids(oids): ClientOids,
            ClientSan(san): ClientSan,
            JwtClaims(claims): JwtClaims,
        ) -> Json<serde_json::Value> {
            Json(serde_json::json!({
                "roles": roles.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
                "oids": oids,
                "san": san,
                "sub": claims.map(|c| c.sub),
            }))
        }

        async fn delete_user(Path(id): Path<String>) -> String {
            format!("deleted {id}")
        }

        let router = WebRouter::new()
            .get_with_roles("/whoami", &["*"], whoami)?
            .get_with_roles("/users/{id}", &["Viewer", "Admin"], whoami)?
            .delete_with_roles("/users/{id}", &["Admin"], delete_user)?;

        let rules = router.rbac_rules();
        assert_eq!(
            rules.get("GET /whoami"),
            Some(&vec![UserRole("*".to_string())])
        );
        assert_eq!(
            rules.get("GET /users/*"),
            Some(&vec![
                UserRole("Viewer".to_string()),
                UserRole("Admin".to_string())
            ])
        );
        assert_eq!(
            rules.get("DELETE /users/*"),
            Some(&vec![UserRole("Admin".to_string())])
        );

        let svc = router.into_service();
        let mut req = make_req(Method::GET, "/whoami", None);
        let mut role_vec = RoleVec::<6>::new();
        role_vec.push(UserRole("Admin".to_string()));
        req.extensions_mut().insert(Arc::new(role_vec));
        req.extensions_mut()
            .insert(OidCertExtension::from(vec!["1".to_string()]));
        req.extensions_mut()
            .insert(SanCertExtension::from("alice.example.com".to_string()));
        req.extensions_mut().insert(
            Claims::new("alice", "idp", 9_999_999_999)
                .with_audience("web")
                .with_oids(["1"])
                .with_jti("jti-1"),
        );

        let res = svc.oneshot(req).await?;
        assert_eq!(res.status(), StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&res.collect().await?.to_bytes())?;
        assert_eq!(json["roles"], serde_json::json!(["Admin"]));
        assert_eq!(json["oids"], serde_json::json!(["1"]));
        assert_eq!(json["san"], "alice.example.com");
        assert_eq!(json["sub"], "alice");

        Ok(())
    }

    #[tokio::test]
    async fn test_state_extractor_positions_and_from_ref() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::sync::atomic::{AtomicU64, Ordering};

        #[derive(Clone)]
        struct DbConfig {
            dsn: String,
        }

        type MetricsCounter = Arc<AtomicU64>;

        #[derive(Clone)]
        struct CompositeState {
            db: DbConfig,
            metrics: MetricsCounter,
        }

        impl FromRef<CompositeState> for DbConfig {
            fn from_ref(input: &CompositeState) -> Self {
                input.db.clone()
            }
        }

        impl FromRef<CompositeState> for MetricsCounter {
            fn from_ref(input: &CompositeState) -> Self {
                Arc::clone(&input.metrics)
            }
        }

        async fn read_db(State(db): State<DbConfig>) -> String {
            db.dsn
        }

        async fn bump_metric(State(metrics): State<MetricsCounter>) -> String {
            metrics.fetch_add(1, Ordering::SeqCst).to_string()
        }

        async fn read_full(State(all): State<CompositeState>) -> String {
            format!("{}:{}", all.db.dsn, all.metrics.load(Ordering::SeqCst))
        }

        let composite = CompositeState {
            db: DbConfig {
                dsn: "postgres://orders".to_string(),
            },
            metrics: Arc::new(AtomicU64::new(10)),
        };

        let svc = WebRouter::new()
            .get("/db", read_db)?
            .post("/metric", bump_metric)?
            .get("/all", read_full)?
            .with_state(composite)
            .into_service();

        let res = svc.clone().oneshot(make_req(Method::GET, "/db", None)).await?;
        assert_eq!(
            res.collect().await?.to_bytes(),
            Bytes::from_static(b"postgres://orders")
        );

        let res = svc
            .clone()
            .oneshot(make_req(Method::POST, "/metric", None))
            .await?;
        assert_eq!(res.collect().await?.to_bytes(), Bytes::from_static(b"10"));

        let res = svc.oneshot(make_req(Method::GET, "/all", None)).await?;
        assert_eq!(
            res.collect().await?.to_bytes(),
            Bytes::from_static(b"postgres://orders:11")
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_into_mapped_service_preserves_custom_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Debug, PartialEq, Eq)]
        enum HostError {
            TooLarge(usize),
            Other(String),
        }

        impl From<HostError> for WebError {
            fn from(err: HostError) -> Self {
                match err {
                    HostError::TooLarge(max) => WebError::PayloadTooLarge {
                        current: max + 1,
                        max,
                    },
                    HostError::Other(msg) => WebError::Other(msg),
                }
            }
        }

        impl From<WebError> for HostError {
            fn from(err: WebError) -> Self {
                match err {
                    WebError::PayloadTooLarge { max, .. } => HostError::TooLarge(max),
                    other => HostError::Other(other.to_string()),
                }
            }
        }

        async fn echo(Json(v): Json<serde_json::Value>) -> Json<serde_json::Value> {
            Json(v)
        }

        let mapped = WebRouter::new()
            .post("/echo", echo)?
            .into_mapped_service(WebError::from, HostError::from);

        let ok_body = Full::new(Bytes::from_static(br#"{"ok":true}"#))
            .map_err(|inf: std::convert::Infallible| match inf {})
            .boxed();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/echo")
            .body(ok_body)?;
        let resp = mapped
            .clone()
            .oneshot(req)
            .await
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(resp.status(), StatusCode::OK);

        // Simulate an upstream MaxPayload body error propagating through Json<T> extraction:
        let err_body = SingleErrBody(Some(HostError::TooLarge(1024))).boxed();
        let err_req = Request::builder()
            .method(Method::POST)
            .uri("/echo")
            .body(err_body)?;
        let err = mapped.oneshot(err_req).await.expect_err("must propagate HostError");
        assert_eq!(err, HostError::TooLarge(1024));

        Ok(())
    }

    struct SingleErrBody<E>(Option<E>);

    impl<E: Unpin> http_body::Body for SingleErrBody<E> {
        type Data = Bytes;
        type Error = E;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.0.take().map(Err))
        }
    }
}
