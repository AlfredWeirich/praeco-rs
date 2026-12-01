//! # Local In-Process Router Backends (`web`, `static_files`, `redirect`, `mock`)
//!
//! Compiles local route entries once during [`super::RouterService::new_with_registry`] and
//! dispatches matching requests in-process without upstream network hops or proxy header
//! stripping.

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{Method, Request, Response, StatusCode, Uri, header};
use tracing::info;

use super::build_error_response;
use crate::{
    BoxedCloneService, ServiceRespBody, ServiceRegistry, SrvBody, SrvError,
    configuration::{ParsedLocalBackend, ParsedRoute, RouteBackendType},
};

/// Pre-resolved local in-process route handler stored inside `CompiledRoute` so
/// request dispatch pays zero registry-lookup and zero disk-config overhead.
#[derive(Clone)]
pub(crate) enum LocalRouteHandler {
    /// Embedded Rust `WebRouter` or custom Tower `BoxedCloneService`.
    Web {
        service: BoxedCloneService,
        strip_prefix: bool,
    },
    /// Local directory file server (`ServeDir`) with optional SPA fallback.
    StaticFiles {
        service: BoxedCloneService,
        strip_prefix: bool,
        custom_index: Option<String>,
    },
    /// Immediate edge HTTP redirect (`301` / `302` / `307` / `308`).
    Redirect {
        status: StatusCode,
        target: String,
        static_location: Option<header::HeaderValue>,
        preserve_path: bool,
    },
    /// Preloaded static HTTP response body.
    Mock {
        status: StatusCode,
        content_type: header::HeaderValue,
        body: Bytes,
    },
}

/// Compiles any local [`RouteBackendType`] route once during [`super::RouterService`]
/// initialization. Non-local routes (`rest`, `grpc_*`, `aggregate`, `admin`) return `Ok(None)`.
pub(crate) fn compile_local_route_handler(
    server_name: &str,
    route_data: &ParsedRoute,
    registry: Option<&ServiceRegistry>,
) -> Result<Option<LocalRouteHandler>, anyhow::Error> {
    match route_data.backend_type {
        RouteBackendType::Web => {
            let Some(ParsedLocalBackend::Web {
                handler,
                strip_prefix,
            }) = route_data.local_backend.as_ref()
            else {
                return Err(anyhow::anyhow!(
                    "{}: Route '{}' with backend_type 'web' is missing parsed Web metadata",
                    server_name,
                    route_data.prefix
                ));
            };
            let reg = registry.ok_or_else(|| {
                anyhow::anyhow!(
                    "{}: Route '{}' requires ServiceRegistry for backend_type = \"web\" (handler '{}')",
                    server_name,
                    route_data.prefix,
                    handler
                )
            })?;
            let entry = reg.get(handler).ok_or_else(|| {
                anyhow::anyhow!(
                    "{}: Route '{}' references unregistered web handler '{}'",
                    server_name,
                    route_data.prefix,
                    handler
                )
            })?;
            Ok(Some(LocalRouteHandler::Web {
                service: entry.cloned_service(),
                strip_prefix: *strip_prefix,
            }))
        }
        RouteBackendType::StaticFiles => {
            let Some(ParsedLocalBackend::StaticFiles {
                root_dir,
                spa_fallback,
                index_file,
                strip_prefix,
            }) = route_data.local_backend.as_ref()
            else {
                return Err(anyhow::anyhow!(
                    "{}: Route '{}' with backend_type 'static_files' is missing parsed StaticFiles metadata",
                    server_name,
                    route_data.prefix
                ));
            };

            let abs_root = std::fs::canonicalize(root_dir)
                .unwrap_or_else(|_| std::path::PathBuf::from(root_dir));
            info!(
                "Router '{}' mounting static_files route '{}' -> {} (spa_fallback: {}, index_file: {}, strip_prefix: {})",
                server_name,
                route_data.prefix,
                abs_root.display(),
                spa_fallback,
                index_file,
                strip_prefix
            );

            let service =
                crate::stack::build_static_files_service(root_dir, *spa_fallback, index_file);
            let custom_index = (index_file != "index.html").then(|| index_file.clone());
            Ok(Some(LocalRouteHandler::StaticFiles {
                service,
                strip_prefix: *strip_prefix,
                custom_index,
            }))
        }
        RouteBackendType::Redirect => {
            let Some(ParsedLocalBackend::Redirect {
                status,
                target,
                static_location,
                preserve_path,
            }) = route_data.local_backend.as_ref()
            else {
                return Err(anyhow::anyhow!(
                    "{}: Route '{}' with backend_type 'redirect' is missing parsed Redirect metadata",
                    server_name,
                    route_data.prefix
                ));
            };
            Ok(Some(LocalRouteHandler::Redirect {
                status: *status,
                target: target.clone(),
                static_location: static_location.clone(),
                preserve_path: *preserve_path,
            }))
        }
        RouteBackendType::Mock => {
            let Some(ParsedLocalBackend::Mock {
                status,
                content_type,
                body,
            }) = route_data.local_backend.as_ref()
            else {
                return Err(anyhow::anyhow!(
                    "{}: Route '{}' with backend_type 'mock' is missing parsed Mock metadata",
                    server_name,
                    route_data.prefix
                ));
            };
            Ok(Some(LocalRouteHandler::Mock {
                status: *status,
                content_type: content_type.clone(),
                body: body.clone(),
            }))
        }
        RouteBackendType::Rest
        | RouteBackendType::GrpcPassthrough
        | RouteBackendType::GrpcTranscoding
        | RouteBackendType::Admin
        | RouteBackendType::Aggregate => Ok(None),
    }
}

/// Rewrites `uri.path()` to `new_path` while preserving any query string, scheme, and authority.
fn rewrite_uri_path(uri: &Uri, new_path: &str) -> Result<Uri, SrvError> {
    let new_pq_str = match uri.query() {
        Some(q) => format!("{new_path}?{q}"),
        None => new_path.to_string(),
    };
    let pq = new_pq_str
        .parse::<hyper::http::uri::PathAndQuery>()
        .map_err(|e| SrvError::Other(format!("Failed to rebuild route URI: {e}")))?;

    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(pq);
    Uri::from_parts(parts)
        .map_err(|e| SrvError::Other(format!("Failed to construct route URI: {e}")))
}

/// Strips `route_prefix` from `uri.path()` at a segment boundary while preserving any query
/// string and authority/scheme components.
pub(crate) fn strip_route_prefix_uri(uri: &Uri, route_prefix: &str) -> Result<Uri, SrvError> {
    let trimmed = route_prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(uri.clone());
    }

    let path = uri.path();
    let stripped_path = if path == trimmed {
        "/"
    } else if let Some(rest) = path.strip_prefix(trimmed)
        && rest.starts_with('/')
    {
        rest
    } else {
        return Ok(uri.clone());
    };

    if stripped_path == path {
        return Ok(uri.clone());
    }

    rewrite_uri_path(uri, stripped_path)
}

/// Appends a non-default directory `index_file` (e.g. `app.html`) when `uri.path()` ends with `'/'`.
fn append_custom_index_uri(uri: &Uri, index_file: &str) -> Result<Uri, SrvError> {
    let path = uri.path();
    if !path.ends_with('/') {
        return Ok(uri.clone());
    }
    let updated_path = format!("{path}{index_file}");
    rewrite_uri_path(uri, &updated_path)
}

/// Builds a validated `Location` header value when `preserve_path = true` (`S-03`),
/// preserving the canonicalized request suffix after `route_prefix` as well as any query
/// parameters on `target` and the incoming `uri`.
pub(crate) fn build_preserved_redirect_location(
    target: &str,
    uri: &Uri,
    route_prefix: &str,
) -> Result<header::HeaderValue, Box<Response<ServiceRespBody>>> {
    let trimmed = route_prefix.trim_end_matches('/');
    let path = uri.path();
    let suffix = if trimmed.is_empty() {
        path
    } else if path == trimmed {
        ""
    } else if let Some(rest) = path.strip_prefix(trimmed)
        && rest.starts_with('/')
    {
        rest
    } else {
        ""
    };

    let (target_base, target_query) = match target.split_once('?') {
        Some((base, query)) => (base, (!query.is_empty()).then_some(query)),
        None => (target, None),
    };

    let combined_base = if suffix.is_empty() {
        target_base.to_string()
    } else {
        format!("{}{}", target_base.trim_end_matches('/'), suffix)
    };

    // Defense-in-depth (S-03): never emit protocol-relative (`//evil` or `/\evil`) locations.
    if !target.starts_with("http://")
        && !target.starts_with("https://")
        && (combined_base.starts_with("//") || combined_base.starts_with("/\\"))
    {
        return Err(Box::new(build_error_response(
            "Bad Request: Invalid redirect target",
            StatusCode::BAD_REQUEST,
        )));
    }

    let req_query = uri.query().filter(|q| !q.is_empty());
    let full_location = match (target_query, req_query) {
        (Some(tq), Some(rq)) => format!("{combined_base}?{tq}&{rq}"),
        (Some(tq), None) => format!("{combined_base}?{tq}"),
        (None, Some(rq)) => format!("{combined_base}?{rq}"),
        (None, None) => combined_base,
    };

    header::HeaderValue::from_str(&full_location).map_err(|_| {
        Box::new(build_error_response(
            "Bad Request: Invalid characters in redirect URI",
            StatusCode::BAD_REQUEST,
        ))
    })
}

/// Dispatches an incoming HTTP request directly to a pre-compiled local route handler,
/// bypassing upstream connection pooling and `prepare_proxy_headers`.
pub(crate) async fn dispatch_local_route(
    handler: &LocalRouteHandler,
    mut parts: hyper::http::request::Parts,
    body: SrvBody,
    route_prefix: &str,
) -> Result<Response<ServiceRespBody>, SrvError> {
    match handler {
        LocalRouteHandler::Web {
            service,
            strip_prefix,
        } => {
            if *strip_prefix {
                parts.uri = strip_route_prefix_uri(&parts.uri, route_prefix)?;
            }
            let req = Request::from_parts(parts, body);
            tower::ServiceExt::oneshot(service.clone(), req).await
        }
        LocalRouteHandler::StaticFiles {
            service,
            strip_prefix,
            custom_index,
        } => {
            if *strip_prefix {
                parts.uri = strip_route_prefix_uri(&parts.uri, route_prefix)?;
            }
            if let Some(index_file) = custom_index.as_deref()
                && parts.uri.path().ends_with('/')
            {
                parts.uri = append_custom_index_uri(&parts.uri, index_file)?;
            }
            let req = Request::from_parts(parts, body);
            tower::ServiceExt::oneshot(service.clone(), req).await
        }
        LocalRouteHandler::Redirect {
            status,
            target,
            static_location,
            preserve_path,
        } => {
            drop(body);
            let location = if *preserve_path {
                match build_preserved_redirect_location(target, &parts.uri, route_prefix) {
                    Ok(hv) => hv,
                    Err(err_resp) => return Ok(*err_resp),
                }
            } else if let Some(cached) = static_location {
                cached.clone()
            } else {
                match header::HeaderValue::from_str(target) {
                    Ok(hv) => hv,
                    Err(_) => {
                        return Ok(build_error_response(
                            "Internal Server Error: Invalid redirect location",
                            StatusCode::INTERNAL_SERVER_ERROR,
                        ));
                    }
                }
            };

            let empty_body = Empty::<Bytes>::new().map_err(SrvError::from).boxed();
            let mut resp = crate::build_infallible_response(*status, None, empty_body);
            resp.headers_mut().insert(header::LOCATION, location);
            Ok(resp)
        }
        LocalRouteHandler::Mock {
            status,
            content_type,
            body: mock_bytes,
        } => {
            drop(body);
            let content_len = header::HeaderValue::from(mock_bytes.len());
            let resp_body = if parts.method == Method::HEAD {
                Empty::<Bytes>::new().map_err(SrvError::from).boxed()
            } else {
                Full::new(mock_bytes.clone())
                    .map_err(SrvError::from)
                    .boxed()
            };
            let mut resp =
                crate::build_infallible_response(*status, Some(content_type.clone()), resp_body);
            resp.headers_mut()
                .insert(header::CONTENT_LENGTH, content_len);
            Ok(resp)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::RouterService;
    use super::*;
    use crate::configuration::ServerConfig;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use tower::Service;

    struct ScopedTempDir(PathBuf);

    impl ScopedTempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("create temp test directory");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn toml_path(&self, rel: &str) -> String {
            self.0.join(rel).to_string_lossy().replace('\\', "\\\\")
        }
    }

    impl Drop for ScopedTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn req(method: Method, uri: &str) -> Request<SrvBody> {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Empty::<Bytes>::new().map_err(SrvError::from).boxed())
            .expect("valid test request")
    }

    #[tokio::test]
    async fn test_static_files_strip_prefix_spa_fallback_custom_index_and_traversal_s04() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let tmp = ScopedTempDir::new("praeco_step4_static");
        let root = tmp.path().join("public");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.html"), b"<h1>SPA Index</h1>").unwrap();
        std::fs::write(root.join("app.html"), b"<h1>Custom App</h1>").unwrap();
        std::fs::write(root.join("app.js"), b"console.log('ok');").unwrap();
        std::fs::write(tmp.path().join("secret.txt"), b"TOP_SECRET").unwrap();

        let root_str = tmp.toml_path("public");
        let toml_cfg = format!(
            r#"
            name = "static_local_router"
            enabled = true
            protocol = "http"
            service = "Router"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = []

            [ReverseRoutes."/assets/"]
            backend_type = "static_files"
            root_dir = "{root_str}"
            spa_fallback = false
            strip_prefix = true

            [ReverseRoutes."/spa/"]
            backend_type = "static_files"
            root_dir = "{root_str}"
            spa_fallback = true
            strip_prefix = true

            [ReverseRoutes."/custom/"]
            backend_type = "static_files"
            root_dir = "{root_str}"
            spa_fallback = false
            index_file = "app.html"
            strip_prefix = true
            "#
        );

        let mut cfg: ServerConfig = toml::from_str(&toml_cfg).unwrap();
        cfg.finalize().unwrap();
        let mut router = RouterService::new(Arc::new(cfg)).unwrap();

        // 1. Existing asset with strip_prefix = true
        let r_js = router.call(req(Method::GET, "/assets/app.js")).await.unwrap();
        assert_eq!(r_js.status(), StatusCode::OK);
        let b_js = r_js.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&b_js[..], b"console.log('ok');");

        // 2. Directory root with and without trailing slash serves index.html
        for path in ["/assets", "/assets/"] {
            let r_idx = router.call(req(Method::GET, path)).await.unwrap();
            assert_eq!(r_idx.status(), StatusCode::OK, "GET {path}");
            let b_idx = r_idx.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&b_idx[..], b"<h1>SPA Index</h1>");
        }

        // 3. Missing file with spa_fallback = false -> 404
        let r_missing = router
            .call(req(Method::GET, "/assets/missing.js"))
            .await
            .unwrap();
        assert_eq!(r_missing.status(), StatusCode::NOT_FOUND);

        // 4. Traversal attempts blocked with 400 Bad Request (S-04) and never read secret.txt
        for probe in [
            "/assets/..%2fsecret.txt",
            "/assets/../secret.txt",
            "/assets/%2e%2e/secret.txt",
            "/assets/a%5cb",
        ] {
            let r_bad = router.call(req(Method::GET, probe)).await.unwrap();
            assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST, "probe {probe}");
            let body = r_bad.into_body().collect().await.unwrap().to_bytes();
            assert!(
                !body.windows(b"TOP_SECRET".len()).any(|w| w == b"TOP_SECRET"),
                "secret must never leak on {probe}"
            );
        }

        // 5. SPA fallback falls back to index.html on unknown client subpaths (GET only)
        let r_spa = router
            .call(req(Method::GET, "/spa/orders/42/details"))
            .await
            .unwrap();
        assert_eq!(r_spa.status(), StatusCode::OK);
        let b_spa = r_spa.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&b_spa[..], b"<h1>SPA Index</h1>");

        let r_spa_post = router
            .call(req(Method::POST, "/spa/orders/42/details"))
            .await
            .unwrap();
        assert_eq!(r_spa_post.status(), StatusCode::METHOD_NOT_ALLOWED);

        // 6. Custom index_file = "app.html" overrides directory default without falling back on 404
        for path in ["/custom", "/custom/"] {
            let r_custom = router.call(req(Method::GET, path)).await.unwrap();
            assert_eq!(r_custom.status(), StatusCode::OK, "GET {path}");
            let b_custom = r_custom.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&b_custom[..], b"<h1>Custom App</h1>");
        }
        let r_custom_404 = router
            .call(req(Method::GET, "/custom/unknown"))
            .await
            .unwrap();
        assert_eq!(r_custom_404.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_redirect_status_codes_static_and_preserve_path_s03() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let toml_cfg = r#"
            name = "redirect_router"
            enabled = true
            protocol = "http"
            service = "Router"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = []

            [ReverseRoutes."/r301"]
            backend_type = "redirect"
            redirect_target = "/orders"
            redirect_status = 301

            [ReverseRoutes."/r302"]
            backend_type = "redirect"
            redirect_target = "/login"
            redirect_status = 302

            [ReverseRoutes."/r307"]
            backend_type = "redirect"
            redirect_target = "/temp"
            redirect_status = 307

            [ReverseRoutes."/v1"]
            backend_type = "redirect"
            redirect_target = "/v2"
            redirect_status = 308
            preserve_path = true

            [ReverseRoutes."/ext/"]
            backend_type = "redirect"
            redirect_target = "https://api.example.com/v2?src=gw"
            redirect_status = 307
            preserve_path = true
        "#;

        let mut cfg: ServerConfig = toml::from_str(toml_cfg).unwrap();
        cfg.finalize().unwrap();
        let mut router = RouterService::new(Arc::new(cfg)).unwrap();

        for (uri, expected_status, expected_loc) in [
            ("/r301", StatusCode::MOVED_PERMANENTLY, "/orders"),
            ("/r301/sub?foo=1", StatusCode::MOVED_PERMANENTLY, "/orders"),
            ("/r302", StatusCode::FOUND, "/login"),
            ("/r307", StatusCode::TEMPORARY_REDIRECT, "/temp"),
            (
                "/v1/users?active=1",
                StatusCode::PERMANENT_REDIRECT,
                "/v2/users?active=1",
            ),
            ("/v1", StatusCode::PERMANENT_REDIRECT, "/v2"),
            ("/v1/", StatusCode::PERMANENT_REDIRECT, "/v2/"),
            (
                "/ext/items/9?limit=5",
                StatusCode::TEMPORARY_REDIRECT,
                "https://api.example.com/v2/items/9?src=gw&limit=5",
            ),
        ] {
            let resp = router.call(req(Method::GET, uri)).await.unwrap();
            assert_eq!(resp.status(), expected_status, "uri={uri}");
            assert_eq!(
                resp.headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok()),
                Some(expected_loc),
                "location for uri={uri}"
            );
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert!(body.is_empty(), "redirect body must be empty for {uri}");
        }
    }

    #[tokio::test]
    async fn test_mock_inline_file_head_and_empty_204() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let tmp = ScopedTempDir::new("praeco_step4_mock");
        let file_path = tmp.path().join("stub.txt");
        std::fs::write(&file_path, b"hello from file").unwrap();
        let file_str = tmp.toml_path("stub.txt");

        let toml_cfg = format!(
            r#"
            name = "mock_router"
            enabled = true
            protocol = "http"
            service = "Router"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = []

            [ReverseRoutes."/stub/inline"]
            backend_type = "mock"
            mock_status = 200
            mock_content_type = "application/json"
            mock_body = '{{"ok":true}}'

            [ReverseRoutes."/stub/file"]
            backend_type = "mock"
            mock_status = 201
            mock_content_type = "text/plain; charset=utf-8"
            mock_body_file = "{file_str}"

            [ReverseRoutes."/stub/empty"]
            backend_type = "mock"
            mock_status = 204
            "#
        );

        let mut cfg: ServerConfig = toml::from_str(&toml_cfg).unwrap();
        cfg.finalize().unwrap();
        let mut router = RouterService::new(Arc::new(cfg)).unwrap();

        // 1. Inline JSON GET
        let r_inline = router.call(req(Method::GET, "/stub/inline")).await.unwrap();
        assert_eq!(r_inline.status(), StatusCode::OK);
        assert_eq!(
            r_inline.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(
            r_inline.headers().get(header::CONTENT_LENGTH).unwrap(),
            "11"
        );
        assert_eq!(
            &r_inline.into_body().collect().await.unwrap().to_bytes()[..],
            br#"{"ok":true}"#
        );

        // 2. HEAD preserves Content-Length but returns empty body
        let r_head = router
            .call(req(Method::HEAD, "/stub/inline"))
            .await
            .unwrap();
        assert_eq!(r_head.status(), StatusCode::OK);
        assert_eq!(r_head.headers().get(header::CONTENT_LENGTH).unwrap(), "11");
        assert!(
            r_head
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );

        // 3. File-backed mock even after source file is removed (preloaded into Bytes!)
        drop(tmp);
        let r_file = router.call(req(Method::GET, "/stub/file")).await.unwrap();
        assert_eq!(r_file.status(), StatusCode::CREATED);
        assert_eq!(
            r_file.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            &r_file.into_body().collect().await.unwrap().to_bytes()[..],
            b"hello from file"
        );

        // 4. Empty 204
        let r_204 = router.call(req(Method::GET, "/stub/empty")).await.unwrap();
        assert_eq!(r_204.status(), StatusCode::NO_CONTENT);
        assert_eq!(r_204.headers().get(header::CONTENT_LENGTH).unwrap(), "0");
        assert!(
            r_204
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_pure_local_declarative_router_health_without_router_params() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let tmp = ScopedTempDir::new("praeco_step4_health");
        std::fs::write(tmp.path().join("index.html"), b"ok").unwrap();
        let root_str = tmp.toml_path("");

        let toml_cfg = format!(
            r#"
            name = "pure_declarative_router"
            enabled = true
            protocol = "http"
            service = "Router"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = ["Rbac"]

            [rbac]
            "/*" = ["*"]
            "/_admin/*" = ["Admin"]

            [ReverseRoutes."/"]
            backend_type = "static_files"
            root_dir = "{root_str}"
            spa_fallback = true

            [ReverseRoutes."/old"]
            backend_type = "redirect"
            redirect_target = "/"

            [ReverseRoutes."/stub"]
            backend_type = "mock"
            mock_body = "pong"

            [ReverseRoutes."/_admin"]
            backend_type = "admin"
            "#
        );

        let mut cfg: ServerConfig = toml::from_str(&toml_cfg).unwrap();
        cfg.finalize().unwrap();
        assert!(
            cfg.router_params.is_some(),
            "pure local router should auto-populate RouterParams::default()"
        );

        let mut router = RouterService::new(Arc::new(cfg)).unwrap();
        let health = router.call(req(Method::GET, "/health")).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let body = health.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("\"score\": 100"));
    }
}
