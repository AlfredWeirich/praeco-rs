    use super::*;

    #[cfg(feature = "relay")]
    #[test]
    fn test_server_with_tunnel_optional_ip_port() {
        let toml_str = r#"
            name = "tunnel_server"
            enabled = true
            protocol = "http"
            service = "Echo"

            [tunnel]
            target_url = "tls://localhost:7001"
            sni_domain = "example.com"
            client_cert_path = "dummy.pem"
            client_key_path = "dummy.key"
            ca_cert_path = "dummy_ca.pem"

            [Layers]
            enabled = []
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        assert!(server.ip.is_none());
        assert!(server.port.is_none());
        assert!(server.finalize().is_ok());
        assert_eq!(server.tunnel.as_ref().unwrap().max_yamux_streams, None);
        assert!(server.tunnel.as_ref().unwrap().proxy_protocol);
    }

    #[cfg(feature = "relay")]
    #[test]
    fn test_tunnel_config_custom_max_yamux_streams() {
        let toml_str = r#"
            name = "custom_tunnel_server"
            enabled = true
            protocol = "http"
            service = "Echo"

            [tunnel]
            target_url = "tls://localhost:7001"
            sni_domain = "example.com"
            client_cert_path = "dummy.pem"
            client_key_path = "dummy.key"
            ca_cert_path = "dummy_ca.pem"
            max_yamux_streams = 8192

            [Layers]
            enabled = []
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        assert!(server.finalize().is_ok());
        assert_eq!(server.tunnel.as_ref().unwrap().max_yamux_streams, Some(8192));
    }

    #[test]
    fn test_server_without_tunnel_requires_ip_and_port() {
        let toml_str = r#"
            name = "listen_server"
            enabled = true
            protocol = "http"
            service = "Echo"

            [Layers]
            enabled = []
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        assert!(server.ip.is_none());
        assert!(server.port.is_none());
        let res = server.finalize();
        assert!(res.is_err());
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("'ip' is required"));
    }

    #[test]
    fn test_cors_wildcard_with_credentials_rejected() {
        let toml_str = r#"
            name = "cors_test"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = ["Cors"]

            [Layers.Cors]
            allowed_origins = ["*"]
            allow_credentials = true
            allowed_methods = ["GET"]
            allowed_headers = ["*"]
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        let res = server.finalize();
        assert!(res.is_err());
        let err_msg = format!("{:#}", res.unwrap_err());
        assert!(err_msg.contains("Cors") && err_msg.contains("allow_credentials"));
    }

    #[test]
    fn test_rate_limiter_zero_rps_rejected() {
        let toml_str = r#"
            name = "rate_limit_test"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = ["RateLimiter:Simple"]

            [Layers.RateLimiter]
            requests_per_second = 0
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        let res = server.finalize();
        assert!(res.is_err());
        let err_msg = format!("{:#}", res.unwrap_err());
        assert!(err_msg.contains("requests_per_second must be greater than 0"));
    }

    #[test]
    fn test_concurrency_limit_zero_rejected() {
        let toml_str = r#"
            name = "concurrency_test"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = ["ConcurrencyLimit"]

            [Layers.ConcurrencyLimit]
            max_concurrent_requests = 0
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        let res = server.finalize();
        assert!(res.is_err());
        let err_msg = format!("{:#}", res.unwrap_err());
        assert!(err_msg.contains("max_concurrent_requests must be greater than 0"));
    }

    #[test]
    fn test_router_params_defaults() {
        let toml_str = r#"
            protocol = "http"
        "#;
        let params: RouterParams = toml::from_str(toml_str).unwrap();
        assert_eq!(params.connect_timeout_seconds, 5);
        assert_eq!(params.request_timeout_seconds, 30);
        assert_eq!(params.idle_timeout_seconds, 90);
        assert_eq!(params.grpc_reflection_timeout_seconds, 10);
        assert_eq!(params.grpc_reflection_ttl_seconds, 600);
    }

    #[test]
    fn test_router_params_custom_timeouts() {
        let toml_str = r#"
            protocol = "https"
            connect_timeout_seconds = 2
            request_timeout_seconds = 15
            idle_timeout_seconds = 45
            grpc_reflection_timeout_seconds = 8
            grpc_reflection_ttl_seconds = 300
        "#;
        let params: RouterParams = toml::from_str(toml_str).unwrap();
        assert_eq!(params.connect_timeout_seconds, 2);
        assert_eq!(params.request_timeout_seconds, 15);
        assert_eq!(params.idle_timeout_seconds, 45);
        assert_eq!(params.grpc_reflection_timeout_seconds, 8);
        assert_eq!(params.grpc_reflection_ttl_seconds, 300);
    }

    #[test]
    fn test_connection_limits_defaults() {
        let toml_str = r#"
            name = "conn_limits_default"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = []
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(server.connection_limits.max_connections, 10_000);
        assert_eq!(server.connection_limits.max_connections_per_ip, 100);
        assert!(server.finalize().is_ok());
    }

    #[test]
    fn test_connection_limits_custom() {
        let toml_str = r#"
            name = "conn_limits_custom"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = []

            [connection_limits]
            max_connections = 500
            max_connections_per_ip = 25
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(server.connection_limits.max_connections, 500);
        assert_eq!(server.connection_limits.max_connections_per_ip, 25);
        assert!(server.finalize().is_ok());
    }

    #[test]
    fn test_connection_limits_zero_rejected() {
        let toml_str = r#"
            name = "conn_limits_zero"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = []

            [connection_limits]
            max_connections = 0
            max_connections_per_ip = 25
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        let res = server.finalize();
        assert!(res.is_err());
        assert!(format!("{:#}", res.unwrap_err()).contains("max_connections must be strictly greater than 0"));

        let toml_str_ip_zero = r#"
            name = "conn_limits_ip_zero"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = []

            [connection_limits]
            max_connections = 100
            max_connections_per_ip = 0
        "#;
        let mut server_ip_zero: ServerConfig = toml::from_str(toml_str_ip_zero).unwrap();
        let res_ip = server_ip_zero.finalize();
        assert!(res_ip.is_err());
        assert!(format!("{:#}", res_ip.unwrap_err()).contains("max_connections_per_ip must be strictly greater than 0"));
    }

    #[test]
    fn test_compiled_rbac_matching() {
        let toml_str = r#"
            name = "rbac_test_server"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = ["Rbac"]

            [rbac]
            "/api/Admin*" = ["Admin"]
            "/api/AdminGetProducts" = ["Admin", "Seller"]
            "/api/GetDatabaseTables" = ["Admin"]
            "/api/Public*" = ["*"]
            "/api/Blocked" = []
            "GET /items/*" = ["Viewer", "Admin"]
            "DELETE /items/*" = ["Admin"]
            "GET /*" = ["*"]
            "/admin/*" = ["Admin"]
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        assert!(server.finalize().is_ok());

        let compiled = server.compiled_rbac.as_ref().expect("compiled_rbac should be populated");

        // Exact match
        let tables_roles = compiled.match_path("/api/GetDatabaseTables").unwrap();
        assert_eq!(tables_roles, &[UserRole("Admin".to_string())]);

        // Exact match overrides prefix
        let products_roles = compiled.match_path("/api/AdminGetProducts").unwrap();
        assert_eq!(products_roles, &[UserRole("Admin".to_string()), UserRole("Seller".to_string())]);

        // Prefix match
        let delete_user_roles = compiled.match_path("/api/AdminDeleteUser").unwrap();
        assert_eq!(delete_user_roles, &[UserRole("Admin".to_string())]);

        // Wildcard role prefix
        let public_roles = compiled.match_path("/api/Public/hello").unwrap();
        assert_eq!(public_roles, &[UserRole("*".to_string())]);

        // Empty role list (blocked)
        let blocked_roles = compiled.match_path("/api/Blocked").unwrap();
        assert!(blocked_roles.is_empty());

        // Unmatched path
        assert!(compiled.match_path("/other/path").is_none());

        // Method-aware match_request precedence
        assert_eq!(
            compiled.match_request("GET", "/items/42").unwrap(),
            &[UserRole("Viewer".to_string()), UserRole("Admin".to_string())]
        );
        assert_eq!(
            compiled.match_request("DELETE", "/items/42").unwrap(),
            &[UserRole("Admin".to_string())]
        );
        assert!(compiled.match_request("POST", "/items/42").is_none());

        // Longer global prefix "/admin/*" overrides shorter method-specific "GET /*"
        assert_eq!(
            compiled.match_request("GET", "/admin/secret").unwrap(),
            &[UserRole("Admin".to_string())]
        );
        assert_eq!(
            compiled.match_request("GET", "/public/page").unwrap(),
            &[UserRole("*".to_string())]
        );
    }

    #[test]
    fn test_rbac_layer_config_consistency_and_ordering_validation() {
        // 1. [rbac] configured without "Rbac" in Layers.enabled -> error
        let missing_layer = r#"
            name = "rbac_no_layer"
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080
            [Layers]
            enabled = []
            [rbac]
            "/*" = ["*"]
        "#;
        let mut srv1: ServerConfig = toml::from_str(missing_layer).unwrap();
        assert!(srv1.finalize().is_err());

        // 2. "Rbac" in Layers.enabled without [rbac] -> error (fail-closed)
        let missing_table = r#"
            name = "rbac_no_table"
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080
            [Layers]
            enabled = ["Rbac"]
        "#;
        let mut srv2: ServerConfig = toml::from_str(missing_table).unwrap();
        assert!(srv2.finalize().is_err());

        // 3. "Rbac" placed BEFORE "JwtAuth" -> error
        let wrong_order = r#"
            name = "rbac_before_jwt"
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080
            [Layers]
            enabled = ["Rbac", "JwtAuth"]
            [Layers.JWT]
            jwt_public_keys = ["../jwt_creator/public.pem"]
            expected_issuer = "iss"
            expected_audience = "aud"
            [rbac]
            "/*" = ["Admin"]
        "#;
        let mut srv3: ServerConfig = toml::from_str(wrong_order).unwrap();
        let err = srv3.finalize().unwrap_err();
        assert!(format!("{err:#}").contains("must come AFTER JwtAuth"));

        // 4. Malformed RBAC keys must fail closed during finalize()
        for bad_key in [
            "DELTE /users/*",
            "users/*",
            "/users/*/orders",
            "/api;v=1",
        ] {
            let invalid_pattern_toml = format!(
                r#"
                name = "rbac_bad_key"
                protocol = "http"
                service = "Echo"
                ip = "127.0.0.1"
                port = 8080
                [Layers]
                enabled = ["Rbac"]
                [rbac]
                "{bad_key}" = ["Admin"]
                "#
            );
            let mut srv_bad: ServerConfig = toml::from_str(&invalid_pattern_toml).unwrap();
            assert!(
                srv_bad.finalize().is_err(),
                "Malformed RBAC key '{bad_key}' must be rejected"
            );
        }
    }

    #[test]
    fn test_upstream_node_mark_dead_and_is_available() {
        let node = UpstreamNode::new("http://127.0.0.1:8080".parse().unwrap());
        node.current_score
            .store(100, std::sync::atomic::Ordering::Relaxed);

        // 1. Initially alive
        assert!(node.is_available(10));

        // 2. Mark dead -> unavailable immediately
        node.mark_dead();
        assert!(!node.is_available(10));

        // 3. Manually reset last_failure_time to 0 while is_alive=false -> must still be unavailable!
        node.last_failure_time.store(0, std::sync::atomic::Ordering::Relaxed);
        assert!(!node.is_available(10));

        // 4. Simulate cooldown elapsed
        let past = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() - 15;
        node.last_failure_time.store(past, std::sync::atomic::Ordering::Relaxed);
        assert!(node.is_available(10)); // 15s > 10s cooldown -> now available for retry

        // 5. Recover node
        node.mark_alive();
        assert!(node.is_available(10));
        assert_eq!(node.last_failure_time.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn test_security_headers_outermost_positioning() {
        let custom_csp = "default-src 'self'; img-src 'self' data:".to_string();
        let layers_cfg = Layers {
            enabled: vec![
                "Logger".to_string(),
                "Inspection".to_string(),
                "ConcurrencyLimit".to_string(),
            ],
            security_headers_config: Some(SecurityHeadersConfig {
                content_security_policy: custom_csp.clone(),
                ..Default::default()
            }),
            concurrency_limit_config: Some(ConcurrencyLimitConfig {
                max_concurrent_requests: 100,
                load_shed: true,
                queue_timeout_ms: None,
            }),
            ..Default::default()
        };

        let layers = layers_cfg.build_middleware_layers("test_server").unwrap();
        // SecurityHeaders must be placed near the top (outermost) so it intercepts short-circuit responses
        // and must preserve custom [Server.Layers.SecurityHeaders] settings even if not in `enabled`.
        assert!(matches!(layers[0], MiddlewareLayer::Logger));
        match &layers[1] {
            MiddlewareLayer::SecurityHeaders(cfg) => {
                assert_eq!(cfg.content_security_policy, custom_csp);
            }
            other => panic!("Expected SecurityHeaders at index 1, got {:?}", other),
        }
        assert!(matches!(layers[2], MiddlewareLayer::Inspection));
        assert!(matches!(layers[3], MiddlewareLayer::ConcurrencyLimit(_)));
    }

    #[test]
    fn test_security_headers_toml_partial_config_with_preserve_upstream() {
        let toml_str = r#"
            enabled = ["Logger", "ConcurrencyLimit"]

            [ConcurrencyLimit]
            max_concurrent_requests = 1024

            [SecurityHeaders]
            preserve_upstream = true
        "#;
        let layers_cfg: Layers = toml::from_str(toml_str).unwrap();
        let layers = layers_cfg.build_middleware_layers("files_proxy").unwrap();
        match &layers[1] {
            MiddlewareLayer::SecurityHeaders(cfg) => {
                assert!(cfg.preserve_upstream);
                assert_eq!(cfg.x_content_type_options, "nosniff");
                assert_eq!(cfg.x_frame_options, "DENY");
            }
            other => panic!("Expected SecurityHeaders at index 1, got {:?}", other),
        }
    }

    #[test]
    fn test_compiled_allowed_pathes_longest_prefix_and_methods() {
        let mut post_rules = HashMap::new();
        // Exact rule
        post_rules.insert(
            "/api/v2/special".to_string(),
            vec!["^/api/v2/special$".to_string()],
        );
        // More specific prefix rule
        post_rules.insert(
            "/api/v2/*".to_string(),
            vec!["^/api/v2/items/[0-9]+$".to_string()],
        );
        // Broader prefix rule
        post_rules.insert(
            "/api/*".to_string(),
            vec!["^/api/.*$".to_string()],
        );

        let mut get_rules = HashMap::new();
        get_rules.insert("/status".to_string(), vec!["^/status$".to_string()]);

        let mut patch_rules = HashMap::new();
        patch_rules.insert("/update".to_string(), vec!["^/update$".to_string()]);

        let mut head_rules = HashMap::new();
        head_rules.insert("/ping".to_string(), vec!["^/ping$".to_string()]);

        let raw = AllowedPathes {
            post: Some(post_rules),
            get: Some(get_rules),
            patch: Some(patch_rules),
            head: Some(head_rules),
            ..Default::default()
        };

        let compiled = CompiledAllowedPathes::from_raw(&raw).unwrap();

        // 1. Exact match
        assert!(compiled.is_allowed("POST", "/api/v2/special", ""));

        // 2. Longest prefix: /api/v2/items/123 matches /api/v2/*
        assert!(compiled.is_allowed("POST", "/api/v2/items/123", ""));

        // 3. /api/v1/other matches broader /api/*
        assert!(compiled.is_allowed("POST", "/api/v1/other", ""));

        // 4. /api/v2/letters doesn't match /api/v2/* pattern, but falls through to broader /api/*
        assert!(compiled.is_allowed("POST", "/api/v2/letters", ""));

        // 5. Unmatched path
        assert!(!compiled.is_allowed("POST", "/other", ""));

        // 6. PATCH support
        assert!(compiled.is_allowed("PATCH", "/update", ""));
        assert!(!compiled.is_allowed("PATCH", "/status", ""));

        // 7. Explicit HEAD support
        assert!(compiled.is_allowed("HEAD", "/ping", ""));

        // 8. HEAD fallback to GET (/status is in GET)
        assert!(compiled.is_allowed("HEAD", "/status", ""));

        // 9. OPTIONS matches if any method allows the path
        assert!(compiled.is_allowed("OPTIONS", "/status", ""));
        assert!(compiled.is_allowed("OPTIONS", "/update", ""));
        assert!(!compiled.is_allowed("OPTIONS", "/unregistered", ""));

        // 10. Unsupported method
        assert!(!compiled.is_allowed("TRACE", "/status", ""));
    }

    #[test]
    fn test_example_gateway_rbac_cache_order_and_idp_allowed_pathes() {
        let config_path = "../conf.d/01_example_gateway.toml";
        let toml_str = std::fs::read_to_string(config_path)
            .unwrap_or_else(|e| panic!("Failed to read {}: {}", config_path, e));
        let value: toml::Value = toml::from_str(&toml_str).unwrap();
        let servers_arr = value
            .get("Server")
            .and_then(|v| v.as_array())
            .expect("Expected [[Server]] array in config");

        let servers: Vec<ServerConfig> = servers_arr
            .iter()
            .map(|v| v.clone().try_into().expect("Failed to deserialize ServerConfig"))
            .collect();

        // 1. Verify example_admin RBAC rules
        let admin_srv = servers
            .iter()
            .find(|s| s.name == "example_admin")
            .expect("example_admin missing");
        let rbac = CompiledRbac::from_raw(admin_srv.rbac.as_ref().unwrap()).unwrap();

        let operator_allowed = [
            "/api/Logout",
            "/api/whoami",
            "/api/orders",
            "/api/orders/update",
        ];
        for path in &operator_allowed {
            let roles = rbac.match_path(path).expect(path);
            assert!(
                roles.contains(&UserRole("Operator".to_string())),
                "Expected Operator to be allowed on {} in {}",
                path,
                config_path
            );
        }

        // Every other POST path in AllowedPathes must strictly require Admin only
        let admin_post_paths = admin_srv
            .allowed_pathes
            .as_ref()
            .unwrap()
            .post
            .as_ref()
            .unwrap();
        for path in admin_post_paths.keys() {
            if !operator_allowed.contains(&path.as_str()) {
                let roles = rbac
                    .match_path(path)
                    .unwrap_or_else(|| panic!("Missing RBAC rule for {} in {}", path, config_path));
                assert_eq!(
                    roles,
                    &[UserRole("Admin".to_string())],
                    "Endpoint {} must be restricted to Admin only in {}",
                    path,
                    config_path
                );
            }
        }

        // 1.5 Verify example_gateway & example_admin Cache layer configuration & ordering
        let gw_srv = servers
            .iter()
            .find(|s| s.name == "example_gateway")
            .expect("example_gateway missing");
        let gw_cache_idx = gw_srv
            .layers
            .enabled
            .iter()
            .position(|l| l == "Cache")
            .expect("Cache layer missing in example_gateway");
        let gw_conc_idx = gw_srv
            .layers
            .enabled
            .iter()
            .position(|l| l == "ConcurrencyLimit")
            .expect("ConcurrencyLimit layer missing in example_gateway");
        assert!(
            gw_cache_idx < gw_conc_idx,
            "Cache must appear before ConcurrencyLimit in example_gateway ({})",
            config_path
        );

        let cache_idx = admin_srv
            .layers
            .enabled
            .iter()
            .position(|l| l == "Cache")
            .expect("Cache layer missing in example_admin");
        let rbac_idx = admin_srv
            .layers
            .enabled
            .iter()
            .position(|l| l == "Rbac")
            .expect("Rbac layer missing in example_admin");
        let conc_idx = admin_srv
            .layers
            .enabled
            .iter()
            .position(|l| l == "ConcurrencyLimit")
            .expect("ConcurrencyLimit layer missing in example_admin");
        assert!(
            cache_idx > rbac_idx && cache_idx < conc_idx,
            "Cache must appear after Rbac and before ConcurrencyLimit in {}",
            config_path
        );
        admin_srv
            .layers
            .validate_middleware_order()
            .unwrap_or_else(|e| panic!("Invalid middleware order in {}: {}", config_path, e));
        let cache_cfg = CompiledCacheConfig::from_raw(
            admin_srv
                .layers
                .cache_config
                .as_ref()
                .expect("Cache config missing in example_admin"),
            &admin_srv.name,
        )
        .unwrap();
        let admin_rule = cache_cfg
            .match_request("GET", "/admin/index.html")
            .expect("Cache rule for /admin/index.html missing");
        assert_eq!(admin_rule.respect_cache_control, Some(false));
        assert!(cache_cfg.match_request("GET", "/favicon.ico").is_some());
        assert!(cache_cfg.match_request("GET", "/apple-touch-icon.png").is_some());
        assert!(cache_cfg.match_request("GET", "/api/status").is_none());

        // 2. Verify example_idp AllowedPathes & Layers
        let idp_srv = servers
            .iter()
            .find(|s| s.name == "example_idp")
            .expect("example_idp missing");
        let idp_paths = CompiledAllowedPathes::from_raw(idp_srv.allowed_pathes.as_ref().unwrap()).unwrap();
        assert!(idp_paths.is_allowed("GET", "/.well-known/jwks.json", ""));
        assert!(idp_paths.is_allowed("GET", "/auth/login_page", "aud=admin-dashboard"));
        assert!(idp_paths.is_allowed("GET", "/auth/status", "session=abc_123&poll_secret=xyz-456"));
        assert!(idp_paths.is_allowed("POST", "/auth/login", "aud=admin-dashboard"));
        assert!(idp_paths.is_allowed("POST", "/auth/confirm", "session=abc_123&code=234-567"));
        assert!(idp_paths.is_allowed("POST", "/auth/revoke", ""));
        assert!(!idp_paths.is_allowed("GET", "/admin", ""));

        // 3. Verify repo-root Config.toml + conf.d/*.toml loads cleanly fail-closed
        #[cfg(all(feature = "grpc", feature = "relay"))]
        Config::load("../Config.toml").expect("Root Config.toml + conf.d/*.toml must load cleanly");
    }

    #[test]
    fn test_ip_filter_config_validation() {
        let valid_toml = r#"
            name = "ip_filter_valid"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = ["IpFilter"]

            [Layers.IpFilter]
            allow_cidrs = ["10.0.0.0/8", "127.0.0.1/32", "::1/128"]
            deny_cidrs = ["10.99.0.0/16"]
        "#;
        let mut srv_ok: ServerConfig = toml::from_str(valid_toml).unwrap();
        assert!(srv_ok.finalize().is_ok());

        let invalid_cidr_toml = r#"
            name = "ip_filter_invalid"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080

            [Layers]
            enabled = ["IpFilter"]

            [Layers.IpFilter]
            allow_cidrs = ["10.0.0.0/99"]
        "#;
        let mut srv_bad: ServerConfig = toml::from_str(invalid_cidr_toml).unwrap();
        let res = srv_bad.finalize();
        assert!(res.is_err());
        assert!(format!("{:#}", res.unwrap_err()).contains("invalid allow_cidrs entry"));
    }

    #[cfg(feature = "grpc")]
    #[test]
    fn test_aggregate_route_config_validation() {
        let valid_toml = r#"
            name = "agg_valid"
            enabled = true
            protocol = "http"
            service = "Router"
            ip = "127.0.0.1"
            port = 8080

            [RouterParams]
            protocol = "http"
            authentication = "None"

            [Layers]
            enabled = ["Rbac"]

            [rbac]
            "/api/dashboard" = ["Admin"]

            [ReverseRoutes."/api/dashboard"]
            backend_type = "aggregate"

            [[ReverseRoutes."/api/dashboard".targets]]
            key = "user"
            backend_type = "grpc_transcoding"
            upstreams = ["127.0.0.1:50051"]
            path = "/user.UserService/GetUser"
            required = true

            [[ReverseRoutes."/api/dashboard".targets]]
            key = "notifications"
            backend_type = "rest"
            upstreams = ["http://127.0.0.1:8081"]
            path = "/v1/notifications"
            method = "GET"
            required = false
        "#;
        let mut srv_ok: ServerConfig = toml::from_str(valid_toml).unwrap();
        assert!(srv_ok.finalize().is_ok());
        assert_eq!(srv_ok.parsed_routes.len(), 1);
        let route = &srv_ok.parsed_routes[0];
        assert_eq!(route.backend_type, RouteBackendType::Aggregate);
        assert_eq!(route.aggregate_targets.len(), 2);
        assert_eq!(route.aggregate_targets[0].key, "user");
        assert!(route.aggregate_targets[0].required);
        assert_eq!(route.aggregate_targets[1].key, "notifications");
        assert!(!route.aggregate_targets[1].required);
        assert_eq!(
            route.aggregate_targets[1].method,
            Some(hyper::Method::GET)
        );

        let invalid_cases = [
            (
                "empty targets",
                r#"
                    [ReverseRoutes."/api/agg"]
                    backend_type = "aggregate"
                "#,
                "must define at least one target",
            ),
            (
                "reserved _errors key",
                r#"
                    [ReverseRoutes."/api/agg"]
                    backend_type = "aggregate"
                    [[ReverseRoutes."/api/agg".targets]]
                    key = "_errors"
                    upstreams = ["127.0.0.1:8081"]
                    path = "/v1/test"
                "#,
                "invalid target key",
            ),
            (
                "duplicate target key",
                r#"
                    [ReverseRoutes."/api/agg"]
                    backend_type = "aggregate"
                    [[ReverseRoutes."/api/agg".targets]]
                    key = "user"
                    upstreams = ["127.0.0.1:8081"]
                    path = "/v1/a"
                    [[ReverseRoutes."/api/agg".targets]]
                    key = "user"
                    upstreams = ["127.0.0.1:8082"]
                    path = "/v1/b"
                "#,
                "duplicate target key",
            ),
            (
                "invalid grpc path",
                r#"
                    [ReverseRoutes."/api/agg"]
                    backend_type = "aggregate"
                    [[ReverseRoutes."/api/agg".targets]]
                    key = "user"
                    backend_type = "grpc_transcoding"
                    upstreams = ["127.0.0.1:50051"]
                    path = "/OnlyService"
                "#,
                "must match '/<Package.Service>/<Method>'",
            ),
            (
                "non-POST grpc method",
                r#"
                    [ReverseRoutes."/api/agg"]
                    backend_type = "aggregate"
                    [[ReverseRoutes."/api/agg".targets]]
                    key = "user"
                    backend_type = "grpc_transcoding"
                    upstreams = ["127.0.0.1:50051"]
                    path = "/user.UserService/GetUser"
                    method = "GET"
                "#,
                "only supports POST method",
            ),
            (
                "targets on rest route",
                r#"
                    [ReverseRoutes."/api/agg"]
                    backend_type = "rest"
                    upstreams = ["127.0.0.1:8081"]
                    [[ReverseRoutes."/api/agg".targets]]
                    key = "user"
                    upstreams = ["127.0.0.1:8082"]
                    path = "/v1/a"
                "#,
                "only valid for backend_type = \"aggregate\"",
            ),
        ];

        for (label, route_toml, expected_err) in invalid_cases {
            let full_toml = format!(
                r#"
                    name = "agg_bad"
                    enabled = true
                    protocol = "http"
                    service = "Router"
                    ip = "127.0.0.1"
                    port = 8080
                    [RouterParams]
                    protocol = "http"
                    [Layers]
                    enabled = []
                    {route_toml}
                "#
            );
            let mut srv_bad: ServerConfig = toml::from_str(&full_toml).unwrap();
            let err = srv_bad.finalize().unwrap_err();
            let err_msg = format!("{:#}", err);
            assert!(
                err_msg.contains(expected_err),
                "Case '{label}' failed: expected '{expected_err}' in '{err_msg}'"
            );
        }
    }

    #[test]
    fn test_server_config_default_and_programmatic_finalize() {
        let mut empty_name = ServerConfig {
            ip: Some("127.0.0.1".into()),
            port: Some(8080),
            ..Default::default()
        };
        assert!(empty_name.finalize().is_err());

        let mut cfg = ServerConfig {
            name: "programmatic_test".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8080),
            ..Default::default()
        };
        assert!(cfg.enabled);
        assert!(cfg.finalize().is_ok());
        assert_eq!(cfg.static_name, Some("programmatic_test"));
    }

    #[test]
    fn test_per_server_pki_base_oid_override_and_global_fallback() {
        let dir = std::env::temp_dir().join(format!("praeco_oid_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("Config.toml");
        std::fs::write(
            &cfg_path,
            r#"
pki_base_oid = "1.3.6.1.4.1.32473"

[[Server]]
name = "uses_global_fallback"
ip = "127.0.0.1"
port = 8080
[Server.Layers]
enabled = []

[[Server]]
name = "uses_server_override"
ip = "127.0.0.1"
port = 8081
pki_base_oid = "2.25.42"
[Server.Layers]
enabled = []
"#,
        )
        .expect("write Config.toml");

        let loaded = Config::load(cfg_path.to_str().unwrap()).expect("load config");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            loaded.parsed_pki_base_oid.as_deref(),
            Some(&[1, 3, 6, 1, 4, 1, 32473][..])
        );
        assert_eq!(
            loaded.servers[0].parsed_pki_base_oid.as_deref(),
            Some(&[1, 3, 6, 1, 4, 1, 32473][..])
        );
        assert_eq!(
            loaded.servers[1].parsed_pki_base_oid.as_deref(),
            Some(&[2, 25, 42][..])
        );

        let mut invalid = ServerConfig {
            name: "invalid_oid".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8082),
            pki_base_oid: Some("1.3.invalid.1".into()),
            ..Default::default()
        };
        assert!(invalid.finalize().is_err());
    }

    #[test]
    fn test_cors_credentials_rejects_wildcard_methods_and_headers() {
        let cases = [
            (
                "wildcard origin",
                vec!["*".into()],
                vec!["GET".into()],
                vec!["Content-Type".into()],
            ),
            (
                "wildcard method",
                vec!["https://example.com".into()],
                vec!["*".into()],
                vec!["Content-Type".into()],
            ),
            (
                "wildcard header",
                vec!["https://example.com".into()],
                vec!["GET".into()],
                vec!["*".into()],
            ),
        ];

        for (label, origins, methods, headers) in cases {
            let layers = Layers {
                enabled: vec!["Cors".into()],
                cors_config: Some(CorsConfig {
                    allowed_origins: origins,
                    allowed_methods: methods,
                    allowed_headers: headers,
                    allow_credentials: true,
                }),
                ..Default::default()
            };
            let err = layers
                .build_middleware_layers("cors_test")
                .expect_err(&format!("{label} with allow_credentials=true must fail"));
            assert!(
                err.to_string().contains("allow_credentials"),
                "Unexpected error for {label}: {err}"
            );
        }
    }

    #[test]
    fn test_jwt_layer_rejects_empty_issuer_and_audience() {
        let layers_empty_iss = Layers {
            enabled: vec!["JwtAuth".into()],
            jwt_config: Some(JwtAuthConfig {
                jwt_public_keys: vec!["dummy.pem".into()],
                cookie_fallback: None,
                redirect_on_failure: None,
                expected_issuer: "   ".into(),
                expected_audience: "api".into(),
                revoke_on_paths: vec![],
                require_jti: true,
                max_token_lifetime_seconds: common::DEFAULT_MAX_JWT_LIFETIME_SECS,
                optional: false,
            }),
            ..Default::default()
        };
        assert!(layers_empty_iss
            .build_middleware_layers("jwt_iss_test")
            .is_err());

        let layers_empty_aud = Layers {
            enabled: vec!["JwtAuth".into()],
            jwt_config: Some(JwtAuthConfig {
                jwt_public_keys: vec!["dummy.pem".into()],
                cookie_fallback: None,
                redirect_on_failure: None,
                expected_issuer: "idp".into(),
                expected_audience: "".into(),
                revoke_on_paths: vec![],
                require_jti: true,
                max_token_lifetime_seconds: common::DEFAULT_MAX_JWT_LIFETIME_SECS,
                optional: false,
            }),
            ..Default::default()
        };
        assert!(layers_empty_aud
            .build_middleware_layers("jwt_aud_test")
            .is_err());

        // Verify TOML defaults and explicit overrides for require_jti, max_token_lifetime_seconds, and optional
        let default_jwt_cfg: JwtAuthConfig = toml::from_str(
            r#"
            jwt_public_keys = ["k.pem"]
            expected_issuer = "idp"
            expected_audience = "api"
            "#,
        )
        .expect("default JwtAuthConfig TOML must parse");
        assert!(default_jwt_cfg.require_jti);
        assert!(!default_jwt_cfg.optional);
        assert_eq!(
            default_jwt_cfg.max_token_lifetime_seconds,
            common::DEFAULT_MAX_JWT_LIFETIME_SECS
        );

        let custom_jwt_cfg: JwtAuthConfig = toml::from_str(
            r#"
            jwt_public_keys = ["k.pem"]
            expected_issuer = "idp"
            expected_audience = "api"
            require_jti = false
            max_token_lifetime_seconds = 0
            optional = true
            "#,
        )
        .expect("custom JwtAuthConfig TOML must parse");
        assert!(!custom_jwt_cfg.require_jti);
        assert!(custom_jwt_cfg.optional);
        assert_eq!(custom_jwt_cfg.max_token_lifetime_seconds, 0);
    }

    #[test]
    fn test_config_rejects_unknown_fields_and_redacts_router_jwt_debug() {
        let bad_toml = r#"
[[Server]]
name = "typo_srv"
ip = "127.0.0.1"
port = 8080
protcol = "https"
[Server.Layers]
enabled = []
"#;
        let res: Result<Config, _> = toml::from_str(bad_toml);
        assert!(res.is_err(), "Unknown field 'protcol' must be rejected");

        let bad_idp_unknown = r#"
            name = "idp_unknown_field"
            ip = "127.0.0.1"
            port = 8080
            service = "Idp"
            [Layers]
            enabled = []
            [IdpParams]
            jwt_private_key = "priv.pem"
            on_webhok_failure = "reject"
        "#;
        assert!(
            toml::from_str::<ServerConfig>(bad_idp_unknown).is_err(),
            "Unknown field in [IdpParams] must be rejected"
        );

        let bad_webhook_policy = r#"
            name = "idp_bad_policy"
            ip = "127.0.0.1"
            port = 8080
            service = "Idp"
            [Layers]
            enabled = []
            [IdpParams]
            jwt_private_key = "priv.pem"
            on_webhook_failure = "fallback"
        "#;
        assert!(
            toml::from_str::<ServerConfig>(bad_webhook_policy).is_err(),
            "Typo in on_webhook_failure must be rejected by WebhookFailurePolicy"
        );

        let ok_idp_default: ServerConfig = toml::from_str(
            r#"
            name = "idp_default_policy"
            ip = "127.0.0.1"
            port = 8080
            service = "Idp"
            [Layers]
            enabled = []
            [IdpParams]
            jwt_private_key = "priv.pem"
        "#,
        )
        .unwrap();
        assert_eq!(
            ok_idp_default.idp_params.as_ref().unwrap().on_webhook_failure,
            WebhookFailurePolicy::Reject
        );

        let ok_idp_fallback: ServerConfig = toml::from_str(
            r#"
            name = "idp_fallback_policy"
            ip = "127.0.0.1"
            port = 8080
            service = "Idp"
            [Layers]
            enabled = []
            [IdpParams]
            jwt_private_key = "priv.pem"
            on_webhook_failure = "fallback_to_cert"
        "#,
        )
        .unwrap();
        assert_eq!(
            ok_idp_fallback.idp_params.as_ref().unwrap().on_webhook_failure,
            WebhookFailurePolicy::FallbackToCert
        );

        let rp = RouterParams {
            protocol: Protocol::Https,
            authentication: AuthenticationMethod::Jwt,
            ssl_root_certificate: None,
            jwt: Some("super-secret-jwt-token".into()),
            ssl_client_certificate: None,
            ssl_client_key: None,
            connect_timeout_seconds: 5,
            request_timeout_seconds: 30,
            idle_timeout_seconds: 90,
            grpc_reflection_timeout_seconds: 10,
            grpc_reflection_ttl_seconds: 600,
        };
        let dbg = format!("{rp:?}");
        assert!(!dbg.contains("super-secret-jwt-token"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn test_unauthenticated_admin_must_be_loopback_and_admin_route_requires_protection() {
        let mut non_loopback_admin = ServerConfig {
            name: "exposed_admin".into(),
            ip: Some("0.0.0.0".into()),
            port: Some(9090),
            service: ServiceType::Admin,
            authentication: AuthenticationMethod::None,
            ..Default::default()
        };
        assert!(
            non_loopback_admin.finalize().is_err(),
            "Unauthenticated Admin service on 0.0.0.0 must be rejected"
        );

        let mut loopback_admin = ServerConfig {
            name: "local_admin".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(9090),
            service: ServiceType::Admin,
            authentication: AuthenticationMethod::None,
            ..Default::default()
        };
        assert!(
            loopback_admin.finalize().is_ok(),
            "Unauthenticated Admin service on 127.0.0.1 must be accepted (read-only monitoring)"
        );

        let unprotected_admin_route_toml = r#"
            name = "unprotected_admin_route"
            ip = "127.0.0.1"
            port = 8080
            service = "Router"
            authentication = "None"
            [Layers]
            enabled = []
            [ReverseRoutes."/admin"]
            backend_type = "admin"
        "#;
        let mut bad_router: ServerConfig = toml::from_str(unprotected_admin_route_toml).unwrap();
        assert!(
            bad_router.finalize().is_err(),
            "Route backend_type='admin' without auth or Rbac layer must be rejected"
        );

        let optional_jwt_admin_route_toml = r#"
            name = "optional_jwt_admin_route"
            ip = "127.0.0.1"
            port = 8080
            service = "Router"
            authentication = "OptionalJwt"
            [Layers]
            enabled = ["JwtAuth"]
            [Layers.JWT]
            jwt_public_keys = ["../jwt_creator/public.pem"]
            expected_issuer = "iss"
            expected_audience = "aud"
            [ReverseRoutes."/admin"]
            backend_type = "admin"
        "#;
        let mut bad_optional_router: ServerConfig =
            toml::from_str(optional_jwt_admin_route_toml).unwrap();
        assert!(
            bad_optional_router.finalize().is_err(),
            "Route backend_type='admin' with OptionalJwt and without Rbac layer must be rejected"
        );
    }

    #[test]
    fn test_config_validation_rejects_contradictions_and_zero_tokio_threads() {
        let dir = std::env::temp_dir().join(format!(
            "praeco_cfg_contradictions_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("zero_threads.toml");
        std::fs::write(&cfg_path, "tokio_threads = 0\n").unwrap();
        let zero_res = Config::load(cfg_path.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            zero_res.is_err(),
            "tokio_threads = 0 must be rejected before Tokio Runtime::worker_threads(0) panics"
        );

        let pki = common::test_pki::TestPki::new();
        let ca_pem = common::test_pki::TestPki::s(&pki.relay_ca_pem);

        let http_mtls_toml = format!(
            r#"
            name = "http_mtls"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            authentication = "ClientCert"
            service = "Echo"
            [Layers]
            enabled = []
            [[client_certs]]
            ssl_client_ca = "{ca_pem}"
        "#
        );
        let mut http_mtls: ServerConfig = toml::from_str(&http_mtls_toml).unwrap();
        assert!(
            http_mtls.finalize().is_err(),
            "ClientCert on plain HTTP must be rejected"
        );

        let mut opt_http_mtls: ServerConfig =
            toml::from_str(&http_mtls_toml.replace("ClientCert", "OptionalClientCert")).unwrap();
        assert!(
            opt_http_mtls.finalize().is_err(),
            "OptionalClientCert on plain HTTP must be rejected"
        );

        let pub_pem = common::test_pki::TestPki::s(&pki.praeco_public_pem);
        let pub_key = common::test_pki::TestPki::s(&pki.praeco_public_key);
        let priv_key_dir = std::env::temp_dir().join(format!(
            "praeco_idp_host_domain_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&priv_key_dir).unwrap();
        let jwt_priv_path = priv_key_dir.join("jwt_priv.pem");
        std::fs::write(
            &jwt_priv_path,
            "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/IrnOV6maFjmtsjchLt6\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();

        let host_domain_toml = format!(
            r#"
            name = "idp_host_domain"
            ip = "127.0.0.1"
            port = 1339
            protocol = "https"
            service = "Idp"
            [Layers]
            enabled = []
            [server_certs]
            ssl_certificate = "{pub_pem}"
            ssl_certificate_key = "{pub_key}"
            [IdpParams]
            jwt_private_key = "{}"
            cookie_name = "__Host-jwt"
            cookie_domain = "example.test"
        "#,
            jwt_priv_path.display()
        );
        let mut bad_idp: ServerConfig = toml::from_str(&host_domain_toml).unwrap();
        let host_res = bad_idp.finalize();
        let _ = std::fs::remove_dir_all(&priv_key_dir);
        assert!(
            host_res.is_err(),
            "__Host- cookie paired with cookie_domain must be rejected in finalize()"
        );
    }

    #[test]
    fn test_route_header_policy_defaults_overrides_and_contradiction_checks() {
        let valid_toml = r#"
            name = "header_policy_router"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Router"
            [Layers]
            enabled = []
            [Layers.JWT]
            jwt_public_keys = []
            expected_issuer = "idp"
            expected_audience = "api"
            cookie_fallback = "admin-jwt"

            [ReverseRoutes."/default"]
            upstreams = ["http://127.0.0.1:9001"]

            [ReverseRoutes."/custom"]
            upstreams = ["http://127.0.0.1:9002"]
            forward_authorization = true
            strip_cookie_names = ["csrf_secret"]
            forward_headers = ["X-Request-Id", "Accept"]
        "#;
        let mut srv: ServerConfig = toml::from_str(valid_toml).unwrap();
        srv.finalize().unwrap();

        let default_route = srv
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/default")
            .unwrap();
        assert!(default_route.header_policy.strip_authorization);
        assert!(default_route.header_policy.strip_cookies);
        assert!(
            default_route
                .header_policy
                .strip_cookie_names
                .contains("admin-jwt")
        );
        assert!(default_route.header_policy.forward_headers.is_none());

        let custom_route = srv
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/custom")
            .unwrap();
        assert!(!custom_route.header_policy.strip_authorization);
        assert!(!custom_route.header_policy.strip_cookies);
        assert!(
            custom_route
                .header_policy
                .strip_cookie_names
                .contains("csrf_secret")
        );
        assert!(
            custom_route
                .header_policy
                .strip_cookie_names
                .contains("admin-jwt")
        );
        let allowlist = custom_route.header_policy.forward_headers.as_ref().unwrap();
        assert!(allowlist.contains("x-request-id"));
        assert!(allowlist.contains("accept"));

        let contradictory_auth = r#"
            name = "bad_auth"
            ip = "127.0.0.1"
            port = 8080
            service = "Router"
            [Layers]
            enabled = []
            [ReverseRoutes."/"]
            upstreams = ["http://127.0.0.1:9001"]
            strip_authorization = true
            forward_authorization = true
        "#;
        let mut s1: ServerConfig = toml::from_str(contradictory_auth).unwrap();
        assert!(s1.finalize().is_err());

        let contradictory_cookies = r#"
            name = "bad_cookies"
            ip = "127.0.0.1"
            port = 8080
            service = "Router"
            [Layers]
            enabled = []
            [ReverseRoutes."/"]
            upstreams = ["http://127.0.0.1:9001"]
            strip_cookies = true
            strip_cookie_names = ["sid"]
        "#;
        let mut s2: ServerConfig = toml::from_str(contradictory_cookies).unwrap();
        assert!(s2.finalize().is_err());

        let invalid_header_name = r#"
            name = "bad_hdr"
            ip = "127.0.0.1"
            port = 8080
            service = "Router"
            [Layers]
            enabled = []
            [ReverseRoutes."/"]
            upstreams = ["http://127.0.0.1:9001"]
            forward_headers = ["invalid header"]
        "#;
        let mut s3: ServerConfig = toml::from_str(invalid_header_name).unwrap();
        assert!(s3.finalize().is_err());
    }

    #[test]
    fn test_idp_cookie_domain_and_redirect_validation() {
        let base_params = |cookie_name: &str, cookie_domain: Option<&str>, redirect: &str| IdpParams {
            jwt_private_key: "priv.pem".to_string(),
            token_expiry_seconds: 900,
            session_ttl_seconds: 120,
            cookie_name: cookie_name.to_string(),
            cookie_domain: cookie_domain.map(ToString::to_string),
            redirect_after_login: redirect.to_string(),
            debug_show_session_id: None,
            issuer: "praeco-idp".to_string(),
            allowed_audiences: Vec::new(),
            jwt_public_key: None,
            claims_webhook_url: None,
            claims_webhook_timeout_ms: 3000,
            on_webhook_failure: WebhookFailurePolicy::Reject,
            claims_webhook_client_cert: None,
            claims_webhook_client_key: None,
            claims_webhook_ca_cert: None,
        };

        // Valid configurations
        assert!(validate_idp_cookie_and_redirect(&base_params("__Host-jwt", None, "/"), "idp").is_ok());
        assert!(
            validate_idp_cookie_and_redirect(
                &base_params("admin-jwt", Some("192.0.2.45"), "https://192.0.2.45:1338/admin"),
                "idp"
            )
            .is_ok()
        );
        assert!(
            validate_idp_cookie_and_redirect(
                &base_params("admin-jwt", Some(".example.com"), "/dashboard?tab=1"),
                "idp"
            )
            .is_ok()
        );

        // Invalid cookie names
        for bad_name in ["", "bad;name", "bad=name", "bad name", "bad\r\nname"] {
            assert!(
                validate_idp_cookie_and_redirect(&base_params(bad_name, None, "/"), "idp").is_err(),
                "cookie_name '{bad_name}' must be rejected"
            );
        }

        // Invalid cookie domains
        for bad_domain in ["", "evil.com; HttpOnly", "bad domain", "host\r\n", "-bad.example", "example."] {
            assert!(
                validate_idp_cookie_and_redirect(&base_params("admin-jwt", Some(bad_domain), "/"), "idp").is_err(),
                "cookie_domain '{bad_domain}' must be rejected"
            );
        }

        // Invalid redirect targets
        for bad_redirect in [
            "",
            "//evil.example/phish",
            "javascript:alert(1)",
            "data:text/html,<script>1</script>",
            "/admin\r\nX-Injected: 1",
            "/admin\\evil",
            "relative-without-slash",
        ] {
            assert!(
                validate_idp_cookie_and_redirect(&base_params("__Host-jwt", None, bad_redirect), "idp").is_err(),
                "redirect_after_login '{bad_redirect}' must be rejected"
            );
        }

        // End-to-end TOML -> ServerConfig::finalize() verification
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pki = common::test_pki::TestPki::new();
        let pub_pem = common::test_pki::TestPki::s(&pki.praeco_public_pem);
        let pub_key = common::test_pki::TestPki::s(&pki.praeco_public_key);
        let dir = std::env::temp_dir().join(format!("praeco_idp_toml_s07_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let jwt_priv_path = dir.join("jwt_priv.pem");
        std::fs::write(
            &jwt_priv_path,
            "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/IrnOV6maFjmtsjchLt6\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();

        let make_idp_toml = |extra: &str| {
            format!(
                r#"
                name = "idp_toml_s07"
                ip = "127.0.0.1"
                port = 1339
                protocol = "https"
                service = "Idp"
                [Layers]
                enabled = []
                [server_certs]
                ssl_certificate = "{pub_pem}"
                ssl_certificate_key = "{pub_key}"
                [IdpParams]
                jwt_private_key = "{}"
                {extra}
            "#,
                jwt_priv_path.display()
            )
        };

        let mut valid_srv: ServerConfig = toml::from_str(&make_idp_toml("")).unwrap();
        let valid_res = valid_srv.finalize();
        assert!(valid_res.is_ok(), "default IdP TOML config must finalize cleanly: {:?}", valid_res.err());

        let mut bad_cookie_srv: ServerConfig =
            toml::from_str(&make_idp_toml(r#"cookie_name = "bad;cookie""#)).unwrap();
        assert!(bad_cookie_srv.finalize().is_err());

        let mut bad_redirect_srv: ServerConfig =
            toml::from_str(&make_idp_toml(r#"redirect_after_login = "javascript:alert(1)""#)).unwrap();
        assert!(bad_redirect_srv.finalize().is_err());

        // P-07: mTLS with CRL rejects session_tickets = true in finalize()
        let ca_pem = common::test_pki::TestPki::s(&pki.relay_ca_pem);
        let crl_pem = common::test_pki::TestPki::s(&pki.relay_crl_pem);
        let mtls_ticket_toml = format!(
            r#"
            name = "mtls_crl_ticket_reject"
            ip = "127.0.0.1"
            port = 8443
            protocol = "https"
            authentication = "ClientCert"
            service = "Echo"
            [Layers]
            enabled = []
            [server_certs]
            ssl_certificate = "{pub_pem}"
            ssl_certificate_key = "{pub_key}"
            session_cache_size = 4096
            session_tickets = true
            [[client_certs]]
            ssl_client_ca = "{ca_pem}"
            ssl_client_crl = "{crl_pem}"
        "#
        );
        let mut bad_ticket_srv: ServerConfig = toml::from_str(&mtls_ticket_toml).unwrap();
        assert!(bad_ticket_srv.finalize().is_err());

        let mut ok_cache_srv: ServerConfig =
            toml::from_str(&mtls_ticket_toml.replace("session_tickets = true", "session_tickets = false")).unwrap();
        assert!(ok_cache_srv.finalize().is_ok());
        assert_eq!(
            ok_cache_srv.server_certs.as_ref().unwrap().session_cache_size,
            Some(4096)
        );

        // Q-08: Per-route retry_put_delete defaults to true and can be disabled per route
        let route_retry_toml = r#"
            name = "route_retry_opt_out"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Router"
            [Layers]
            enabled = []
            [ReverseRoutes."/default-idempotent"]
            upstreams = ["http://127.0.0.1:9001"]
            [ReverseRoutes."/non-idempotent"]
            upstreams = ["http://127.0.0.1:9002"]
            retry_put_delete = false
        "#;
        let mut retry_srv: ServerConfig = toml::from_str(route_retry_toml).unwrap();
        assert!(retry_srv.finalize().is_ok());
        let non_idem = retry_srv
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/non-idempotent")
            .unwrap();
        let default_idem = retry_srv
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/default-idempotent")
            .unwrap();
        assert!(!non_idem.retry_put_delete);
        assert!(default_idem.retry_put_delete);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_route_header_policy_preserves_cookie_fallback_when_all_cookies_forwarded(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let toml_str = r#"
            name = "cookie_passthrough_router"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Router"
            [Layers]
            enabled = []
            [Layers.JWT]
            jwt_public_keys = []
            expected_issuer = "praeco-idp"
            expected_audience = "admin-dashboard"
            cookie_fallback = "admin-jwt"

            [ReverseRoutes."/pass-all"]
            upstreams = ["http://127.0.0.1:9001"]
            strip_cookies = false

            [ReverseRoutes."/allowlist-cookie"]
            upstreams = ["http://127.0.0.1:9002"]
            forward_headers = ["Content-Type", "Cookie"]

            [ReverseRoutes."/selective-strip"]
            upstreams = ["http://127.0.0.1:9003"]
            strip_cookies = false
            strip_cookie_names = ["other_cookie"]
        "#;
        let mut srv: ServerConfig = toml::from_str(toml_str)?;
        srv.finalize()?;

        let pass_all = srv
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/pass-all")
            .ok_or("missing /pass-all route")?;
        assert!(!pass_all.header_policy.strip_cookies);
        assert!(pass_all.header_policy.strip_cookie_names.is_empty());

        let allowlist_cookie = srv
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/allowlist-cookie")
            .ok_or("missing /allowlist-cookie route")?;
        assert!(!allowlist_cookie.header_policy.strip_cookies);
        assert!(allowlist_cookie.header_policy.strip_cookie_names.is_empty());

        let selective = srv
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/selective-strip")
            .ok_or("missing /selective-strip route")?;
        assert!(!selective.header_policy.strip_cookies);
        assert!(selective.header_policy.strip_cookie_names.contains("other_cookie"));
        assert!(selective.header_policy.strip_cookie_names.contains("admin-jwt"));

        // Verify prepare_proxy_headers preserves admin-jwt on /pass-all
        let mut req_headers = hyper::HeaderMap::new();
        req_headers.insert(
            hyper::header::COOKIE,
            hyper::header::HeaderValue::from_static("admin-jwt=signed.jwt.token; theme=dark"),
        );
        let extensions = hyper::http::Extensions::new();
        crate::middleware::router::headers::prepare_proxy_headers(
            &mut req_headers,
            "cookie_passthrough_router",
            None,
            &extensions,
            &srv,
            &pass_all.header_policy,
        )
        .map_err(|_| "prepare_proxy_headers unexpectedly failed")?;

        let forwarded_cookie = req_headers
            .get(hyper::header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .ok_or("Cookie header must be preserved when strip_cookies = false")?;
        assert!(forwarded_cookie.contains("admin-jwt=signed.jwt.token"));
        assert!(forwarded_cookie.contains("theme=dark"));
        Ok(())
    }

    #[test]
    fn test_finalize_counts_multi_crl_bundle_and_rejects_mixed_strict_crl()
    -> Result<(), Box<dyn std::error::Error>> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pki = common::test_pki::TestPki::new();
        let dir = pki
            .relay_crl_pem
            .parent()
            .ok_or("TestPki missing parent directory")?;
        let crl_bundle_path = dir.join("multi_crl_bundle.pem");
        let crl1 = std::fs::read_to_string(&pki.relay_crl_pem)?;
        let crl2 = std::fs::read_to_string(&pki.relay_crl_revoking_client_pem)?;
        std::fs::write(&crl_bundle_path, format!("{crl1}\n{crl2}"))?;

        let mut srv = ServerConfig {
            name: "multi_crl_finalize".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8443),
            protocol: Protocol::Https,
            authentication: AuthenticationMethod::ClientCert,
            server_certs: Some(ServerCertConfig {
                ssl_certificate: common::test_pki::TestPki::s(&pki.praeco_public_pem).to_string(),
                ssl_certificate_key: common::test_pki::TestPki::s(&pki.praeco_public_key)
                    .to_string(),
                ..Default::default()
            }),
            client_certs: Some(vec![ClientCertConfig {
                ssl_client_ca: common::test_pki::TestPki::s(&pki.relay_ca_pem).to_string(),
                ssl_client_crl: Some(crl_bundle_path.to_string_lossy().to_string()),
                strict_crl: true,
            }]),
            ..Default::default()
        };
        srv.finalize()?;
        assert_eq!(srv.pki_info.crl_revoked_certs_count, 2);
        assert!(srv.pki_info.crl_next_update_unix.is_some());

        // Mixing strict_crl = true and strict_crl = false on CRL-bearing client_certs must fail
        srv.client_certs = Some(vec![
            ClientCertConfig {
                ssl_client_ca: common::test_pki::TestPki::s(&pki.relay_ca_pem).to_string(),
                ssl_client_crl: Some(common::test_pki::TestPki::s(&pki.relay_crl_pem).to_string()),
                strict_crl: true,
            },
            ClientCertConfig {
                ssl_client_ca: common::test_pki::TestPki::s(&pki.public_ca_pem).to_string(),
                ssl_client_crl: Some(
                    common::test_pki::TestPki::s(&pki.relay_crl_revoking_client_pem).to_string(),
                ),
                strict_crl: false,
            },
        ]);
        assert!(srv.finalize().is_err());

        Ok(())
    }

    #[test]
    fn test_cache_layer_validation_and_ordering() {
        // 1. Cache before Rbac / JwtAuth / Compression / Cors must be rejected
        for bad_order in [
            vec!["Cache", "Rbac"],
            vec!["JwtAuth", "Cache", "Rbac"],
            vec!["Cache", "Compression"],
            vec!["Cache", "IpFilter"],
            vec!["Cache", "Cors"],
        ] {
            let layers = Layers {
                enabled: bad_order.iter().map(|s| (*s).to_string()).collect(),
                cors_config: Some(CorsConfig {
                    allowed_origins: vec!["https://example.com".into()],
                    allowed_methods: vec!["GET".into()],
                    allowed_headers: vec!["Content-Type".into()],
                    allow_credentials: false,
                }),
                cache_config: Some(CacheLayerConfig {
                    namespace: None,
                    rules: HashMap::from([("/api/*".into(), CacheRuleConfig::default())]),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let err = layers
                .build_middleware_layers("cache_order_test")
                .expect_err(&format!("expected ordering error for {:?}", bad_order));
            if bad_order == vec!["Cache", "Cors"] {
                assert!(
                    err.to_string().contains("must come AFTER Cors"),
                    "unexpected Cors ordering error: {err}"
                );
            }
        }

        // Valid order: Cors before Cache succeeds
        let valid_cors_cache = Layers {
            enabled: vec!["Cors".into(), "Cache".into()],
            cors_config: Some(CorsConfig {
                allowed_origins: vec!["https://example.com".into()],
                allowed_methods: vec!["GET".into()],
                allowed_headers: vec!["Content-Type".into()],
                allow_credentials: false,
            }),
            cache_config: Some(CacheLayerConfig {
                namespace: None,
                rules: HashMap::from([("/api/*".into(), CacheRuleConfig::default())]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            valid_cors_cache
                .build_middleware_layers("cache_cors_ok")
                .is_ok(),
            "Cors before Cache must be allowed"
        );

        // 2. Cache in enabled without [Server.Layers.Cache] fails
        let missing_cfg = Layers {
            enabled: vec!["Cache".into()],
            cache_config: None,
            ..Default::default()
        };
        assert!(missing_cfg.build_middleware_layers("cache_missing").is_err());

        // 3. [Server.Layers.Cache] present without "Cache" in enabled fails in finalize()
        let mut unenabled_cfg = ServerConfig {
            name: "cache_unenabled".into(),
            ip: Some("127.0.0.1".into()),
            port: Some(8080),
            layers: Layers {
                enabled: vec![],
                cache_config: Some(CacheLayerConfig {
                    namespace: None,
                    rules: HashMap::from([("/api/*".into(), CacheRuleConfig::default())]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(unenabled_cfg.finalize().is_err());

        // 4. Cache on Admin or Idp service is rejected
        for svc in [ServiceType::Admin, ServiceType::Idp] {
            let mut disallowed = ServerConfig {
                name: "cache_disallowed_svc".into(),
                ip: Some("127.0.0.1".into()),
                port: Some(8080),
                service: svc,
                layers: Layers {
                    enabled: vec!["Cache".into()],
                    cache_config: Some(CacheLayerConfig {
                        namespace: None,
                        rules: HashMap::from([("/api/*".into(), CacheRuleConfig::default())]),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            };
            assert!(disallowed.finalize().is_err());
        }

        // 5. Unsupported method, wildcard on POST, or empty rules+invalidations in CacheLayerConfig fails
        let bad_method = CacheLayerConfig {
            namespace: None,
            rules: HashMap::from([("PUT /api/*".into(), CacheRuleConfig::default())]),
            ..Default::default()
        };
        assert!(CompiledCacheConfig::from_raw(&bad_method, "srv").is_err());

        let wildcard_post = CacheLayerConfig {
            namespace: None,
            rules: HashMap::from([("POST /api/*".into(), CacheRuleConfig::default())]),
            ..Default::default()
        };
        assert!(CompiledCacheConfig::from_raw(&wildcard_post, "srv").is_err());
        assert!(CompiledCacheConfig::from_raw(
            &CacheLayerConfig {
                rules: HashMap::from([("POST /*".into(), CacheRuleConfig::default())]),
                ..Default::default()
            },
            "srv"
        )
        .is_err());

        let empty_rules = CacheLayerConfig {
            namespace: None,
            rules: HashMap::new(),
            ..Default::default()
        };
        assert!(CompiledCacheConfig::from_raw(&empty_rules, "srv").is_err());

        // 6. Exact POST rule compiles and unprefixed rules must NOT match POST
        let mixed_cfg = CacheLayerConfig {
            namespace: Some("shared".into()),
            rules: HashMap::from([
                ("/api/*".into(), CacheRuleConfig::default()),
                ("POST /api/GetUsers".into(), CacheRuleConfig::default()),
            ]),
            invalidations: HashMap::from([
                ("POST /api/UpdateUser".into(), vec!["shared".into()]),
                ("DELETE /api/users/*".into(), vec!["shared".into()]),
            ]),
        };
        let compiled_mixed = CompiledCacheConfig::from_raw(&mixed_cfg, "srv").unwrap();
        assert!(compiled_mixed.match_request("GET", "/api/Other").is_some());
        assert!(compiled_mixed.match_request("HEAD", "/api/Other").is_some());
        assert!(compiled_mixed.match_request("POST", "/api/Other").is_none());
        assert!(compiled_mixed.match_request("POST", "/api/GetUsers").is_some());
        assert_eq!(
            compiled_mixed.match_invalidations("POST", "/api/UpdateUser"),
            Some(["shared".to_string()].as_slice())
        );
        assert_eq!(
            compiled_mixed.match_invalidations("DELETE", "/api/users/42"),
            Some(["shared".to_string()].as_slice())
        );
        assert!(compiled_mixed.match_invalidations("GET", "/api/UpdateUser").is_none());

        // 7. Invalidations-only layer compiles; GET invalidation, empty namespaces, or self-invalidation conflict fail
        let inv_only = CacheLayerConfig {
            namespace: None,
            rules: HashMap::new(),
            invalidations: HashMap::from([("POST /chat.Svc/Mutate".into(), vec!["ns_a".into()])]),
        };
        assert!(CompiledCacheConfig::from_raw(&inv_only, "writer_srv").is_ok());

        let get_inv = CacheLayerConfig {
            invalidations: HashMap::from([("GET /api/GetUsers".into(), vec!["ns_a".into()])]),
            ..Default::default()
        };
        assert!(CompiledCacheConfig::from_raw(&get_inv, "srv").is_err());

        let empty_ns_inv = CacheLayerConfig {
            invalidations: HashMap::from([("POST /api/Mutate".into(), vec![])]),
            ..Default::default()
        };
        assert!(CompiledCacheConfig::from_raw(&empty_ns_inv, "srv").is_err());

        let self_conflict = CacheLayerConfig {
            rules: HashMap::from([("POST /api/GetUsers".into(), CacheRuleConfig::default())]),
            invalidations: HashMap::from([("POST /api/GetUsers".into(), vec!["shared".into()])]),
            ..Default::default()
        };
        assert!(CompiledCacheConfig::from_raw(&self_conflict, "srv").is_err());

        // 8. GlobalCacheConfig validates max_request_body_bytes > 0
        let bad_global = GlobalCacheConfig {
            max_request_body_bytes: 0,
            ..Default::default()
        };
        assert!(bad_global.validate().is_err());
    }

    #[test]
    fn test_g01_intern_static_server_name_reuses_pointer_across_reloads() {
        let mut srv1 = ServerConfig {
            name: "g01_reload_test_srv".to_string(),
            enabled: true,
            protocol: Protocol::Http,
            authentication: AuthenticationMethod::None,
            service: ServiceType::Echo,
            ip: Some("127.0.0.1".to_string()),
            port: Some(19091),
            ..Default::default()
        };
        let mut srv2 = srv1.clone();

        srv1.finalize().unwrap();
        srv2.finalize().unwrap();

        let n1 = srv1.static_name.expect("static_name set on finalize");
        let n2 = srv2.static_name.expect("static_name set on finalize");
        assert!(
            std::ptr::eq(n1.as_ptr(), n2.as_ptr()),
            "repeated finalize() reloads must reuse the interned &'static str allocation"
        );
    }

    #[test]
    fn test_l2_cache_config_toml_parsing_defaults_and_deny_unknown_fields() {
        let minimal_toml = r#"
            enabled = true
            url = "rediss://dragonfly.internal:6379/0"
            password_env = "PRAECO_L2_PASSWORD"
        "#;
        let cfg: L2CacheConfig = toml::from_str(minimal_toml).expect("valid minimal L2 TOML");
        assert!(cfg.enabled);
        assert_eq!(cfg.key_prefix, "praeco");
        assert_eq!(cfg.read_timeout_ms, 10);
        assert_eq!(cfg.write_timeout_ms, 50);
        assert_eq!(cfg.connect_timeout_ms, 500);
        assert_eq!(cfg.l1_max_ttl_seconds, 15);
        assert_eq!(cfg.write_queue_capacity, 256);
        assert_eq!(cfg.max_write_queue_bytes, 32 * 1024 * 1024);
        assert_eq!(cfg.write_batch_size, 32);
        assert_eq!(cfg.write_batch_max_bytes, 512 * 1024);
        assert_eq!(cfg.write_flush_ms, 3);
        assert_eq!(cfg.compress_min_bytes, 1024);
        assert_eq!(cfg.cb_failure_threshold, 5);
        assert_eq!(cfg.cb_open_seconds, 10);

        let zero_compress: L2CacheConfig = toml::from_str(
            r#"
                enabled = false
                compress_min_bytes = 0
            "#,
        )
        .expect("compress_min_bytes = 0 must parse");
        assert_eq!(zero_compress.compress_min_bytes, 0);
        assert!(zero_compress.validate().is_ok());

        let unknown_l2_field = r#"
            enabled = false
            unexpected_field = 42
        "#;
        assert!(toml::from_str::<L2CacheConfig>(unknown_l2_field).is_err());

        let unknown_rule_field = r#"
            scope = "public"
            unknown_opt = true
        "#;
        assert!(toml::from_str::<CacheRuleConfig>(unknown_rule_field).is_err());
    }

    #[test]
    fn test_l2_cache_config_validation_security_bounds_and_feature_gate() {
        let valid_cfg = L2CacheConfig {
            enabled: true,
            url: "rediss://alice:supersecret@dragonfly.internal:6379/0?foo=bar".to_string(),
            ..Default::default()
        };
        assert_eq!(
            valid_cfg.redacted_url(),
            "rediss://dragonfly.internal:6379/0"
        );
        let debug_str = format!("{valid_cfg:?}");
        assert!(!debug_str.contains("supersecret"));
        assert!(!debug_str.contains("foo=bar"));
        // Inline passwords must be rejected even when enabled = false
        let disabled_inline_pw = L2CacheConfig {
            enabled: false,
            url: "redis://:supersecret@127.0.0.1:6379".to_string(),
            ..Default::default()
        };
        assert!(disabled_inline_pw.validate().is_err());
        assert!(valid_cfg.validate().is_err());

        let clean_valid = L2CacheConfig {
            enabled: true,
            url: "rediss://dragonfly.internal:6379/0".to_string(),
            password_env: Some("PRAECO_L2_PW".to_string()),
            tls_ca_file: Some("/etc/praeco/ca.pem".to_string()),
            compress_min_bytes: 0,
            ..Default::default()
        };
        assert!(!format!("{clean_valid:?}").contains("PRAECO_L2_PW"));
        #[cfg(not(feature = "cache-l2-dragonfly"))]
        {
            let err = clean_valid.validate().unwrap_err().to_string();
            assert!(
                err.contains("cache-l2-dragonfly"),
                "expected feature-gate message, got: {err}"
            );
        }
        #[cfg(feature = "cache-l2-dragonfly")]
        {
            assert!(clean_valid.validate().is_ok());
        }

        // Invalid URL schemes, missing host, conflicting password options, unpaired mTLS, bad prefix
        let bad_cases = [
            L2CacheConfig {
                enabled: true,
                url: "http://127.0.0.1:6379".to_string(),
                ..Default::default()
            },
            L2CacheConfig {
                enabled: true,
                url: String::new(),
                ..Default::default()
            },
            L2CacheConfig {
                enabled: true,
                url: "redis://127.0.0.1:6379".to_string(),
                password_env: Some("ENV_PW".to_string()),
                password_file: Some("/tmp/pw".to_string()),
                ..Default::default()
            },
            L2CacheConfig {
                enabled: true,
                url: "rediss://127.0.0.1:6379".to_string(),
                tls_cert_file: Some("/etc/cert.pem".to_string()),
                tls_key_file: None,
                ..Default::default()
            },
            L2CacheConfig {
                enabled: true,
                url: "redis://127.0.0.1:6379".to_string(),
                key_prefix: "bad prefix!".to_string(),
                ..Default::default()
            },
            L2CacheConfig {
                enabled: true,
                url: "redis://127.0.0.1:6379".to_string(),
                read_timeout_ms: 0,
                ..Default::default()
            },
            L2CacheConfig {
                enabled: true,
                url: "redis://127.0.0.1:6379".to_string(),
                max_write_queue_bytes: 0,
                ..Default::default()
            },
            L2CacheConfig {
                enabled: true,
                url: "redis://127.0.0.1:6379".to_string(),
                cb_failure_threshold: 0,
                ..Default::default()
            },
        ];
        for case in &bad_cases {
            assert!(case.validate().is_err(), "expected error for {case:?}");
        }
    }

    #[test]
    fn test_cache_rule_allows_l2_zero_trust_defaults_and_overrides() {
        let layer_cfg = CacheLayerConfig {
            namespace: None,
            rules: HashMap::from([
                (
                    "GET /public".to_string(),
                    CacheRuleConfig {
                        scope: CacheScope::Public,
                        l2: None,
                        ..Default::default()
                    },
                ),
                (
                    "GET /public-l1-only".to_string(),
                    CacheRuleConfig {
                        scope: CacheScope::Public,
                        l2: Some(false),
                        ..Default::default()
                    },
                ),
                (
                    "GET /role".to_string(),
                    CacheRuleConfig {
                        scope: CacheScope::PerRole,
                        l2: None,
                        ..Default::default()
                    },
                ),
                (
                    "GET /role-l2".to_string(),
                    CacheRuleConfig {
                        scope: CacheScope::PerRole,
                        l2: Some(true),
                        ..Default::default()
                    },
                ),
                (
                    "GET /subject".to_string(),
                    CacheRuleConfig {
                        scope: CacheScope::PerSubject,
                        l2: None,
                        ..Default::default()
                    },
                ),
                (
                    "GET /subject-l2".to_string(),
                    CacheRuleConfig {
                        scope: CacheScope::PerSubject,
                        l2: Some(true),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        };

        let compiled = CompiledCacheConfig::from_raw(&layer_cfg, "srv").expect("valid rules");
        assert!(compiled.match_request("GET", "/public").unwrap().allows_l2());
        assert!(!compiled.match_request("GET", "/public-l1-only").unwrap().allows_l2());
        assert!(!compiled.match_request("GET", "/role").unwrap().allows_l2());
        assert!(compiled.match_request("GET", "/role-l2").unwrap().allows_l2());
        assert!(!compiled.match_request("GET", "/subject").unwrap().allows_l2());
        assert!(compiled.match_request("GET", "/subject-l2").unwrap().allows_l2());
    }

    fn dummy_registered_service() -> crate::BoxedCloneService {
        use crate::{BoxCloneSyncServiceExt, ServiceRespBody, SrvBody, build_infallible_response};
        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};

        tower::service_fn(|_req: hyper::Request<SrvBody>| async {
            let body = Full::new(Bytes::from_static(b"ok"))
                .map_err(crate::SrvError::from)
                .boxed();
            Ok::<hyper::Response<ServiceRespBody>, crate::SrvError>(build_infallible_response(
                hyper::StatusCode::OK,
                None,
                body,
            ))
        })
        .boxed_clone_sync()
    }

    #[test]
    fn test_service_web_validation_inheritance_and_config_override() {
        let mut reg = crate::ServiceRegistry::new();
        let mut get_map = HashMap::new();
        get_map.insert("/orders/*".to_string(), vec!["^/orders/[0-9]+$".to_string()]);
        let default_ap = AllowedPathes {
            get: Some(get_map),
            ..Default::default()
        };
        let mut default_rbac = HashMap::new();
        default_rbac.insert(
            "GET /orders/*".to_string(),
            vec![UserRole("Admin".to_string())],
        );
        reg.register_service_with_rules(
            "orders_app",
            dummy_registered_service(),
            Some(default_ap),
            Some(default_rbac),
        )
        .expect("register orders_app");

        // 1. Fails closed without registry or unknown/missing web_handler
        let toml_web = r#"
            name = "web_srv"
            ip = "127.0.0.1"
            port = 8443
            protocol = "http"
            service = "Web"
            web_handler = "orders_app"

            [Layers]
            enabled = ["Inspection", "Rbac"]
        "#;
        let mut missing_reg: ServerConfig = toml::from_str(toml_web).unwrap();
        assert!(missing_reg.finalize().is_err());

        let mut missing_handler: ServerConfig = toml::from_str(
            r#"
            name = "web_srv"
            ip = "127.0.0.1"
            port = 8443
            protocol = "http"
            service = "Web"
            [Layers]
            enabled = []
            "#,
        )
        .unwrap();
        assert!(missing_handler.finalize_with_registry(Some(&reg)).is_err());

        // 2. Inherits WAF & RBAC defaults when omitted in Config.toml
        let mut inherited: ServerConfig = toml::from_str(toml_web).unwrap();
        inherited.finalize_with_registry(Some(&reg)).unwrap();
        let ap = inherited.compiled_allowed_pathes.as_ref().unwrap();
        assert!(ap.is_allowed("GET", "/orders/42", ""));
        assert!(!ap.is_allowed("GET", "/orders/abc", ""));
        let rbac = inherited.compiled_rbac.as_ref().unwrap();
        assert_eq!(
            rbac.match_request("GET", "/orders/42"),
            Some(&[UserRole("Admin".to_string())][..])
        );

        // 3. Works without "Rbac" in Layers.enabled (does not trigger unused [Server.rbac] error)
        let mut no_rbac_layer: ServerConfig = toml::from_str(
            r#"
            name = "web_srv_no_rbac"
            ip = "127.0.0.1"
            port = 8443
            protocol = "http"
            service = "Web"
            web_handler = "orders_app"

            [Layers]
            enabled = ["Inspection"]
            "#,
        )
        .unwrap();
        no_rbac_layer.finalize_with_registry(Some(&reg)).unwrap();
        assert!(no_rbac_layer.rbac.is_none());
        assert!(no_rbac_layer.compiled_rbac.is_none());

        // 4. Explicit Config.toml [AllowedPathes] and [rbac] override WebRouter defaults
        let mut overridden: ServerConfig = toml::from_str(
            r#"
            name = "web_srv_override"
            ip = "127.0.0.1"
            port = 8443
            protocol = "http"
            service = "Web"
            web_handler = "orders_app"

            [AllowedPathes.GET]
            "/override" = ["^/override$"]

            [rbac]
            "GET /override" = ["Viewer"]

            [Layers]
            enabled = ["Inspection", "Rbac"]
            "#,
        )
        .unwrap();
        overridden.finalize_with_registry(Some(&reg)).unwrap();
        let ov_ap = overridden.compiled_allowed_pathes.as_ref().unwrap();
        assert!(ov_ap.is_allowed("GET", "/override", ""));
        assert!(!ov_ap.is_allowed("GET", "/orders/42", ""));
        let ov_rbac = overridden.compiled_rbac.as_ref().unwrap();
        assert_eq!(
            ov_rbac.match_request("GET", "/override"),
            Some(&[UserRole("Viewer".to_string())][..])
        );
        assert!(ov_rbac.match_request("GET", "/orders/42").is_none());

        // 5. Rejects web_handler on non-Web service and ReverseRoutes on service = "Web"
        let mut wrong_svc: ServerConfig = toml::from_str(
            r#"
            name = "echo_with_web_handler"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Echo"
            web_handler = "orders_app"
            [Layers]
            enabled = []
            "#,
        )
        .unwrap();
        assert!(wrong_svc.finalize_with_registry(Some(&reg)).is_err());

        let mut web_with_routes: ServerConfig = toml::from_str(
            r#"
            name = "web_with_routes"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Web"
            web_handler = "orders_app"
            [Layers]
            enabled = []
            [ReverseRoutes."/"]
            backend_type = "mock"
            mock_body = "hi"
            "#,
        )
        .unwrap();
        assert!(web_with_routes.finalize_with_registry(Some(&reg)).is_err());

        #[cfg(feature = "web")]
        {
            let web_router = crate::web::WebRouter::new()
                .get_with_roles("/hello", &["Guest"], || async { "hi" })
                .unwrap();
            let mut web_reg = crate::ServiceRegistry::new();
            web_reg.register_web("hello_web", web_router).unwrap();
            let mut srv: ServerConfig = toml::from_str(
                r#"
                name = "hello_srv"
                ip = "127.0.0.1"
                port = 8080
                protocol = "http"
                service = "Web"
                web_handler = "hello_web"
                [Layers]
                enabled = ["Inspection", "Rbac"]
                "#,
            )
            .unwrap();
            srv.finalize_with_registry(Some(&web_reg)).unwrap();
            assert!(srv.compiled_allowed_pathes.as_ref().unwrap().is_allowed("GET", "/hello", ""));
            assert_eq!(
                srv.compiled_rbac.as_ref().unwrap().match_request("GET", "/hello"),
                Some(&[UserRole("Guest".to_string())][..])
            );
        }
    }

    #[test]
    fn test_route_backend_web_validation_and_optional_router_params() {
        let mut reg = crate::ServiceRegistry::new();
        reg.register_service("new_orders", dummy_registered_service())
            .unwrap();

        // Pure local router omits [RouterParams] and populates RouterParams::default()
        let mut pure_local: ServerConfig = toml::from_str(
            r#"
            name = "local_router"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Router"
            [Layers]
            enabled = []

            [ReverseRoutes."/api/orders/"]
            backend_type = "web"
            handler = "new_orders"

            [ReverseRoutes."/stripped/"]
            backend_type = "web"
            handler = "new_orders"
            strip_prefix = true
            "#,
        )
        .unwrap();
        assert!(pure_local.router_params.is_none());
        pure_local.finalize_with_registry(Some(&reg)).unwrap();
        assert!(pure_local.router_params.is_some());

        let r_orders = pure_local
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/api/orders/")
            .unwrap();
        assert!(matches!(
            r_orders.local_backend,
            Some(ParsedLocalBackend::Web { ref handler, strip_prefix: false }) if handler == "new_orders"
        ));
        let r_stripped = pure_local
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/stripped/")
            .unwrap();
        assert!(matches!(
            r_stripped.local_backend,
            Some(ParsedLocalBackend::Web { ref handler, strip_prefix: true }) if handler == "new_orders"
        ));

        // Mixing with an upstream 'rest' route still leaves router_params = None unless configured
        let mut mixed: ServerConfig = toml::from_str(
            r#"
            name = "mixed_router"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Router"
            [Layers]
            enabled = []

            [ReverseRoutes."/api/orders/"]
            backend_type = "web"
            handler = "new_orders"

            [ReverseRoutes."/"]
            backend_type = "rest"
            upstreams = ["http://127.0.0.1:9000"]
            "#,
        )
        .unwrap();
        mixed.finalize_with_registry(Some(&reg)).unwrap();
        assert!(mixed.router_params.is_none());

        // Reject unregistered handler, non-empty upstreams, and targets
        for bad_route in [
            r#"
            [ReverseRoutes."/w"]
            backend_type = "web"
            handler = "missing_handler"
            "#,
            r#"
            [ReverseRoutes."/w"]
            backend_type = "web"
            handler = "new_orders"
            upstreams = ["http://127.0.0.1:8080"]
            "#,
            r#"
            [ReverseRoutes."/w"]
            backend_type = "web"
            handler = "new_orders"
            [[ReverseRoutes."/w".targets]]
            key = "a"
            path = "/a"
            upstreams = ["http://127.0.0.1:8080"]
            "#,
        ] {
            let full = format!(
                r#"
                name = "bad_web_route"
                ip = "127.0.0.1"
                port = 8080
                protocol = "http"
                service = "Router"
                [Layers]
                enabled = []
                {bad_route}
                "#
            );
            let mut srv: ServerConfig = toml::from_str(&full).unwrap();
            assert!(
                srv.finalize_with_registry(Some(&reg)).is_err(),
                "Expected validation failure for:\n{bad_route}"
            );
        }
    }

    #[test]
    fn test_route_backend_redirect_security_validation_s03() {
        for (status, target, preserve) in [
            (301u16, "/dashboard", false),
            (302, "/v2", true),
            (307, "https://app.example.com/login", false),
            (308, "http://internal.example.com:8080/ok", true),
        ] {
            let toml_str = format!(
                r#"
                name = "redir_ok"
                ip = "127.0.0.1"
                port = 8080
                protocol = "http"
                service = "Router"
                [Layers]
                enabled = []
                [ReverseRoutes."/old"]
                backend_type = "redirect"
                redirect_status = {status}
                redirect_target = "{target}"
                preserve_path = {preserve}
                "#
            );
            let mut srv: ServerConfig = toml::from_str(&toml_str).unwrap();
            srv.finalize().expect("valid redirect must pass");
            assert!(srv.router_params.is_some());
            let parsed = &srv.parsed_routes[0];
            match &parsed.local_backend {
                Some(ParsedLocalBackend::Redirect {
                    status: st,
                    static_location,
                    preserve_path,
                    ..
                }) => {
                    assert_eq!(st.as_u16(), status);
                    assert_eq!(*preserve_path, preserve);
                    assert_eq!(static_location.is_some(), !preserve);
                }
                other => panic!("unexpected local_backend: {other:?}"),
            }
        }

        // Security negative cases (S-03)
        let bad_cases = [
            ("200", "\"/dashboard\"", "invalid status 200"),
            ("404", "\"/dashboard\"", "invalid status 404"),
            ("301", "\"/bad\\r\\nInjected: 1\"", "CRLF injection"),
            ("301", "\"/bad\\u0000null\"", "NUL byte"),
            ("302", "\"//evil.example.com\"", "protocol-relative // open redirect"),
            ("302", "\"/\\\\evil.example.com\"", "backslash open redirect"),
            ("302", "\"javascript:alert(1)\"", "javascript scheme"),
            ("302", "\"data:text/html,<script>\"", "data scheme"),
            ("302", "\"evil.example.com/path\"", "relative host without leading slash"),
            ("302", "\" https://example.com \"", "untrimmed whitespace"),
        ];
        for (status, target, label) in bad_cases {
            let toml_str = format!(
                r#"
                name = "redir_bad"
                ip = "127.0.0.1"
                port = 8080
                protocol = "http"
                service = "Router"
                [Layers]
                enabled = []
                [ReverseRoutes."/old"]
                backend_type = "redirect"
                redirect_status = {status}
                redirect_target = {target}
                "#
            );
            let mut srv: ServerConfig = toml::from_str(&toml_str).unwrap();
            assert!(srv.finalize().is_err(), "Redirect must reject {label}");
        }

        // Non-empty upstreams on redirect fails closed
        let mut with_upstreams: ServerConfig = toml::from_str(
            r#"
            name = "redir_up"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Router"
            [Layers]
            enabled = []
            [ReverseRoutes."/old"]
            backend_type = "redirect"
            redirect_target = "/new"
            upstreams = ["http://127.0.0.1:8080"]
            "#,
        )
        .unwrap();
        assert!(with_upstreams.finalize().is_err());
    }

    #[test]
    fn test_route_backend_static_files_and_mock_validation_s04() {
        let mock_file = std::env::temp_dir()
            .join(format!("praeco_mock_cfg_{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&mock_file, br#"{"from":"file"}"#).unwrap();
        let mock_file_str = mock_file.to_str().unwrap().replace('\\', "\\\\");

        let valid_toml = format!(
            r#"
            name = "local_assets_and_mocks"
            ip = "127.0.0.1"
            port = 8080
            protocol = "http"
            service = "Router"
            [Layers]
            enabled = []

            [ReverseRoutes."/"]
            backend_type = "static"
            root_dir = "."
            spa_fallback = true

            [ReverseRoutes."/stub-inline"]
            backend_type = "stub"
            mock_status = 200
            mock_content_type = "application/json"
            mock_body = '{{"ok":true}}'

            [ReverseRoutes."/stub-file"]
            backend_type = "mock"
            mock_status = 201
            mock_body_file = "{mock_file_str}"

            [ReverseRoutes."/stub-empty"]
            backend_type = "mock"
            mock_status = 204
            "#
        );
        let mut srv: ServerConfig = toml::from_str(&valid_toml).unwrap();
        srv.finalize().expect("valid static/mock config must pass");
        let _ = std::fs::remove_file(&mock_file);

        let r_file = srv
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/stub-file")
            .unwrap();
        assert!(matches!(
            r_file.local_backend,
            Some(ParsedLocalBackend::Mock { status, ref body, .. })
                if status == hyper::StatusCode::CREATED && body == &Bytes::from_static(br#"{"from":"file"}"#)
        ));

        let r_static = srv
            .parsed_routes
            .iter()
            .find(|r| r.prefix == "/")
            .unwrap();
        assert!(matches!(
            r_static.local_backend,
            Some(ParsedLocalBackend::StaticFiles {
                spa_fallback: true,
                strip_prefix: true,
                ref index_file,
                ..
            }) if index_file == "index.html"
        ));

        // Security negative checks for static_files and mock (S-04)
        for bad_route in [
            r#"
            [ReverseRoutes."/s"]
            backend_type = "static_files"
            root_dir = "   "
            "#,
            r#"
            [ReverseRoutes."/s"]
            backend_type = "static_files"
            root_dir = "."
            index_file = "../secret.txt"
            "#,
            r#"
            [ReverseRoutes."/s"]
            backend_type = "static_files"
            root_dir = "."
            index_file = "sub/index.html"
            "#,
            r#"
            [ReverseRoutes."/m"]
            backend_type = "mock"
            mock_body = "a"
            mock_body_file = "b.json"
            "#,
            r#"
            [ReverseRoutes."/m"]
            backend_type = "mock"
            mock_status = 999
            mock_body = "a"
            "#,
            r#"
            [ReverseRoutes."/m"]
            backend_type = "mock"
            mock_content_type = "text/plain\r\nEvil: 1"
            mock_body = "a"
            "#,
        ] {
            let full = format!(
                r#"
                name = "bad_static_mock"
                ip = "127.0.0.1"
                port = 8080
                protocol = "http"
                service = "Router"
                [Layers]
                enabled = []
                {bad_route}
                "#
            );
            let mut bad_srv: ServerConfig = toml::from_str(&full).unwrap();
            assert!(
                bad_srv.finalize().is_err(),
                "Expected rejection for:\n{bad_route}"
            );
        }
    }

    #[test]
    fn test_log_level_inheritance_and_logger_layer_validation() {
        // 1. LogLevel parsing and severity ordering truth table
        assert_eq!(LogLevel::parse("TRACE"), Some(LogLevel::Trace));
        assert_eq!(LogLevel::parse("warning"), Some(LogLevel::Warn));
        assert_eq!(LogLevel::parse("off"), Some(LogLevel::Off));
        assert_eq!(LogLevel::parse("verbose"), None);

        assert!(LogLevel::Trace.allows(tracing::Level::TRACE));
        assert!(LogLevel::Warn.allows(tracing::Level::WARN));
        assert!(LogLevel::Warn.allows(tracing::Level::ERROR));
        assert!(!LogLevel::Warn.allows(tracing::Level::INFO));
        assert!(!LogLevel::Off.allows(tracing::Level::ERROR));

        // 2. Omitted global & server log_level stays None (inherits global filter unchanged)
        let dir = std::env::temp_dir().join(format!("praeco_log_lvl_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_unset_path = dir.join("unset.toml");
        std::fs::write(
            &cfg_unset_path,
            r#"
            [[Server]]
            name = "log_lvl_inherit_none"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8080
            [Server.Layers]
            enabled = ["Logger"]
            "#,
        )
        .unwrap();
        let cfg_unset = Config::load(cfg_unset_path.to_str().unwrap()).unwrap();
        assert_eq!(cfg_unset.log_level, None);
        assert_eq!(cfg_unset.servers[0].effective_log_level(), None);
        assert_eq!(cfg_unset.servers[0].effective_logger_level(), None);
        assert!(
            cfg_unset.servers[0]
                .metrics
                .allows_server_log_level(tracing::Level::TRACE)
        );

        // 3. Global log_level inheritance + per-server override + [Server.Layers.Logger] override
        let cfg_mixed_path = dir.join("mixed.toml");
        std::fs::write(
            &cfg_mixed_path,
            r#"
            log_level = "debug"

            [[Server]]
            name = "log_lvl_global_inherit"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8081
            [Server.Layers]
            enabled = ["Logger"]

            [[Server]]
            name = "log_lvl_warn_override"
            enabled = true
            protocol = "http"
            service = "Echo"
            log_level = "warn"
            ip = "127.0.0.1"
            port = 8082
            [Server.Layers]
            enabled = ["Logger"]

            [[Server]]
            name = "log_lvl_layer_override"
            enabled = true
            protocol = "http"
            service = "Echo"
            log_level = "warn"
            ip = "127.0.0.1"
            port = 8083
            [Server.Layers]
            enabled = ["Logger"]
            [Server.Layers.Logger]
            level = "error"
            "#,
        )
        .unwrap();
        let cfg_mixed = Config::load(cfg_mixed_path.to_str().unwrap()).unwrap();
        assert_eq!(cfg_mixed.log_level, Some(LogLevel::Debug));
        assert_eq!(
            cfg_mixed.servers[0].effective_log_level(),
            Some(LogLevel::Debug)
        );
        assert_eq!(
            cfg_mixed.servers[0].effective_logger_level(),
            Some(LogLevel::Debug)
        );
        assert_eq!(
            cfg_mixed.servers[1].effective_log_level(),
            Some(LogLevel::Warn)
        );
        assert_eq!(
            cfg_mixed.servers[1].effective_logger_level(),
            Some(LogLevel::Warn)
        );
        assert_eq!(
            cfg_mixed.servers[2].effective_log_level(),
            Some(LogLevel::Warn)
        );
        assert_eq!(
            cfg_mixed.servers[2].effective_logger_level(),
            Some(LogLevel::Error)
        );

        // 4. [Server.Layers.Logger] without "Logger" in enabled must fail closed
        let mut bad_srv: ServerConfig = toml::from_str(
            r#"
            name = "log_lvl_layer_invalid"
            enabled = true
            protocol = "http"
            service = "Echo"
            ip = "127.0.0.1"
            port = 8084
            [Layers]
            enabled = []
            [Layers.Logger]
            level = "warn"
            "#,
        )
        .unwrap();
        assert!(bad_srv.finalize().is_err());

        // 5. Verify conf.d/01_example_gateway.toml parses with example_reverse_proxy having log_level = Warn
        #[derive(Deserialize)]
        struct ServerFragment {
            #[serde(rename = "Server")]
            servers: Vec<ServerConfig>,
        }
        let example_toml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../conf.d/01_example_gateway.toml"
        ));
        let fragment: ServerFragment = toml::from_str(example_toml).unwrap();
        let reverse_proxy = fragment
            .servers
            .iter()
            .find(|s| s.name == "example_reverse_proxy")
            .expect("example_reverse_proxy missing in 01_example_gateway.toml");
        assert_eq!(reverse_proxy.log_level, Some(LogLevel::Warn));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(feature = "relay"))]
    #[test]
    fn test_tunnel_config_fails_closed_without_relay_feature() {
        let toml_str = r#"
            name = "tunnel_disabled"
            enabled = true
            protocol = "http"
            service = "Echo"

            [tunnel]
            target_url = "tls://localhost:7001"
            sni_domain = "example.com"
            client_cert_path = "dummy.pem"
            client_key_path = "dummy.key"
            ca_cert_path = "dummy_ca.pem"

            [Layers]
            enabled = []
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        let err = server.finalize().unwrap_err();
        assert!(err.to_string().contains("requires Cargo feature 'relay'"));
    }

    #[cfg(not(feature = "grpc"))]
    #[test]
    fn test_grpc_transcoding_route_fails_closed_without_grpc_feature() {
        let toml_str = r#"
            name = "grpc_disabled"
            enabled = true
            protocol = "http"
            service = "Router"
            ip = "127.0.0.1"
            port = 8080

            [RouterParams]
            protocol = "http"

            [Layers]
            enabled = []

            [ReverseRoutes."/api/grpc"]
            backend_type = "grpc_transcoding"
            upstreams = ["http://127.0.0.1:50051"]
        "#;
        let mut server: ServerConfig = toml::from_str(toml_str).unwrap();
        let err = server.finalize().unwrap_err();
        assert!(err.to_string().contains("requires Cargo feature 'grpc'"));
    }

    #[cfg(all(feature = "grpc", feature = "relay"))]
    #[test]
    fn test_config_reference_toml_parses_and_finalizes_all_service_types() {
        let mut reg = crate::ServiceRegistry::new();
        reg.register_service("ref_embedded_handler", dummy_registered_service())
            .expect("register ref_embedded_handler");
        reg.register_service("ref_web_app", dummy_registered_service())
            .expect("register ref_web_app");

        let ref_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../Config.reference.toml");
        let cfg = Config::load_with_registry(ref_path, Some(&reg))
            .expect("Config.reference.toml must load and finalize cleanly");

        assert_eq!(cfg.tokio_threads, Some(8));
        assert_eq!(cfg.log_stdout, Some(true));
        assert!(cfg.log_stdout_enabled());
        assert_eq!(cfg.pki_base_oid.as_deref(), Some("1.3.6.1.4.1.32473"));
        assert!(cfg.parsed_pki_base_oid.is_some());
        let cache = cfg.cache.as_ref().expect("global [cache] must be present");
        let l2 = cache.l2.as_ref().expect("global [cache.l2] must be present");
        assert!(!l2.enabled);

        assert_eq!(cfg.servers.len(), 6);
        let service_types: Vec<&ServiceType> = cfg.servers.iter().map(|s| &s.service).collect();
        assert!(service_types.contains(&&ServiceType::Router));
        assert!(service_types.contains(&&ServiceType::Web));
        assert!(service_types.contains(&&ServiceType::Idp));
        assert!(service_types.contains(&&ServiceType::StaticFiles));
        assert!(service_types.contains(&&ServiceType::Admin));
        assert!(service_types.contains(&&ServiceType::Echo));
        assert!(cfg.servers.iter().all(|s| !s.enabled));

        let router_srv = cfg
            .servers
            .iter()
            .find(|s| s.name == "ref_router_gateway")
            .expect("ref_router_gateway missing");
        let backend_types: Vec<&RouteBackendType> = router_srv
            .parsed_routes
            .iter()
            .map(|r| &r.backend_type)
            .collect();
        for expected in [
            RouteBackendType::GrpcPassthrough,
            RouteBackendType::GrpcTranscoding,
            RouteBackendType::Rest,
            RouteBackendType::Aggregate,
            RouteBackendType::Web,
            RouteBackendType::StaticFiles,
            RouteBackendType::Redirect,
            RouteBackendType::Mock,
            RouteBackendType::Admin,
        ] {
            assert!(
                backend_types.contains(&&expected),
                "Missing RouteBackendType::{:?} in Config.reference.toml",
                expected
            );
        }
    }

    #[test]
    fn test_log_stdout_default_and_explicit_modes() {
        let default_cfg: Config = toml::from_str("").expect("empty Config must parse");
        assert_eq!(default_cfg.log_stdout, None);
        assert!(default_cfg.log_stdout_enabled());

        let explicit_true: Config =
            toml::from_str("log_stdout = true").expect("log_stdout = true must parse");
        assert_eq!(explicit_true.log_stdout, Some(true));
        assert!(explicit_true.log_stdout_enabled());

        let file_only: Config = toml::from_str(
            r#"
            log_dir = "logs"
            log_stdout = false
            "#,
        )
        .expect("file-only config must parse");
        assert_eq!(file_only.log_dir.as_deref(), Some("logs"));
        assert_eq!(file_only.log_stdout, Some(false));
        assert!(!file_only.log_stdout_enabled());

        // Silent / OTLP-only (log_stdout = false without log_dir) must be accepted.
        let silent_or_otlp: Config = toml::from_str(
            r#"
            log_stdout = false
            enable_opentelemetry = true
            "#,
        )
        .expect("OTLP-only config without log_dir must parse");
        assert_eq!(silent_or_otlp.log_dir, None);
        assert_eq!(silent_or_otlp.log_stdout, Some(false));
        assert!(!silent_or_otlp.log_stdout_enabled());
    }
