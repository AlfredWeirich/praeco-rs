//! Demonstrates identity extractors (`UserRoles`, `ClientOids`, `ClientSan`,
//! `JwtClaims`, `TraceId`) and single-source-of-truth WAF & RBAC rule export.

use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Empty};
use praeco_web::{
    Claims, ClientOids, ClientSan, Json, JwtClaims, OidCertExtension, Query, RoleVec,
    SanCertExtension, TraceId, UserRole, UserRoles, WebError, WebRouter,
};
use serde::Deserialize;
use tower::ServiceExt;

#[derive(Deserialize)]
struct ViewQuery {
    format: Option<String>,
}

async fn whoami(
    Query(ViewQuery { format }): Query<ViewQuery>,
    UserRoles(roles): UserRoles,
    ClientOids(oids): ClientOids,
    ClientSan(san): ClientSan,
    JwtClaims(claims): JwtClaims,
    TraceId(trace_id): TraceId,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "format": format.unwrap_or_else(|| "full".to_string()),
        "roles": roles.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
        "oids": oids,
        "san": san,
        "jwt_sub": claims.map(|c| c.sub),
        "trace_id": trace_id,
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let router = WebRouter::new().get_with_waf_and_roles(
        "/whoami",
        "/whoami",
        r"^/whoami(\?format=(full|compact))?$",
        &["Viewer", "Admin"],
        whoami,
    )?;

    println!("Derived WAF allowlist: {:?}", router.allowed_pathes());
    println!("Derived RBAC rules: {:?}", router.rbac_rules());

    let svc = router.into_service();
    let mut req = Request::builder()
        .method(Method::GET)
        .uri("/whoami?format=compact")
        .header("x-trace-id", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        .body(Empty::<Bytes>::new().map_err(WebError::from).boxed())?;

    let mut role_vec = RoleVec::<6>::new();
    role_vec.push(UserRole("Admin".to_string()));
    req.extensions_mut().insert(Arc::new(role_vec));
    req.extensions_mut()
        .insert(OidCertExtension::from(vec!["1".to_string()]));
    req.extensions_mut()
        .insert(SanCertExtension::from("ops.example.internal"));
    req.extensions_mut().insert(
        Claims::new("alice", "praeco-idp", 9_999_999_999)
            .with_audience("admin-api")
            .with_oids(["1"])
            .with_jti("demo-jti"),
    );

    let res = svc.oneshot(req).await?;
    println!(
        "GET /whoami -> {} {}",
        res.status(),
        String::from_utf8_lossy(&res.collect().await?.to_bytes())
    );
    Ok(())
}
