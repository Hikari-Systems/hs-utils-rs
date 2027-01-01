//! Axum middleware that turns a Bearer access token into an `AuthExtension`
//! attached to the request, or rejects with 401 + RFC 9728 `WWW-Authenticate`
//! pointing at the resource's PRM URL.
//!
//! Mirrors the behaviour of `applyMcpAuth` in `@hikari-systems/hs.utils`,
//! plus the `userResolver` step.

use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

use super::claims::OauthProfile;
use super::config::McpAuthConfig;
use super::jwt::{JwtClaims, JwtVerifier};
use super::kratos_resolver::KratosUserResolver;

/// Per-request auth context attached to the axum request extensions.
#[derive(Debug, Clone)]
pub struct AuthExtension {
    /// The Kratos identity id (== JWT `sub`). Mirrors the TS
    /// `McpResolvedUser.userId` (a string, not a DB UUID).
    pub user_id: Option<String>,
    pub profile: Option<OauthProfile>,
    pub sub: Option<String>,
    pub client_id: Option<String>,
    pub scopes: Vec<String>,
}

/// Shared state passed into the auth middleware. Construct once at startup
/// and clone (cheap — it's all `Arc`s).
#[derive(Clone)]
pub struct AuthState {
    pub verifier: Arc<JwtVerifier>,
    pub resolver: Arc<KratosUserResolver>,
    pub auth_cfg: Arc<McpAuthConfig>,
}

/// Axum middleware fn. Wire with
/// `axum::middleware::from_fn_with_state(state, auth_middleware)`.
pub async fn auth_middleware(
    State(state): State<AuthState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let token = match extract_bearer(&request) {
        Some(t) => t,
        None => return unauthorized(&state.auth_cfg, "missing Bearer token"),
    };

    let claims = match state.verifier.verify(&token).await {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!("JWT verification failed: {err:#}");
            return unauthorized(&state.auth_cfg, "invalid_token");
        }
    };

    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let extension = extension_for(&state, &claims, method, path).await;
    request.extensions_mut().insert(extension);
    next.run(request).await
}

/// The [`AuthExtension`] for verified `claims`, with the debug line both
/// middlewares log.
pub(super) async fn extension_for(
    state: &AuthState,
    claims: &JwtClaims,
    method: Method,
    path: String,
) -> AuthExtension {
    let resolved = state.resolver.resolve(&claims.raw).await;

    let scopes = claims.scopes();
    let extension = AuthExtension {
        user_id: resolved.as_ref().map(|r| r.user_id.clone()),
        profile: resolved.as_ref().map(|r| r.profile.clone()),
        sub: Some(claims.sub.clone()),
        client_id: claims.client_id.clone(),
        scopes: scopes.clone(),
    };

    tracing::debug!(
        target: "auth",
        "{method} {path} userId={user} email={email} name={name} sub={sub} client={client} scopes={scopes}",
        user = extension.user_id.clone().unwrap_or_else(|| "-".to_string()),
        email = extension.profile.as_ref().and_then(|p| p.email.clone()).unwrap_or_else(|| "-".to_string()),
        name = extension.profile.as_ref().and_then(|p| p.name.clone()).unwrap_or_else(|| "-".to_string()),
        sub = extension.sub.as_deref().unwrap_or("-"),
        client = extension.client_id.as_deref().unwrap_or("-"),
        scopes = scopes.join(","),
    );

    extension
}

pub(super) fn extract_bearer(req: &Request<Body>) -> Option<String> {
    let header = req.headers().get(header::AUTHORIZATION)?;
    let raw = header.to_str().ok()?.trim();
    let prefix = "Bearer ";
    if raw.len() <= prefix.len() {
        return None;
    }
    if !raw[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    let token = raw[prefix.len()..].trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn unauthorized(cfg: &McpAuthConfig, error_code: &str) -> Response {
    unauthorized_for(&cfg.resource_server_url, error_code)
}

/// 401 naming `resource` as the realm and its path-inserted metadata URL.
pub(super) fn unauthorized_for(resource: &str, error_code: &str) -> Response {
    let prm_url = super::metadata::prm_url(resource);
    let www_authenticate = format!(
        "Bearer realm=\"{}\", error=\"{}\", resource_metadata=\"{}\"",
        resource, error_code, prm_url
    );

    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": error_code })),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&www_authenticate) {
        resp.headers_mut().insert("www-authenticate", value);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::test_stall::silent;
    use crate::mcp_resource_server::{apply_mcp_auth, McpAuthStores};
    use axum::{routing::get, Router};
    use tower::ServiceExt as _;

    /// The authorization server at `auth_server`, every store in memory.
    fn state(auth_server: &str) -> (Router, AuthState) {
        let cfg: McpAuthConfig = serde_json::from_value(json!({
            "resourceServerUrl": "https://h.example.com/mcp",
            "expectedAudience": "https://h.example.com/mcp",
            "supportedScopes": "mcp:read",
            "enableDcr": "false",
        }))
        .unwrap();
        let cfg = Arc::new(cfg.with_runtime(Some(auth_server.into()), None, None, None, None));
        let resolver = Arc::new(KratosUserResolver::new("http://kratos.invalid:4434", "https://h.example.com/", false));
        apply_mcp_auth(cfg, McpAuthStores::in_memory(), resolver)
    }

    /// The signing keys can't be fetched because the authorization server went
    /// quiet: the token check answers 401, after the 10 s `jwks` sets.
    #[tokio::test]
    async fn a_token_check_that_times_out_is_a_401() {
        let peer = silent().await;
        let (_, state) = state(&peer.base);
        let app = Router::new()
            .route("/mcp", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(state, auth_middleware));
        // {"alg":"RS256","kid":"k1"} and {}: the check stops at the keys.
        let req = Request::get("/mcp")
            .header(header::AUTHORIZATION, "Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.e30.c2ln")
            .body(Body::empty())
            .unwrap();
        let resp = peer.gives_up_after(10, app.oneshot(req)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().contains_key("www-authenticate"));
    }

    /// The metadata proxy answers its upstream error, after the shared limit.
    #[tokio::test]
    async fn a_metadata_fetch_that_times_out_is_an_upstream_error() {
        let peer = silent().await;
        let (router, _) = state(&peer.base);
        let req = Request::get("/.well-known/oauth-authorization-server").body(Body::empty()).unwrap();
        let resp = peer.gives_up_after(20, router.oneshot(req)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }
}
