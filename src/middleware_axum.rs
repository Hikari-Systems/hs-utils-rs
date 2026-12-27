//! Axum middleware: the axum twin of [`crate::middleware::ApiKey`] (actix).
//!
//! Controllers and MCP servers run on axum; data services run on actix. Both
//! check the same `X-Api-Key` header against the same `server.apiKey` setting
//! ([`crate::config::ServerConfig`]), with the same rules:
//!
//! - An empty key lets every request through. One warning is logged per
//!   process when the layer is built, not one per request.
//! - Otherwise a request without a matching `X-Api-Key` header gets
//!   `401 Unauthorized`.
//!
//! Unlike the data services, which wrap only their `/api` scope, an axum
//! service usually wraps its whole router, so `GET /healthcheck` is always let
//! through: the container `HEALTHCHECK` probe sends no key.

use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower::{Layer, Service};

/// The path the layer never checks (the container health probe's).
pub const HEALTHCHECK_PATH: &str = "/healthcheck";

/// Tower layer that validates the `X-Api-Key` request header.
///
/// ```rust,ignore
/// let app = Router::new()
///     .route("/healthcheck", get(|| async { "OK" }))
///     .route("/mcp", post(handler))
///     .layer(hs_utils::middleware_axum::ApiKeyLayer::new(cfg.server.api_key.clone()));
/// ```
#[derive(Clone)]
pub struct ApiKeyLayer {
    key: String,
    allowed_paths: Arc<Vec<String>>,
}

impl ApiKeyLayer {
    pub fn new(key: impl Into<String>) -> Self {
        let key = key.into();
        static WARN_UNCONFIGURED: std::sync::Once = std::sync::Once::new();
        if key.is_empty() {
            WARN_UNCONFIGURED.call_once(|| {
                tracing::warn!("server.apiKey not configured — all requests permitted");
            });
        }
        Self { key, allowed_paths: Arc::new(vec![HEALTHCHECK_PATH.to_string()]) }
    }

    /// Let one more exact path through without a key: only for a route that
    /// checks its own credential, such as a webhook whose sender can't add
    /// `X-Api-Key` (Kratos sends a single auth header, its own).
    pub fn allow_path(mut self, path: impl Into<String>) -> Self {
        Arc::make_mut(&mut self.allowed_paths).push(path.into());
        self
    }
}

impl<S> Layer<S> for ApiKeyLayer {
    type Service = ApiKeyService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ApiKeyService { inner, key: self.key.clone(), allowed_paths: Arc::clone(&self.allowed_paths) }
    }
}

/// The service [`ApiKeyLayer`] wraps around the inner one.
#[derive(Clone)]
pub struct ApiKeyService<S> {
    inner: S,
    key: String,
    allowed_paths: Arc<Vec<String>>,
}

type BoxFuture<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

impl<S, B> Service<Request<B>> for ApiKeyService<S>
where
    S: Service<Request<B>, Response = Response<Body>>,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = BoxFuture<Response<Body>, S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let allowed = self.key.is_empty()
            || self.allowed_paths.iter().any(|p| p == req.uri().path())
            || req
                .headers()
                .get("X-Api-Key")
                .is_some_and(|v| crate::ct::ct_eq(v.as_bytes(), self.key.as_bytes()));
        if allowed {
            Box::pin(self.inner.call(req))
        } else {
            Box::pin(async {
                let mut resp = Response::new(Body::from("Unauthorized: invalid API key"));
                *resp.status_mut() = StatusCode::UNAUTHORIZED;
                Ok(resp)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    fn app(key: &str) -> Router {
        Router::new()
            .route("/healthcheck", get(|| async { "OK" }))
            .route("/mcp", get(|| async { "mcp" }))
            .layer(ApiKeyLayer::new(key))
    }

    async fn status(app: Router, path: &str, key: Option<&str>) -> StatusCode {
        let mut req = Request::builder().uri(path);
        if let Some(k) = key {
            req = req.header("X-Api-Key", k);
        }
        app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap().status()
    }

    #[tokio::test]
    async fn an_empty_key_lets_requests_through() {
        assert_eq!(status(app(""), "/mcp", None).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_set_key_is_enforced() {
        assert_eq!(status(app("s3cret"), "/mcp", None).await, StatusCode::UNAUTHORIZED);
        assert_eq!(status(app("s3cret"), "/mcp", Some("wrong")).await, StatusCode::UNAUTHORIZED);
        assert_eq!(status(app("s3cret"), "/mcp", Some("s3cret")).await, StatusCode::OK);
        // Unknown paths are refused before routing, so a caller without the key
        // can't map the router from its 404s.
        assert_eq!(status(app("s3cret"), "/nope", None).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_allowed_path_needs_no_key_and_others_still_do() {
        let app = Router::new()
            .route("/api/hooks/post-flow", get(|| async { "hook" }))
            .route("/mcp", get(|| async { "mcp" }))
            .layer(ApiKeyLayer::new("s3cret").allow_path("/api/hooks/post-flow"));
        assert_eq!(status(app.clone(), "/api/hooks/post-flow", None).await, StatusCode::OK);
        assert_eq!(status(app.clone(), "/healthcheck", None).await, StatusCode::NOT_FOUND);
        assert_eq!(status(app, "/mcp", None).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_healthcheck_needs_no_key() {
        assert_eq!(status(app("s3cret"), "/healthcheck", None).await, StatusCode::OK);
    }
}
