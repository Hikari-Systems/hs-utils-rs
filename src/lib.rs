pub mod config;
pub mod logging;

// The container `HEALTHCHECK` probe. Stdlib only, but opt-in like everything
// a service may not use.
#[cfg(feature = "healthcheck")]
pub mod healthcheck;

// Span builders for outbound calls (HTTP, redis, Postgres locks and pub/sub, or a
// service's own SMTP). Plain `tracing`, so always on; `otel` exports them.
pub mod telemetry;

// One span, log line and metric set per generative-AI call (tokens, TTFT,
// throughput, model and provider). Its span is emitted only with `otel` too
// (see `telemetry::EMIT_SPANS`).
#[cfg(feature = "genai")]
pub mod genai;

#[cfg(feature = "http-client")]
pub mod http_client;

#[cfg(feature = "egress")]
pub mod egress;

#[cfg(feature = "otel")]
pub mod otel;

#[cfg(feature = "db")]
pub mod db;

#[cfg(feature = "pubsub")]
pub mod pubsub;

// Private: the API-key and webhook-key checks share one constant-time compare.
#[cfg(any(feature = "web", feature = "web-axum", feature = "avatar-hook"))]
mod ct;

#[cfg(feature = "web")]
pub mod middleware;

#[cfg(feature = "web")]
pub mod server;

#[cfg(feature = "web-axum")]
pub mod middleware_axum;

#[cfg(feature = "mcp-auth")]
pub mod mcp_auth;

#[cfg(feature = "mcp-resource-server")]
pub mod mcp_resource_server;

#[cfg(feature = "web-login")]
pub mod web_login;

// One exported builder for the browser-session store, so controllers stop
// hand-rolling the same selection (and the same silent fallback).
#[cfg(feature = "web-login")]
pub mod session_store;

// Named cross-replica locks, handed out by `SessionSetup::locks` on the
// session store's backend (its pool or connection stays private).
#[cfg(feature = "lock")]
pub mod lock;

#[cfg(feature = "web-login-redis")]
pub mod web_login_redis;

#[cfg(feature = "web-login-postgres")]
pub mod web_login_postgres;

#[cfg(feature = "controller")]
pub mod controller;

// `OtelExtension`: re-exported as `otel::OtelExtension` (otel-graphql) and
// `controller::graphql::OtelExtension` (controller). Neither feature implies
// the other, so it lives in neither module.
#[cfg(any(feature = "controller", feature = "otel-graphql"))]
mod graphql_otel;

#[cfg(feature = "consent-bridge")]
pub mod hydra_bridge;

// Its own feature, not consent-bridge's: this hook talks to Kratos and
// image-service and knows nothing about Hydra. See the Cargo.toml comment.
#[cfg(feature = "avatar-hook")]
pub mod avatar_hook;
