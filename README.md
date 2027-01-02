# hs-utils

Shared building blocks for Rust web services: layered JSON config with secret-file indirection,
Postgres pools, a dependency-free container healthcheck, OpenTelemetry traces and metrics,
actix-web and axum middleware, browser OAuth2 login over Ory Kratos/Hydra with shared session
stores, MCP (Model Context Protocol) resource-server auth, cross-replica locks and pub/sub, and a
toolkit for async-graphql controllers.

Everything beyond config, logging and the span helpers is behind a cargo feature, so a service
compiles only what it uses.

## Install

```toml
[dependencies]
hs-utils = { version = "0.49", features = ["healthcheck", "db", "web", "otel-actix"] }
```

Published on [crates.io](https://crates.io/crates/hs-utils) from v0.47.0; API docs are on
[docs.rs](https://docs.rs/hs-utils). Every release is also tagged in git, so
`hs-utils = { git = "https://github.com/Hikari-Systems/hs-utils-rs", tag = "vX.Y.Z" }` works too,
including for versions before v0.47.0. Don't depend on a path or a branch in anything you deploy.

## Features

| Feature | Gives you | Implies |
|---|---|---|
| *(no feature needed)* | `config`, `logging`, `telemetry` | |
| `healthcheck` | `healthcheck`: the `<binary> healthcheck` probe for a container `HEALTHCHECK` | |
| `genai` | `genai::GenAiCall`: a log line per generative-AI call, plus its span and metrics with `otel` | |
| `db` | `db`: `build_pool`, `build_lazy_pool` (sqlx/Postgres) | |
| `web` | `middleware` (timing, API key, forwarded headers) and `server::run` for actix-web | |
| `web-axum` | `middleware_axum::ApiKeyLayer`, the same API-key check for axum services | |
| `http-client` | `http_client::send` and `SendTraced`: reqwest 0.12 with a client span and `traceparent` | |
| `otel` | `otel::init`: OTLP traces and metrics behind the `tracing` macros | |
| `otel-actix` | `otel::actix_trace()` server middleware | `otel`, `web` |
| `otel-axum` | `otel::axum_trace_layer()` and `otel::OtelExtension` | `otel`, `otel-graphql` |
| `otel-graphql` | `otel::OtelExtension`: a span per async-graphql operation | `otel` |
| `pubsub` | `EventBus` over Postgres `LISTEN/NOTIFY`, with an in-memory fallback | `db` |
| `pubsub-redis` | `RedisEventBus` (redis `PUBLISH/SUBSCRIBE`) | `pubsub`, `web-login-redis` |
| `pubsub-axum` | `pubsub::sse_stream`: an event bus as an axum Server-Sent Events response | `pubsub` |
| `lock` | `lock::LockManager`, in-process backend | |
| `lock-postgres` | advisory locks on the session store's Postgres | `lock`, `web-login-postgres` |
| `lock-redis` | `SET NX PX` leases on the session store's redis | `lock`, `web-login-redis` |
| `egress` | `egress::EgressPolicy`: requests to a URL someone else supplied, held to public addresses | `http-client` |
| `mcp-auth` | framework-free RFC 7591 dynamic-client-registration proxy | `http-client` |
| `mcp-auth-actix` / `mcp-auth-axum` | the DCR proxy as an actix or axum handler | `mcp-auth` |
| `mcp-resource-server` | OAuth 2.1 resource server for an MCP endpoint: JWT/JWKS, RFC 9728 metadata, Kratos user resolution, axum middleware | `mcp-auth-axum` |
| `mcp-session-store` | an rmcp `SessionStore` for cross-replica streamable-HTTP sessions | `mcp-resource-server` |
| `web-login` | `web_login` (browser Authorization-Code login, cookie session) and `session_store` | `mcp-resource-server` |
| `web-login-postgres` | Postgres session store | `web-login`, `db` |
| `web-login-redis` | redis session store, Sentinel or single node | `web-login` |
| `controller` | `controller`: shared async-graphql types, resolver fragments, terms, Kratos admin client | `web-login` |
| `controller-payments` | Stripe client and payment resolver fragments | `controller` |
| `consent-bridge` | `hydra_bridge`: an Ory Hydra login/consent/logout provider (axum) | `avatar-hook`, `http-client` |
| `avatar-hook` | `avatar_hook`: a Kratos post-flow webhook that stores a provider avatar via an image service | `http-client` |

Cargo.toml has a comment on each feature saying why it exists and what it pulls in.

`telemetry` and `otel` are two halves of one thing. `telemetry` is the recording API the crate's own
modules and your code call (`client_span`, `record_error`, gauges and counters). It is always compiled
and needs only `tracing`: without `otel` its spans are `Span::none()` and its metrics are dropped, at
next to no cost, so no call site needs a `#[cfg]`. `otel` is the exporter behind it (OTLP, the
OpenTelemetry SDK, the server layers), and it is the heavy dependency set you opt into.

## A service's `main`

A typical actix-web service:

```rust
use actix_web::{web, App};
use serde::Deserialize;

#[derive(Deserialize, Clone)]
struct AppConfig {
    #[serde(default)]
    server: hs_utils::config::ServerConfig,
    #[serde(default)]
    log: hs_utils::config::LogConfig,
    db: hs_utils::db::DbConfig,
    otel: hs_utils::otel::OtelConfig,
}

fn load() -> anyhow::Result<AppConfig> {
    Ok(serde_json::from_value(hs_utils::config::load_layered_value()?)?)
}

#[actix_web::main]
async fn main() -> anyhow::Result<()> {
    // `myservice healthcheck` probes the running server and exits.
    hs_utils::healthcheck::check_subcommand(load().map(|c| c.server.port).unwrap_or(3000));

    let cfg = load()?;
    let _otel = hs_utils::otel::init(&cfg.log.level, &cfg.otel)?; // or hs_utils::logging::init
    let pool = hs_utils::db::build_pool(&cfg.db).await?;
    let api_key = cfg.server.api_key.clone();

    hs_utils::server::run(cfg.server.port, move || {
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .wrap(hs_utils::middleware::ApiKey(api_key.clone()))
            .wrap(hs_utils::otel::actix_trace())
            .route("/healthcheck", web::get().to(|| async { "OK" }))
    })
    .await
}
```

---

## Modules

Short orientation for each module. The module-level docs on [docs.rs](https://docs.rs/hs-utils)
are the reference.

### `config`

**`load_layered_value()`** is the loader to use. It returns a `serde_json::Value` for you to
deserialise into your own config struct, built in this order:

1. The base file: `/app/config.json` if it exists, otherwise `config.json` in the working directory.
2. `${CONFIG_PATH:-/sandbox}/config.json`, deep-merged over the base when present. `CONFIG_PATH`
   names the overlay *directory*.
3. Environment overrides: `section__key__subkey=value` sets `section.key.subkey` (exact camelCase
   names, `__` as the separator).
4. Secret files: any string value starting `[SECRET]:` is replaced with the contents of the file it
   names. This runs last, so an environment override can be a `[SECRET]:` reference too.

```json
{ "db": { "password": "[SECRET]:/run/secrets/db_password" } }
```

Every scalar is then normalised to a string, so `3000` and `"3000"`, or `true` and `"true"`, read
the same. Deserialise non-string fields with the helpers, which accept either form:

```rust
#[serde(deserialize_with = "hs_utils::config::deser_u16_or_str")]
pub port: u16,
#[serde(default, deserialize_with = "hs_utils::config::deser_opt_bool_or_str")]
pub enabled: Option<bool>,
#[serde(default, deserialize_with = "hs_utils::config::deser_string_list")]
pub hosts: Vec<String>, // a JSON array, or "a,b,c" from an env var
```

Deserialisers: `deser_bool_or_str`, `deser_u8_or_str`, `deser_u16_or_str`, `deser_u32_or_str`,
`deser_i32_or_str`, `deser_i64_or_str`, `deser_f64_or_str`, the `deser_opt_*` form of each except
`u8` and `u16`, and `deser_string_list`.

The pieces are public for services that assemble config themselves: `load_layered_from`,
`deep_merge`, `apply_env_overrides`, `prepare_config`, `resolve_secrets`, `normalize_to_strings`.

Shared config types:
- `ServerConfig` (`port`, default 3000; `apiKey`, for `middleware::ApiKey`) and `LogConfig` (`level`,
  default `info`): the `server` and `log` blocks every service has.
- `BoltConfig` (`host`, `port` default 7687, `tls`, `username`, `password`, `graphName`): a Bolt graph
  connection.
- `DbConfig` / `DbSslConfig` (also re-exported from `db`), `DataServiceConfig` (`{ url, apiKey }` for a
  downstream service), and `SessionConfig` / `SessionRedisConfig` for the browser-session store.

Don't use the `config` crate for these files: it lowercases keys, which breaks camelCase fields.

### `db` (feature `db`)

```rust
let pool = hs_utils::db::build_pool(&cfg.db).await?;     // connects now; fails if it can't
let pool = hs_utils::db::build_lazy_pool(&cfg.db)?;      // connects on first query
```

`DbConfig` fields: `host`, `port` (string or number), `database`, `username`, `password`, `ssl`,
`minpool` (default 0), `maxpool` (default 3), `idletimeoutsecs` (close idle connections after this
long; default off), `slowqueryms` (log slower statements at WARN, without their bind values;
default 1000, `0` turns it off). `ssl` is `{ enabled, verify, caCertFile }`: enabled and verified
is `VerifyFull`, enabled and unverified is `Require`, otherwise `Prefer`. With `otel`, the pool
reports its connection counts as metrics.

### `healthcheck` (feature `healthcheck`)

A stdlib-only HTTP probe for a container `HEALTHCHECK`, so the image needs no curl. Call
`check_subcommand(default_port)` first thing in `main`. It does nothing unless the first argument
is `healthcheck`; then it requests `/healthcheck` and exits 0 on a 200, 1 otherwise.

```text
server healthcheck                  # localhost:<default_port>
server healthcheck deps             # /healthcheck?deps=true, for services that check their dependencies there
server healthcheck myhost 3000 deps
```

```dockerfile
HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/app/server", "healthcheck"]
```

`run(host, port, deps) -> bool` is the probe on its own.

### `logging`

`init(level)` installs a plain `tracing` fmt subscriber with an `EnvFilter` (`"info"`,
`"warn,sqlx=error"`); an invalid filter falls back to `info`. Services with the `otel` feature
call `otel::init` instead, which installs the same fmt layer.

### `otel` (feature `otel`)

```rust
let _otel = hs_utils::otel::init(&cfg.log.level, &cfg.otel)?; // inside the Tokio runtime; keep the guard
let router = router.layer(hs_utils::otel::axum_trace_layer()); // otel-axum
App::new().wrap(hs_utils::otel::actix_trace())                 // otel-actix
```

Exports the existing `tracing` spans and events over OTLP/HTTP, propagates W3C `traceparent` in
and out, and records request durations, in-flight counts, DB pool, session, pub/sub and
process/container resource metrics (CPU, memory, I/O, pressure stall). It is inert until
`otel.enabled` is true, so compiling the feature in changes nothing on its own.

```json
{
  "otel": {
    "enabled": "true",
    "endpoint": "https://api.honeycomb.io",
    "apiKey": "[SECRET]:/run/secrets/otel-api-key",
    "serviceName": "my-service",
    "environment": "preview",
    "sampleRatio": "1.0"
  }
}
```

Also: `level`, `metricsEnabled`, `metricsIntervalSecs`, `processMetrics`, `metricsDataset`, and
`apiKeyRequired` (set it false for an OpenTelemetry Collector that holds the key itself).
[`examples/otel-collector`](examples/otel-collector) has a Collector config.

### `telemetry`, `http_client` and `genai` (features `http-client`, `genai`)

- `telemetry::client_span(system, operation, peer)` with `record_error` / `record_outcome` gives
  your own outbound calls (SMTP, say) the same client span the crate's calls get. Name the
  operation, never the data: span names and attributes are published to the trace store.
- `http_client::send(request)`, or `.send_traced()` via the `SendTraced` trait, sends a reqwest 0.12
  request with a client span, a redacted URL and, with `otel`, an outbound `traceparent`.
- `genai::GenAiCall` records one span, log line and set of metrics per generative-AI call: tokens,
  time to first chunk, throughput, model and provider.
- `genai::record_completed(&Reported, &Usage)` records a call another process made and reported
  afterwards (a worker's model turn, posted to its controller): the same span, log line and token
  metrics, exported at the reporter's start time and duration. Its duration counts only when the
  reporter measured one.
- `telemetry::set_span_times(&span, start, end)` exports any span with the times you give it, for
  work this process learnt of afterwards, such as a job reported when it finished.

### `egress` (feature `egress`)

For a URL that came from a caller, a tenant's settings or a discovery document. `EgressPolicy::public_only()`
refuses loopback, private, link-local (cloud metadata included), carrier-grade NAT, multicast and
reserved addresses, in IPv4 and IPv6, and internal names.

```rust,ignore
let policy = EgressPolicy::public_only().allow_internal(&cfg.egress.allow_internal);
let web = policy.client(reqwest::Client::builder().timeout(TIMEOUT), 5)?; // at most 5 redirects
let resp = web.get(&req.url)?.send_traced_opaque().await?;
let body = egress::read_capped(resp, 5 * 1024 * 1024).await?;
```

- The client checks the URL, every address its name resolves to, and every redirect, and connects only to
  the addresses it checked. `egress::refusal_in(&err)` tells a refusal from a failed request.
- `refusal.message()` is fixed text that is safe to return to whoever sent the URL. Each refusal is already
  logged with its host, so you needn't log it again.
- The client ignores `HTTP_PROXY` and `HTTPS_PROXY` and sends no `Referer`. `max_redirects` of 0 returns
  the redirect itself, where reqwest's `Policy::limited(0)` is an error.
- `egress::EgressConfig` is the `egress` config block. `allow_internal` takes a comma-separated list of networks, addresses and host names, for a local
  stack (`minio,172.16.0.0/12`). An entry it can't read opens nothing and is logged as an error, so build
  the policy after logging has started. `::/0` opens everything, IPv4 included.
- The `caller-urls` Opengrep class fails a service that builds a reqwest client without the policy. It can't
  see another HTTP library, or an unguarded client passed to code that fetches such a URL.
- For a client that isn't reqwest, use `policy.parse(url)` and make `policy.resolve(host, port)` its resolver, so
  that a name is checked on every connection. Keep both: such a client connects to an address written in the URL
  without asking its resolver. With the AWS SDK, implement `aws_smithy_runtime_api::client::dns::ResolveDns`; it
  gives no port, so pass 0.

### `middleware` and `server` (feature `web`, actix-web)

- `middleware::timing()`: a request logger writing `METHOD /path → STATUS (X ms)`.
- `middleware::ApiKey(key)`: requires a matching `X-Api-Key` header and returns 401 otherwise. An
  empty key lets every request through, with one warning when the server starts.
- `middleware_axum::ApiKeyLayer::new(key)` (feature `web-axum`): the same check as a tower layer
  for axum controllers and MCP servers. It wraps the whole router and always lets
  `/healthcheck` through; `.allow_path(path)` adds a route that checks its own credential.
- `middleware::forwarded_for(req, prefix)`: the external base and full URL from
  `X-Forwarded-Proto/Port/Host`, falling back to the request itself.
- `server::run(port, factory)`: binds `0.0.0.0:port` and runs the app, so startup and shutdown
  behaviour lives in one place.

### `web_login` and `session_store` (feature `web-login`, axum)

Browser login by OAuth2 Authorization Code against an OIDC provider, with user data from Ory
Kratos and a cookie session. `web_login::gate` redirects unauthenticated requests to the provider
and handles the callback. The post-login destination is always reduced to an origin-relative path,
so it cannot be turned into an open redirect.

`session_store::build_session_store(&cfg.session)` builds the session store from config.
`session.store` is `postgres`, `redis` or `memory`. When set, a store that can't be built is a
startup error rather than a silent fall back to memory, because replica-local sessions log users
out behind a load balancer. `session.requiredAtBoot: false` lets a Postgres-backed service start
before its database is reachable. The returned `SessionSetup` also hands out locks and an event
bus built on the same backend.

### `lock` (features `lock`, `lock-postgres`, `lock-redis`)

Named locks across replicas for short critical sections, taken from `SessionSetup::locks()`:

```rust
let guard = locks.acquire("edit-secret", Duration::from_secs(5)).await?;
// ... read, change, write ...
guard.release().await;
```

Postgres uses session advisory locks, released if the holder's connection dies. Redis uses leases
(`LockManager::with_lease`, default 60 s), which must outlast the longest critical section. A
memory store gets in-process locks.

### `pubsub` (feature `pubsub`)

A typed `EventBus<E>` with `publish` and `subscribe`, fanning events out to every replica:
`PgEventBus` (Postgres `LISTEN/NOTIFY`), `RedisEventBus` (`pubsub-redis`) and `InMemoryEventBus`
(one process only). With `pubsub-axum`, `sse_stream(bus.subscribe())` serves the bus as an
`EventSource` stream.

### `mcp_auth` and `mcp_resource_server` (features `mcp-auth*`, `mcp-resource-server`)

Auth for hosting an MCP server behind OAuth 2.1. `mcp_auth` is an RFC 7591 dynamic client
registration proxy that forwards to the authorization server (Ory Hydra) and injects an audience
allowlist. `mcp_resource_server::apply_mcp_auth` returns the public router (RFC 9728 metadata,
optional `/register`) and the `AuthState` to layer onto the protected routes: JWT verification
with a JWKS cache, and Kratos-backed user resolution. `mcp-session-store` adds a shared rmcp
session store for running several replicas.

### `controller` (feature `controller`)

Building blocks for async-graphql controllers: `CoreConfig` / `CoreServices`, a per-request
`GqlContext`, shared output types, and resolver fragments to merge into your own schema with
`#[derive(MergedObject)]` (signed-in user, terms acceptance and, with `controller-payments`,
Stripe subscriptions). Each controller keeps its own state and schema.

### `hydra_bridge` and `avatar_hook` (features `consent-bridge`, `avatar-hook`, axum)

- `HydraBridge::new(cfg).router()`: the `/api/oauth/*` login, consent and logout provider routes a
  login UI drives for Ory Hydra, resolving the identity from Kratos and adding namespaced claims.
- `AvatarHook::new(cfg).router()`: `POST /api/hooks/post-flow`, a Kratos webhook that copies a
  social-login avatar into an image service and records its id on the identity.

Both are called before a session exists, so mount them on public paths.

---

## Releasing a new version

1. Bump `version` in `Cargo.toml` (any `cargo` command then refreshes `Cargo.lock`) and commit both.
2. Tag the commit `vX.Y.Z`, matching that version, and push the branch and the tag.
3. The `publish` workflow checks the tag matches `Cargo.toml`, runs the tests, and publishes to crates.io
   with crates.io trusted publishing (GitHub OIDC; no stored token).

Never move or re-push a tag, and never try to republish a version: crates.io versions are immutable. A
wrong release is fixed by the next patch.

## License

Copyright 2026 Hikari Systems.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this project except in compliance with the License. You may obtain a copy of the License in [LICENSE](LICENSE) or at <https://www.apache.org/licenses/LICENSE-2.0>.

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be licensed as above, without any additional terms or conditions.
