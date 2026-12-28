// Fixtures for hs-utils-usage.yml. Never compiled.

async fn hand_built_pool(url: &str, cfg: &AppConfig) -> Result<()> {
    // ruleid: hand-built-pg-pool
    let a = PgPool::connect(url).await?;
    // ruleid: hand-built-pg-pool
    let b = sqlx::postgres::PgPoolOptions::new().connect(url).await?;
    // ok: hand-built-pg-pool
    let c = build_pool(&cfg.db).await?;
    Ok(())
}

fn wrong_loader() {
    // ruleid: config-crate
    config::Config::builder();
    // ok: config-crate
    config::load();
}

fn swallowed_overlay(path: &str, mut root: Value) {
    if let Ok(text) = std::fs::read_to_string(path) {
        // ruleid: swallowed-config-error
        if let Ok(overlay) = serde_json::from_str::<Value>(&text) {
            deep_merge(&mut root, overlay);
        }
    }
}

fn swallowed_in_a_let_chain(path: &str, mut root: Value) {
    // ruleid: swallowed-config-error
    if let Ok(text) = std::fs::read_to_string(path)
        && let Ok(overlay) = serde_json::from_str::<Value>(&text)
    {
        deep_merge(&mut root, overlay);
    }
}

fn secrets_first(mut root: Value) {
    // ruleid: prepare-config-before-env-overrides
    hs_utils::config::prepare_config(&mut root);
    hs_utils::config::apply_env_overrides(&mut root);
}

fn secrets_last(mut root: Value) {
    // ok: prepare-config-before-env-overrides
    hs_utils::config::apply_env_overrides(&mut root);
    hs_utils::config::prepare_config(&mut root);
}

fn telemetry(cfg: &AppConfig) -> Result<()> {
    // ruleid: otel-guard-dropped
    let _ = hs_utils::otel::init(&cfg.log.level, &cfg.otel)?;
    // ok: otel-guard-dropped
    let _otel = hs_utils::otel::init(&cfg.log.level, &cfg.otel)?;
    Ok(())
}

fn open_route(key: String) -> Router {
    // ruleid: route-added-after-api-key-layer
    Router::new().route("/a", get(a)).layer(ApiKeyLayer::new(key).allow_path("/hook")).route("/b", get(b))
}

fn guarded_routes(key: String) -> Router {
    // ok: route-added-after-api-key-layer
    Router::new().route("/a", get(a)).route("/b", get(b)).layer(ApiKeyLayer::new(key))
}

fn guarded_nest(key: String, inner: Router) -> Router {
    // ok: route-added-after-api-key-layer
    Router::new().nest("/api", inner.layer(ApiKeyLayer::new(key))).route("/public", get(b))
}

fn clients() -> Result<()> {
    // ruleid: http-client-without-timeout
    reqwest::Client::new();
    // ruleid: http-client-without-timeout
    reqwest::Client::builder().user_agent("x").build()?;
    // ok: http-client-without-timeout
    reqwest::Client::builder().user_agent("x").timeout(D).build()?;
    // ok: http-client-without-timeout
    reqwest::Client::builder().read_timeout(D).build()?;
    Ok(())
}

async fn opaque(c: &reqwest::Client, url: &str) -> Result<()> {
    // ruleid: opaque-url-in-error
    c.get(url).send_traced_opaque().await?;
    // ruleid: opaque-url-in-error
    c.get(url).send_traced_opaque().await.map_err(|e| anyhow!("{e}"))?;
    // ok: opaque-url-in-error
    c.get(url).send_traced_opaque().await.map_err(reqwest::Error::without_url)?;
    Ok(())
}

// The passing case is a file that names the telemetry type, so it can't be shown here.
async fn unmeasured(client: &Client) {
    // ruleid: model-call-without-genai-telemetry
    client.converse().model_id("m").send().await;
}

fn reported_overlay(path: &str, mut root: Value) -> Result<()> {
    if let Ok(text) = std::fs::read_to_string(path) {
        // ok: swallowed-config-error
        let overlay: Value = serde_json::from_str(&text)?;
        deep_merge(&mut root, overlay);
    }
    Ok(())
}

fn serve() {
    // ruleid: direct-http-server
    HttpServer::new(|| App::new());
    // ok: direct-http-server
    hs_utils::server::run(3000, || App::new());
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_test_may_build_a_pool_that_never_connects() {
        // ok: hand-built-pg-pool
        let pool = PgPoolOptions::new().connect_lazy("postgres://u:p@127.0.0.1:1/none");
    }
}
