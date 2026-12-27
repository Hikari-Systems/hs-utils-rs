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
