async fn exposed() {
    // ruleid: server-without-path-redactor
    hs_utils::server::run(cfg, app).await;
}

async fn redacted() {
    hs_utils::otel::set_path_redactor(routes::redact_path);
    // ok: server-without-path-redactor
    hs_utils::server::run(cfg, app).await;
}
