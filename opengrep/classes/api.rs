fn mounts(app: App, key: String) {
    // ruleid: api-routes-outside-key-scope
    app.configure(routes::configure);
    // ruleid: api-routes-outside-key-scope
    app.service(web::scope("/api").configure(routes::configure));
    // ok: api-routes-outside-key-scope
    app.service(web::scope("/api").wrap(ApiKey(key)).configure(routes::configure));
    // ok: api-routes-outside-key-scope
    app.service(web::scope("").wrap(hs_utils::middleware::ApiKey(key)).configure(routes::configure));
}

fn order(app: App, key: String) {
    // ruleid: route-after-empty-scope
    app.service(web::scope("").wrap(ApiKey(key)).configure(routes::configure)).route("/healthcheck", web::get().to(health));
    // ok: route-after-empty-scope
    app.route("/healthcheck", web::get().to(health)).service(web::scope("").wrap(ApiKey(key)).configure(routes::configure));
}

// ruleid: instrument-without-skip-all
#[tracing::instrument]
async fn bare(token: &str) {}

// ruleid: instrument-without-skip-all
#[tracing::instrument(name = "db.thread.get")]
async fn named(token: &str) {}

// ok: instrument-without-skip-all
#[tracing::instrument(skip_all, name = "db.thread.get", fields(db.system.name = "postgresql"))]
async fn quiet(token: &str) {}

fn limits(q: ListQuery) {
    // ruleid: unclamped-limit
    let a = q.limit.unwrap_or(50);
    // ok: unclamped-limit
    let b = q.limit.unwrap_or(50).clamp(1, 200);
    // ok: unclamped-limit
    let checked = q.limit.unwrap_or(50);
    if !(1..=200).contains(&checked) {
        return Err(bad_request());
    }
    // ok: unclamped-limit
    let c = clamp_limit(q.limit.unwrap_or(50));
}
