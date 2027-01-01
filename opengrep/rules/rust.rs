// Fixtures for rust.yml: `opengrep test` checks that each `ruleid` line is
// reported and each `ok` line isn't. Never compiled.

// ── SQL ──
async fn dynamic_sql(id: &str, order: &str, built: String) {
    // ruleid: sqlx-dynamic-sql
    sqlx::query(&format!("SELECT 1 WHERE id = '{id}'"));
    // ruleid: sqlx-dynamic-sql
    sqlx::query(sqlx::AssertSqlSafe(id));
    // ruleid: sqlx-dynamic-sql
    sqlx::query(AssertSqlSafe(built));
    // ruleid: sqlx-dynamic-sql
    sqlx::query_as::<_, Thread>(AssertSqlSafe(format!("SELECT {THREAD_COLUMNS} FROM thread ORDER BY {order}")));
    // ruleid: sqlx-dynamic-sql
    sqlx::query_as::<_, Thread>(AssertSqlSafe(format!("SELECT {THREAD_COLUMNS} FROM {}", id)));
    // ruleid: sqlx-dynamic-sql
    sqlx::query_scalar::<_, i64>(&format!("SELECT count(1) FROM {id}"));
    // ok: sqlx-dynamic-sql
    sqlx::query("SELECT 1 WHERE id = $1").bind(id);
    // ok: sqlx-dynamic-sql
    sqlx::query_as::<_, Thread>(AssertSqlSafe(format!("SELECT {THREAD_COLUMNS} FROM thread WHERE id = $1"))).bind(id);
    // ok: sqlx-dynamic-sql
    sqlx::query_as::<_, Thread>(&format!("SELECT {THREAD_COLUMNS} FROM thread WHERE id = $1")).bind(id);
}

fn constants_only(id: &str) {
    // ok: sqlx-dynamic-sql
    sqlx::query(AssertSqlSafe(format!("SELECT {} FROM thread WHERE tags = '{{}}' AND id = $1", message::COLUMNS))).bind(id);
    let list = format!("SELECT {THREAD_COLUMNS} FROM thread");
    // ok: sqlx-dynamic-sql
    sqlx::query(AssertSqlSafe(list));
    let one = format!("SELECT {THREAD_COLUMNS} FROM thread WHERE id = '{id}'");
    // ruleid: sqlx-dynamic-sql
    sqlx::query(AssertSqlSafe(one));
}

fn comment_inside_format(id: &str) {
    // ok: sqlx-dynamic-sql
    sqlx::query(AssertSqlSafe(format!(
        // Every column, in the struct's order.
        "SELECT {THREAD_COLUMNS} FROM thread WHERE id = $1"
    ))).bind(id);
}

#[cfg(test)]
mod throwaway_database {
    async fn create(admin: &PgPool, name: &str) {
        // ok: sqlx-dynamic-sql
        sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(admin).await.unwrap();
    }
}

fn select_star() {
    // ruleid: sqlx-select-star
    sqlx::query_as::<_, Thread>("SELECT * FROM thread");
    // ruleid: sqlx-select-star
    sqlx::query_as::<_, Thread>("SELECT t.* FROM thread t");
    // ruleid: sqlx-select-star
    sqlx::query_as::<_, Thread>("INSERT INTO thread (id) VALUES ($1) RETURNING *");
    // ok: sqlx-select-star
    sqlx::query_as::<_, Thread>("SELECT id, title FROM thread");
    // ok: sqlx-select-star
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM thread");
}

fn compile_time_macro(id: Uuid) {
    // ruleid: sqlx-compile-time-macro
    sqlx::query_as!(Thread, "SELECT id FROM thread WHERE id = $1", id);
    // ok: sqlx-compile-time-macro
    sqlx::query_as::<_, Thread>("SELECT id FROM thread WHERE id = $1").bind(id);
}

async fn never_committed(pool: &PgPool) -> Result<()> {
    // ruleid: sqlx-transaction-never-committed
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM thread").execute(&mut *tx).await?;
    Ok(())
}

async fn committed(pool: &PgPool) -> Result<()> {
    // ok: sqlx-transaction-never-committed
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM thread").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn committed_last(pool: &PgPool) -> Result<()> {
    // ok: sqlx-transaction-never-committed
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM thread").execute(&mut *tx).await?;
    tx.commit().await.map_err(Into::into)
}

async fn committed_in_match(pool: &PgPool) -> Result<Outcome> {
    // ok: sqlx-transaction-never-committed
    let mut tx = pool.begin().await?;
    match insert(&mut tx).await {
        Ok(row) => {
            tx.commit().await?;
            Ok(Outcome::Written(row))
        }
        Err(e) => Err(e.into()),
    }
}

// ruleid: debug-on-secret-struct
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Leaky {
    pub region: String,
    pub secret_access_key: Option<String>,
}

// ruleid: debug-on-secret-struct
#[derive(Debug, Clone)]
pub struct LeakyStripe {
    pub publishable_key: String,
    pub secret_key: String,
}

// ruleid: debug-on-secret-struct
#[derive(Debug, Clone)]
pub struct LeakyTelephony {
    pub account_id: String,
    pub auth_token: String,
}

// ruleid: debug-on-secret-struct
#[derive(Debug, Clone)]
pub struct LeakyPkce {
    pub state: String,
    pub code_verifier: String,
}

// ok: debug-on-secret-struct
#[derive(Debug, Serialize)]
pub struct NameOfASecret {
    pub secret_arn: String,
    pub secret_key: String,
}

// ok: debug-on-secret-struct
#[derive(Deserialize)]
pub struct NoDebug {
    pub secret_access_key: Option<String>,
}

// ok: debug-on-secret-struct
#[derive(Debug, Deserialize)]
pub struct NothingSecret {
    pub region: String,
    pub password_min_length: u32,
}

#[derive(sqlx::FromRow)]
struct JsonColumns {
    // ruleid: sqlx-json-on-option
    #[sqlx(json)]
    metadata: Option<Value>,
    // ok: sqlx-json-on-option
    #[sqlx(json(nullable))]
    settings: Option<Settings>,
    // ok: sqlx-json-on-option
    #[sqlx(json)]
    required: Settings,
}

async fn second_connection(pool: &PgPool, id: Uuid) -> Result<()> {
    // ruleid: pool-used-during-transaction
    let mut tx = pool.begin().await?;
    let row = load(pool, id).await?;
    save(&mut *tx, row).await?;
    tx.commit().await?;
    Ok(())
}

async fn one_connection(pool: &PgPool, id: Uuid) -> Result<()> {
    // ok: pool-used-during-transaction
    let mut tx = pool.begin().await?;
    let row = load(&mut *tx, id).await?;
    tx.commit().await?;
    notify(pool, row).await?;
    Ok(())
}

async fn update_one(pool: &PgPool, id: Uuid) -> Result<Option<Thread>> {
    // ruleid: update-returning-fetch-one
    let a = sqlx::query_as::<_, Thread>("UPDATE thread SET seen = true WHERE id = $1 RETURNING id").bind(id).fetch_one(pool).await?;
    // ok: update-returning-fetch-one
    let b = sqlx::query_as::<_, Thread>("UPDATE thread SET seen = true WHERE id = $1 RETURNING id").bind(id).fetch_optional(pool).await?;
    Ok(b)
}

const RENAME: &str = "UPDATE thread SET title = $2 WHERE id = $1 RETURNING id"
    ;

async fn count(pool: &PgPool) -> Result<i64> {
    // ok: update-returning-fetch-one
    sqlx::query_scalar("SELECT count(*) FROM thread").fetch_one(pool).await
}

// ── HTTP surface ──
fn schemas(state: AppState) {
    // ruleid: graphql-schema-without-limits
    Schema::build(Query, Mutation, EmptySubscription).data(state).finish();
    // ok: graphql-schema-without-limits
    Schema::build(Query, Mutation, EmptySubscription).data(state).limit_depth(20).limit_complexity(500).finish();
    // ok: graphql-schema-without-limits
    Schema::build(Query, Mutation, EmptySubscription).finish();
}

fn graphql_unbounded() -> Router {
    // ruleid: graphql-route-without-body-limit
    Router::new().route("/graphql", post(graphql::graphql_handler)).layer(DefaultBodyLimit::max(N))
}

fn graphql_bounded() -> Router {
    // ok: graphql-route-without-body-limit
    Router::new().route("/graphql", post(graphql::graphql_handler)).layer(RequestBodyLimitLayer::new(N))
}

fn redirect_by_prefix(q: DestQuery) -> Response {
    match q.dest_uri.as_deref() {
        // ruleid: unchecked-redirect-target
        Some(d) if d.starts_with('/') => Redirect::to(d).into_response(),
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

fn redirect_stored(q: DestQuery, base_url: &str) {
    // ruleid: unchecked-redirect-target
    let url = format!("{base_url}{}", q.dest_uri.as_deref().unwrap_or(""));
    // ruleid: unchecked-redirect-target
    let state = json!({ "redirect_uri": q.redirect_uri });
}

fn redirect_checked(q: DestQuery) -> Response {
    // ok: unchecked-redirect-target
    let dest = same_origin_path(q.dest_uri.as_deref());
    Redirect::to(&dest).into_response()
}

fn prefix_without_redirect(path: &str) -> bool {
    // ok: unchecked-redirect-target
    if path.starts_with('/') { true } else { false }
}

fn verify_open(signing_secret: &str) -> bool {
    // ruleid: verifier-fails-open
    if signing_secret.is_empty() {
        return true;
    }
    check(signing_secret)
}

fn verify_default(cfg: &Config) {
    // ruleid: verifier-fails-open
    let t = cfg.verify_token.clone().unwrap_or_else(|| "verify-token".to_string());
}

fn verify_closed(signing_secret: &str) -> bool {
    // ok: verifier-fails-open
    if signing_secret.is_empty() {
        return false;
    }
    check(signing_secret)
}

impl Tools {
    // ruleid: mcp-tool-without-annotations
    #[tool(description = "Deletes a tag (for good)")]
    async fn delete_tag(&self) {}
    // ok: mcp-tool-without-annotations
    #[tool(description = "Lists tags", annotations(read_only_hint = true))]
    async fn list_tags(&self) {}
}

fn empty_scope_behind_the_key(cfg: &mut web::ServiceConfig, key: String) {
    // ok: actix-empty-scope
    cfg.service(web::scope("").wrap(ApiKey(key)).configure(routes));
}

fn empty_scope(cfg: &mut web::ServiceConfig) {
    // ruleid: actix-empty-scope
    cfg.service(web::scope(""));
    // ok: actix-empty-scope
    cfg.service(web::scope("/api"));
}

fn wildcard_first(cfg: &mut web::ServiceConfig) {
    // ruleid: actix-literal-route-after-wildcard
    cfg.route("/thread/{id}", web::get().to(get))
        .route("/thread/draft", web::get().to(draft));
}

fn literal_first(cfg: &mut web::ServiceConfig) {
    // ok: actix-literal-route-after-wildcard
    cfg.route("/thread/draft", web::get().to(draft))
        .route("/thread/{id}", web::get().to(get));
}

fn other_method_or_depth(cfg: &mut web::ServiceConfig) {
    // ok: actix-literal-route-after-wildcard
    cfg.route("/thread/{id}", web::get().to(get))
        .route("/thread/draft", web::post().to(draft))
        .route("/thread/byUser/{id}", web::get().to(by_user));
}

fn wildcard_first_below_a_parameter(cfg: &mut web::ServiceConfig) {
    // ruleid: actix-literal-route-after-wildcard
    cfg.route("/user/{id}/thread/{thread_id}", web::get().to(get))
        .route("/user/{id}/thread/draft", web::get().to(draft));
}

fn cors() {
    // ruleid: permissive-cors
    let any = Cors::permissive();
    // ok: permissive-cors
    let some = Cors::default().allowed_origin(origin);
}

// ── Panics and async ──
fn panics(v: Option<u8>) {
    // ruleid: unwrap-outside-tests
    v.unwrap();
    // ruleid: unwrap-outside-tests
    todo!();
    // ok: unwrap-outside-tests
    v.expect("set by the caller");
    // ok: unwrap-outside-tests
    v.unwrap_or_default();
    // ok: unwrap-outside-tests
    let g = shared.lock().unwrap();
}

fn fixed_literals() {
    // ok: unwrap-outside-tests
    Regex::new(r"^\d+$").unwrap();
    // ok: unwrap-outside-tests
    "mcp-session-id".parse().unwrap();
    // ruleid: unwrap-outside-tests
    Regex::new(&given).unwrap();
}

fn cut(body: &str) -> String {
    // ruleid: string-sliced-at-byte-length
    if body.len() > 500 { format!("{}…", &body[..500]) } else { body.to_string() }
}

fn cut_safely(body: &str) -> String {
    // ok: string-sliced-at-byte-length
    if body.len() > 500 { body.chars().take(500).collect() } else { body.to_string() }
}

async fn upload(mut form: Multipart) -> Result<()> {
    // ruleid: stream-error-ends-loop
    while let Ok(Some(field)) = form.next_field().await {
        keep(field);
    }
    // ok: stream-error-ends-loop
    while let Some(field) = form.next_field().await? {
        keep(field);
    }
    Ok(())
}

async fn join_all(mut set: JoinSet<u8>) {
    // ruleid: joinset-loop-stops-on-panic
    while let Some(Ok(x)) = set.join_next().await {
        keep(x);
    }
    // ok: joinset-loop-stops-on-panic
    while let Some(r) = set.join_next().await {
        keep(r);
    }
}

async fn run_child(d: Duration) {
    // ruleid: child-timeout-without-kill-on-drop
    timeout(d, Command::new("ffmpeg").arg("-i").output()).await;
    // ok: child-timeout-without-kill-on-drop
    timeout(d, Command::new("ffmpeg").arg("-i").kill_on_drop(true).output()).await;
}

struct Graph {
    // ruleid: redis-stored-multiplexed-connection
    conn: redis::aio::MultiplexedConnection,
    // ok: redis-stored-multiplexed-connection
    managed: redis::aio::ConnectionManager,
}

fn redis_config() {
    // ruleid: redis-timeout-disabled
    AsyncConnectionConfig::new().set_response_timeout(None);
    // ok: redis-timeout-disabled
    AsyncConnectionConfig::new().set_response_timeout(Some(D));
}

async fn aws_error(c: &aws_sdk_s3::Client) -> Result<()> {
    // ruleid: aws-sdk-error-display
    c.head_bucket().send().await.map_err(|e| anyhow!("{}", e.into_service_error()))?;
    Ok(())
}

async fn aws_error_in_full(c: &aws_sdk_s3::Client) -> Result<()> {
    // ok: aws-sdk-error-display
    c.head_bucket().send().await.map_err(|e| anyhow!("{}", DisplayErrorContext(&e)))?;
    Ok(())
}

fn decode_rows(rows: Vec<Value>) -> Result<Vec<Row>> {
    // ruleid: rows-dropped-on-decode-error
    let some: Vec<Row> = rows.iter().cloned().filter_map(|v| serde_json::from_value(v).ok()).collect();
    // ok: rows-dropped-on-decode-error
    rows.into_iter().map(|v| Ok(serde_json::from_value(v)?)).collect()
}

async fn blocks() {
    // ruleid: blocking-call-in-async
    std::thread::sleep(D);
    // ruleid: blocking-call-in-async
    let s = std::fs::read_to_string("x");
    // ok: blocking-call-in-async
    tokio::time::sleep(D).await;
    // ok: blocking-call-in-async
    tokio::task::spawn_blocking(move || std::fs::read_to_string("x")).await;
}

async fn lock_across_await(m: &Mutex<u8>) {
    // ruleid: std-lock-held-across-await
    let g = m.lock().expect("poisoned");
    fetch().await;
}

async fn lock_dropped(m: &Mutex<u8>) {
    // ok: std-lock-held-across-await
    let g = m.lock().expect("poisoned");
    drop(g);
    fetch().await;
}

async fn tokio_lock(m: &tokio::sync::Mutex<u8>) {
    // ok: std-lock-held-across-await
    let g = m.lock().await;
    fetch().await;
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

// ── Secrets ──
fn compares(stored_hmac: &[u8], got: &[u8], api_key: &str, given: &str, name: &str) {
    // ruleid: non-constant-time-secret-compare
    if stored_hmac == got {}
    // ruleid: non-constant-time-secret-compare
    if given != self.api_key {}
    // ruleid: non-constant-time-secret-compare
    if api_key.as_bytes() == given.as_bytes() {}
    // ok: non-constant-time-secret-compare
    if name == given {}
    // ok: non-constant-time-secret-compare
    if api_key.len() == 32 {}
}

fn header_then_equals(req: &Request, key: &str) -> bool {
    // ruleid: api-key-header-compared-with-equals
    let given = req.headers().get("X-Api-Key").and_then(|v| v.to_str().ok()).unwrap_or("");
    given == key
}

fn header_equals_some(req: &Request, key: &str) -> bool {
    // ruleid: api-key-header-compared-with-equals
    req.headers().get("X-Api-Key").and_then(|v| v.to_str().ok()) == Some(key)
}

fn header_constant_time(req: &Request, key: &str) -> bool {
    // ok: api-key-header-compared-with-equals
    let given = req.headers().get("X-Api-Key").and_then(|v| v.to_str().ok()).unwrap_or("");
    ct_eq(given.as_bytes(), key.as_bytes())
}

fn random_ids(b: &mut [u8]) -> Result<()> {
    // ruleid: rng-failure-ignored
    getrandom::fill(b).unwrap_or_default();
    // ruleid: rng-failure-ignored
    let _ = getrandom::fill(b);
    // ok: rng-failure-ignored
    getrandom::fill(b)?;
    Ok(())
}

fn nonces() {
    // ruleid: fixed-aead-nonce
    let a = Nonce::default();
    // ruleid: fixed-aead-nonce
    let b = Nonce::from_slice(b"unique nonce");
    // ruleid: fixed-aead-nonce
    let c = Nonce::from([0u8; 12]);
    // ok: fixed-aead-nonce
    let d = Nonce::generate();
}

fn rngs() {
    // ruleid: non-crypto-rng
    let a = StdRng::seed_from_u64(7);
    // ok: non-crypto-rng
    let b = rand::rng();
}

#[cfg(test)]
mod tests {
    #[test]
    fn tests_may_unwrap() {
        // ok: unwrap-outside-tests
        parse("1").unwrap();
    }
}

#[cfg(all(test, feature = "db"))]
pub(crate) mod test_support {
    fn any_test_module_name_counts() {
        // ok: unwrap-outside-tests
        parse("1").unwrap();
    }
}

fn after_a_test_module(v: Option<u8>) {
    // ruleid: unwrap-outside-tests
    v.unwrap();
}
