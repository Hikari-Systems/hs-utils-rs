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

// ── HTTP surface ──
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
