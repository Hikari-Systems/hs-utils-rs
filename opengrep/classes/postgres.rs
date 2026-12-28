// ruleid: naive-timestamp-in-row
#[derive(sqlx::FromRow)]
struct Naive {
    id: Uuid,
    created_at: Option<NaiveDateTime>,
}

// ok: naive-timestamp-in-row
#[derive(sqlx::FromRow)]
struct Aware {
    due: NaiveDate,
    created_at: DateTime<Utc>,
}

async fn ping(pool: &PgPool) {
    // ruleid: int-literal-decoded-as-i64
    sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(pool).await;
    // ok: int-literal-decoded-as-i64
    sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(pool).await;
    // ok: int-literal-decoded-as-i64
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM thread").fetch_one(pool).await;
}

async fn replay(pool: &PgPool) {
    // ruleid: conflict-do-nothing-fetch-one
    sqlx::query_as::<_, Row>("INSERT INTO event (id) VALUES ($1) ON CONFLICT (id) DO NOTHING RETURNING id")
        .bind(id)
        .fetch_one(pool)
        .await;
    // ok: conflict-do-nothing-fetch-one
    sqlx::query_as::<_, Row>("INSERT INTO event (id) VALUES ($1) ON CONFLICT (id) DO NOTHING RETURNING id")
        .bind(id)
        .fetch_optional(pool)
        .await;
}

fn locks() {
    // ruleid: join-locked-without-of
    let a = "SELECT t.id FROM task t JOIN owner o ON o.id = t.owner_id WHERE t.id = $1 FOR UPDATE";
    // ok: join-locked-without-of
    let b = "SELECT t.id FROM task t JOIN owner o ON o.id = t.owner_id WHERE t.id = $1 FOR UPDATE OF t";
    // ruleid: claim-without-skip-locked
    let c = "SELECT id FROM task WHERE state = 'queued' ORDER BY id LIMIT $1 FOR UPDATE";
    // ok: claim-without-skip-locked
    let one = "SELECT id FROM task WHERE owner = $1 ORDER BY id LIMIT 1 FOR UPDATE";
    // ok: claim-without-skip-locked
    let d = "SELECT id FROM task WHERE state = 'queued' ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED";
}

async fn whole_table(pool: &PgPool, id: Uuid) {
    // ruleid: write-without-where
    sqlx::query("UPDATE thread SET seen = true").execute(pool).await;
    // ruleid: write-without-where
    sqlx::query("DELETE FROM thread").execute(pool).await;
    // ok: write-without-where
    sqlx::query("DELETE FROM thread WHERE id = $1").bind(id).execute(pool).await;
    // ok: write-without-where
    sqlx::query("DELETE FROM \"thread\" WHERE id = $1").bind(id).execute(pool).await;
    // ok: write-without-where
    sqlx::query("INSERT INTO thread (id) VALUES ($1) ON CONFLICT (id) DO UPDATE SET seen = true").bind(id).execute(pool).await;
}

async fn locks(pool: &PgPool, tx: &mut Tx, id: Uuid) {
    // ruleid: transaction-lock-on-pool
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(1).execute(pool).await?;
    // ruleid: transaction-lock-on-pool
    sqlx::query_scalar("SELECT id FROM thread WHERE id = $1 FOR UPDATE").bind(id).fetch_one(&state.pool).await?;
    // ok: transaction-lock-on-pool
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(1).execute(&mut **tx).await?;
}

async fn empty_on_error(pool: &PgPool) -> Result<Vec<Thread>> {
    // ruleid: database-error-read-as-empty
    let rows = sqlx::query_as("SELECT id FROM thread").fetch_all(pool).await.unwrap_or_default();
    // ok: database-error-read-as-empty
    let first = sqlx::query_as("SELECT id FROM thread LIMIT 1").fetch_optional(pool).await?.unwrap_or_default();
    Ok(rows)
}
