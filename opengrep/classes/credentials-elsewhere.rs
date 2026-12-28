// ruleid: credential-in-row
#[derive(sqlx::FromRow)]
struct Leaky {
    id: Uuid,
    api_key: String,
}

// ok: credential-in-row
#[derive(sqlx::FromRow)]
struct Reference {
    id: Uuid,
    access_key_id: String,
    api_key_secret_id: Uuid,
}
