async fn handler(e: sqlx::Error) {
    // ruleid: raw-error-in-response
    find().await.map_err(actix_web::error::ErrorInternalServerError);
    // ruleid: raw-error-in-response
    HttpResponse::BadRequest().body(e.to_string());
    // ruleid: raw-error-in-response
    HttpResponse::InternalServerError().body(format!("query failed: {e}"));
    // ok: raw-error-in-response
    HttpResponse::InternalServerError().finish();
    // ok: raw-error-in-response
    HttpResponse::BadRequest().body("id must be a UUID");
}
