fn answers() {
    // ruleid: missing-row-status
    HttpResponse::NotFound().finish();
    // ruleid: missing-row-status
    actix_web::error::ErrorNotFound("no such thread");
    // ok: missing-row-status
    HttpResponse::NoContent().finish();
}
