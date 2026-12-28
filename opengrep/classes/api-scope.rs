fn paths(cfg: &mut web::ServiceConfig) {
    // ruleid: api-prefix-in-routes
    cfg.route("/api/thread", web::get().to(list));
    // ruleid: api-prefix-in-routes
    cfg.service(web::resource("/api/thread/{id}").route(web::get().to(get)));
    // ok: api-prefix-in-routes
    cfg.route("/thread", web::get().to(list));
    // ok: api-prefix-in-routes
    cfg.route("/apiary", web::get().to(list));
}
