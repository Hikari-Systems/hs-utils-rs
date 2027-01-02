//! Architecture guards for hs-utils (ArchUnitRust, `archunit` dev-dependency).
//!
//! **Archetype: shared library.** hs-utils is not a container: every service links it, and most of
//! it sits behind cargo features so a data service that enables `db,web` compiles no axum, otel,
//! reqwest or redis. These rules pin that shape down:
//!
//! - **Feature confinement:** each heavy crate appears only in the modules of the feature that
//!   enables it, so a feature list can't silently start needing another crate.
//! - **Layering:** the foundation (config, telemetry, logging, genai, healthcheck, http_client) never
//!   depends on a feature module; the MCP resource server never depends on the controller kit.
//! - **Library hygiene (twelve-factor for a library):** no stdout, env reads only in `config.rs`,
//!   no filesystem writes, only `server.rs` binds a port, process-wide statics only in the telemetry
//!   infrastructure, and outbound HTTP only through `http_client` (`.send_traced()`).
//!
//! Plain `cargo test` runs these, locally and in CI (.github/workflows/ci.yml).
//! If a change trips a guard, fix the design, not the test; loosening a rule is a deliberate,
//! reviewed decision.

use archunit::{FileInfo, ImportKind, assert_passes, pattern, project_files};

/// The file's code before its first inline test module, without `//` lines. Test modules are
/// `#[cfg(test)] mod x {` or `#[cfg(all(test, feature = ".."))] mod x {`; a test module declared as
/// `mod x;` (its own file) does not cut the file.
fn production_source(file: &FileInfo) -> String {
    let c = &file.content;
    let mut cut = c.len();
    for marker in ["#[cfg(test)]", "#[cfg(all(test"] {
        let mut from = 0;
        while let Some(i) = c[from..].find(marker) {
            let at = from + i;
            let attr_end = c[at..].find(']').map(|e| at + e + 1).unwrap_or(c.len());
            let decl = c[attr_end..].trim_start().lines().next().unwrap_or("");
            if decl.trim_start_matches("pub(crate) ").trim_start_matches("pub ").starts_with("mod ") && decl.trim_end().ends_with('{') {
                cut = cut.min(at);
                break;
            }
            from = at + 1;
        }
    }
    c[..cut].lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
}

fn contains_none(file: &FileInfo, needles: &[&str]) -> bool {
    let src = production_source(file);
    needles.iter().all(|n| !src.contains(n))
}

/// Test-only source files (declared `#[cfg(test)] mod x;`), which may use any crate.
const TEST_FILES: &[&str] = &["src/otel/filter_state_tests.rs"];

mod feature_confinement {
    use super::*;

    /// `crate` may be used only by `allowed` files (plus test-only files).
    fn confined(krate: &str, allowed: &[&str]) {
        let mut except: Vec<&str> = allowed.to_vec();
        except.extend_from_slice(TEST_FILES);
        let rule = project_files()
            .in_path(pattern("src/**").except_all(except))
            .should_not()
            .depend_on_external_modules()
            .matching(krate);
        assert_passes!(rule);
    }

    /// Feature `db` (and the Postgres-backed stores built on it): sqlx only in the database files.
    #[test]
    fn sqlx_only_in_the_postgres_modules() {
        confined(
            "sqlx",
            &["src/db.rs", "src/session_store.rs", "src/lock.rs", "src/pubsub/mod.rs", "src/web_login_postgres.rs"],
        );
    }

    /// Features `web-login-redis`, `lock-redis`, `pubsub-redis`: redis only in their modules.
    #[test]
    fn redis_only_in_the_redis_modules() {
        confined("redis", &["src/lock.rs", "src/pubsub/mod.rs", "src/web_login_redis.rs"]);
    }

    /// Features `web`, `mcp-auth-actix`, `otel-actix`: actix only at the actix edge.
    #[test]
    fn actix_only_at_the_actix_edge() {
        let edge = ["src/middleware.rs", "src/server.rs", "src/mcp_auth/dcr_actix.rs", "src/otel/actix_layer.rs"];
        confined("actix_web", &edge);
        confined("actix_http", &edge);
        confined("actix_service", &edge);
    }

    /// axum / tower-http only in the axum-facing modules (resource server, web login, hooks, layers).
    #[test]
    fn axum_only_at_the_axum_edge() {
        let edge = [
            "src/avatar_hook.rs",
            "src/hydra_bridge.rs",
            "src/web_login.rs",
            "src/pubsub/mod.rs",
            "src/mcp_auth/dcr_axum.rs",
            "src/mcp_resource_server/**",
            "src/otel/axum_layer.rs",
            "src/middleware_axum.rs",
        ];
        confined("axum", &edge);
        confined("tower_http", &edge);
    }

    /// Features `controller`, `otel-graphql`: async-graphql only in the controller kit and its otel glue.
    #[test]
    fn graphql_only_in_the_controller_kit() {
        confined("async_graphql", &["src/controller/**", "src/graphql_otel.rs"]);
    }

    /// Feature `mcp-session-store`: rmcp only in the resource server.
    #[test]
    fn rmcp_only_in_the_resource_server() {
        confined("rmcp", &["src/mcp_resource_server/mod.rs", "src/mcp_resource_server/db_session_store.rs"]);
    }

    /// Feature `otel`: the OpenTelemetry stack only in otel/** and the traced HTTP client.
    #[test]
    fn opentelemetry_only_in_the_otel_infrastructure() {
        for k in ["opentelemetry", "opentelemetry_sdk", "opentelemetry_otlp", "tracing_opentelemetry", "rustls"] {
            confined(k, &["src/otel/**", "src/http_client.rs"]);
        }
    }

    /// JWT verification lives in the resource server; Stripe webhook HMAC in the payments module.
    #[test]
    fn crypto_crates_stay_where_they_are_used() {
        confined("jsonwebtoken", &["src/mcp_resource_server/**"]);
        for k in ["hmac", "sha2", "hex"] {
            confined(k, &["src/controller/payments/stripe.rs"]);
        }
    }

    /// Factor VI: no in-process cache crates. One named exception, a known finding:
    /// `kratos_resolver.rs` caches Kratos identity lookups in moka (per node). Follow-up: HIK-768.
    #[test]
    fn no_cache_crates_beyond_the_known_exception() {
        confined("moka", &["src/mcp_resource_server/kratos_resolver.rs"]);
        for k in ["lru", "cached", "quick_cache", "mini_moka", "lazy_static", "once_cell"] {
            confined(k, &[]);
        }
    }
}

mod layering {
    use super::*;

    /// Everything a feature adds. The foundation and the otel infrastructure never reach into these.
    const FEATURE_MODULES: &[&str] = &[
        "src/web_login.rs",
        "src/web_login_postgres.rs",
        "src/web_login_redis.rs",
        "src/session_store.rs",
        "src/lock.rs",
        "src/pubsub/**",
        "src/db.rs",
        "src/server.rs",
        "src/middleware.rs",
        "src/middleware_axum.rs",
        "src/avatar_hook.rs",
        "src/hydra_bridge.rs",
        "src/mcp_auth/**",
        "src/mcp_resource_server/**",
        "src/controller/**",
    ];

    const FOUNDATION: &[&str] =
        &["src/config.rs", "src/telemetry.rs", "src/logging.rs", "src/genai.rs", "src/healthcheck.rs", "src/http_client.rs", "src/egress.rs"];

    fn never_depends_on(subject: &str, targets: &[&str]) {
        for t in targets {
            let rule = project_files().in_path(subject).should_not().depend_on_files().in_path(*t);
            assert_passes!(rule);
        }
    }

    /// The foundation is what every feature builds on, so it never reaches back into one.
    #[test]
    fn foundation_never_depends_on_a_feature_module() {
        for f in FOUNDATION {
            never_depends_on(f, FEATURE_MODULES);
        }
    }

    /// Telemetry infrastructure (otel/**, graphql_otel.rs) observes features; it never calls into one.
    #[test]
    fn otel_never_depends_on_a_feature_module() {
        never_depends_on("src/otel/**", FEATURE_MODULES);
        never_depends_on("src/graphql_otel.rs", FEATURE_MODULES);
    }

    /// The MCP resource server and the DCR proxies are usable without the controller kit.
    #[test]
    fn mcp_modules_never_depend_on_the_controller_kit() {
        never_depends_on("src/mcp_resource_server/**", &["src/controller/**"]);
        never_depends_on("src/mcp_auth/**", &["src/controller/**", "src/mcp_resource_server/**"]);
    }

    /// Config is a leaf: it reads JSON, env and secret files and knows nothing else in the crate.
    #[test]
    fn config_is_a_leaf() {
        let rule = project_files()
            .in_file("src/config.rs")
            .should_not()
            .depend_on_files()
            .in_path(pattern("src/**").except("src/config.rs"));
        assert_passes!(rule);
    }

    /// No cycles, with two named, documented exceptions (each a finding, not a pattern to copy):
    /// - **The telemetry core** (`telemetry.rs`, `genai.rs`, `otel/mod.rs`, `otel/metrics.rs`,
    ///   `otel/procfs.rs`): `telemetry`'s always-compiled span/counter API forwards to `otel::metrics`
    ///   under `otel`, and `otel::metrics` reads `telemetry`/`genai` types. Untangling it means moving
    ///   the shared types into a leaf module, a change of its own.
    /// - **`mcp_resource_server/apply.rs` <-> `resource.rs`:** in production only apply -> resource; the
    ///   edge back is `resource.rs`'s inline tests calling `apply_mcp_auth`, which archunit counts.
    #[test]
    fn no_dependency_cycles() {
        let rule = project_files()
            .in_path(pattern("src/**").except_all([
                "src/telemetry.rs",
                "src/genai.rs",
                "src/otel/mod.rs",
                "src/otel/metrics.rs",
                "src/otel/procfs.rs",
                "src/mcp_resource_server/resource.rs",
            ]))
            .should()
            .have_no_cycles()
            .excluding_dependency_kinds([ImportKind::Mod, ImportKind::PubUse]);
        assert_passes!(rule);
    }
}

mod hygiene {
    use super::*;

    fn only_in(allowed: &[&str], needles: &'static [&'static str], what: &'static str) {
        let rule = project_files()
            .in_path(pattern("src/**").except_all(allowed.to_vec()))
            .should()
            .adhere_to(move |f: &FileInfo| contains_none(f, needles), what);
        assert_passes!(rule);
    }

    /// XI Logs: a library logs through `tracing`; the service decides where output goes.
    #[test]
    fn no_stdout() {
        only_in(&[], &["println!", "eprintln!", "print!(", "eprint!(", "dbg!("], "log via tracing, not stdout");
    }

    /// III Config: env is read only by the config loader (`__` overrides, `[SECRET]:`).
    #[test]
    fn env_access_only_in_config() {
        only_in(&["src/config.rs"], &["env::var", "env::vars", "env::var_os", "env::set_var"], "read env only in config.rs");
    }

    /// VI Stateless: a library never writes to the filesystem.
    #[test]
    fn no_filesystem_writes() {
        only_in(
            &[],
            &["fs::write", "File::create", "OpenOptions", "create_dir", "fs::remove", "fs::rename", "fs::copy"],
            "not write to the filesystem",
        );
    }

    /// Reads only where they are the point: config + secret files, the healthcheck's port probe
    /// config, and /proc for container metrics.
    #[test]
    fn filesystem_reads_only_where_they_belong() {
        only_in(
            &["src/config.rs", "src/healthcheck.rs", "src/otel/procfs.rs"],
            &["fs::read", "File::open", "read_to_string", "read_dir"],
            "read files only in config.rs, healthcheck.rs or otel/procfs.rs",
        );
    }

    /// VII Port binding: only `server.rs` (the actix server builder) binds; everything else is
    /// handed a router or pool by the service.
    #[test]
    fn only_the_server_builder_binds_a_port() {
        only_in(
            &["src/server.rs"],
            &["TcpListener::bind", "axum::serve", "HttpServer::new", "UdpSocket::bind"],
            "bind a listener only in server.rs",
        );
    }

    /// VI Stateless: process-wide state only in the telemetry infrastructure (the meter, its
    /// instrument registry, the path redactor and quiet-path settings, the filter thread-local).
    #[test]
    fn shared_statics_only_in_telemetry() {
        let rule = project_files()
            .in_path(pattern("src/**").except_all(["src/telemetry.rs", "src/otel/**"]))
            .should()
            .adhere_to(
                |f: &FileInfo| {
                    let src = production_source(f);
                    if src.contains("static mut") || src.contains("thread_local!") {
                        return false;
                    }
                    !src.lines().any(|l| {
                        let l = l.trim_start();
                        (l.starts_with("static ") || l.starts_with("pub static ") || l.starts_with("pub(crate) static "))
                            && ["Mutex", "RwLock", "OnceLock", "LazyLock", "HashMap", "RefCell", "Cell<"].iter().any(|t| l.contains(t))
                    })
                },
                "hold no process-wide mutable state outside telemetry.rs and otel/**",
            );
        assert_passes!(rule);
    }

    /// Every outbound call is a client span with traceparent: `.send()` only inside http_client.rs.
    #[test]
    fn outbound_http_only_through_http_client() {
        only_in(&["src/http_client.rs"], &[".send()"], "send HTTP through http_client (.send_traced())");
    }
}
