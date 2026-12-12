//! Span builders shared by everything in this crate that calls out — HTTP,
//! redis, Postgres locks and pub/sub — and by services that want their own
//! client calls (SMTP, say) to look the same.
//!
//! Always compiled: these are plain `tracing` spans, which cost next to
//! nothing without a subscriber that wants them. The `otel` feature is what
//! exports them (and injects `traceparent` into outbound HTTP); without it they
//! are still visible to the fmt layer's span context.
//!
//! # A client span for a call this crate does not make
//!
//! ```rust,ignore
//! use tracing::Instrument;
//! let span = hs_utils::telemetry::client_span("smtp", "send", &relay_host);
//! let res = mailer.send(message).instrument(span.clone()).await;
//! if let Err(e) = &res { hs_utils::telemetry::record_error(&span, e); }
//! ```
//!
//! **Name the operation, never the data.** `operation` and `peer` become the
//! span name and an attribute; a recipient address, a redis key or a SQL
//! literal there is published to the trace store and mints one span name per
//! value.

// The crate-private helpers here are called from modules behind other features
// (`http-client`, `web-login-redis`, `pubsub`, `db`, `otel`); which of them are
// live depends on the feature set, so dead-code analysis of any one build is
// noise. Public items are unaffected.
#![allow(dead_code)]

/// Cap for attacker-controlled string attributes. Honeycomb charges per
/// span and truncates anyway; an unbounded `User-Agent` is free inbound
/// bytes turned into billable outbound ones.
pub(crate) const MAX_ATTR_LEN: usize = 256;

/// The build-time gate on span emission: `true` only with feature `otel`.
///
/// Every span this crate builds checks it, so a build without `otel` emits no
/// spans at all — not to an exporter, and not to stdout's span context either.
/// The builders (`client_span`, `client_span_at`, the outbound HTTP span, the
/// GraphQL and login spans, `genai::GenAiCall`) stay callable in every build
/// and hand back `Span::none()`, on which `record` and `instrument` do
/// nothing; consumers need no `#[cfg]` of their own. Log events are not
/// gated: they go to stdout at the log level, as ever. Metrics have their own
/// no-op facade below.
pub const EMIT_SPANS: bool = cfg!(feature = "otel");

pub(crate) const REDACTED: &str = "<redacted>";

pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    // Do not split a UTF-8 code point.
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Record which query parameters were present, never their values.
///
/// `?a=1&b` becomes `a=<redacted>&b=<redacted>`.
///
/// This span wraps whole routers, so it sees every query string the service
/// will ever receive — including the OAuth2 callback, where the provider
/// puts `code` and `state`. **An authorization code is a single-use
/// credential exchangeable for tokens, and spans leave the building**: they
/// land in a third-party store with long retention. Recording the raw query
/// published that credential to Honeycomb for every service that mounts a
/// callback under this layer.
///
/// Redacting *every* value was chosen over the two obvious alternatives,
/// because both fail open:
///
/// * A **deny-list** (`code`, `token`, `secret`, …) leaks the next sensitive
///   parameter anyone adds, silently, and the failure is invisible until
///   someone reads a trace.
/// * An **allow-list** fails safe on secrets but has to be maintained per
///   service, and this is a shared layer with no idea what its host routes.
///
/// Keeping the names preserves nearly all the debugging value — "was `state`
/// present?", "did the client send a filter?" — at no risk. If a service
/// genuinely needs a value, it should record that field itself, at the
/// handler, where the type is known and the decision is visible in review.
pub(crate) fn redact_query(query: Option<&str>) -> String {
    let Some(q) = query.filter(|q| !q.is_empty()) else {
        return String::new();
    };
    let mut out = String::with_capacity(q.len().min(MAX_ATTR_LEN));
    for (i, pair) in q.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        // A bare token — `?sometoken` with no `=` — carries no name to keep
        // and could itself be a secret, so it is replaced whole. Splitting
        // on `=` and treating the left side as a "name" would echo exactly
        // such a token verbatim, which is how a fail-safe design fails open.
        match pair.split_once('=') {
            Some((name, _)) if !name.is_empty() => {
                out.push_str(name);
                out.push('=');
                out.push_str(REDACTED);
            }
            _ => out.push_str(REDACTED),
        }
        // Parameter *names* are attacker-supplied too; bound the result.
        if out.len() >= MAX_ATTR_LEN {
            return truncate(&out, MAX_ATTR_LEN);
        }
    }
    out
}

/// Span name of every inbound request span, whichever framework made it; the
/// span-metrics layer keys on it.
pub(crate) const SERVER_SPAN: &str = "http.server";

/// Span name of an outbound HTTP request; the span-metrics layer keys on it.
pub(crate) const HTTP_CLIENT_SPAN: &str = "http.client";

/// Span name of any other outbound call made through [`client_span`].
pub(crate) const CLIENT_SPAN: &str = "client";

/// Name of every GenAI span (`genai::GenAiCall`); the span-metrics layer keys
/// on it. It must match the literal in `GenAiCall::start` (a span name has to
/// be a literal). Here rather than in `genai` so `otel` builds without it.
#[cfg_attr(not(feature = "otel"), allow(dead_code))]
pub(crate) const GENAI_SPAN: &str = "gen_ai";

/// Systems whose calls are database calls in the semantic conventions, so
/// they also get `db.system.name` / `db.operation.name`.
const DB_SYSTEMS: &[&str] = &["redis", "postgresql"];

/// A client span for one call to an external system: `{system} {operation}`,
/// e.g. `redis GET`, `postgresql pg_try_advisory_lock`, `smtp send`.
///
/// `system` and `operation` must be low-cardinality constants: they are the
/// span name. `peer` is the host (or logical name) called; it is capped in
/// length. Record a failure with [`record_error`]; the span's duration is the
/// call's, and with `otel` metrics on it feeds `hs.client.operation.duration`.
///
/// Two optional fields can be recorded on it afterwards:
/// * `client.target` — what was operated on, when that is a name from code (a
///   lock name, a pub/sub channel). Span attribute only; never a metric label.
/// * `client.outcome` — `ok`, `error`, or a domain answer such as `busy`. It is
///   a metric label, so keep it to a handful of values. [`record_outcome`]
///   sets it.
///
/// A failed call's detail goes on with [`record_failure`]: `error.type`,
/// `http.response.status_code` and the status message (`otel.status_description`).
/// Span attributes only; none of them is a metric label.
pub fn client_span(system: &str, operation: &str, peer: &str) -> tracing::Span {
    client_span_at(tracing::Level::INFO, system, operation, peer)
}

/// [`client_span`] at `level`. For a call that waits by design — an SQS
/// `ReceiveMessage` long poll, a blocking `BRPOP` — whose duration is the wait,
/// not the far end's latency: at `DEBUG` an `otel.level=info` export never
/// sees it (so it is not a root span setting the service's p99), while
/// `hs.client.operation.duration` still counts it, labelled by operation.
/// `ERROR` and `WARN` are treated as `INFO`.
pub fn client_span_at(
    level: tracing::Level,
    system: &str,
    operation: &str,
    peer: &str,
) -> tracing::Span {
    if !EMIT_SPANS {
        return tracing::Span::none();
    }
    let name = format!("{system} {operation}");
    let peer = truncate(peer, MAX_ATTR_LEN);
    // A span's level is fixed at its callsite, so one callsite per level.
    macro_rules! span_at {
        ($mac:ident) => {
            tracing::$mac!(
                "client",
                otel.name = %name,
                otel.kind = "client",
                otel.status_code = tracing::field::Empty,
                otel.status_description = tracing::field::Empty,
                client.system = %system,
                client.operation = %operation,
                server.address = %peer,
                client.target = tracing::field::Empty,
                client.outcome = tracing::field::Empty,
                db.system.name = tracing::field::Empty,
                db.operation.name = tracing::field::Empty,
                error.type = tracing::field::Empty,
                http.response.status_code = tracing::field::Empty,
            )
        };
    }
    let span = match level {
        tracing::Level::TRACE => span_at!(trace_span),
        tracing::Level::DEBUG => span_at!(debug_span),
        _ => span_at!(info_span),
    };
    if DB_SYSTEMS.contains(&system) {
        span.record("db.system.name", system);
        span.record("db.operation.name", operation);
    }
    span
}

/// Record `client.outcome` (see [`client_span`]); `"error"` also marks the
/// span errored.
pub fn record_outcome(span: &tracing::Span, outcome: &'static str) {
    span.record("client.outcome", outcome);
    if outcome == "error" {
        span.record("otel.status_code", "ERROR");
    }
}

/// Mark `span` failed and attach the error as an event on it (exported as an
/// OpenTelemetry exception). The message is capped in length and is also the
/// span's status message (on spans that declare `otel.status_description`, as
/// [`client_span`] does); keep data a caller supplied out of error messages
/// you pass here.
pub fn record_error(span: &tracing::Span, error: &dyn std::fmt::Display) {
    record_outcome(span, "error");
    let message = truncate(&error.to_string(), MAX_ATTR_LEN);
    span.record("otel.status_description", message.as_str());
    tracing::error!(
        parent: span,
        error = %message,
        "{} failed",
        span.metadata().map(|m| m.name()).unwrap_or("call"),
    );
}

/// What the far end said about a failed [`client_span`] call: the service's
/// error code (`AccessDenied`, `PreconditionFailed`) or, with no answer, what
/// went wrong (`timeout`, `dispatch`); the HTTP status if there was one; and
/// the service's message, if any.
#[derive(Debug, Clone, Copy)]
pub struct CallFailure<'a> {
    pub error_type: &'a str,
    pub status: Option<u16>,
    pub message: Option<&'a str>,
}

/// [`record_error`] with the detail a client span needs to be diagnosed from
/// the trace alone: marks `span` failed, records `error.type` and
/// `http.response.status_code` on it, sets its status message to
/// `<error.type> (<status>): <message>`, and attaches that as an error event.
/// Each value is capped in length; keep data a caller supplied (object keys,
/// ARNs naming a customer's resources) out of the message.
pub fn record_failure(span: &tracing::Span, failure: CallFailure<'_>) {
    let error_type = truncate(failure.error_type, MAX_ATTR_LEN);
    span.record("error.type", error_type.as_str());
    if let Some(status) = failure.status {
        span.record("http.response.status_code", status);
    }
    let mut summary = error_type;
    if let Some(status) = failure.status {
        summary.push_str(&format!(" ({status})"));
    }
    if let Some(m) = failure.message.filter(|m| !m.is_empty()) {
        summary.push_str(": ");
        summary.push_str(m);
    }
    record_error(span, &summary);
}

/// Export `span` as running from `start` to `end`, not from when it was
/// created to when it closed: for work this process learnt of afterwards,
/// such as a job another process ran and reported. `end` before `start` is
/// taken as `start`.
///
/// ```rust,ignore
/// let span = tracing::info_span!("job", job.id = %id, job.outcome = outcome);
/// hs_utils::telemetry::set_span_times(&span, claimed_at, finished_at);
/// drop(span);
/// ```
///
/// Only the export changes. The span's parent, fields and children are as
/// usual. Its events (log lines recorded on it, which happen now) are moved to
/// `end`. Child spans keep their own times, so give them theirs too. The
/// metrics a span yields (`hs.client.operation.duration` from a
/// [`client_span`], say) still measure the span's life in this process, so
/// don't give these times to a span whose duration metric matters; for a
/// GenAI call use `genai::record_completed`, which records the reported
/// duration. A no-op without `otel`, and on a disabled span.
pub fn set_span_times(span: &tracing::Span, start: std::time::SystemTime, end: std::time::SystemTime) {
    #[cfg(feature = "otel")]
    crate::otel::span_times::set_span_times(span, start, end);
    #[cfg(not(feature = "otel"))]
    let _ = (span, start, end);
}

/// Run `fut` inside `span`, marking the span errored if it returns `Err`.
///
/// No error message is attached: the call sites this is for already log a
/// scrubbed one (`log_safe`), and the raw error of a store or lock can name a
/// key derived from a session id. Use [`record_error`] where the message is
/// known to be safe.
pub(crate) async fn traced<T, E>(
    span: tracing::Span,
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, E> {
    use tracing::Instrument;
    let out = fut.instrument(span.clone()).await;
    record_outcome(&span, if out.is_ok() { "ok" } else { "error" });
    out
}

// ── path redaction ──────────────────────────────────────────────────────────

static PATH_REDACTOR: std::sync::OnceLock<fn(&str) -> String> = std::sync::OnceLock::new();

/// Install a process-wide redactor for the concrete request path the server
/// layers record as `url.path` — for a service whose paths carry a credential,
/// such as `/hooks/{token}/…`. The span NAME is already the route template, so
/// only the attribute needs it. Call it once, before serving; a second call is
/// ignored (and returns `false`), so the first redactor cannot be swapped out.
///
/// ```rust,ignore
/// hs_utils::otel::set_path_redactor(routes::redact_hook_token);
/// ```
pub fn set_path_redactor(redact: fn(&str) -> String) -> bool {
    let set = PATH_REDACTOR.set(redact).is_ok();
    if !set {
        tracing::warn!("otel path redactor already installed; the second one is ignored");
    }
    set
}

static QUIET_PATHS: std::sync::OnceLock<&'static [&'static str]> = std::sync::OnceLock::new();

/// Install process-wide extra quiet paths: exact request paths whose server
/// span is `DEBUG`, as `/healthcheck`'s always is — at `otel.level=info` the
/// request and everything beneath it is not exported, while
/// `http.server.request.duration` still counts it, labelled by `http.route`.
///
/// For a long poll (a route that holds the request open until there is work
/// or a timeout): its span's duration is the hold, so as an exported entry
/// span it sets the service's p99. When the poll does get work, the handler
/// can still trace that work by starting a span with an explicit
/// `parent: None` — a new root trace, which the quiet context does not touch.
///
/// Call it once, before serving; a second call is ignored (and returns
/// `false`).
///
/// ```rust,ignore
/// hs_utils::otel::set_quiet_paths(&["/jobs/claim"]);
/// ```
pub fn set_quiet_paths(paths: &'static [&'static str]) -> bool {
    let set = QUIET_PATHS.set(paths).is_ok();
    if !set {
        tracing::warn!("otel quiet paths already installed; the second set is ignored");
    }
    set
}

/// Whether `path` is one of the [`set_quiet_paths`] paths.
#[cfg_attr(not(any(feature = "otel-axum", feature = "otel-actix")), allow(dead_code))]
pub(crate) fn is_quiet_path(path: &str) -> bool {
    QUIET_PATHS.get().is_some_and(|ps| ps.contains(&path))
}

static METRIC_PEER_HOSTS: std::sync::OnceLock<&'static [&'static str]> = std::sync::OnceLock::new();

/// How many distinct dotted hosts `http.client.request.duration` labels by
/// name in one process before recording further ones as `other`.
pub const MAX_METRIC_PEERS: usize = 20;

/// Pin hosts that `http.client.request.duration` always labels by name: an
/// exact host, or a suffix starting with `.` (`.example.com` matches that host
/// and any subdomain). Spans keep the real `server.address` whatever is set.
///
/// Without pins, a dotless host (an in-cluster service name such as
/// `user-data-service`) is always labelled by name, and the first
/// [`MAX_METRIC_PEERS`] distinct dotted hosts a process calls are too; any
/// host after those is labelled `other`. Every distinct label is a set of
/// histogram series exported for the life of the process, so a service that
/// fetches arbitrary sites (crawlers, feed readers) would otherwise grow one
/// series set per site. Pin the external APIs whose latency you want broken
/// out so they keep their own label whatever order hosts are first seen in.
///
/// Call once at startup, before the first outbound call. Returns `false` (and
/// logs) if pins were already installed; the second set is ignored.
pub fn set_metric_peer_hosts(hosts: &'static [&'static str]) -> bool {
    let set = METRIC_PEER_HOSTS.set(hosts).is_ok();
    if !set {
        tracing::warn!("metric peer hosts already installed; the second set is ignored");
    }
    set
}

/// Whether `host` is pinned by [`set_metric_peer_hosts`].
#[cfg_attr(not(feature = "otel"), allow(dead_code))]
pub(crate) fn is_pinned_metric_peer(host: &str) -> bool {
    METRIC_PEER_HOSTS.get().is_some_and(|hs| hs.iter().any(|p| pin_matches(p, host)))
}

/// `pattern` is an exact host, or `.suffix` for the suffix's own host and any
/// subdomain of it.
fn pin_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix('.') {
        Some(suffix) => host == suffix || host.ends_with(pattern),
        None => host == pattern,
    }
}

#[cfg(test)]
mod metric_peer_tests {
    use super::pin_matches;

    #[test]
    fn pins_match_exact_hosts_and_dot_suffixes() {
        assert!(pin_matches("api.example.com", "api.example.com"));
        assert!(!pin_matches("api.example.com", "x.api.example.com"));
        assert!(pin_matches(".example.com", "example.com"));
        assert!(pin_matches(".example.com", "a.b.example.com"));
        assert!(!pin_matches(".example.com", "notexample.com"));
    }
}

/// `path` as the server span may record it.
pub(crate) fn redact_path(path: &str) -> String {
    match PATH_REDACTOR.get() {
        Some(redact) => redact(path),
        None => path.to_string(),
    }
}

/// How much of an outbound URL the client span's `url.full` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlRecord<'a> {
    /// The path, and the query's parameter names (never their values).
    Full,
    /// `scheme://host:port` only: the URL's path is (or may be) a credential.
    Origin,
    /// This path in place of the real one — a route template such as
    /// `/api/session/{id}`, for a path segment that is a credential — and the
    /// query's parameter names.
    Path(&'a str),
}

/// The parts of an outbound URL a span may carry.
pub(crate) struct Outbound<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: Option<u16>,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub record: UrlRecord<'a>,
    /// The span's level. `INFO` unless the caller asked for less (a hot
    /// polling loop); `WARN` and `ERROR` are treated as `INFO` — a span's
    /// level is how verbose it is, not how bad.
    pub level: tracing::Level,
}

/// A client span for one outbound HTTP request, named `{METHOD} {host}`.
///
/// The host, not the path: paths carry ids, and the span name is the
/// aggregation key. The path is on `url.full`, with query VALUES redacted as
/// for inbound requests — outbound URLs carry tokens too (a JWKS or Kratos
/// URL with a session token, a Stripe idempotency key).
pub(crate) fn http_client_span(out: Outbound<'_>) -> tracing::Span {
    if !EMIT_SPANS {
        return tracing::Span::none();
    }
    let port = out.port.map(|p| format!(":{p}")).unwrap_or_default();
    let with_path = |path: &str| {
        let query = redact_query(out.query);
        let sep = if query.is_empty() { "" } else { "?" };
        truncate(&format!("{}://{}{port}{path}{sep}{query}", out.scheme, out.host), MAX_ATTR_LEN)
    };
    let full = match out.record {
        UrlRecord::Full => with_path(out.path),
        UrlRecord::Path(path) => with_path(path),
        UrlRecord::Origin => truncate(&format!("{}://{}{port}", out.scheme, out.host), MAX_ATTR_LEN),
    };
    let name = format!("{} {}", out.method, out.host);
    let address = truncate(out.host, MAX_ATTR_LEN);
    // A span's level is fixed at its callsite, so one callsite per level.
    macro_rules! span_at {
        ($mac:ident) => {
            tracing::$mac!(
                "http.client",
                otel.name = %name,
                otel.kind = "client",
                otel.status_code = tracing::field::Empty,
                http.request.method = %out.method,
                server.address = %address,
                server.port = out.port.map(i64::from),
                url.full = %full,
                http.response.status_code = tracing::field::Empty,
                http.response.body.size = tracing::field::Empty,
                hs.http.response.body.compressed = tracing::field::Empty,
                hs.http.response.body.size_source = tracing::field::Empty,
                hs.http.response.body.complete = tracing::field::Empty,
            )
        };
    }
    match out.level {
        tracing::Level::TRACE => span_at!(trace_span),
        tracing::Level::DEBUG => span_at!(debug_span),
        _ => span_at!(info_span),
    }
}

/// Record an outbound response. A 5xx from the far end marks the span
/// errored; a 4xx is often expected (a 404 lookup, a 401 probe) and is left to
/// the caller, who knows.
pub(crate) fn record_http_client_status(span: &tracing::Span, status: u16) {
    span.record("http.response.status_code", status);
    if status >= 500 {
        span.record("otel.status_code", "ERROR");
    }
}

// ── metrics facade ──────────────────────────────────────────────────────────
//
// Called from modules that know nothing about the `otel` feature (pub/sub, db,
// session stores). Without `otel` each is a no-op; with it, each is a no-op
// until `otel::init` has installed the meter provider — an instrument taken
// from the global provider before that would be a no-op forever.

/// Add `n` to the counter `name`. `attrs` become metric labels: constants and
/// bounded values only (a channel name from code, a backend), never ids.
#[inline]
pub(crate) fn count(name: &'static str, n: u64, attrs: &[(&'static str, &str)]) {
    #[cfg(feature = "otel")]
    crate::otel::metrics::count(name, n, attrs);
    #[cfg(not(feature = "otel"))]
    let _ = (name, n, attrs);
}

/// Add `delta` (±) to the up-down counter `name` — a level, like open
/// connections, maintained by its increments.
#[inline]
pub(crate) fn up_down(name: &'static str, delta: i64, attrs: &[(&'static str, &str)]) {
    #[cfg(feature = "otel")]
    crate::otel::metrics::up_down(name, delta, attrs);
    #[cfg(not(feature = "otel"))]
    let _ = (name, delta, attrs);
}

/// One observed value of a gauge (or of a cumulative counter read from the
/// OS) — see [`register_gauges`].
#[derive(Debug, Clone)]
pub(crate) struct Sample {
    pub name: &'static str,
    pub value: f64,
    pub attrs: Vec<(&'static str, String)>,
}

/// Something that can report gauge values when the metrics are collected:
/// it pushes zero or more [`Sample`]s. Runs synchronously on the exporter's
/// thread, so it must only read memory or tiny files — anything needing a
/// query is refreshed by its own task and read from there.
pub(crate) type GaugeSource = Box<dyn Fn(&mut Vec<Sample>) + Send + Sync>;

/// Register a gauge source for the life of the process. Without `otel` this
/// drops `source` (so it cannot keep, say, a pool alive for nothing).
pub(crate) fn register_gauges(source: GaugeSource) {
    #[cfg(feature = "otel")]
    crate::otel::metrics::register_source(source);
    #[cfg(not(feature = "otel"))]
    drop(source);
}

#[cfg(test)]
mod tests {
    /// Without `otel` no span is built at all (the builders stay callable and
    /// hand back a disabled span); with it they are real spans.
    #[test]
    fn span_emission_follows_the_otel_feature() {
        let cap = crate::telemetry::test_capture::capture();
        let _g = crate::telemetry::test_capture::install(&cap);
        let span = client_span("redis", "GET", "redis-sentinel");
        record_outcome(&span, "ok");
        assert_eq!(span.is_disabled(), !EMIT_SPANS);
        assert_eq!(cfg!(feature = "otel"), EMIT_SPANS);
        if !EMIT_SPANS {
            assert!(cap.lock().unwrap().is_empty(), "no span fields without otel");
        }
    }

    use super::*;

    #[cfg(feature = "otel")] // reads span fields; spans exist only with `otel`
    #[test]
    fn client_url_carries_query_names_not_values() {
        let cap = crate::telemetry::test_capture::capture();
        let _g = crate::telemetry::test_capture::install(&cap);
        let _span = http_client_span(Outbound {
            method: "GET",
            scheme: "https",
            host: "kratos-admin",
            port: Some(4434),
            path: "/admin/identities/abc",
            query: Some("token=ory_st_SECRET&page=2"),
            record: UrlRecord::Full,
            level: tracing::Level::INFO,
        });
        let rec = cap.lock().unwrap().clone();
        let url = rec.iter().find(|(k, _)| k == "url.full").map(|(_, v)| v.clone()).unwrap();
        assert_eq!(url, "https://kratos-admin:4434/admin/identities/abc?token=<redacted>&page=<redacted>");
        let name = rec.iter().find(|(k, _)| k == "otel.name").map(|(_, v)| v.clone()).unwrap();
        assert_eq!(name, "GET kratos-admin", "the path (and its id) must stay out of the name");
    }

    /// A webhook URL is its own credential (`hooks.slack.com/services/T/B/<secret>`):
    /// an opaque call records the origin and nothing after it.
    #[cfg(feature = "otel")] // reads span fields; spans exist only with `otel`
    #[test]
    fn an_opaque_url_records_only_its_origin() {
        let cap = crate::telemetry::test_capture::capture();
        let _g = crate::telemetry::test_capture::install(&cap);
        let _span = http_client_span(Outbound {
            method: "POST",
            scheme: "https",
            host: "hooks.slack.com",
            port: None,
            path: "/services/T000/B000/XXXXSECRETXXXX",
            query: Some("x=1"),
            record: UrlRecord::Origin,
            level: tracing::Level::INFO,
        });
        let rec = cap.lock().unwrap().clone();
        let url = rec.iter().find(|(k, _)| k == "url.full").map(|(_, v)| v.clone()).unwrap();
        assert_eq!(url, "https://hooks.slack.com");
        assert!(!rec.iter().any(|(_, v)| v.contains("SECRET")), "{rec:?}");
    }

    /// A path segment that is a credential (a session id the far end treats
    /// as a bearer): the caller's template replaces the path, so the route
    /// stays readable and the id never reaches the span.
    #[cfg(feature = "otel")] // reads span fields; spans exist only with `otel`
    #[test]
    fn a_path_record_replaces_the_concrete_path() {
        let cap = crate::telemetry::test_capture::capture();
        let _g = crate::telemetry::test_capture::install(&cap);
        let _span = http_client_span(Outbound {
            method: "GET",
            scheme: "http",
            host: "data-service",
            port: Some(3000),
            path: "/api/session/SESSION_SECRET",
            query: Some("ttl=1"),
            record: UrlRecord::Path("/api/session/{id}"),
            level: tracing::Level::INFO,
        });
        let rec = cap.lock().unwrap().clone();
        let url = rec.iter().find(|(k, _)| k == "url.full").map(|(_, v)| v.clone()).unwrap();
        assert_eq!(url, "http://data-service:3000/api/session/{id}?ttl=<redacted>");
        assert!(!rec.iter().any(|(_, v)| v.contains("SESSION_SECRET")), "{rec:?}");
    }

    /// A debug client span is a different callsite with the same name and
    /// fields, so the metrics layer and the tests treat it alike.
    #[cfg(feature = "otel")] // reads span fields; spans exist only with `otel`
    #[test]
    fn a_client_span_takes_the_level_asked_for() {
        let cap = crate::telemetry::test_capture::capture();
        let _g = crate::telemetry::test_capture::install(&cap);
        let out = |level| Outbound {
            method: "GET",
            scheme: "http",
            host: "h",
            port: None,
            path: "/",
            query: None,
            record: UrlRecord::Full,
            level,
        };
        let levels = [tracing::Level::TRACE, tracing::Level::DEBUG, tracing::Level::INFO, tracing::Level::ERROR]
            .map(|l| http_client_span(out(l)).metadata().map(|m| *m.level()));
        assert_eq!(
            levels,
            [tracing::Level::TRACE, tracing::Level::DEBUG, tracing::Level::INFO, tracing::Level::INFO].map(Some)
        );
    }

    /// `client_span_at` makes the span at the level asked for (`WARN`/`ERROR`
    /// as `INFO`), with the same name and fields as `client_span`.
    #[cfg(feature = "otel")] // reads span fields; spans exist only with `otel`
    #[test]
    fn client_span_at_takes_the_level_asked_for() {
        let cap = crate::telemetry::test_capture::capture();
        let _g = crate::telemetry::test_capture::install(&cap);
        let levels = [tracing::Level::TRACE, tracing::Level::DEBUG, tracing::Level::INFO, tracing::Level::ERROR]
            .map(|l| client_span_at(l, "sqs", "ReceiveMessage", "sqs.eu-west-2.amazonaws.com"))
            .map(|s| s.metadata().map(|m| (*m.level(), m.name())));
        assert_eq!(
            levels,
            [tracing::Level::TRACE, tracing::Level::DEBUG, tracing::Level::INFO, tracing::Level::INFO]
                .map(|l| Some((l, CLIENT_SPAN)))
        );
        assert_eq!(client_span("sqs", "ReceiveMessage", "h").metadata().map(|m| *m.level()), Some(tracing::Level::INFO));
    }

    /// A failed call says what the far end answered: code, status and
    /// message land on the client span itself (attributes and status
    /// message), not only in an event.
    #[cfg(feature = "otel")] // reads span fields; spans exist only with `otel`
    #[test]
    fn record_failure_puts_the_answer_on_the_client_span() {
        let cap = crate::telemetry::test_capture::capture();
        let _g = crate::telemetry::test_capture::install(&cap);
        let span = client_span("s3", "PutObject", "bucket");
        record_failure(&span, CallFailure { error_type: "AccessDenied", status: Some(403), message: Some("Access Denied") });
        let rec = cap.lock().unwrap().clone();
        let get = |k: &str| rec.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("client.outcome").as_deref(), Some("error"));
        assert_eq!(get("otel.status_code").as_deref(), Some("ERROR"));
        assert_eq!(get("error.type").as_deref(), Some("AccessDenied"));
        assert_eq!(get("http.response.status_code").as_deref(), Some("403"));
        assert_eq!(get("otel.status_description").as_deref(), Some("AccessDenied (403): Access Denied"));
        assert_eq!(get("error").as_deref(), Some("AccessDenied (403): Access Denied"));

        // No answer at all: no status, no message, still a typed failure.
        let cap2 = crate::telemetry::test_capture::capture();
        let _g2 = crate::telemetry::test_capture::install(&cap2);
        let span = client_span("s3", "PutObject", "bucket");
        record_failure(&span, CallFailure { error_type: "timeout", status: None, message: None });
        let rec = cap2.lock().unwrap().clone();
        assert!(!rec.iter().any(|(k, _)| k == "http.response.status_code"));
        assert!(rec.iter().any(|(k, v)| k == "otel.status_description" && v == "timeout"));
    }

    #[cfg(feature = "otel")] // reads span fields; spans exist only with `otel`
    #[test]
    fn db_systems_get_db_semconv_fields() {
        let cap = crate::telemetry::test_capture::capture();
        let _g = crate::telemetry::test_capture::install(&cap);
        let _redis = client_span("redis", "SET", "redis-sentinel");
        let _smtp = client_span("smtp", "send", "smtp.example.com");
        let rec = cap.lock().unwrap().clone();
        let systems: Vec<_> = rec.iter().filter(|(k, _)| k == "db.system.name").map(|(_, v)| v.as_str()).collect();
        assert_eq!(systems, ["redis"], "only db systems carry db.system.name");
        assert!(rec.iter().any(|(k, v)| k == "otel.name" && v == "smtp send"));
    }
}

/// Field capture for tests in any module, with or without `otel`.
#[cfg(test)]
pub(crate) mod test_capture {
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt;

    pub(crate) type Fields = Arc<Mutex<Vec<(String, String)>>>;

    pub(crate) fn capture() -> Fields {
        Arc::new(Mutex::new(Vec::new()))
    }

    /// Install a thread-local subscriber recording into `fields`.
    pub(crate) fn install(fields: &Fields) -> tracing::subscriber::DefaultGuard {
        tracing::subscriber::set_default(tracing_subscriber::registry().with(Capture(fields.clone())))
    }

    struct Grab(Fields);
    impl tracing::field::Visit for Grab {
        fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
            self.0.lock().unwrap().push((f.name().into(), format!("{v:?}")));
        }
        fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
            self.0.lock().unwrap().push((f.name().into(), v.into()));
        }
    }

    /// Records fields given at creation AND recorded later (span names and
    /// statuses are both filled in after the span exists), and event fields.
    pub(crate) struct Capture(pub Fields);
    impl<S> tracing_subscriber::Layer<S> for Capture
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _: &tracing::Id,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            attrs.record(&mut Grab(self.0.clone()));
        }

        fn on_record(
            &self,
            _: &tracing::Id,
            values: &tracing::span::Record<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            values.record(&mut Grab(self.0.clone()));
        }

        fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            event.record(&mut Grab(self.0.clone()));
        }
    }
}
