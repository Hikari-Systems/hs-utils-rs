//! Config loading helpers shared across all hs Rust services.
//!
//! # Loading pattern
//!
//! Each service defines its own `AppConfig` struct and a `load()` function that
//! calls [`load_layered_value`]:
//!
//! ```rust,ignore
//! pub fn load() -> anyhow::Result<AppConfig> {
//!     // Base file, then the overlay, then env overrides, then `[SECRET]:` files.
//!     Ok(serde_json::from_value(hs_utils::config::load_layered_value()?)?)
//! }
//! ```
//!
//! # Secret file indirection
//!
//! Config values that start with `[SECRET]:` are treated as file paths and are
//! resolved automatically, in the files and in env overrides alike.  No explicit
//! call is needed — secrets are invisible to service code:
//!
//! ```json
//! { "db": { "password": "[SECRET]:/run/secrets/db_password" } }
//! ```
//!
//! # Deserializer attributes
//!
//! Add `#[serde(deserialize_with = "hs_utils::config::deser_<type>")]` to
//! struct fields whose JSON representation may be a string.  The deserializers
//! accept both the native JSON type and its string encoding so that
//! `"port": 3000` and `"port": "3000"` are both valid in config.json.

use serde::Deserialize;
use serde_json::Value;

/// A downstream data-service client target: `{ url, apiKey }`.
///
/// The canonical shape every hs service uses to point at a sibling
/// microservice (image-service, payment-data-service, auction-data-service, …).
/// Lives here (not behind a feature) so any consumer — controller toolkit,
/// consent bridge, avatar hook, or a plain service — can reuse one type instead
/// of redeclaring `{ url, apiKey }`. `controller::config::ServiceConfig` is a
/// backward-compatible alias of this.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataServiceConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub api_key: String,
}

// ── Service blocks ───────────────────────────────────────────────────────────
// The `server`, `log` and `graphdb.bolt` blocks every service had its own copy of.

/// The `server` block: the port to listen on and the API key callers must send.
///
/// ```json
/// { "server": { "port": 3000, "apiKey": "[SECRET]:/run/secrets/my-service-api-key" } }
/// ```
///
/// `port` defaults to 3000; the service must bind its listener to this value.
/// `apiKey` is what [`crate::middleware::ApiKey`] checks `X-Api-Key` against (feature `web`);
/// empty (the default) lets every request through, with one warning when the server starts.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    #[serde(default = "default_server_port", deserialize_with = "deser_u16_or_str")]
    pub port: u16,
    #[serde(default)]
    pub api_key: String,
}

fn default_server_port() -> u16 {
    3000
}

impl Default for ServerConfig {
    /// Port 3000 and no API key: the same as an empty `server` block.
    fn default() -> Self {
        Self { port: default_server_port(), api_key: String::new() }
    }
}

/// The `log` block: the level filter for [`crate::logging::init`] or `otel::init`
/// (`"info"`, `"debug"`, `"warn,sqlx=error"`). Defaults to `"info"`.
#[derive(Debug, Clone, Deserialize)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
}

fn default_log_level() -> String {
    "info".to_string()
}

impl Default for LogConfig {
    fn default() -> Self {
        Self { level: default_log_level() }
    }
}

/// A Bolt (Neo4j protocol) graph connection, e.g. to slater: conventionally the
/// `graphdb.bolt` block.
///
/// ```json
/// { "graphdb": { "bolt": { "host": "slater-graph", "port": 7687, "graphName": "my_graph",
///                          "username": "my-service", "password": "[SECRET]:/run/secrets/x" } } }
/// ```
///
/// Every field has a default (port 7687, everything else empty or off) so the block can be
/// left out where the graph isn't used; set `host` and `graphName` where it is.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoltConfig {
    #[serde(default, deserialize_with = "deser_bool_or_str")]
    pub tls: bool,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_bolt_port", deserialize_with = "deser_u16_or_str")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub graph_name: String,
}

fn default_bolt_port() -> u16 {
    7687
}

impl Default for BoltConfig {
    fn default() -> Self {
        Self {
            tls: false,
            host: String::new(),
            port: default_bolt_port(),
            username: String::new(),
            password: String::new(),
            graph_name: String::new(),
        }
    }
}

// ── Value tree helpers ───────────────────────────────────────────────────────

/// Recursively converts all non-null leaf values in a `serde_json::Value`
/// tree to `Value::String`.
///
/// After this pass `true` and `"true"` are both represented as `"true"`,
/// and `3000` and `"3000"` are both `"3000"`.  This makes config.json files
/// and env-var overrides (which are always strings) uniform before
/// deserialization, so the service structs are not sensitive to whether the
/// config file author wrote `true` or `"true"`.
pub fn normalize_to_strings(v: &mut Value) {
    match v {
        Value::Object(map) => map.values_mut().for_each(normalize_to_strings),
        Value::Array(arr) => arr.iter_mut().for_each(normalize_to_strings),
        Value::Bool(b) => *v = Value::String(b.to_string()),
        Value::Number(n) => *v = Value::String(n.to_string()),
        _ => {} // strings and null unchanged
    }
}

/// Finalise a raw config `Value` tree for deserialisation in one call.
///
/// Performs (in order):
/// 1. `resolve_secrets` — replaces `[SECRET]:/path` strings with file contents
/// 2. `normalize_to_strings` — converts booleans and numbers to strings so
///    that `true` and `"true"` are equivalent
///
/// Call this **last**, after the full layering/override chain has selected each
/// value: base config → `/sandbox` overlay → `apply_env_overrides`. That way a
/// secret file that an env var overrides is never read. Calling it *before*
/// `apply_env_overrides` gives the same config, because that function resolves
/// the `[SECRET]:` values it inserts.  `[SECRET]:` resolution is intentionally
/// invisible to the calling code.
pub fn prepare_config(v: &mut Value) {
    resolve_secrets(v);
    normalize_to_strings(v);
}

/// Walk env vars and apply them as overrides into `root`.  `__` is used as a
/// path separator so nested keys can be addressed, e.g. `db__host=postgres` or
/// `s3__bucketName=my-bucket`; a key with no `__` overrides a top-level config
/// key (e.g. `port=8080`). Key segments must match the JSON key names exactly
/// (case-sensitive camelCase).
///
/// Every env var is applied — there is no namespace filter — so the process
/// environment (`PATH`, `HOME`, …) is layered onto the config as string keys.
/// Deserialisation into the service's `AppConfig` ignores any keys the struct
/// does not declare, so unrelated env vars are harmless.
///
/// New values are inserted as strings. A `[SECRET]:/path` value is replaced by the
/// file's contents here, so a secret supplied via an environment variable (e.g.
/// `db__host=[SECRET]:/run/secrets/db-hostname`, the standard container deployment
/// pattern) resolves the same as one written in config.json, whichever side of
/// [`prepare_config`] this runs. Before v0.52.0 it was left verbatim when this ran
/// second, and the service used the literal `[SECRET]:…` as its password.
pub fn apply_env_overrides(root: &mut Value) {
    for (key, value) in std::env::vars() {
        let parts: Vec<&str> = key.split("__").collect();
        let resolved = read_secret_ref(&value);
        set_nested(root, &parts, resolved.as_deref().unwrap_or(&value));
    }
}

/// Recursively merge `overlay` into `base`.  Object keys are merged; all
/// other value types (strings, numbers, booleans, arrays) are replaced by the
/// overlay value.  Used when layering a `/sandbox/config.json` on top of the
/// baked-in `config.json`.
pub fn deep_merge(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(base_map), Value::Object(overlay_map)) => {
            for (k, v) in overlay_map {
                deep_merge(base_map.entry(k).or_insert(Value::Null), v);
            }
        }
        (base, overlay) => *base = overlay,
    }
}

/// Recursively walk a `Value` tree and replace any string that starts with
/// `[SECRET]:` with the contents of the file at the given path.
///
/// Trailing newlines are stripped from the file contents so that secrets
/// produced by tools like `echo "value" > /run/secrets/foo` work correctly.
///
/// Should be called **before** `normalize_to_strings` — file contents are
/// already strings and will pass through unchanged.
///
/// A warning is logged (not an error) if a secret file cannot be read, so
/// that misconfiguration is visible at startup without crashing prematurely.
pub fn resolve_secrets(v: &mut Value) {
    match v {
        Value::Object(map) => map.values_mut().for_each(resolve_secrets),
        Value::Array(arr) => arr.iter_mut().for_each(resolve_secrets),
        Value::String(s) => {
            if let Some(content) = read_secret_ref(s) {
                *s = content;
            }
        }
        _ => {}
    }
}

/// The contents of the file a `[SECRET]:/path` string points at, without trailing
/// newlines. `None` for any other string, and (with a warning) for a file that
/// can't be read.
fn read_secret_ref(s: &str) -> Option<String> {
    let path = s.strip_prefix("[SECRET]:")?.trim();
    match std::fs::read_to_string(path) {
        Ok(content) => Some(content.trim_end_matches('\n').to_string()),
        Err(e) => {
            tracing::warn!("Failed to read secret file '{path}': {e}");
            None
        }
    }
}

// ── Debug without the secrets ────────────────────────────────────────────────

/// What a credential field shows in `Debug`: whether it is set, never its value.
pub(crate) trait SecretField {
    fn is_set(&self) -> bool;
}

impl SecretField for String {
    fn is_set(&self) -> bool {
        !self.is_empty()
    }
}

impl SecretField for Vec<String> {
    fn is_set(&self) -> bool {
        !self.is_empty()
    }
}

impl<T: SecretField> SecretField for Option<T> {
    fn is_set(&self) -> bool {
        self.as_ref().is_some_and(T::is_set)
    }
}

pub(crate) fn redacted(field: &impl SecretField) -> std::fmt::Arguments<'static> {
    if field.is_set() {
        format_args!("***")
    } else {
        format_args!("(unset)")
    }
}

/// `Debug` for a struct that holds credentials: `shown` fields as usual, `secret`
/// ones as `***` or `(unset)`. It names every field, so adding one to the struct
/// doesn't compile until it is put on one of the two lists.
macro_rules! debug_redacted {
    ($ty:ident { shown: [$($shown:ident),* $(,)?], secret: [$($secret:ident),* $(,)?] $(,)? }) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let Self { $($shown,)* $($secret,)* } = self;
                f.debug_struct(stringify!($ty))
                    $(.field(stringify!($shown), $shown))*
                    $(.field(stringify!($secret), &$crate::config::redacted($secret)))*
                    .finish()
            }
        }
    };
}
#[allow(unused_imports)] // only some features have a credential struct outside this file
pub(crate) use debug_redacted;

debug_redacted!(DataServiceConfig { shown: [url], secret: [api_key] });
debug_redacted!(ServerConfig { shown: [port], secret: [api_key] });
debug_redacted!(BoltConfig { shown: [tls, host, port, username, graph_name], secret: [password] });
debug_redacted!(DbConfig {
    shown: [host, port, database, username, ssl, minpool, maxpool, idletimeoutsecs, slowqueryms, debug],
    secret: [password],
});
// `url` can carry the credentials inline (`redis://user:pass@host`).
debug_redacted!(SessionRedisConfig { shown: [master_name, db, username, tls], secret: [url, password] });
debug_redacted!(SessionConfig { shown: [store, db, redis, table, ttl_secs, required_at_boot], secret: [secret] });

fn set_nested(node: &mut Value, path: &[&str], val: &str) {
    let Value::Object(map) = node else { return };
    let key = path[0];
    if path.len() == 1 {
        map.insert(key.to_string(), Value::String(val.to_string()));
    } else {
        let child = map
            .entry(key.to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        set_nested(child, &path[1..], val);
    }
}

// ── Layered loader ───────────────────────────────────────────────────────────

/// Container-standard layered config load.
///
/// 1. Reads the **base** config — `/app/config.json` (the image-baked default)
///    when it exists, falling back to `config.json` in the cwd for local dev
///    and tests.
/// 2. If `${CONFIG_PATH:-/sandbox}/config.json` exists, **deep-merges** it OVER
///    the base — the per-environment overlay mounted at `/sandbox`. `CONFIG_PATH`
///    selects the overlay *directory* and defaults to `/sandbox`.
/// 3. Applies `__`-flattened env overrides (`apply_env_overrides`), THEN resolves
///    `[SECRET]:` indirections + stringifies scalars on the final values
///    (`prepare_config`) — secret resolution comes after the override chain.
///
/// Returns the merged `Value`; the caller does `serde_json::from_value`. This is
/// the loader hs Rust services should call — no service hand-rolls config-file
/// reading or overlay merging.
pub fn load_layered_value() -> anyhow::Result<Value> {
    let base_path = if std::path::Path::new("/app/config.json").exists() {
        "/app/config.json".to_string()
    } else {
        "config.json".to_string()
    };
    let sandbox_dir = std::env::var("CONFIG_PATH").unwrap_or_else(|_| "/sandbox".to_string());
    load_layered_from(&base_path, &sandbox_dir)
}

/// Testable core of [`load_layered_value`]: read `base_path`, deep-merge
/// `{sandbox_dir}/config.json` over it (when present), then prepare + apply env.
pub fn load_layered_from(base_path: &str, sandbox_dir: &str) -> anyhow::Result<Value> {
    use anyhow::Context as _;

    let text = std::fs::read_to_string(base_path)
        .with_context(|| format!("read base config '{base_path}'"))?;
    let mut root: Value =
        serde_json::from_str(&text).with_context(|| format!("parse base config '{base_path}'"))?;

    let overlay_path = format!("{}/config.json", sandbox_dir.trim_end_matches('/'));
    match std::fs::read_to_string(&overlay_path) {
        Ok(otext) => {
            let overlay: Value = serde_json::from_str(&otext)
                .with_context(|| format!("parse overlay config '{overlay_path}'"))?;
            deep_merge(&mut root, overlay);
            tracing::info!("config: merged overlay '{overlay_path}' over '{base_path}'");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!("config: no overlay at '{overlay_path}'; using '{base_path}' only");
        }
        Err(e) => {
            return Err(e).with_context(|| format!("read overlay config '{overlay_path}'"));
        }
    }

    // Order matters: layer/override first (overlay then env), THEN resolve
    // `[SECRET]:` + normalise on the final selected values. Resolving before the
    // env override would leave any env-supplied `[SECRET]:` indirection verbatim.
    apply_env_overrides(&mut root);
    prepare_config(&mut root);
    Ok(root)
}

// ── Deserializers ────────────────────────────────────────────────────────────
//
// Each function accepts both the native JSON type and its string encoding.
// Use with `#[serde(deserialize_with = "hs_utils::config::deser_<type>")]`.

macro_rules! bool_visitor {
    ($name:ident, $ret:ty, $wrap:expr) => {
        struct $name;
        impl<'de> serde::de::Visitor<'de> for $name {
            type Value = $ret;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "bool or bool-like string (true/false/1/0/yes/no)")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<$ret, E> {
                Ok($wrap(v))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<$ret, E> {
                Ok($wrap(matches!(
                    v.to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes"
                )))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<$ret, E> {
                Ok($wrap(v != 0))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<$ret, E> {
                Ok($wrap(v != 0))
            }
        }
    };
}

macro_rules! int_visitor {
    ($name:ident, $ret:ty, $inner:ty, $wrap:expr, $from_u64:expr, $from_i64:expr) => {
        struct $name;
        impl<'de> serde::de::Visitor<'de> for $name {
            type Value = $ret;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, concat!(stringify!($inner), " or numeric string"))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<$ret, E> {
                $from_u64(v).map($wrap).map_err(E::custom)
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<$ret, E> {
                $from_i64(v).map($wrap).map_err(E::custom)
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<$ret, E> {
                v.parse::<$inner>().map($wrap).map_err(E::custom)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<$ret, E> {
                // only reached for Option variants
                Ok($wrap(Default::default()))
            }
        }
    };
}

// ── bool ─────────────────────────────────────────────────────────────────────

pub fn deser_bool_or_str<'de, D>(d: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool_visitor!(V, bool, |v| v);
    d.deserialize_any(V)
}

pub fn deser_opt_bool_or_str<'de, D>(d: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Option<bool>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "bool, bool-like string, or null")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Option<bool>, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Option<bool>, E> {
            Ok(None)
        }
        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            d: D2,
        ) -> Result<Option<bool>, D2::Error> {
            deser_bool_or_str(d).map(Some)
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Option<bool>, E> {
            Ok(Some(v))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Option<bool>, E> {
            Ok(Some(matches!(
                v.to_ascii_lowercase().as_str(),
                "true" | "1" | "yes"
            )))
        }
    }
    d.deserialize_any(V)
}

// ── u8 ───────────────────────────────────────────────────────────────────────

pub fn deser_u8_or_str<'de, D>(d: D) -> Result<u8, D::Error>
where
    D: serde::Deserializer<'de>,
{
    int_visitor!(V, u8, u8, |v| v, |v: u64| u8::try_from(v), |v: i64| u8::try_from(v));
    d.deserialize_any(V)
}

// ── u16 ──────────────────────────────────────────────────────────────────────

pub fn deser_u16_or_str<'de, D>(d: D) -> Result<u16, D::Error>
where
    D: serde::Deserializer<'de>,
{
    int_visitor!(V, u16, u16, |v| v, |v: u64| u16::try_from(v), |v: i64| u16::try_from(v));
    d.deserialize_any(V)
}

// ── u32 ──────────────────────────────────────────────────────────────────────

pub fn deser_u32_or_str<'de, D>(d: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    int_visitor!(V, u32, u32, |v| v, |v: u64| u32::try_from(v), |v: i64| u32::try_from(v));
    d.deserialize_any(V)
}

pub fn deser_opt_u32_or_str<'de, D>(d: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Option<u32>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "u32, numeric string, or null")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Option<u32>, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Option<u32>, E> {
            Ok(None)
        }
        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            d: D2,
        ) -> Result<Option<u32>, D2::Error> {
            deser_u32_or_str(d).map(Some)
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Option<u32>, E> {
            u32::try_from(v).map(Some).map_err(E::custom)
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Option<u32>, E> {
            u32::try_from(v).map(Some).map_err(E::custom)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Option<u32>, E> {
            v.parse::<u32>().map(Some).map_err(E::custom)
        }
    }
    d.deserialize_any(V)
}

// ── i32 ──────────────────────────────────────────────────────────────────────

pub fn deser_i32_or_str<'de, D>(d: D) -> Result<i32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    int_visitor!(V, i32, i32, |v| v, |v: u64| i32::try_from(v), |v: i64| i32::try_from(v));
    d.deserialize_any(V)
}

pub fn deser_opt_i32_or_str<'de, D>(d: D) -> Result<Option<i32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Option<i32>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "i32, numeric string, or null")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Option<i32>, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Option<i32>, E> {
            Ok(None)
        }
        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            d: D2,
        ) -> Result<Option<i32>, D2::Error> {
            deser_i32_or_str(d).map(Some)
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Option<i32>, E> {
            i32::try_from(v).map(Some).map_err(E::custom)
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Option<i32>, E> {
            i32::try_from(v).map(Some).map_err(E::custom)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Option<i32>, E> {
            v.parse::<i32>().map(Some).map_err(E::custom)
        }
    }
    d.deserialize_any(V)
}

// ── i64 ──────────────────────────────────────────────────────────────────────

pub fn deser_i64_or_str<'de, D>(d: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = i64;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "i64 or numeric string")
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<i64, E> {
            i64::try_from(v).map_err(E::custom)
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<i64, E> {
            Ok(v)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<i64, E> {
            v.parse::<i64>().map_err(E::custom)
        }
    }
    d.deserialize_any(V)
}

pub fn deser_opt_i64_or_str<'de, D>(d: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Option<i64>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "i64, numeric string, or null")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Option<i64>, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Option<i64>, E> {
            Ok(None)
        }
        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            d: D2,
        ) -> Result<Option<i64>, D2::Error> {
            deser_i64_or_str(d).map(Some)
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Option<i64>, E> {
            i64::try_from(v).map(Some).map_err(E::custom)
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Option<i64>, E> {
            Ok(Some(v))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Option<i64>, E> {
            v.parse::<i64>().map(Some).map_err(E::custom)
        }
    }
    d.deserialize_any(V)
}

// ── f64 ──────────────────────────────────────────────────────────────────────

pub fn deser_f64_or_str<'de, D>(d: D) -> Result<f64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = f64;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "f64 or numeric string")
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<f64, E> {
            Ok(v)
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<f64, E> {
            Ok(v as f64)
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<f64, E> {
            Ok(v as f64)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<f64, E> {
            v.parse::<f64>().map_err(E::custom)
        }
    }
    d.deserialize_any(V)
}

pub fn deser_opt_f64_or_str<'de, D>(d: D) -> Result<Option<f64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Option<f64>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "f64, numeric string, or null")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Option<f64>, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Option<f64>, E> {
            Ok(None)
        }
        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            d: D2,
        ) -> Result<Option<f64>, D2::Error> {
            deser_f64_or_str(d).map(Some)
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Option<f64>, E> {
            Ok(Some(v))
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Option<f64>, E> {
            Ok(Some(v as f64))
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Option<f64>, E> {
            Ok(Some(v as f64))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Option<f64>, E> {
            v.parse::<f64>().map(Some).map_err(E::custom)
        }
    }
    d.deserialize_any(V)
}

#[cfg(test)]
mod layered_tests {
    use super::*;

    #[test]
    fn overlay_deep_merges_over_base() {
        // Unique temp dirs (no Date/rand needed — use the test thread id space).
        let root = std::env::temp_dir().join(format!("hsutils_layered_{}", std::process::id()));
        let base_dir = root.join("app");
        let sandbox_dir = root.join("sandbox");
        std::fs::create_dir_all(&base_dir).unwrap();
        std::fs::create_dir_all(&sandbox_dir).unwrap();

        let base_path = base_dir.join("config.json");
        std::fs::write(
            &base_path,
            r#"{ "server": { "port": 3000 }, "falkordb": { "host": "baked", "graphName": "g" } }"#,
        )
        .unwrap();
        // Overlay changes host + adds a key; leaves graphName + port untouched.
        std::fs::write(
            sandbox_dir.join("config.json"),
            r#"{ "falkordb": { "host": "from-sandbox" }, "log": { "level": "debug" } }"#,
        )
        .unwrap();

        let v = load_layered_from(
            base_path.to_str().unwrap(),
            sandbox_dir.to_str().unwrap(),
        )
        .unwrap();

        // overlay wins; sibling base keys preserved; new overlay key present.
        assert_eq!(v["falkordb"]["host"], Value::String("from-sandbox".into()));
        assert_eq!(v["falkordb"]["graphName"], Value::String("g".into()));
        assert_eq!(v["log"]["level"], Value::String("debug".into()));
        // prepare_config stringified the scalar.
        assert_eq!(v["server"]["port"], Value::String("3000".into()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_overlay_uses_base_only() {
        let root = std::env::temp_dir().join(format!("hsutils_base_{}", std::process::id()));
        let base_dir = root.join("app");
        std::fs::create_dir_all(&base_dir).unwrap();
        let base_path = base_dir.join("config.json");
        std::fs::write(&base_path, r#"{ "falkordb": { "host": "baked" } }"#).unwrap();

        let v = load_layered_from(
            base_path.to_str().unwrap(),
            root.join("does-not-exist").to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(v["falkordb"]["host"], Value::String("baked".into()));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Regression: a `[SECRET]:/path` supplied via an environment variable must
    /// be resolved to the file's contents — the standard container deployment
    /// pattern (`session__db__host=[SECRET]:/run/secrets/db-hostname`). This only
    /// works because `apply_env_overrides` runs *before* secret resolution; if
    /// secrets were resolved first (the old order), the env value would be stored
    /// verbatim and the service would treat the literal `[SECRET]:…` as a host.
    #[test]
    fn env_provided_secret_is_resolved() {
        let root = std::env::temp_dir().join(format!("hsutils_envsecret_{}", std::process::id()));
        let base_dir = root.join("app");
        std::fs::create_dir_all(&base_dir).unwrap();
        let base_path = base_dir.join("config.json");
        // Base leaves host empty; the deploy supplies it via env as a secret ref.
        std::fs::write(&base_path, r#"{ "session": { "db": { "host": "" } } }"#).unwrap();

        let secret_file = root.join("db-hostname");
        std::fs::write(&secret_file, "pg.internal.example.com\n").unwrap();

        let key = "session__db__host";
        std::env::set_var(key, format!("[SECRET]:{}", secret_file.display()));

        let v = load_layered_from(
            base_path.to_str().unwrap(),
            root.join("does-not-exist").to_str().unwrap(),
        )
        .unwrap();

        std::env::remove_var(key);
        let _ = std::fs::remove_dir_all(&root);

        // Resolved to file contents (trailing newline stripped), NOT the literal.
        assert_eq!(
            v["session"]["db"]["host"],
            Value::String("pg.internal.example.com".into()),
        );
    }
}

#[cfg(test)]
mod secret_handling_tests {
    use super::*;

    /// Services call the two helpers in either order; an env-supplied secret must
    /// resolve both ways.
    #[test]
    fn an_env_secret_resolves_whichever_helper_runs_first() {
        let file = std::env::temp_dir().join(format!("hsutils_order_{}", std::process::id()));
        std::fs::write(&file, "from-the-file\n").unwrap();
        let key = "orderTest__password";
        std::env::set_var(key, format!("[SECRET]:{}", file.display()));

        let mut env_last = serde_json::json!({ "orderTest": { "password": "" } });
        prepare_config(&mut env_last);
        apply_env_overrides(&mut env_last);
        let mut env_first = serde_json::json!({ "orderTest": { "password": "" } });
        apply_env_overrides(&mut env_first);
        prepare_config(&mut env_first);

        std::env::remove_var(key);
        let _ = std::fs::remove_file(&file);
        assert_eq!(env_last["orderTest"]["password"], "from-the-file");
        assert_eq!(env_first["orderTest"]["password"], "from-the-file");
    }

    #[test]
    fn debug_shows_whether_a_credential_is_set_but_not_what_it_is() {
        let db = DbConfig { host: "pg".into(), password: "hunter2".into(), ..Default::default() };
        let redis = SessionRedisConfig { url: vec!["redis://u:hunter2@r:6379".into()], ..Default::default() };
        let session = SessionConfig {
            secret: Some("hunter2".into()),
            db: Some(db.clone()),
            redis: Some(redis),
            ..Default::default()
        };
        let shown = format!("{:?} {db:?} {session:?}", ServerConfig { port: 3000, api_key: "hunter2".into() });
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("port: 3000") && shown.contains("host: \"pg\"") && shown.contains("password: ***"), "{shown}");
        assert!(format!("{:?}", ServerConfig::default()).contains("api_key: (unset)"));
    }
}

// ── Database connection config ───────────────────────────────────────────────
// Lives here rather than in `db` so it is available without the `db` feature:
// `SessionConfig` names it, and a redis-only build still has to deserialise a
// config file that contains a `db` block.

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct DbSslConfig {
    #[serde(default, deserialize_with = "deser_opt_bool_or_str")]
    pub enabled: Option<bool>,
    #[serde(default, deserialize_with = "deser_opt_bool_or_str")]
    pub verify: Option<bool>,
    #[serde(default)]
    pub ca_cert_file: Option<String>,
}

/// Standard PostgreSQL connection config shared across all hs services.
/// Embed this directly in your service's `AppConfig.db` field.
///
/// `port` is a `String` because some config.json files encode it that way;
/// `build_pool` parses it at runtime.
#[derive(Deserialize, Clone, Default)]
pub struct DbConfig {
    #[serde(default)]
    pub host: String,
    /// Port as a string — tolerates `"5432"` or `5432` in config.json.
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub ssl: Option<DbSslConfig>,
    #[serde(default, deserialize_with = "deser_opt_u32_or_str")]
    pub minpool: Option<u32>,
    #[serde(default, deserialize_with = "deser_opt_u32_or_str")]
    pub maxpool: Option<u32>,
    /// Idle-connection reap timeout, in seconds. When set, a pooled connection
    /// that has been idle for this long is closed, letting the pool shed surplus
    /// connections back down toward `minpool`. Unset → sqlx's default (no idle
    /// reaping), so the pool only ever grows toward `maxpool`.
    #[serde(default, deserialize_with = "deser_opt_u32_or_str")]
    pub idletimeoutsecs: Option<u32>,
    /// A statement slower than this many milliseconds is logged at WARN (target
    /// `sqlx::query`, with the SQL text but never its bind values), so with
    /// `otel` on it lands as a warning on the request's trace. Unset → sqlx's
    /// own 1000 ms; 250 is a good value for an OLTP service. `0` turns the
    /// slow-statement warning off. Every statement is still logged at DEBUG.
    #[serde(default, deserialize_with = "deser_opt_u32_or_str")]
    pub slowqueryms: Option<u32>,
    #[allow(dead_code)]
    #[serde(default, deserialize_with = "deser_opt_bool_or_str")]
    pub debug: Option<bool>,
}

/// Deserialise a list of strings from **either** a JSON array or a delimited
/// string.
///
/// The `__` env-override layer can only ever set a string at a path
/// (`set_nested` takes `&str`), so a config key typed as `Vec<String>` is
/// reachable from `config.json` and unreachable from the environment. That is
/// not a theoretical gap: the deployed stacks configure services almost
/// entirely through `service__key__subkey` env vars, so an array-typed key is
/// effectively un-deployable without this.
///
/// Accepts `["a:26379","b:26379"]` or `"a:26379,b:26379"` (comma, semicolon or
/// whitespace separated). Empty entries are dropped so a trailing comma is not
/// an error.
pub fn deser_string_list<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Value::deserialize(d)?;
    Ok(match v {
        Value::Null => Vec::new(),
        Value::String(s) => s
            .split([',', ';', ' ', '\t', '\n'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
        Value::Array(items) => items
            .into_iter()
            .map(|i| match i {
                Value::String(s) => s,
                other => other.to_string(),
            })
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        other => vec![other.to_string()],
    })
}

// ── Browser session store config ─────────────────────────────────────────────

/// Redis settings for the browser-session store, covering both shapes
/// [`crate::web_login_redis::RedisSessionStore`] supports.
///
/// **One key holds the addresses in both modes**, and `masterName` decides
/// which mode they are addresses *for*. An earlier revision had `url` for a
/// single node and `hosts` for Sentinel, which meant moving between them was
/// not "change a value" but "know which of two keys this deployment uses".
///
/// `masterName` set → the list is Sentinel addresses. Unset → a single direct
/// node. Deliberately keyed on `masterName` rather than on how many entries
/// were written: a one-node Sentinel is legitimate in development, and
/// inferring the mode from a list length would silently reinterpret it.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRedisConfig {
    /// Redis URL(s) — a JSON array or a delimited string, so it is settable as
    /// `session__redis__url="a:26379,b:26379,c:26379"` from a deployment stack
    /// that cannot express an array.
    ///
    /// Direct mode takes exactly one, e.g. `redis://session-redis:6379/0`,
    /// which carries db index, credentials and TLS (`rediss://`) inline.
    /// Sentinel mode takes the sentinel addresses, with or without a scheme.
    ///
    /// `urls` and `hosts` are accepted spellings of this same key.
    #[serde(default, alias = "urls", alias = "hosts", deserialize_with = "deser_string_list")]
    pub url: Vec<String>,
    /// Sentinel master group name. **Its presence selects Sentinel mode.**
    #[serde(default)]
    pub master_name: Option<String>,
    /// Redis logical db index. Sentinel mode only — in direct mode put it in
    /// the URL path (`redis://host:6379/3`), because that is where the redis
    /// crate reads it from and two sources for one value would disagree.
    #[serde(default, deserialize_with = "deser_opt_u32_or_str")]
    pub db: Option<u32>,
    #[serde(default)]
    pub username: Option<String>,
    /// Password. Accepts `auth` too, which is what the existing controllers
    /// spell it.
    #[serde(default, alias = "auth")]
    pub password: Option<String>,
    #[serde(default, deserialize_with = "deser_opt_bool_or_str")]
    pub tls: Option<bool>,
}

/// Canonical `session` config block, shared by every controller.
///
/// Previously each controller declared its own structurally identical copy and
/// hand-rolled the store selection beside it; this is the single definition, and
/// [`crate::session_store::build_session_store`] is the single builder.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionConfig {
    /// Which store backs browser sessions: `postgres`, `redis` or `memory`,
    /// matched case-insensitively.
    ///
    /// **Set this.** When it is set the choice is explicit and a store that
    /// cannot be built is a hard error. When it is absent the builder infers
    /// one and warns — that inference exists only so deployments predating this
    /// key keep working, and it is the exact "behaviour chosen by an absent
    /// key" shape that makes a misconfiguration look like a working service.
    #[serde(default)]
    pub store: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    /// Postgres backing the cross-replica store (`store: "postgres"`).
    #[serde(default)]
    pub db: Option<DbConfig>,
    /// Redis backing the cross-replica store (`store: "redis"`).
    #[serde(default)]
    pub redis: Option<SessionRedisConfig>,
    /// Session table name for the postgres store (defaults to `web_sessions`).
    #[serde(default)]
    pub table: Option<String>,
    /// Session lifetime in seconds. Defaults to 24h.
    #[serde(default, deserialize_with = "deser_opt_u32_or_str")]
    pub ttl_secs: Option<u32>,
    /// Whether the Postgres store must connect for the service to start at all.
    /// Unset or `true`: a failed connection is a startup error, so the service
    /// never reports healthy without its sessions. `false` is for a service
    /// whose login isn't essential: it starts regardless and connects on demand,
    /// never falling back to another store; session requests fail until then.
    #[serde(default, deserialize_with = "deser_opt_bool_or_str")]
    pub required_at_boot: Option<bool>,

}

#[cfg(test)]
mod service_block_tests {
    use super::*;

    #[test]
    fn service_blocks_read_strings_and_numbers_and_default_the_rest() {
        let v = serde_json::json!({
            "server": { "port": "3101", "apiKey": "k" },
            "bolt": { "port": "7688", "tls": "true", "graphName": "g" }
        });
        let server: ServerConfig = serde_json::from_value(v["server"].clone()).unwrap();
        assert_eq!((server.port, server.api_key.as_str()), (3101, "k"));
        let server: ServerConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!((server.port, server.api_key.as_str()), (3000, ""));
        let log: LogConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(log.level, "info");
        let bolt: BoltConfig = serde_json::from_value(v["bolt"].clone()).unwrap();
        assert_eq!((bolt.port, bolt.tls, bolt.graph_name.as_str(), bolt.host.as_str()), (7688, true, "g", ""));
        let bolt: BoltConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(bolt.port, 7687);
    }
}
