//! Kratos post-flow webhook: ingest a provider avatar into image-service (axum).
//!
//! On registration Kratos POSTs the new identity here (authenticated by a shared
//! `X-Webhook-Key`). The OIDC mapper has already written the raw provider avatar
//! URL into `traits.picture`; this hook downloads it, stores it in image-service,
//! and patches `traits.pictureId` with the returned image-service id (which the
//! consent bridge then surfaces as the `{ns}pictureId` claim).
//!
//! Fire-and-forget: every path returns 200 with a discriminator field, so a
//! picture failure never blocks the user's auth flow.
//!
//! Reusable, self-contained axum port of the hand-rolled hook in
//! `hs-login-controller` (actix). Mount on a PUBLIC path — it is called
//! server-to-server by Kratos, before any session cookie exists.
//!
//! Route: `POST /api/hooks/post-flow`

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use reqwest::{multipart, Client};
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::{error, info, warn};

use crate::config::DataServiceConfig;
use crate::ct::ct_eq;
use crate::http_client::SendTraced as _;

/// Post-flow hook configuration.
#[derive(Clone)]
pub struct AvatarHookConfig {
    /// Shared secret matched against the Kratos web_hook `api_key` header. An
    /// empty value disables auth (accepts any caller) — dev only.
    pub webhook_key: String,
    /// image-service client target (`{ url, apiKey }`).
    pub image_service: DataServiceConfig,
    /// Kratos admin API base, e.g. `http://kratos:4434`.
    pub kratos_admin_url: String,
    /// image-service scaling-set type for avatars (e.g. `userIcon`).
    pub image_type: String,
}

crate::config::debug_redacted!(AvatarHookConfig {
    shown: [image_service, kratos_admin_url, image_type],
    secret: [webhook_key],
});

/// Cheap-to-clone hook handle (shared config + pooled HTTP client).
#[derive(Clone)]
pub struct AvatarHook {
    cfg: Arc<AvatarHookConfig>,
    http: Client,
}

impl AvatarHook {
    pub fn new(cfg: AvatarHookConfig) -> Self {
        Self {
            cfg: Arc::new(cfg),
            http: crate::http_client::client(),
        }
    }

    /// Router serving `POST /api/hooks/post-flow`. Mount on a PUBLIC path — it
    /// is called by Kratos server-to-server, authed by the shared webhook key.
    pub fn router(self) -> Router {
        Router::new()
            .route("/api/hooks/post-flow", post(post_flow))
            .with_state(self)
    }

    fn kratos_admin(&self, path: &str) -> String {
        format!("{}{path}", self.cfg.kratos_admin_url.trim_end_matches('/'))
    }

    async fn get_identity(&self, id: &str) -> Result<Value> {
        let resp = self
            .http
            .get(self.kratos_admin(&format!("/admin/identities/{}", urlenc(id))))
            .header(reqwest::header::ACCEPT, "application/json")
            .send_traced()
            .await
            .context("Kratos getIdentity failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(anyhow!("Kratos getIdentity {id}: {status}: {}", trunc(&text)));
        }
        resp.json().await.context("Kratos identity decode")
    }

    /// PUT the identity back with `new_traits`, preserving
    /// `schema_id`/`state`/`metadata_public`/`metadata_admin`.
    async fn put_traits(&self, id: &str, identity: &Value, new_traits: Value) -> Result<()> {
        let mut body = serde_json::Map::new();
        if let Some(v) = identity.get("schema_id") {
            body.insert("schema_id".into(), v.clone());
        }
        body.insert(
            "state".into(),
            identity
                .get("state")
                .cloned()
                .unwrap_or_else(|| Value::String("active".into())),
        );
        body.insert("traits".into(), new_traits);
        if let Some(v) = identity.get("metadata_public") {
            body.insert("metadata_public".into(), v.clone());
        }
        if let Some(v) = identity.get("metadata_admin") {
            body.insert("metadata_admin".into(), v.clone());
        }

        let resp = self
            .http
            .put(self.kratos_admin(&format!("/admin/identities/{}", urlenc(id))))
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&Value::Object(body))
            .send_traced()
            .await
            .context("Kratos updateIdentity failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(anyhow!("Kratos updateIdentity {id}: {status}: {}", trunc(&text)));
        }
        Ok(())
    }

    /// Download an external image URL and forward its bytes to image-service,
    /// returning the new image id.
    async fn download_and_store(&self, image_url: &str) -> Result<String> {
        // The picture URL is the identity provider's, and can be signed (a
        // signature or token in its query or path): the span records its
        // origin only, and neither the error nor the log line carries it.
        let resp = self
            .http
            .get(image_url)
            .send_traced_opaque()
            .await
            .map_err(reqwest::Error::without_url)
            .context("avatar download failed")?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "avatar download HTTP {} from {}",
                resp.status(),
                origin(image_url)
            ));
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        // Derive a file extension from the content-type ("image/png" → "png"),
        // falling back to the URL path suffix, then "png".
        let extension = content_type
            .as_deref()
            .and_then(|ct| ct.split(';').next())
            .map(str::trim)
            .and_then(|s| s.split('/').next_back())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                let path = reqwest::Url::parse(image_url).ok()?.path().to_string();
                path.rsplit_once('.').map(|(_, ext)| ext.to_string())
            })
            .unwrap_or_else(|| "png".to_string());
        let bytes = resp
            .bytes()
            .await
            .map_err(reqwest::Error::without_url)
            .context("avatar body read failed")?
            .to_vec();
        let mime = content_type.unwrap_or_else(|| format!("image/{extension}"));

        let url = format!(
            "{}/api/image/{}?forceImmediateResize=true",
            self.cfg.image_service.url.trim_end_matches('/'),
            urlenc(&self.cfg.image_type),
        );
        let part = multipart::Part::bytes(bytes)
            .file_name(format!("avatar.{extension}"))
            .mime_str(&mime)
            .context("invalid avatar content-type")?;
        let form = multipart::Form::new().part("image", part);
        let mut req = self.http.post(&url).multipart(form);
        if !self.cfg.image_service.api_key.is_empty() {
            req = req.header("X-Api-Key", &self.cfg.image_service.api_key);
        }
        let resp = req.send_traced().await.context("image-service upload failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(anyhow!("image-service upload HTTP {status}: {}", trunc(&text)));
        }
        let rec: ImageRecord = resp.json().await.context("image-service upload decode")?;
        Ok(rec.id)
    }
}

#[derive(Deserialize)]
struct ImageRecord {
    id: String,
}

#[derive(Deserialize, Default)]
struct WebhookBody {
    #[serde(default)]
    identity_id: Option<String>,
    #[serde(default)]
    identity: Option<NestedIdentity>,
}

#[derive(Deserialize, Default)]
struct NestedIdentity {
    #[serde(default)]
    id: Option<String>,
}

async fn post_flow(
    State(hook): State<AvatarHook>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    // Auth: constant-time compare of the shared webhook key.
    let sent = headers
        .get("X-Webhook-Key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct_eq(sent.as_bytes(), hook.cfg.webhook_key.as_bytes()) {
        warn!("post-flow: bad webhook key");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }

    let parsed: WebhookBody = serde_json::from_value(body).unwrap_or_default();
    let Some(identity_id) = parsed
        .identity_id
        .or_else(|| parsed.identity.and_then(|i| i.id))
    else {
        warn!("post-flow: no identity id in payload");
        return ok(json!({ "ok": true, "skipped": "no_identity_id" }));
    };

    let identity = match hook.get_identity(&identity_id).await {
        Ok(i) => i,
        Err(e) => {
            error!("post-flow: getIdentity failed identityId={identity_id}: {e:#}");
            return ok(json!({ "ok": true, "error": "lookup_failed" }));
        }
    };
    let traits = identity
        .get("traits")
        .cloned()
        .unwrap_or_else(|| Value::Object(Default::default()));

    // Already ingested — idempotent.
    if traits
        .get("pictureId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .is_some()
    {
        info!("post-flow: pictureId already set, skipping identityId={identity_id}");
        return ok(json!({ "ok": true, "skipped": "already_uploaded" }));
    }

    let Some(picture) = traits
        .get("picture")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        info!("post-flow: no picture trait, skipping identityId={identity_id}");
        return ok(json!({ "ok": true, "skipped": "no_picture" }));
    };

    // Sentinel `image-service://<uuid>`: the id is already known — adopt it and
    // clear the URL. Otherwise download the URL and store it.
    let sentinel = sentinel_id(picture);
    let image_id = match &sentinel {
        Some(id) => id.clone(),
        None => match hook.download_and_store(picture).await {
            Ok(id) => id,
            Err(e) => {
                error!("post-flow: upload failed (swallowed) identityId={identity_id}: {e:#}");
                return ok(json!({ "ok": true, "error": "upload_failed" }));
            }
        },
    };

    let mut new_traits = traits.clone();
    if let Value::Object(map) = &mut new_traits {
        map.insert("pictureId".into(), Value::String(image_id.clone()));
        if sentinel.is_some() {
            map.insert("picture".into(), Value::String(String::new()));
        }
    }
    if let Err(e) = hook.put_traits(&identity_id, &identity, new_traits).await {
        error!("post-flow: identity patch failed identityId={identity_id}: {e:#}");
        return ok(json!({ "ok": true, "error": "patch_failed" }));
    }

    let action = if sentinel.is_some() { "sentinel" } else { "uploaded" };
    info!("post-flow: {action} avatar identityId={identity_id} imageId={image_id}");
    ok(json!({ "ok": true, "action": action, "imageId": image_id }))
}

fn ok(v: Value) -> Response {
    (StatusCode::OK, Json(v)).into_response()
}

/// Recognise the `image-service://<36-char-uuid>` sentinel and return the id.
fn sentinel_id(picture: &str) -> Option<String> {
    let rest = picture.strip_prefix("image-service://")?;
    if rest.len() == 36 && rest.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        Some(rest.to_string())
    } else {
        None
    }
}

fn trunc(s: &str) -> String {
    s.chars().take(200).collect()
}

/// `scheme://host[:port]` of `url`, for a message about a URL that may be
/// signed; a URL that does not parse is not echoed at all.
fn origin(url: &str) -> String {
    reqwest::Url::parse(url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| "<unparseable url>".to_string())
}

/// Percent-encode a path segment (mirrors `encodeURIComponent`).
fn urlenc(s: &str) -> String {
    const KEEP: &[u8] = b"-_.!~*'()";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || KEEP.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentinel_matches_uuid_only() {
        assert_eq!(
            sentinel_id("image-service://2fa8add8-5621-4912-8078-f6d32cb00180").as_deref(),
            Some("2fa8add8-5621-4912-8078-f6d32cb00180")
        );
        assert!(sentinel_id("https://lh3.googleusercontent.com/a/xyz").is_none());
        assert!(sentinel_id("image-service://not-a-uuid").is_none());
    }

    #[test]
    fn ct_eq_basic() {
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secreu"));
        assert!(!ct_eq(b"secret", b"sec"));
        assert!(ct_eq(b"", b""));
    }

    fn hook() -> AvatarHook {
        AvatarHook::new(AvatarHookConfig {
            webhook_key: String::new(),
            image_service: DataServiceConfig::default(),
            kratos_admin_url: "http://127.0.0.1:9".into(),
            image_type: "userIcon".into(),
        })
    }

    /// A provider picture URL can be signed. Whether the download is refused
    /// or answered with an error status, neither the error chain (which the
    /// handler logs) nor the span carries anything past its origin.
    #[tokio::test]
    async fn a_picture_url_reaches_no_error_and_no_span_past_its_origin() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cap = crate::telemetry::test_capture::capture();
        let _g = crate::telemetry::test_capture::install(&cap);

        let refused = hook().download_and_store("http://127.0.0.1:9/a/PATHSECRET?sig=QUERYSECRET").await;
        let refused = format!("{:#}", refused.unwrap_err());

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await.unwrap();
        });
        let denied = hook().download_and_store(&format!("{base}/a/PATHSECRET?sig=QUERYSECRET")).await;
        let denied = format!("{:#}", denied.unwrap_err());

        for msg in [&refused, &denied] {
            assert!(!msg.contains("SECRET"), "the picture URL leaked into the error: {msg}");
        }
        assert!(denied.contains(&base), "the origin is kept: {denied}");
        let rec = cap.lock().unwrap().clone();
        assert!(!rec.iter().any(|(_, v)| v.contains("SECRET")), "the picture URL reached a span: {rec:?}");
    }

    /// A picture host that goes quiet ends the download, before or after its
    /// headers, and the error still keeps the URL to itself.
    #[tokio::test]
    async fn a_picture_host_that_goes_quiet_is_an_error_without_the_url() {
        use crate::http_client::test_stall::{silent, silent_after_headers};
        for peer in [silent().await, silent_after_headers().await] {
            let url = format!("{}/a/PATHSECRET?sig=QUERYSECRET", peer.base);
            let hook = hook();
            let e = peer.gives_up_after(20, hook.download_and_store(&url)).await.unwrap_err();
            tokio::time::resume();
            let timed_out = e.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout);
            assert!(timed_out, "{e:#}");
            assert!(!format!("{e:#}").contains("SECRET"), "the picture URL leaked into the error: {e:#}");
        }
    }
}
