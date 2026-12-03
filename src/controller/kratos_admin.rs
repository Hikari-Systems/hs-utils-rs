//! Minimal Kratos admin client for the controller toolkit: public-profile
//! lookup, terms-version read, and a `metadata_public` writer. Reuses the
//! resource-server's [`ReqwestKratosFetcher`] for the GET (via `fetch_raw`) so
//! identity fetching is not duplicated; the PUT is hand-rolled here.
//!
//! Since v0.44.0 it also manages identities for a service that keeps people's
//! contact details in Kratos (Rally RAL-228): [`KratosAdmin::create_identity`],
//! [`KratosAdmin::find_by_identifier`] (a credential identifier such as an
//! E.164 phone), [`KratosAdmin::get_identities`] (a batch by id),
//! [`KratosAdmin::patch_traits`] and [`KratosAdmin::delete_identity`]. Their
//! errors ([`IdentityError`]) never carry Kratos's message text, which quotes
//! the trait values it refused: only the JSON pointers of the traits at fault.

use anyhow::{anyhow, Result};
use serde_json::Value;

use crate::mcp_resource_server::kratos_resolver::ReqwestKratosFetcher;
use crate::http_client::SendTraced as _;

/// Owner/public profile resolved from a Kratos identity.
#[derive(Debug, Clone)]
pub struct OwnerProfile {
    pub id: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub picture_image_service_id: Option<String>,
}

/// An identity as the admin API answers it: its id, schema, state and traits.
#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub id: String,
    pub schema_id: String,
    /// `active` or `inactive`.
    pub state: Option<String>,
    pub traits: Value,
}

impl Identity {
    fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            id: v.get("id")?.as_str()?.to_string(),
            schema_id: v.get("schema_id").and_then(Value::as_str).unwrap_or_default().to_string(),
            state: v.get("state").and_then(Value::as_str).map(str::to_string),
            traits: v.get("traits").cloned().unwrap_or(Value::Null),
        })
    }
}

/// Why an identity write failed. No variant carries Kratos's message text,
/// which quotes the refused values (a phone number, an email).
#[derive(Debug)]
pub enum IdentityError {
    /// `409`: another identity already has one of these credential
    /// identifiers (Kratos's identifiers are unique across the instance).
    Conflict,
    /// `400`: the traits don't satisfy the schema; the JSON pointers of the
    /// traits at fault (e.g. `/traits/phone`), never their values.
    Invalid(Vec<String>),
    /// `404`: no identity with that id.
    NotFound,
    /// Not configured, unreachable, or any other answer (status only).
    Other(anyhow::Error),
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityError::Conflict => write!(f, "kratos: an identity with this identifier already exists"),
            IdentityError::Invalid(at) => write!(f, "kratos: traits refused at {}", at.join(", ")),
            IdentityError::NotFound => write!(f, "kratos: no such identity"),
            IdentityError::Other(e) => write!(f, "kratos: {e}"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// The ids Kratos is asked for in one `GET /admin/identities?ids=…`.
pub const IDS_PER_REQUEST: usize = 100;

/// Kratos admin operations over `{admin_url}/admin/identities/{sub}`.
#[derive(Clone)]
pub struct KratosAdmin {
    fetcher: ReqwestKratosFetcher,
    http: reqwest::Client,
    admin_url: String,
}

impl KratosAdmin {
    /// `admin_url` is the Kratos admin API base (e.g. `http://kratos:4434`).
    /// Shares the supplied `reqwest::Client`.
    pub fn new(admin_url: impl Into<String>, http: reqwest::Client) -> Self {
        let admin_url = admin_url.into().trim_end_matches('/').to_string();
        let fetcher = ReqwestKratosFetcher::with_client(admin_url.clone(), http.clone());
        Self {
            fetcher,
            http,
            admin_url,
        }
    }

    /// `true` when no admin URL is configured (operations become no-ops/None).
    fn enabled(&self) -> bool {
        !self.admin_url.is_empty()
    }

    /// Look up a user's public profile by Kratos sub.
    pub async fn lookup_by_sub(&self, sub: &str) -> Option<OwnerProfile> {
        let identity = self.fetcher.fetch_raw(sub).await?;
        let traits = identity.get("traits").cloned().unwrap_or(Value::Null);
        let picture_image_service_id = identity
            .pointer("/metadata_public/pictureId")
            .and_then(Value::as_str)
            .or_else(|| traits.get("pictureId").and_then(Value::as_str))
            .or_else(|| traits.get("pictureImageServiceId").and_then(Value::as_str))
            .map(str::to_string);
        Some(OwnerProfile {
            id: sub.to_string(),
            email: traits.get("email").and_then(Value::as_str).map(str::to_string),
            name: name_from_traits(&traits),
            picture_image_service_id,
        })
    }

    /// Read `metadata_public.terms.version` (the accepted terms version). `None`
    /// when the user has never accepted or on any lookup failure.
    pub async fn terms_version(&self, sub: &str) -> Option<String> {
        let identity = self.fetcher.fetch_raw(sub).await?;
        identity
            .pointer("/metadata_public/terms/version")
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    /// Shallow-merge `patch` into the identity's `metadata_public` and PUT it
    /// back. Preserves `schema_id`/`state`/`traits`/`metadata_admin`.
    pub async fn update_metadata_public(&self, sub: &str, patch: Value) -> Result<()> {
        if !self.enabled() {
            return Err(anyhow!("kratos admin_url not configured"));
        }
        let identity = self
            .fetcher
            .fetch_raw(sub)
            .await
            .ok_or_else(|| anyhow!("identity not found: {sub}"))?;

        let mut metadata_public = identity
            .get("metadata_public")
            .cloned()
            .filter(Value::is_object)
            .unwrap_or_else(|| Value::Object(Default::default()));
        if let (Value::Object(dst), Value::Object(src)) = (&mut metadata_public, &patch) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }

        let mut body = serde_json::Map::new();
        if let Some(schema_id) = identity.get("schema_id") {
            body.insert("schema_id".into(), schema_id.clone());
        }
        if let Some(s) = identity.get("state") {
            body.insert("state".into(), s.clone());
        }
        if let Some(t) = identity.get("traits") {
            body.insert("traits".into(), t.clone());
        }
        if let Some(m) = identity.get("metadata_admin") {
            body.insert("metadata_admin".into(), m.clone());
        }
        body.insert("metadata_public".into(), metadata_public);

        let url = format!("{}/admin/identities/{}", self.admin_url, urlenc(sub));
        let resp = self
            .http
            .put(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&Value::Object(body))
            .send_traced()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(anyhow!("Kratos updateMetadataPublic {sub}: {status}: {text}"));
        }
        Ok(())
    }

    fn identities_url(&self) -> String {
        format!("{}/admin/identities", self.admin_url)
    }

    fn not_configured() -> IdentityError {
        IdentityError::Other(anyhow!("kratos admin_url not configured"))
    }

    /// Creates an identity on `schema_id` with `traits` (state `active`).
    pub async fn create_identity(&self, schema_id: &str, traits: Value) -> Result<Identity, IdentityError> {
        if !self.enabled() {
            return Err(Self::not_configured());
        }
        let body = serde_json::json!({ "schema_id": schema_id, "traits": traits, "state": "active" });
        let resp = self
            .http
            .post(self.identities_url())
            .header(reqwest::header::ACCEPT, "application/json")
            .json(&body)
            .send_traced()
            .await
            .map_err(|e| IdentityError::Other(anyhow!("createIdentity: {}", e.without_url())))?;
        identity_answer(resp, "createIdentity").await
    }

    /// The identities holding `identifier` as a credential identifier (an
    /// email for a password, an E.164 phone for an SMS code). Kratos matches
    /// it exactly, so give it in the form the schema stores it.
    pub async fn find_by_identifier(&self, identifier: &str) -> Result<Vec<Identity>, IdentityError> {
        if !self.enabled() {
            return Err(Self::not_configured());
        }
        let resp = self
            .http
            .get(self.identities_url())
            .query(&[("credentials_identifier", identifier)])
            .header(reqwest::header::ACCEPT, "application/json")
            .send_traced()
            .await
            .map_err(|e| IdentityError::Other(anyhow!("listIdentities: {}", e.without_url())))?;
        list_answer(resp, "listIdentities").await
    }

    /// The identities with these ids, in batches of [`IDS_PER_REQUEST`]. An id
    /// Kratos doesn't have is left out; the order is Kratos's, not `ids`'.
    pub async fn get_identities(&self, ids: &[String]) -> Result<Vec<Identity>, IdentityError> {
        if !self.enabled() {
            return Err(Self::not_configured());
        }
        let mut out = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(IDS_PER_REQUEST) {
            let mut q: Vec<(&str, &str)> = chunk.iter().map(|id| ("ids", id.as_str())).collect();
            let size = chunk.len().to_string();
            q.push(("page_size", size.as_str()));
            let resp = self
                .http
                .get(self.identities_url())
                .query(&q)
                .header(reqwest::header::ACCEPT, "application/json")
                .send_traced()
                .await
                .map_err(|e| IdentityError::Other(anyhow!("listIdentities: {}", e.without_url())))?;
            out.extend(list_answer(resp, "listIdentities").await?);
        }
        Ok(out)
    }

    /// Sets or removes traits by name with a JSON Patch: a value sets the
    /// trait (`add`, which replaces), `null` removes it. Every other trait,
    /// and the identity's credentials and metadata, are left as they are. A
    /// credential identifier follows its trait (a new phone is found by the
    /// new number, and the old one finds nothing). The identity is read first,
    /// because Kratos refuses the whole patch for removing a trait it hasn't.
    pub async fn patch_traits(&self, id: &str, traits: &serde_json::Map<String, Value>) -> Result<Identity, IdentityError> {
        if !self.enabled() {
            return Err(Self::not_configured());
        }
        let current = self.fetcher.fetch_raw(id).await.ok_or(IdentityError::NotFound)?;
        let has = |k: &str| current.pointer("/traits").and_then(|t| t.get(k)).is_some();
        let traits: serde_json::Map<String, Value> =
            traits.iter().filter(|(k, v)| !v.is_null() || has(k)).map(|(k, v)| (k.clone(), v.clone())).collect();
        if traits.is_empty() {
            return Identity::from_json(&current).ok_or_else(|| IdentityError::Other(anyhow!("patchIdentity: no identity")));
        }
        let resp = self
            .http
            .patch(format!("{}/{}", self.identities_url(), urlenc(id)))
            .header(reqwest::header::ACCEPT, "application/json")
            .json(&traits_patch(&traits))
            .send_traced()
            .await
            .map_err(|e| IdentityError::Other(anyhow!("patchIdentity: {}", e.without_url())))?;
        identity_answer(resp, "patchIdentity").await
    }

    /// Deletes an identity. `Ok(false)` when there was none.
    pub async fn delete_identity(&self, id: &str) -> Result<bool, IdentityError> {
        if !self.enabled() {
            return Err(Self::not_configured());
        }
        let resp = self
            .http
            .delete(format!("{}/{}", self.identities_url(), urlenc(id)))
            .send_traced()
            .await
            .map_err(|e| IdentityError::Other(anyhow!("deleteIdentity: {}", e.without_url())))?;
        match resp.status().as_u16() {
            204 | 200 => Ok(true),
            404 => Ok(false),
            s => Err(IdentityError::Other(anyhow!("deleteIdentity: {s}"))),
        }
    }
}

/// Pull a display name from Kratos traits (`name` may be a string or a
/// `{ first, last }` object).
fn name_from_traits(traits: &Value) -> Option<String> {
    match traits.get("name") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Object(_)) => {
            let first = traits.pointer("/name/first").and_then(Value::as_str).unwrap_or("");
            let last = traits.pointer("/name/last").and_then(Value::as_str).unwrap_or("");
            let joined = format!("{first} {last}").trim().to_string();
            if joined.is_empty() {
                None
            } else {
                Some(joined)
            }
        }
        _ => None,
    }
}

/// A JSON Patch over `/traits/<name>`: `add` for a value, `remove` for `null`.
fn traits_patch(traits: &serde_json::Map<String, Value>) -> Value {
    Value::Array(
        traits
            .iter()
            .map(|(k, v)| {
                let path = format!("/traits/{}", k.replace('~', "~0").replace('/', "~1"));
                if v.is_null() {
                    serde_json::json!({ "op": "remove", "path": path })
                } else {
                    serde_json::json!({ "op": "add", "path": path, "value": v })
                }
            })
            .collect(),
    )
}

/// The JSON pointers Kratos's schema error names (`I[#/traits/phone]`), and
/// nothing of the values it quotes.
fn refused_at(body: &Value) -> Vec<String> {
    let reason = body.pointer("/error/reason").and_then(Value::as_str).unwrap_or("");
    let mut at: Vec<String> = Vec::new();
    let mut rest = reason;
    while let Some(i) = rest.find("I[#") {
        rest = &rest[i + 3..];
        if let Some(end) = rest.find(']') {
            let p = rest[..end].to_string();
            if !p.is_empty() && !at.contains(&p) {
                at.push(p);
            }
            rest = &rest[end..];
        } else {
            break;
        }
    }
    at
}

async fn write_error(resp: reqwest::Response, op: &str) -> IdentityError {
    let status = resp.status().as_u16();
    match status {
        409 => IdentityError::Conflict,
        404 => IdentityError::NotFound,
        400 => {
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            IdentityError::Invalid(refused_at(&body))
        }
        _ => IdentityError::Other(anyhow!("{op}: {status}")),
    }
}

async fn identity_answer(resp: reqwest::Response, op: &str) -> Result<Identity, IdentityError> {
    if !resp.status().is_success() {
        return Err(write_error(resp, op).await);
    }
    let body: Value = resp.json().await.map_err(|e| IdentityError::Other(anyhow!("{op}: decode: {}", e.without_url())))?;
    Identity::from_json(&body).ok_or_else(|| IdentityError::Other(anyhow!("{op}: no identity in the answer")))
}

async fn list_answer(resp: reqwest::Response, op: &str) -> Result<Vec<Identity>, IdentityError> {
    if !resp.status().is_success() {
        return Err(write_error(resp, op).await);
    }
    let body: Value = resp.json().await.map_err(|e| IdentityError::Other(anyhow!("{op}: decode: {}", e.without_url())))?;
    Ok(body.as_array().map(|a| a.iter().filter_map(Identity::from_json).collect()).unwrap_or_default())
}

/// Percent-encode a path segment (mirrors `encodeURIComponent`).
fn urlenc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~' | b'*'
            | b'\'' | b'(' | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    /// A server answering each request with the next of `raws`, and sending
    /// back what it was asked (request line, headers and body).
    async fn kratos(raws: Vec<&'static str>) -> (KratosAdmin, mpsc::UnboundedReceiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            for raw in raws {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 16384];
                let mut got = String::new();
                // Read the head, then as much body as Content-Length says.
                loop {
                    let n = sock.read(&mut buf).await.unwrap();
                    got.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if let Some(h) = got.find("\r\n\r\n") {
                        let len = got[..h]
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if got.len() >= h + 4 + len {
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                tx.send(got).unwrap();
                sock.write_all(raw.as_bytes()).await.unwrap();
            }
        });
        let http = reqwest::Client::builder().pool_max_idle_per_host(0).build().unwrap();
        (KratosAdmin::new(format!("http://{addr}/"), http), rx)
    }

    fn ok(status: &str, body: &str) -> &'static str {
        Box::leak(format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).into_boxed_str())
    }

    const PERSON: &str = r#"{"id":"0190e3a0-0000-7000-8000-000000000001","schema_id":"employee_v0","state":"active","traits":{"phone":"+442079460123","name":"Test Person"}}"#;

    #[tokio::test]
    async fn creates_an_identity_on_its_schema() {
        let (k, mut rx) = kratos(vec![ok("201 Created", PERSON)]).await;
        let id = k.create_identity("employee_v0", serde_json::json!({ "phone": "+442079460123" })).await.unwrap();
        assert_eq!(id.id, "0190e3a0-0000-7000-8000-000000000001");
        assert_eq!(id.schema_id, "employee_v0");
        assert_eq!(id.traits["name"], "Test Person");
        let req = rx.recv().await.unwrap();
        assert!(req.starts_with("POST /admin/identities HTTP/1.1"), "{req}");
        assert!(req.contains(r#""schema_id":"employee_v0""#) && req.contains(r#""state":"active""#));
    }

    #[tokio::test]
    async fn a_taken_identifier_is_a_conflict_and_a_refusal_names_only_the_trait() {
        let (k, _rx) = kratos(vec![
            ok("409 Conflict", r#"{"error":{"code":409,"reason":"This identity conflicts with another identity that already exists."}}"#),
            ok(
                "400 Bad Request",
                r#"{"error":{"code":400,"reason":"I[#/traits/phone] S[#/properties/traits/properties/phone] validation failed\n  I[#/traits/phone] S[#/properties/traits/properties/phone/format] \"+447700900123\" is not valid \"tel\""}}"#,
            ),
        ])
        .await;
        assert!(matches!(k.create_identity("employee_v0", serde_json::json!({})).await, Err(IdentityError::Conflict)));
        let e = k.create_identity("employee_v0", serde_json::json!({})).await.unwrap_err();
        assert!(matches!(&e, IdentityError::Invalid(at) if at == &vec!["/traits/phone".to_string()]), "{e:?}");
        assert!(!format!("{e} {e:?}").contains("7700"), "the refused number leaked: {e:?}");
    }

    #[tokio::test]
    async fn finds_by_an_identifier_encoded_whole() {
        let (k, mut rx) = kratos(vec![ok("200 OK", &format!("[{PERSON}]")), ok("200 OK", "[]")]).await;
        let found = k.find_by_identifier("+442079460123").await.unwrap();
        assert_eq!(found.len(), 1);
        let req = rx.recv().await.unwrap();
        assert!(req.starts_with("GET /admin/identities?credentials_identifier=%2B442079460123 HTTP/1.1"), "{req}");
        assert!(k.find_by_identifier("+440000000000").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn reads_ids_in_batches() {
        let ids: Vec<String> = (0..(IDS_PER_REQUEST + 1)).map(|i| format!("id-{i}")).collect();
        let (k, mut rx) = kratos(vec![ok("200 OK", &format!("[{PERSON}]")), ok("200 OK", "[]")]).await;
        assert_eq!(k.get_identities(&ids).await.unwrap().len(), 1);
        let first = rx.recv().await.unwrap();
        let second = rx.recv().await.unwrap();
        assert_eq!(first.lines().next().unwrap().matches("ids=").count(), IDS_PER_REQUEST);
        assert!(first.contains("page_size=100"));
        assert!(second.starts_with(&format!("GET /admin/identities?ids=id-{IDS_PER_REQUEST}&page_size=1 ")), "{second}");
        // No ids, no request.
        assert!(k.get_identities(&[]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn patches_traits_by_name_and_removes_a_null() {
        // The identity has a name and no email: the name's null is a remove, the email's is dropped.
        let (k, mut rx) = kratos(vec![ok("200 OK", PERSON), ok("200 OK", PERSON), ok("404 Not Found", r#"{"error":{"code":404}}"#)]).await;
        let mut t = serde_json::Map::new();
        t.insert("phone".into(), Value::String("+442079460124".into()));
        t.insert("email".into(), Value::Null);
        t.insert("name".into(), Value::Null);
        k.patch_traits("abc/1", &t).await.unwrap();
        assert!(rx.recv().await.unwrap().starts_with("GET /admin/identities/abc%2F1 "));
        let req = rx.recv().await.unwrap();
        assert!(req.starts_with("PATCH /admin/identities/abc%2F1 HTTP/1.1"), "{req}");
        let body: Value = serde_json::from_str(&req[req.find("\r\n\r\n").unwrap() + 4..]).unwrap();
        assert_eq!(
            body,
            serde_json::json!([
                { "op": "remove", "path": "/traits/name" },
                { "op": "add", "path": "/traits/phone", "value": "+442079460124" },
            ])
        );
        assert!(matches!(k.patch_traits("gone", &t).await, Err(IdentityError::NotFound)));
    }

    #[tokio::test]
    async fn deletes_and_says_when_there_was_none() {
        let (k, mut rx) = kratos(vec![
            "HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n",
            ok("404 Not Found", r#"{"error":{"code":404}}"#),
        ])
        .await;
        assert!(k.delete_identity("x").await.unwrap());
        assert!(rx.recv().await.unwrap().starts_with("DELETE /admin/identities/x HTTP/1.1"));
        assert!(!k.delete_identity("x").await.unwrap());
    }

    #[tokio::test]
    async fn a_failed_request_never_carries_the_number_in_its_url() {
        // Nothing listens on this port: reqwest's error would name the URL, query and all.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let k = KratosAdmin::new(format!("http://{addr}"), reqwest::Client::new());
        let e = k.find_by_identifier("+442079460123").await.unwrap_err();
        let shown = format!("{e} {e:?}");
        assert!(matches!(e, IdentityError::Other(_)));
        assert!(!shown.contains("2079460123") && !shown.contains("credentials_identifier"), "{shown}");
    }

    #[tokio::test]
    async fn without_an_admin_url_nothing_is_sent() {
        let k = KratosAdmin::new("", reqwest::Client::new());
        assert!(matches!(k.find_by_identifier("+44").await, Err(IdentityError::Other(_))));
        assert!(matches!(k.delete_identity("x").await, Err(IdentityError::Other(_))));
    }
}
