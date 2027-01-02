//! Requests to a URL that came from someone else: a caller, a tenant's settings, a discovery
//! document. A service sits on a network the sender doesn't, next to other services and the cloud
//! metadata endpoint, so an unchecked URL lets them read those through it (SSRF).
//!
//! ```rust,ignore
//! use hs_utils::{egress::{self, EgressPolicy}, http_client::SendTraced as _};
//! // At startup. `egress.allowInternal` is empty except on a local stack.
//! let policy = EgressPolicy::public_only().allow_internal(&cfg.egress.allow_internal);
//! let web = policy.client(reqwest::Client::builder().timeout(TIMEOUT), 5)?;
//! // Per request.
//! let resp = web.get(&req.url)?.send_traced_opaque().await?;
//! let body = egress::read_capped(resp, 5 * 1024 * 1024).await?;
//! ```
//!
//! **Both halves are needed.** [`EgressPolicy::check_url`] sees an address written in the URL, which
//! reqwest connects to without asking its resolver. The resolver sees what a *name* points at, and
//! reqwest connects to exactly the addresses it returns, so a name that changes its answer between
//! the check and the connect gains nothing. [`GuardedClient`] does both, and checks every redirect.
//!
//! Decisions are made on the parsed host, never on the text: `http://2130706433/`, `http://0x7f.1/`
//! and `http://127.1/` are all 127.0.0.1 by then.
//!
//! **Not covered:** a network that translates IPv6 to its own IPv4 through a prefix of its own
//! choosing (RFC 6052) looks public here. The two well-known NAT64 prefixes are handled.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{ClientBuilder, Method, RequestBuilder, Response, Url};
use serde::Deserialize;

/// The `egress` block of a service's config.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EgressConfig {
    /// For [`EgressPolicy::allow_internal`]: the local stack's own hosts. Empty anywhere else.
    pub allow_internal: String,
}

// ── Refusals ────────────────────────────────────────────────────────────────

/// Why a URL was refused. The text is safe to show whoever sent the URL: it never says what a name
/// resolved to, nor whether anything answered there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// It doesn't parse, or has no host.
    Invalid,
    /// Not `http` or `https`, or `http` under [`EgressPolicy::https_only`].
    Scheme,
    /// An internal address, or a name that is or resolves to one.
    NotPublic,
}

impl Refusal {
    /// A fixed token for logs, metrics and error codes.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Invalid => "invalid_url",
            Refusal::Scheme => "scheme",
            Refusal::NotPublic => "not_public",
        }
    }

    /// The text for whoever sent the URL.
    pub fn message(self) -> &'static str {
        match self {
            Refusal::Invalid => "the URL is not valid",
            Refusal::Scheme => "the URL's scheme is not allowed",
            Refusal::NotPublic => "the URL is not a public address",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Refusal {}

/// The [`Refusal`] behind an error, if that is what it is. One made while connecting or following a
/// redirect arrives inside a `reqwest::Error`, whose own text only says the request failed.
pub fn refusal_in(err: &(dyn std::error::Error + 'static)) -> Option<Refusal> {
    let mut next = Some(err);
    while let Some(e) = next {
        if let Some(r) = e.downcast_ref::<Refusal>() {
            return Some(*r);
        }
        next = e.source();
    }
    None
}

// ── Addresses ───────────────────────────────────────────────────────────────

/// An address range. IPv4 is held as its IPv4-mapped IPv6 form, so one comparison serves both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Net {
    base: u128,
    prefix: u8,
}

const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Net {
    Net { base: Ipv4Addr::new(a, b, c, d).to_ipv6_mapped().to_bits(), prefix: 96 + prefix }
}

const fn v6(s0: u16, s1: u16, s2: u16, prefix: u8) -> Net {
    Net { base: Ipv6Addr::new(s0, s1, s2, 0, 0, 0, 0, 0).to_bits(), prefix }
}

impl Net {
    fn contains(&self, ip: IpAddr) -> bool {
        let bits = match ip {
            IpAddr::V4(a) => a.to_ipv6_mapped().to_bits(),
            IpAddr::V6(a) => a.to_bits(),
        };
        let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
        bits & mask == self.base & mask
    }

    /// `10.0.0.0/8`, `fd00::/8`, or one address.
    fn parse(s: &str) -> Option<Self> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
            None => (s, None),
        };
        match addr.parse::<IpAddr>().ok()? {
            IpAddr::V4(a) => {
                let prefix = prefix.unwrap_or(32);
                (prefix <= 32).then(|| Net { base: a.to_ipv6_mapped().to_bits(), prefix: 96 + prefix })
            }
            IpAddr::V6(a) => {
                let prefix = prefix.unwrap_or(128);
                (prefix <= 128).then(|| Net { base: a.to_bits(), prefix })
            }
        }
    }
}

/// Ranges that aren't a host on the public internet. Written out because `IpAddr::is_global` isn't
/// stable, and so that there is one list to audit.
const RESERVED: &[Net] = &[
    v4(0, 0, 0, 0, 8),          // "this network"
    v4(10, 0, 0, 0, 8),         // private
    v4(100, 64, 0, 0, 10),      // carrier-grade NAT
    v4(127, 0, 0, 0, 8),        // loopback
    v4(168, 63, 129, 16, 32),   // a cloud platform's host agent, on a public-looking address
    v4(169, 254, 0, 0, 16),     // link-local, cloud metadata included
    v4(172, 16, 0, 0, 12),      // private
    v4(192, 0, 0, 0, 24),       // IETF protocol assignments
    v4(192, 0, 2, 0, 24),       // documentation
    v4(192, 88, 99, 0, 24),     // 6to4 relays
    v4(192, 168, 0, 0, 16),     // private
    v4(198, 18, 0, 0, 15),      // benchmarking
    v4(198, 51, 100, 0, 24),    // documentation
    v4(203, 0, 113, 0, 24),     // documentation
    v4(224, 0, 0, 0, 4),        // multicast
    v4(240, 0, 0, 0, 4),        // reserved, broadcast included
    v6(0, 0, 0, 96),            // unspecified, loopback, IPv4-compatible
    v6(0x64, 0xff9b, 1, 48),    // NAT64 inside one network
    v6(0x100, 0, 0, 64),        // discard
    v6(0x2001, 0, 0, 32),       // Teredo, which hides an IPv4 address
    v6(0x2001, 0xdb8, 0, 32),   // documentation
    v6(0x3fff, 0, 0, 20),       // documentation
    v6(0x5f00, 0, 0, 16),       // segment routing
    v6(0xfc00, 0, 0, 7),        // unique local, cloud metadata included
    v6(0xfe80, 0, 0, 10),       // link-local
    v6(0xfec0, 0, 0, 10),       // site-local
    v6(0xff00, 0, 0, 8),        // multicast
];

/// The IPv4 address that traffic to `ip` ends up at, for the IPv6 forms that carry one.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let bits = ip.to_bits();
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..] => Some(Ipv4Addr::from_bits(bits as u32)),
        [0x2002, ..] => Some(Ipv4Addr::from_bits((bits >> 80) as u32)),
        _ => None,
    }
}

/// Is `ip` a host on the public internet? An IPv4 address inside an IPv6 one (mapped, NAT64, 6to4) is
/// judged as the IPv4 address.
pub fn is_public(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(a) => embedded_v4(a).map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    !RESERVED.iter().any(|n| n.contains(ip))
}

/// A name that only a private resolver answers: one label (a container or cluster service), or a
/// suffix set aside for internal use.
fn is_internal_name(name: &str) -> bool {
    const SUFFIXES: &[&str] = &[".localhost", ".local", ".internal", ".intranet", ".lan", ".home.arpa"];
    !name.contains('.') || SUFFIXES.iter().any(|s| name.ends_with(s))
}

/// Could `s` be the host of a URL? One that ends in a number is read as an address there, so it can't.
fn is_host_name(s: &str) -> bool {
    let last = s.trim_end_matches('.').rsplit('.').next().unwrap_or_default();
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) && last.bytes().any(|b| !b.is_ascii_digit())
}

fn normalise(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

// ── Policy ──────────────────────────────────────────────────────────────────

/// Where a request may go. Cheap to clone.
#[derive(Debug, Clone, Default)]
pub struct EgressPolicy(Arc<Rules>);

#[derive(Debug, Clone, Default)]
struct Rules {
    https_only: bool,
    nets: Vec<Net>,
    names: Vec<String>,
    /// Stands in for DNS, so a test can point a public-looking name at an internal address.
    #[cfg(test)]
    dns: Vec<(&'static str, Vec<SocketAddr>)>,
}

impl EgressPolicy {
    /// Public addresses only, over `http` or `https`.
    pub fn public_only() -> Self {
        Self::default()
    }

    /// Refuse plain `http` too.
    pub fn https_only(mut self) -> Self {
        Arc::make_mut(&mut self.0).https_only = true;
        self
    }

    /// Let through the internal hosts in a comma-separated list: networks and addresses
    /// (`10.1.0.0/16`, `fd00::1`), which also opens any name that resolves into them, or exact host
    /// names (`minio`). For local stacks; leave it empty elsewhere. An entry that is none of these
    /// opens nothing, and is logged as an error.
    pub fn allow_internal(mut self, list: &str) -> Self {
        let rules = Arc::make_mut(&mut self.0);
        for entry in list.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            if let Some(net) = Net::parse(entry) {
                rules.nets.push(net);
            } else if is_host_name(entry) {
                rules.names.push(normalise(entry));
            } else {
                tracing::error!(entry, "egress: an allowed internal host was ignored: not a host name, address or network");
            }
        }
        self
    }

    fn names(&self, name: &str) -> bool {
        self.0.names.iter().any(|n| n == name)
    }

    fn in_allowed_net(&self, ip: IpAddr) -> bool {
        self.0.nets.iter().any(|n| n.contains(ip))
    }

    /// May a request go to this address?
    pub fn allows(&self, ip: IpAddr) -> bool {
        is_public(ip) || self.in_allowed_net(ip)
    }

    /// Parse and check a URL. Nothing is looked up, so a public name still has to pass [`resolve`]
    /// (or a [`GuardedClient`]) before it is known to be one.
    ///
    /// [`resolve`]: Self::resolve
    pub fn parse(&self, url: &str) -> Result<Url, Refusal> {
        let url = Url::parse(url.trim()).map_err(|_| Refusal::Invalid)?;
        self.check_url(&url)?;
        Ok(url)
    }

    /// As [`parse`](Self::parse), for a URL already parsed.
    pub fn check_url(&self, url: &Url) -> Result<(), Refusal> {
        match url.scheme() {
            "https" => {}
            "http" if !self.0.https_only => {}
            _ => return Err(Refusal::Scheme),
        }
        let allowed = match url.domain() {
            Some(name) => {
                let name = normalise(name);
                // With networks allowed, an internal name gets as far as DNS, where its addresses decide.
                !is_internal_name(&name) || self.names(&name) || !self.0.nets.is_empty()
            }
            None => {
                let host = url.host_str().ok_or(Refusal::Invalid)?;
                let ip = host.trim_matches(['[', ']']).parse().map_err(|_| Refusal::Invalid)?;
                self.allows(ip)
            }
        };
        if allowed { Ok(()) } else { Err(refused(url.host_str().unwrap_or_default())) }
    }

    /// The addresses of `host` (a name or an address), all of them allowed. Connect to one of these, not
    /// to the name. This is for a client that isn't reqwest and takes a resolver of its own.
    ///
    /// A name with both public and internal addresses is refused whole: that mix is how a name is made
    /// to pass a check and then connect inside.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ResolveError> {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            return if self.allows(ip) { Ok(vec![SocketAddr::new(ip, port)]) } else { Err(refused(host).into()) };
        }
        let name = normalise(host);
        let named = self.names(&name);
        let internal = is_internal_name(&name);
        if internal && !named && self.0.nets.is_empty() {
            return Err(refused(host).into());
        }
        let addrs = self.lookup(host, port).await?;
        if addrs.is_empty() {
            return Err(std::io::Error::other("the name has no address").into());
        }
        let ok = |ip| named || if internal { self.in_allowed_net(ip) } else { self.allows(ip) };
        if addrs.iter().all(|a| ok(a.ip())) { Ok(addrs) } else { Err(refused(host).into()) }
    }

    async fn lookup(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        #[cfg(test)]
        if let Some((_, addrs)) = self.0.dns.iter().find(|(n, _)| *n == host) {
            return Ok(addrs.iter().map(|a| SocketAddr::new(a.ip(), port)).collect());
        }
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }

    /// Build a client held to this policy, following at most `max_redirects` (0 returns the redirect
    /// itself). Set timeouts on `builder`: reqwest has none of its own. Its resolver, redirect policy
    /// and proxy are replaced; a proxy would look names up where this can't see, so `HTTPS_PROXY` has no
    /// effect. No `Referer` is sent: a redirect would pass on the whole first URL, signature included.
    ///
    /// On a redirect to another host reqwest drops `Authorization` and `Cookie`, but not headers of
    /// your own such as an API key. Use 0 when sending one.
    pub fn client(&self, builder: ClientBuilder, max_redirects: usize) -> reqwest::Result<GuardedClient> {
        let policy = self.clone();
        let redirects = if max_redirects == 0 {
            reqwest::redirect::Policy::none()
        } else {
            reqwest::redirect::Policy::custom(move |next| {
                if next.previous().len() > max_redirects {
                    return next.error("too many redirects");
                }
                match policy.check_url(next.url()) {
                    Ok(()) => next.follow(),
                    Err(refusal) => next.error(refusal),
                }
            })
        };
        let http = builder.no_proxy().referer(false).redirect(redirects).dns_resolver(Arc::new(self.clone())).build()?;
        Ok(GuardedClient { http, policy: self.clone() })
    }
}

/// Log which host was refused, so callers needn't (never the whole URL, which may hold a credential).
fn refused(host: &str) -> Refusal {
    tracing::warn!(server.address = host, "egress refused: not a public address");
    Refusal::NotPublic
}

/// reqwest connects to what this returns and nothing else. It isn't asked about an address written in
/// the URL, so a client built with it still needs [`EgressPolicy::check_url`]; [`GuardedClient`] does
/// that for you.
impl Resolve for EgressPolicy {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.clone();
        Box::pin(async move {
            // Port 0: reqwest puts the URL's in.
            let addrs = EgressPolicy::resolve(&policy, name.as_str(), 0).await?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Why [`EgressPolicy::resolve`] gave no address.
#[derive(Debug)]
pub enum ResolveError {
    Refused(Refusal),
    Lookup(std::io::Error),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolveError::Refused(r) => r.fmt(f),
            ResolveError::Lookup(_) => f.write_str("the host name could not be looked up"),
        }
    }
}

impl std::error::Error for ResolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ResolveError::Refused(r) => Some(r),
            ResolveError::Lookup(e) => Some(e),
        }
    }
}

impl From<Refusal> for ResolveError {
    fn from(r: Refusal) -> Self {
        ResolveError::Refused(r)
    }
}

impl From<std::io::Error> for ResolveError {
    fn from(e: std::io::Error) -> Self {
        ResolveError::Lookup(e)
    }
}

// ── Client ──────────────────────────────────────────────────────────────────

/// A `reqwest::Client` that only takes checked URLs. Made by [`EgressPolicy::client`].
#[derive(Debug, Clone)]
pub struct GuardedClient {
    http: reqwest::Client,
    policy: EgressPolicy,
}

impl GuardedClient {
    /// Start a request, or refuse the URL. Send it with `.send_traced_opaque()`: the path and query are
    /// someone else's, and may be a credential. A refusal made later, on connecting or on a redirect,
    /// is in the send's error: see [`refusal_in`].
    pub fn request(&self, method: Method, url: &str) -> Result<RequestBuilder, Refusal> {
        Ok(self.http.request(method, self.policy.parse(url)?))
    }

    pub fn get(&self, url: &str) -> Result<RequestBuilder, Refusal> {
        self.request(Method::GET, url)
    }

    pub fn post(&self, url: &str) -> Result<RequestBuilder, Refusal> {
        self.request(Method::POST, url)
    }

    /// The client itself, for a library that wants one. Names and redirects are still checked. An
    /// address written in the URL you give that library is **not**: check it first with
    /// [`EgressPolicy::parse`].
    pub fn unchecked(&self) -> &reqwest::Client {
        &self.http
    }
}

/// Why [`read_capped`] gave no body.
#[derive(Debug)]
pub enum ReadError {
    /// It is over this many bytes.
    TooLarge(usize),
    /// Without the URL, so safe to log.
    Http(reqwest::Error),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::TooLarge(max) => write!(f, "the response is over {max} bytes"),
            ReadError::Http(_) => f.write_str("the response could not be read"),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ReadError::TooLarge(_) => None,
            ReadError::Http(e) => Some(e),
        }
    }
}

/// The body, or an error as soon as it passes `max` bytes. Counts what arrives (after decompression),
/// whatever `Content-Length` says.
pub async fn read_capped(mut resp: Response, max: usize) -> Result<Vec<u8>, ReadError> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(ReadError::TooLarge(max));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| ReadError::Http(e.without_url()))? {
        if chunk.len() > max - body.len() {
            return Err(ReadError::TooLarge(max));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::SendTraced as _;
    use std::error::Error as _;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const INTERNAL: &[&str] = &[
        "http://0.0.0.0/", "http://10.1.2.3/", "http://100.64.0.1/", "http://100.127.255.255/",
        "http://127.0.0.1/", "http://127.255.255.254/", "http://168.63.129.16/",
        "http://169.254.169.254/latest/meta-data/", "http://172.16.0.1/", "http://172.31.255.255/",
        "http://192.0.0.8/", "http://192.0.2.1/", "http://192.88.99.1/", "http://192.168.1.1/",
        "http://198.18.0.1/", "http://198.19.255.255/", "http://198.51.100.1/", "http://203.0.113.1/",
        "http://224.0.0.1/", "http://240.0.0.1/", "http://255.255.255.255/",
        "http://[::]/", "http://[::1]/", "http://[::127.0.0.1]/", "http://[::8.8.8.8]/",
        "http://[::ffff:127.0.0.1]/", "http://[::ffff:169.254.169.254]/", "http://[64:ff9b::10.0.0.1]/",
        "http://[64:ff9b:1::8.8.8.8]/", "http://[100::1]/", "http://[2001::1]/", "http://[2001:db8::1]/",
        "http://[2002:a00:1::]/", "http://[3fff::1]/", "http://[5f00::1]/", "http://[fd00:ec2::254]/",
        "http://[fe80::1]/", "http://[febf::1]/", "http://[fec0::1]/", "http://[ff02::1]/",
        // The same addresses, written to get past a check on the text.
        "http://127.1/", "http://2130706433/", "http://0x7f.1/", "http://0177.0.0.1/", "http://127.0.0.1./",
        "http://public.example.com@10.0.0.1/", "http://①②⑦.0.0.1/",
        // Names nothing public answers for.
        "http://localhost:3000/", "http://LOCALHOST./", "http://db/", "http://user:pw@db:5432/",
        "http://printer.local/", "http://metadata.google.internal/", "http://a.b.home.arpa./",
    ];

    #[test]
    fn refuses_every_kind_of_internal_address() {
        let policy = EgressPolicy::public_only();
        for url in INTERNAL {
            assert_eq!(policy.parse(url), Err(Refusal::NotPublic), "{url}");
        }
    }

    #[test]
    fn passes_public_addresses_up_to_the_edges_of_the_reserved_ranges() {
        let policy = EgressPolicy::public_only();
        for url in [
            "https://example.com/a?b=c", "http://localhost.example.com/", "http://8.8.8.8/", "http://9.255.255.255/",
            "http://11.0.0.0/", "http://100.63.255.255/", "http://100.128.0.0/", "http://126.255.255.255/",
            "http://128.0.0.0/", "http://168.63.129.17/", "http://169.253.255.255/", "http://169.255.0.0/",
            "http://172.15.255.255/", "http://172.32.0.0/", "http://192.167.255.255/", "http://198.17.255.255/",
            "http://198.20.0.0/", "http://223.255.255.255/", "http://[2606:4700:4700::1111]/",
            "http://[::ffff:8.8.8.8]/", "http://[64:ff9b::8.8.8.8]/", "http://[2002:808:808::1]/", "http://[2001:1::1]/",
        ] {
            assert!(policy.parse(url).is_ok(), "{url}");
        }
    }

    #[test]
    fn only_http_and_https_or_only_https() {
        let policy = EgressPolicy::public_only();
        for url in ["file:///etc/passwd", "ftp://example.com/", "gopher://example.com/", "data:text/plain,x"] {
            assert_eq!(policy.parse(url), Err(Refusal::Scheme), "{url}");
        }
        for url in ["", "example.com", "http://", "http://exa mple.com/"] {
            assert_eq!(policy.parse(url), Err(Refusal::Invalid), "{url:?}");
        }
        let https = policy.https_only();
        assert_eq!(https.parse("http://example.com/"), Err(Refusal::Scheme));
        assert!(https.parse("https://example.com/").is_ok());
    }

    #[test]
    fn allow_internal_opens_what_it_names_and_no_more() {
        let policy = EgressPolicy::public_only().allow_internal(" Minio , 10.1.0.0/16,fd00::1, 192.168.1.7");
        for url in ["http://minio:9000/", "http://10.1.255.255/", "http://[::ffff:10.1.0.1]/", "http://[fd00::1]/", "http://192.168.1.7/"] {
            assert!(policy.parse(url).is_ok(), "{url}");
        }
        for url in ["http://10.2.0.0/", "http://[fd00::2]/", "http://192.168.1.8/", "http://127.0.0.1/"] {
            assert_eq!(policy.parse(url), Err(Refusal::NotPublic), "{url}");
        }
        assert_eq!(policy.parse("file:///etc/passwd"), Err(Refusal::Scheme));
        let by_name = EgressPolicy::public_only().allow_internal("minio");
        assert_eq!(by_name.parse("http://db/"), Err(Refusal::NotPublic));
        assert!(EgressPolicy::public_only().allow_internal("0.0.0.0/0").parse("http://10.0.0.1/").is_ok());
    }

    #[test]
    fn an_allow_entry_it_cannot_read_opens_nothing() {
        for entry in ["10.0.0.0/33", "10.0.0.0/", "10.0.0/8", "10.0.0.0/8/8", "fd00::/129", "*", "http://db", "10.0.0.0-10.0.0.9", "10.0.0", "10.0.0.256", ".", "db 10.0.0.0/8"] {
            let policy = EgressPolicy::public_only().allow_internal(entry);
            assert!(policy.0.nets.is_empty() && policy.0.names.is_empty(), "{entry}");
        }
    }

    fn with_dns(mut policy: EgressPolicy, name: &'static str, ips: &[&str]) -> EgressPolicy {
        let addrs = ips.iter().map(|ip| SocketAddr::new(ip.parse().unwrap(), 0)).collect();
        Arc::make_mut(&mut policy.0).dns.push((name, addrs));
        policy
    }

    async fn resolves(policy: &EgressPolicy, host: &str) -> bool {
        match policy.resolve(host, 443).await {
            Ok(addrs) => !addrs.is_empty() && addrs.iter().all(|a| a.port() == 443),
            Err(ResolveError::Refused(Refusal::NotPublic)) => false,
            Err(e) => panic!("{host}: {e:?}"),
        }
    }

    #[tokio::test]
    async fn a_name_with_no_address_is_a_failed_lookup() {
        let got = with_dns(EgressPolicy::public_only(), "empty.test", &[]).resolve("empty.test", 443).await;
        assert!(matches!(got, Err(ResolveError::Lookup(_))), "{got:?}");
    }

    #[tokio::test]
    async fn a_name_is_judged_by_every_address_it_has() {
        let public = EgressPolicy::public_only();
        assert!(resolves(&with_dns(public.clone(), "a.test", &["8.8.8.8", "2606:4700:4700::1111"]), "a.test").await);
        for ips in [&["127.0.0.1"][..], &["8.8.8.8", "10.0.0.1"], &["::ffff:169.254.169.254"]] {
            assert!(!resolves(&with_dns(public.clone(), "a.test", ips), "a.test").await, "{ips:?}");
        }
        assert!(!resolves(&public, "169.254.169.254").await);
        assert!(!resolves(&public, "[::1]").await);
        assert!(resolves(&public, "8.8.8.8").await);
        assert!(!resolves(&with_dns(public.clone(), "db", &["8.8.8.8"]), "db").await);

        let net = public.allow_internal("10.0.0.0/8");
        assert!(resolves(&with_dns(net.clone(), "db", &["10.0.0.1"]), "db").await);
        assert!(!resolves(&with_dns(net.clone(), "db", &["192.168.0.1"]), "db").await);
        // An internal name that leads outside isn't the host that was allowed.
        assert!(!resolves(&with_dns(net, "db", &["8.8.8.8"]), "db").await);
    }

    /// A server on loopback that answers each path, and records what it was asked for.
    async fn site() -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let path = String::from_utf8_lossy(&buf[..n]).split(' ').nth(1).unwrap_or("").to_string();
                    log.lock().unwrap().push(path.clone());
                    if String::from_utf8_lossy(&buf[..n]).to_lowercase().contains("\r\nreferer:") {
                        log.lock().unwrap().push("referer".into());
                    }
                    let to = |url: String| format!("HTTP/1.1 302 Found\r\nLocation: {url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    let answer = match path.as_str() {
                        "/to-literal" => to(format!("http://127.0.0.1:{port}/secret")),
                        "/to-name" => to(format!("http://inside.test:{port}/secret")),
                        "/to-file" => to("file:///etc/passwd".into()),
                        "/loop" => to("/loop".into()),
                        "/to-ok" => to("/ok".into()),
                        // No Content-Length, so only counting finds the size.
                        "/big" => format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}", "x".repeat(10_000)),
                        _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into(),
                    };
                    let _ = sock.write_all(answer.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (port, seen)
    }

    /// `site.test` is allowed by name; `inside.test` is a public-looking name for the same machine.
    fn client(max_redirects: usize) -> GuardedClient {
        let policy = EgressPolicy::public_only().allow_internal("site.test");
        let policy = with_dns(with_dns(policy, "site.test", &["127.0.0.1"]), "inside.test", &["127.0.0.1"]);
        policy.client(reqwest::Client::builder().timeout(Duration::from_secs(10)), max_redirects).unwrap()
    }

    #[tokio::test]
    async fn the_client_refuses_an_internal_address_however_it_gets_there() {
        let (port, seen) = site().await;
        let web = client(3);
        assert_eq!(web.get(&format!("http://127.0.0.1:{port}/secret")).unwrap_err(), Refusal::NotPublic);

        let err = web.get(&format!("http://inside.test:{port}/secret")).unwrap().send_traced_opaque().await.unwrap_err();
        assert_eq!(refusal_in(&err), Some(Refusal::NotPublic), "{err:?}");
        for (path, why) in [("/to-literal", Refusal::NotPublic), ("/to-name", Refusal::NotPublic), ("/to-file", Refusal::Scheme)] {
            match web.get(&format!("http://site.test:{port}{path}")).unwrap().send_traced_opaque().await {
                Err(err) => assert_eq!(refusal_in(&err), Some(why), "{path}: {err:?}"),
                // reqwest hands back a redirect to a scheme it can't speak, unfollowed.
                Ok(resp) => assert!(path == "/to-file" && resp.status() == 302, "{path}"),
            }
        }
        assert!(!seen.lock().unwrap().iter().any(|p| p == "/secret"));
    }

    #[tokio::test]
    async fn redirects_are_followed_up_to_the_limit() {
        let (port, seen) = site().await;
        let url = |path: &str| format!("http://site.test:{port}{path}");
        let resp = client(1).get(&url("/to-ok")).unwrap().send_traced_opaque().await.unwrap();
        assert_eq!(read_capped(resp, 2).await.unwrap(), b"ok");
        // The first URL may hold a signature, and the next host has no business with it.
        assert_eq!(*seen.lock().unwrap(), ["/to-ok", "/ok"]);
        let err = client(2).get(&url("/loop")).unwrap().send_traced_opaque().await.unwrap_err();
        assert!(err.is_redirect() && refusal_in(&err).is_none(), "{err:?}");
        assert_eq!(client(0).get(&url("/loop")).unwrap().send_traced_opaque().await.unwrap().status(), 302);
    }

    #[tokio::test]
    async fn a_body_is_read_up_to_the_cap() {
        let (port, _) = site().await;
        let get = |path: &str| client(0).get(&format!("http://site.test:{port}{path}")).unwrap();
        assert_eq!(read_capped(get("/big").send_traced_opaque().await.unwrap(), 10_000).await.unwrap().len(), 10_000);
        for (path, max) in [("/big", 9_999), ("/big", 0), ("/declared", 1)] {
            let got = read_capped(get(path).send_traced_opaque().await.unwrap(), max).await;
            assert!(matches!(got, Err(ReadError::TooLarge(m)) if m == max), "{path} {max}");
        }
    }

    #[test]
    fn what_the_sender_sees_names_no_address() {
        for r in [Refusal::Invalid, Refusal::Scheme, Refusal::NotPublic] {
            let shown = [r.to_string(), ResolveError::from(r).to_string()];
            assert!(shown.iter().all(|s| s == &r.to_string() && !s.contains(|c: char| c.is_ascii_digit())));
            assert_eq!(refusal_in(&ResolveError::from(r)), Some(r));
        }
        assert!(ResolveError::from(std::io::Error::other("10.0.0.1")).source().is_some());
    }
}
