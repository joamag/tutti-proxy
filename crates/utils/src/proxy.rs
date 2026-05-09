//! HTTP request forwarding pipeline for the reverse proxy.
//!
//! After the TLS listener accepts a connection and the router resolves
//! the target [`HostRouter`] outcome, [`ProxyService`] translates the
//! incoming [`Request`] into a redirect, an upstream request, or a
//! short error response and streams the upstream [`Response`] back to
//! the client. Standard `X-Forwarded-*` headers are injected so
//! backends can recover the original client identity, and the
//! optional `Strict-Transport-Security` response header is added for
//! configured hosts.

use std::{error::Error, net::SocketAddr, sync::Arc};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{
    body::Incoming,
    header::{HeaderName, HeaderValue, AUTHORIZATION, HOST, WWW_AUTHENTICATE},
    service::service_fn,
    Request, Response, StatusCode, Uri, Version,
};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::{HostRouter, RouteOutcome};

/// Shared, hot-swappable router snapshot used by [`ProxyService`].
///
/// Wrapping the router in an [`ArcSwap`] allows configuration reloads
/// to publish a fresh [`HostRouter`] without disturbing the request
/// path: each request loads the current snapshot via a single atomic
/// pointer read.
pub type SharedRouter = Arc<ArcSwap<HostRouter>>;

/// Boxed body type used by [`ProxyService`] responses.
///
/// Bodies originating from the upstream client and synthetic short
/// responses are unified through this alias so that the hyper service
/// signature remains stable.
pub type ProxyBody = BoxBody<Bytes, std::io::Error>;

/// HTTP request forwarding service.
///
/// The service owns a shared upstream [`Client`] with connection
/// pooling enabled, capable of negotiating HTTP/1.1 and HTTP/2 with
/// either plaintext or TLS backends, and dispatches each incoming
/// [`Request`] to the routing outcome selected by the active
/// [`HostRouter`] snapshot. A second client backed by the same
/// connector is used for empty-bodied error-URL fetches.
pub struct ProxyService {
    router: SharedRouter,
    client: Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Incoming,
    >,
    error_client: Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        http_body_util::Empty<Bytes>,
    >,
}

impl std::fmt::Debug for ProxyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyService")
            .field("router", &self.router.load())
            .finish()
    }
}

impl ProxyService {
    /// Creates a new [`ProxyService`] backed by the given shared
    /// router snapshot and a fresh upstream client with default
    /// connection pooling.
    ///
    /// The upstream client is wired with rustls and ALPN advertising
    /// `h2` and `http/1.1`, so HTTPS backends can negotiate HTTP/2
    /// when supported and gracefully fall back to HTTP/1.1 otherwise.
    pub fn new(router: SharedRouter) -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_all_versions()
            .build();
        let client = Client::builder(TokioExecutor::new()).build(connector.clone());
        let error_client = Client::builder(TokioExecutor::new()).build(connector);
        Self {
            router,
            client,
            error_client,
        }
    }

    /// Handles a single incoming HTTP request.
    ///
    /// Loads the active router snapshot, enforces optional per-host
    /// HTTP Basic authentication, then resolves the routing outcome
    /// and either issues a redirect, returns a short error response,
    /// or forwards the request to the chosen backend, streaming the
    /// upstream response body back to the client.
    pub async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Response<ProxyBody>, std::io::Error> {
        // Snapshot the router for this request so that a concurrent
        // configuration reload cannot change routing decisions
        // mid-request
        let router = self.router.load_full();
        let trust_origin = router.trust_origin;

        // Extract the host name used to drive the routing decision,
        // falling back to the URI authority for HTTP/2 requests that
        // carry the `:authority` pseudo-header instead of `Host`
        let host = match request
            .headers()
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.to_string())
            .or_else(|| request.uri().authority().map(|value| value.to_string()))
        {
            Some(value) => value,
            None => {
                debug!(peer = %peer, "Missing Host header and authority");
                return Ok(short(
                    StatusCode::BAD_REQUEST,
                    "Missing Host header and authority",
                ));
            }
        };

        // Enforce per-host HTTP Basic authentication when configured
        if let Some(expected) = router.auth_for(&host) {
            if !is_authenticated(&request, &expected.token) {
                debug!(peer = %peer, host = %host, "Missing or invalid credentials");
                return Ok(unauthorized(&host));
            }
        }

        // Build the canonical request URL used for regex matching.
        // The frontend always terminates TLS, hence the `https` scheme
        let request_url = format!(
            "https://{host}{path}",
            path = request
                .uri()
                .path_and_query()
                .map(|part| part.as_str())
                .unwrap_or("/")
        );

        let outcome = match router.resolve(&host, &request_url) {
            Some(outcome) => outcome,
            None => {
                debug!(peer = %peer, host = %host, "No matching route");
                return Ok(short(StatusCode::NOT_FOUND, "No matching route"));
            }
        };

        let response = match outcome {
            RouteOutcome::Redirect(target_host) => {
                let location = format!(
                    "https://{target}{path}",
                    target = target_host,
                    path = request
                        .uri()
                        .path_and_query()
                        .map(|part| part.as_str())
                        .unwrap_or("/")
                );
                debug!(peer = %peer, host = %host, location = %location, "Redirecting");
                redirect(StatusCode::MOVED_PERMANENTLY, &location)
            }
            RouteOutcome::Forward(lease) => {
                let backend = lease.uri().clone();
                let upstream = match build_upstream_request(request, &backend, peer, trust_origin) {
                    Ok(upstream) => upstream,
                    Err(error) => {
                        warn!(peer = %peer, host = %host, error = %error, "Failed to rewrite request");
                        return Ok(short(StatusCode::BAD_GATEWAY, "Failed to rewrite request"));
                    }
                };
                self.dispatch(upstream, peer, &host, &backend, &router)
                    .await
            }
            RouteOutcome::ForwardRegex(lease) => {
                // Regex routes resolve their actual upstream URL via
                // capture-group substitution rather than the literal
                // backend in the lease, so consult the router again
                let resolved = match router.resolve_regex_target(&request_url) {
                    Some(value) => value,
                    None => {
                        warn!(peer = %peer, host = %host, "Regex rule matched but resolution failed");
                        return Ok(short(
                            StatusCode::BAD_GATEWAY,
                            "Regex rule resolution failed",
                        ));
                    }
                };
                let backend: Uri = match resolved.parse() {
                    Ok(value) => value,
                    Err(error) => {
                        warn!(peer = %peer, host = %host, target = %resolved, error = %error, "Invalid regex target URL");
                        return Ok(short(StatusCode::BAD_GATEWAY, "Invalid regex target URL"));
                    }
                };
                let upstream = match build_upstream_request(request, &backend, peer, trust_origin) {
                    Ok(upstream) => upstream,
                    Err(error) => {
                        warn!(peer = %peer, host = %host, error = %error, "Failed to rewrite request");
                        return Ok(short(StatusCode::BAD_GATEWAY, "Failed to rewrite request"));
                    }
                };
                let _ = lease;
                self.dispatch(upstream, peer, &host, &backend, &router)
                    .await
            }
        };

        Ok(decorate_response(response, &host, &router))
    }

    /// Dispatches a rewritten request to the upstream client.
    ///
    /// On client-level failure, the configured error URL for the host
    /// (if any) is fetched and its response is streamed back to the
    /// client; otherwise the request is answered with a synthetic
    /// `502 Bad Gateway`.
    async fn dispatch(
        &self,
        upstream: Request<Incoming>,
        peer: SocketAddr,
        host: &str,
        backend: &Uri,
        router: &HostRouter,
    ) -> Response<ProxyBody> {
        match self.client.request(upstream).await {
            Ok(response) => response.map(|body| body.map_err(std::io::Error::other).boxed()),
            Err(error) => {
                warn!(peer = %peer, host = %host, backend = %backend, error = %error, "Upstream request failed");
                self.fetch_error_page(host, router).await
            }
        }
    }

    /// Returns the response to send to the client when the upstream
    /// call fails. Falls back to the configured error URL for the
    /// host, or a synthetic short response when none is configured.
    async fn fetch_error_page(&self, host: &str, router: &HostRouter) -> Response<ProxyBody> {
        let target = match router.error_url_for(host) {
            Some(value) => value,
            None => return short(StatusCode::BAD_GATEWAY, "Upstream request failed"),
        };
        let uri: Uri = match target.parse() {
            Ok(value) => value,
            Err(error) => {
                warn!(host = %host, target = %target, error = %error, "Invalid error URL");
                return short(StatusCode::BAD_GATEWAY, "Upstream request failed");
            }
        };
        let request = match Request::builder()
            .uri(uri)
            .body(http_body_util::Empty::<Bytes>::new())
        {
            Ok(value) => value,
            Err(error) => {
                warn!(host = %host, target = %target, error = %error, "Failed to build error URL request");
                return short(StatusCode::BAD_GATEWAY, "Upstream request failed");
            }
        };
        match self.error_client.request(request).await {
            Ok(response) => {
                let (parts, body) = response.into_parts();
                let mut builder = Response::builder().status(StatusCode::BAD_GATEWAY);
                for (name, value) in parts.headers.iter() {
                    builder = builder.header(name, value);
                }
                builder
                    .body(body.map_err(std::io::Error::other).boxed())
                    .unwrap_or_else(|_| short(StatusCode::BAD_GATEWAY, "Upstream request failed"))
            }
            Err(error) => {
                warn!(host = %host, target = %target, error = %error, "Failed to fetch error URL");
                short(StatusCode::BAD_GATEWAY, "Upstream request failed")
            }
        }
    }
}

/// Applies optional response-level decorations such as the HSTS
/// header for configured hosts.
fn decorate_response(
    mut response: Response<ProxyBody>,
    host: &str,
    router: &HostRouter,
) -> Response<ProxyBody> {
    if router.hsts_enabled(host) {
        response.headers_mut().insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
}

/// Returns whether the given request carries an `Authorization: Basic`
/// header whose token matches the expected value byte-for-byte.
fn is_authenticated<B>(request: &Request<B>, expected_token: &str) -> bool {
    let header = match request.headers().get(AUTHORIZATION) {
        Some(value) => value,
        None => return false,
    };
    let raw = match header.to_str() {
        Ok(value) => value,
        Err(_) => return false,
    };
    raw.strip_prefix("Basic ")
        .map(|token| token.trim() == expected_token)
        .unwrap_or(false)
}

/// Builds a `401 Unauthorized` response advertising the HTTP Basic
/// challenge for the given host.
fn unauthorized(host: &str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::from_static(b"Authentication required"))
        .map_err(|never| match never {})
        .boxed();
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            WWW_AUTHENTICATE,
            HeaderValue::from_str(&format!("Basic realm=\"{host}\""))
                .unwrap_or(HeaderValue::from_static("Basic")),
        )
        .body(body)
        .unwrap()
}

/// Errors that can occur while rewriting an incoming request for an
/// upstream backend.
#[derive(Debug)]
pub enum RewriteError {
    /// The chosen backend URL has no authority component.
    MissingBackendAuthority,
    /// The rewritten URI failed to parse.
    InvalidUri(hyper::http::uri::InvalidUri),
    /// A header value contained characters not valid for the wire.
    InvalidHeaderValue(hyper::header::InvalidHeaderValue),
}

impl std::fmt::Display for RewriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RewriteError::MissingBackendAuthority => write!(f, "Backend URL is missing authority"),
            RewriteError::InvalidUri(error) => write!(f, "Invalid upstream URI: {error}"),
            RewriteError::InvalidHeaderValue(error) => {
                write!(f, "Invalid header value: {error}")
            }
        }
    }
}

impl std::error::Error for RewriteError {}

impl From<hyper::http::uri::InvalidUri> for RewriteError {
    fn from(error: hyper::http::uri::InvalidUri) -> Self {
        RewriteError::InvalidUri(error)
    }
}

impl From<hyper::header::InvalidHeaderValue> for RewriteError {
    fn from(error: hyper::header::InvalidHeaderValue) -> Self {
        RewriteError::InvalidHeaderValue(error)
    }
}

/// Rewrites an incoming request for the chosen backend, replacing the
/// [`Uri`] and `Host` header and injecting `X-Forwarded-*` metadata.
///
/// When the backend URL carries an explicit path (or query string),
/// it overrides the inbound request path. This is the mechanism used
/// by regex rules whose target template includes a rewritten path.
fn build_upstream_request(
    mut request: Request<Incoming>,
    backend: &Uri,
    peer: SocketAddr,
    trust_origin: bool,
) -> Result<Request<Incoming>, RewriteError> {
    let authority = backend
        .authority()
        .ok_or(RewriteError::MissingBackendAuthority)?;
    let scheme = backend.scheme_str().unwrap_or("http");
    let path_and_query = match backend.path_and_query() {
        Some(part) if part.as_str() != "/" => part.as_str().to_string(),
        _ => request
            .uri()
            .path_and_query()
            .map(|part| part.as_str())
            .unwrap_or("/")
            .to_string(),
    };
    let new_uri: Uri = format!("{scheme}://{authority}{path_and_query}").parse()?;

    let original_host = request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string())
        .or_else(|| request.uri().authority().map(|value| value.to_string()))
        .unwrap_or_default();
    let backend_authority = authority.as_str().to_string();

    *request.uri_mut() = new_uri;

    // Pin the upstream protocol to the safest version that the
    // backend is guaranteed to speak: HTTP/1.1 for plaintext targets
    // (where ALPN is not negotiated) and the inbound version for TLS
    // targets (which can negotiate HTTP/2 via ALPN). For TLS we leave
    // the inbound version intact so that an HTTP/2 frontend stream
    // forwards as HTTP/2 to a TLS upstream that supports it
    if scheme == "http" {
        *request.version_mut() = Version::HTTP_11;
    }

    let headers = request.headers_mut();
    headers.insert(HOST, HeaderValue::from_str(&backend_authority)?);

    let client_ip = peer.ip().to_string();
    if trust_origin {
        // When the origin is trusted, append the immediate client to
        // any existing X-Forwarded-For chain instead of replacing it
        let forwarded = match headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
        {
            Some(existing) => format!("{existing}, {client_ip}"),
            None => client_ip.clone(),
        };
        headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_str(&forwarded)?,
        );
    } else {
        // Otherwise overwrite the chain with the verified client IP to
        // prevent header spoofing from upstream callers
        headers.insert(
            HeaderName::from_static("x-real-ip"),
            HeaderValue::from_str(&client_ip)?,
        );
        headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_str(&client_ip)?,
        );
    }
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("https"),
    );
    if !original_host.is_empty() {
        headers.insert(
            HeaderName::from_static("x-forwarded-host"),
            HeaderValue::from_str(&original_host)?,
        );
    }

    Ok(request)
}

/// Builds a short synthetic response with the given status and message.
fn short(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::from(message.to_owned()))
        .map_err(|never| match never {})
        .boxed();
    Response::builder().status(status).body(body).unwrap()
}

/// Builds a redirect response with the given status and `Location`
/// header value.
fn redirect(status: StatusCode, location: &str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed();
    Response::builder()
        .status(status)
        .header("location", location)
        .body(body)
        .unwrap()
}

/// Handles a single accepted TCP connection.
///
/// Optionally consumes a PROXY protocol header (v1 or v2) to recover
/// the real client address, performs the TLS handshake, then drives
/// the HTTP/1.1 or HTTP/2 state machine via hyper's `auto::Builder`
/// until the client disconnects. Each request is dispatched to
/// [`ProxyService::handle`].
pub async fn handle_connection(
    mut stream: TcpStream,
    tls_acceptor: TlsAcceptor,
    service: Arc<ProxyService>,
    peer: SocketAddr,
    proxy_protocol: bool,
) -> Result<(), Box<dyn Error>> {
    let effective_peer = if proxy_protocol {
        match read_proxy_protocol(&mut stream).await {
            Ok(Some(parsed)) => parsed,
            Ok(None) => peer,
            Err(error) => {
                warn!(peer = %peer, error = %error, "Failed to read PROXY protocol header");
                return Err(error);
            }
        }
    } else {
        peer
    };

    let tls_stream = tls_acceptor.accept(stream).await.map_err(|error| {
        warn!(peer = %effective_peer, error = %error, "TLS handshake failed");
        error
    })?;

    let io = TokioIo::new(tls_stream);
    let dispatch = service_fn(move |request| {
        let service = service.clone();
        async move { service.handle(request, effective_peer).await }
    });
    let builder = auto::Builder::new(TokioExecutor::new());
    builder
        .serve_connection(io, dispatch)
        .await
        .map_err(|error| -> Box<dyn Error> { error.to_string().into() })?;
    Ok(())
}

/// Twelve-byte signature that prefixes every PROXY protocol v2 header.
const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Reads a PROXY protocol v1 or v2 header from the front of the
/// connection and returns the announced client address.
///
/// Returns [`None`] when the connection does not start with either
/// the v1 (`PROXY `) or the v2 binary signature; in that case no
/// bytes are consumed and the caller falls back to the OS-reported
/// peer address.
async fn read_proxy_protocol(stream: &mut TcpStream) -> Result<Option<SocketAddr>, Box<dyn Error>> {
    // Peek the first 12 bytes so we can disambiguate between v1
    // (ASCII), v2 (binary), and a non-PROXY connection without
    // consuming any data on the negative path
    let mut signature = [0u8; 12];
    let peeked = stream.peek(&mut signature).await?;

    if peeked >= 12 && signature == V2_SIGNATURE {
        return read_proxy_protocol_v2(stream).await;
    }
    if peeked >= 6 && &signature[..6] == b"PROXY " {
        return read_proxy_protocol_v1(stream).await;
    }
    Ok(None)
}

/// Reads a PROXY protocol v1 header from the front of the connection
/// and returns the announced client address. The signature must
/// already have been peeked; this routine consumes the header bytes.
///
/// The header is bounded to 107 bytes plus the trailing CRLF as per
/// the PROXY protocol v1 specification, so the read never blocks
/// waiting for arbitrary client data.
async fn read_proxy_protocol_v1(
    stream: &mut TcpStream,
) -> Result<Option<SocketAddr>, Box<dyn Error>> {
    use tokio::io::AsyncReadExt;

    // Read up to 108 bytes looking for the terminating CRLF
    let mut buffer = [0u8; 108];
    let mut filled = 0usize;
    loop {
        if filled >= buffer.len() {
            return Err("PROXY protocol header exceeds 108 bytes".into());
        }
        let read = stream.read(&mut buffer[filled..filled + 1]).await?;
        if read == 0 {
            return Err("PROXY protocol header truncated".into());
        }
        filled += read;
        if filled >= 2 && &buffer[filled - 2..filled] == b"\r\n" {
            break;
        }
    }

    let line = std::str::from_utf8(&buffer[..filled - 2])
        .map_err(|error| format!("Invalid UTF-8 in PROXY header: {error}"))?;
    parse_proxy_protocol_v1(line)
        .map(Some)
        .map_err(|error| -> Box<dyn Error> { error.into() })
}

/// Parses the textual portion of a PROXY protocol v1 header (without
/// the trailing CRLF) and returns the announced client address.
fn parse_proxy_protocol_v1(line: &str) -> Result<SocketAddr, String> {
    let mut parts = line.split(' ');
    let signature = parts.next().ok_or("Empty PROXY header")?;
    if signature != "PROXY" {
        return Err(format!("Unexpected signature {signature}"));
    }
    let family = parts.next().ok_or("Missing PROXY family")?;
    let source_ip = parts.next().ok_or("Missing source address")?;
    let _destination_ip = parts.next().ok_or("Missing destination address")?;
    let source_port = parts.next().ok_or("Missing source port")?;
    let _destination_port = parts.next().ok_or("Missing destination port")?;
    if !matches!(family, "TCP4" | "TCP6") {
        return Err(format!("Unsupported PROXY family {family}"));
    }
    let port: u16 = source_port
        .parse()
        .map_err(|error| format!("Invalid source port: {error}"))?;
    let ip: std::net::IpAddr = source_ip
        .parse()
        .map_err(|error| format!("Invalid source address: {error}"))?;
    Ok(SocketAddr::new(ip, port))
}

/// Reads a PROXY protocol v2 binary header from the front of the
/// connection and returns the announced client address.
///
/// The signature must already have been peeked; this routine consumes
/// the 16-byte fixed header plus the variable-length address block
/// (and any trailing TLVs, which are ignored). For the `LOCAL`
/// command, the announced address is meaningless per spec and the
/// caller falls back to the OS peer; the same applies when the
/// address family is `UNSPEC` or `AF_UNIX`.
async fn read_proxy_protocol_v2(
    stream: &mut TcpStream,
) -> Result<Option<SocketAddr>, Box<dyn Error>> {
    use tokio::io::AsyncReadExt;

    // Consume the 16-byte fixed header (12-byte signature + 1 byte
    // version/command + 1 byte family/protocol + 2 bytes BE length)
    let mut header = [0u8; 16];
    stream.read_exact(&mut header).await?;
    if header[..12] != V2_SIGNATURE {
        return Err("PROXY v2 signature mismatch after peek".into());
    }

    let version_command = header[12];
    let family_protocol = header[13];
    let address_length = u16::from_be_bytes([header[14], header[15]]) as usize;

    // Sanity-check the announced length to avoid unbounded reads from
    // a malicious upstream
    if address_length > 1024 {
        return Err(format!("PROXY v2 address block too large: {address_length} bytes").into());
    }

    let mut payload = vec![0u8; address_length];
    if address_length > 0 {
        stream.read_exact(&mut payload).await?;
    }

    parse_proxy_protocol_v2(version_command, family_protocol, &payload)
        .map_err(|error| -> Box<dyn Error> { error.into() })
}

/// Parses the version/command and family/protocol bytes followed by
/// the address block of a PROXY protocol v2 header. Returns
/// [`Some(addr)`] for a valid PROXY command with a TCP family, and
/// [`None`] when the header announces no proxying (LOCAL command,
/// UNSPEC family, or AF_UNIX socket family).
fn parse_proxy_protocol_v2(
    version_command: u8,
    family_protocol: u8,
    payload: &[u8],
) -> Result<Option<SocketAddr>, String> {
    let version = version_command >> 4;
    if version != 2 {
        return Err(format!("Unsupported PROXY v2 version {version}"));
    }
    let command = version_command & 0x0F;
    match command {
        // LOCAL: connection issued by the proxy itself, the announced
        // address is irrelevant and the caller should fall back to
        // the OS-reported peer
        0 => return Ok(None),
        // PROXY: forwarded connection, the announced address applies
        1 => {}
        other => return Err(format!("Unknown PROXY v2 command {other}")),
    }

    let family = family_protocol >> 4;
    match family {
        // UNSPEC or AF_UNIX: the announced address is not a network
        // socket address that we can map to a SocketAddr
        0 | 3 => Ok(None),
        // AF_INET (12 bytes: 4 src + 4 dst + 2 sport + 2 dport)
        1 => {
            if payload.len() < 12 {
                return Err("PROXY v2 TCP4 payload too short".into());
            }
            let source_ip = std::net::Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let source_port = u16::from_be_bytes([payload[8], payload[9]]);
            Ok(Some(SocketAddr::new(source_ip.into(), source_port)))
        }
        // AF_INET6 (36 bytes: 16 src + 16 dst + 2 sport + 2 dport)
        2 => {
            if payload.len() < 36 {
                return Err("PROXY v2 TCP6 payload too short".into());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[0..16]);
            let source_ip = std::net::Ipv6Addr::from(octets);
            let source_port = u16::from_be_bytes([payload[32], payload[33]]);
            Ok(Some(SocketAddr::new(source_ip.into(), source_port)))
        }
        other => Err(format!("Unsupported PROXY v2 family {other}")),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use http_body_util::Empty;

    use super::*;

    // Test variant of build_upstream_request that operates over any
    // body type so unit tests can construct a request directly. The
    // production helper accepts only Incoming, which has no public
    // constructor, hence the duplication in the test scope.

    /// Test variant of [`build_upstream_request`] that operates over
    /// any body type so unit tests can construct a request directly.
    fn build_upstream_request_for<B>(
        mut request: Request<B>,
        backend: &Uri,
        peer: SocketAddr,
        trust_origin: bool,
    ) -> Result<Request<B>, RewriteError> {
        let authority = backend
            .authority()
            .ok_or(RewriteError::MissingBackendAuthority)?;
        let scheme = backend.scheme_str().unwrap_or("http");
        let path_and_query = match backend.path_and_query() {
            Some(part) if part.as_str() != "/" => part.as_str().to_string(),
            _ => request
                .uri()
                .path_and_query()
                .map(|part| part.as_str())
                .unwrap_or("/")
                .to_string(),
        };
        let new_uri: Uri = format!("{scheme}://{authority}{path_and_query}").parse()?;

        let original_host = request
            .headers()
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.to_string())
            .or_else(|| request.uri().authority().map(|value| value.to_string()))
            .unwrap_or_default();
        let backend_authority = authority.as_str().to_string();

        *request.uri_mut() = new_uri;
        if scheme == "http" {
            *request.version_mut() = Version::HTTP_11;
        }

        let headers = request.headers_mut();
        headers.insert(HOST, HeaderValue::from_str(&backend_authority)?);

        let client_ip = peer.ip().to_string();
        if trust_origin {
            let forwarded = match headers
                .get("x-forwarded-for")
                .and_then(|value| value.to_str().ok())
            {
                Some(existing) => format!("{existing}, {client_ip}"),
                None => client_ip.clone(),
            };
            headers.insert(
                HeaderName::from_static("x-forwarded-for"),
                HeaderValue::from_str(&forwarded)?,
            );
        } else {
            headers.insert(
                HeaderName::from_static("x-real-ip"),
                HeaderValue::from_str(&client_ip)?,
            );
            headers.insert(
                HeaderName::from_static("x-forwarded-for"),
                HeaderValue::from_str(&client_ip)?,
            );
        }
        headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static("https"),
        );
        if !original_host.is_empty() {
            headers.insert(
                HeaderName::from_static("x-forwarded-host"),
                HeaderValue::from_str(&original_host)?,
            );
        }

        Ok(request)
    }

    fn peer() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 51234)
    }

    #[test]
    fn test_rewrite_replaces_uri_and_host() {
        let backend: Uri = "http://10.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .uri("/api/users?page=1")
            .header(HOST, "example.com:8443")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let rewritten = build_upstream_request_for(request, &backend, peer(), false).unwrap();
        assert_eq!(
            rewritten.uri().to_string(),
            "http://10.0.0.1:8080/api/users?page=1"
        );
        assert_eq!(
            rewritten.headers().get(HOST).unwrap().to_str().unwrap(),
            "10.0.0.1:8080"
        );
    }

    #[test]
    fn test_rewrite_injects_forwarded_headers_when_not_trusting_origin() {
        let backend: Uri = "http://10.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .uri("/")
            .header(HOST, "example.com")
            .header("x-forwarded-for", "1.2.3.4")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let rewritten = build_upstream_request_for(request, &backend, peer(), false).unwrap();
        let forwarded = rewritten
            .headers()
            .get("x-forwarded-for")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(forwarded, "203.0.113.7");
        let real_ip = rewritten
            .headers()
            .get("x-real-ip")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(real_ip, "203.0.113.7");
        let proto = rewritten
            .headers()
            .get("x-forwarded-proto")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(proto, "https");
        let forwarded_host = rewritten
            .headers()
            .get("x-forwarded-host")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(forwarded_host, "example.com");
    }

    #[test]
    fn test_rewrite_appends_forwarded_when_trusting_origin() {
        let backend: Uri = "http://10.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .uri("/")
            .header(HOST, "example.com")
            .header("x-forwarded-for", "1.2.3.4")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let rewritten = build_upstream_request_for(request, &backend, peer(), true).unwrap();
        let forwarded = rewritten
            .headers()
            .get("x-forwarded-for")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(forwarded, "1.2.3.4, 203.0.113.7");
    }

    #[test]
    fn test_rewrite_rejects_backend_without_authority() {
        let backend: Uri = "/relative".parse().unwrap();
        let request = Request::builder()
            .uri("/")
            .header(HOST, "example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let result = build_upstream_request_for(request, &backend, peer(), false);
        assert!(matches!(result, Err(RewriteError::MissingBackendAuthority)));
    }

    #[test]
    fn test_rewrite_preserves_inbound_version_for_https_backend() {
        let backend: Uri = "https://10.0.0.1:8443".parse().unwrap();
        let request = Request::builder()
            .uri("/")
            .version(Version::HTTP_2)
            .header(HOST, "example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let rewritten = build_upstream_request_for(request, &backend, peer(), false).unwrap();
        assert_eq!(rewritten.version(), Version::HTTP_2);
    }

    #[test]
    fn test_rewrite_pins_to_http11_for_plaintext_backend() {
        let backend: Uri = "http://10.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .uri("/")
            .version(Version::HTTP_2)
            .header(HOST, "example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let rewritten = build_upstream_request_for(request, &backend, peer(), false).unwrap();
        assert_eq!(rewritten.version(), Version::HTTP_11);
    }

    #[test]
    fn test_short_response_has_status_and_body_marker() {
        let response = short(StatusCode::NOT_FOUND, "No matching route");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_rewrite_uses_backend_path_when_provided() {
        let backend: Uri = "http://10.0.0.1:8080/rewritten/users/42".parse().unwrap();
        let request = Request::builder()
            .uri("/v1/users/42")
            .header(HOST, "api.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let rewritten = build_upstream_request_for(request, &backend, peer(), false).unwrap();
        assert_eq!(
            rewritten.uri().to_string(),
            "http://10.0.0.1:8080/rewritten/users/42"
        );
    }

    #[test]
    fn test_parse_proxy_protocol_v1_tcp4() {
        let parsed =
            parse_proxy_protocol_v1("PROXY TCP4 192.0.2.1 198.51.100.1 56324 443").unwrap();
        assert_eq!(parsed.ip().to_string(), "192.0.2.1");
        assert_eq!(parsed.port(), 56324);
    }

    #[test]
    fn test_parse_proxy_protocol_v1_tcp6() {
        let parsed = parse_proxy_protocol_v1("PROXY TCP6 ::1 ::1 65000 443").unwrap();
        assert_eq!(parsed.ip().to_string(), "::1");
        assert_eq!(parsed.port(), 65000);
    }

    #[test]
    fn test_parse_proxy_protocol_v1_unknown_rejected() {
        assert!(parse_proxy_protocol_v1("PROXY UNKNOWN 1 2 3 4").is_err());
        assert!(parse_proxy_protocol_v1("FOO TCP4 1.1.1.1 2.2.2.2 1 2").is_err());
    }

    #[test]
    fn test_parse_proxy_protocol_v2_tcp4() {
        // PROXY command (0x21), AF_INET + STREAM (0x11)
        let mut payload = Vec::new();
        payload.extend_from_slice(&[192, 0, 2, 1]); // Source IP
        payload.extend_from_slice(&[198, 51, 100, 1]); // Destination IP
        payload.extend_from_slice(&56324u16.to_be_bytes()); // Source port
        payload.extend_from_slice(&443u16.to_be_bytes()); // Destination port
        let parsed = parse_proxy_protocol_v2(0x21, 0x11, &payload)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.ip().to_string(), "192.0.2.1");
        assert_eq!(parsed.port(), 56324);
    }

    #[test]
    fn test_parse_proxy_protocol_v2_tcp6() {
        let mut payload = Vec::new();
        let source: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let destination: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
        payload.extend_from_slice(&source.octets());
        payload.extend_from_slice(&destination.octets());
        payload.extend_from_slice(&65000u16.to_be_bytes());
        payload.extend_from_slice(&443u16.to_be_bytes());
        let parsed = parse_proxy_protocol_v2(0x21, 0x21, &payload)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.ip().to_string(), "2001:db8::1");
        assert_eq!(parsed.port(), 65000);
    }

    #[test]
    fn test_parse_proxy_protocol_v2_local_returns_none() {
        // LOCAL command (0x20), AF_INET + STREAM (0x11)
        let parsed = parse_proxy_protocol_v2(0x20, 0x11, &[0; 12]).unwrap();
        assert!(parsed.is_none());
    }

    #[test]
    fn test_parse_proxy_protocol_v2_unspec_returns_none() {
        // PROXY command with UNSPEC family
        let parsed = parse_proxy_protocol_v2(0x21, 0x00, &[]).unwrap();
        assert!(parsed.is_none());
    }

    #[test]
    fn test_parse_proxy_protocol_v2_unix_returns_none() {
        // PROXY command with AF_UNIX family
        let parsed = parse_proxy_protocol_v2(0x21, 0x31, &[0; 216]).unwrap();
        assert!(parsed.is_none());
    }

    #[test]
    fn test_parse_proxy_protocol_v2_rejects_wrong_version() {
        // Version 1 in the high nibble is not allowed
        let result = parse_proxy_protocol_v2(0x11, 0x11, &[0; 12]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_proxy_protocol_v2_rejects_short_payload() {
        // PROXY command + AF_INET but only 8 bytes of payload
        let result = parse_proxy_protocol_v2(0x21, 0x11, &[0; 8]);
        assert!(result.is_err());
    }

    #[test]
    fn test_v2_signature_constant() {
        assert_eq!(
            V2_SIGNATURE,
            [0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A]
        );
    }

    #[test]
    fn test_is_authenticated_matches_basic_token() {
        let request = Request::builder()
            .uri("/")
            .header(AUTHORIZATION, "Basic YWxpY2U6czNjcmV0")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert!(is_authenticated(&request, "YWxpY2U6czNjcmV0"));
    }

    #[test]
    fn test_is_authenticated_rejects_missing_or_wrong() {
        let request = Request::builder()
            .uri("/")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert!(!is_authenticated(&request, "YWxpY2U6czNjcmV0"));

        let request = Request::builder()
            .uri("/")
            .header(AUTHORIZATION, "Basic d3JvbmdwYXNz")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert!(!is_authenticated(&request, "YWxpY2U6czNjcmV0"));

        let request = Request::builder()
            .uri("/")
            .header(AUTHORIZATION, "Bearer abc")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert!(!is_authenticated(&request, "YWxpY2U6czNjcmV0"));
    }

    #[test]
    fn test_unauthorized_carries_www_authenticate() {
        let response = unauthorized("admin.example.com");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response
            .headers()
            .get(WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(challenge.starts_with("Basic"));
        assert!(challenge.contains("admin.example.com"));
    }

    #[test]
    fn test_redirect_response_carries_location() {
        let response = redirect(
            StatusCode::MOVED_PERMANENTLY,
            "https://new.example.com/path",
        );
        assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            response
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap(),
            "https://new.example.com/path"
        );
    }
}
