//! The MITM proxy on 127.0.0.1:8787 (or the next free port). Only AI hosts are decrypted; everything else that reaches
//! the port is tunnelled or forwarded untouched.

use crate::{
    body,
    ca::Ca,
    mock,
    proto::{self, Frame, Frames, ProtoReply, Service},
    state::{DEMO_HOST, Phase, Shared, snippet},
    stream::{ChannelRewriter, Rewriter, SseRewriter},
    upload,
    vault::Held,
};
use http_body_util::{BodyExt, Limited, StreamBody};
use hudsucker::{
    Body, HttpContext, HttpHandler, Proxy, RequestOrResponse, WebSocketContext, WebSocketHandler, decode_request,
    decode_response,
    futures::{Sink, SinkExt, Stream, StreamExt, stream},
    hyper::{
        Method, Request, Response, StatusCode, Uri,
        body::{Body as _, Bytes, Frame as Piece},
        header,
    },
    hyper_util::{
        self,
        client::legacy::{
            Client,
            connect::{HttpConnector, dns::Name},
        },
        rt::TokioExecutor,
        server::conn::auto::Builder as ServerBuilder,
    },
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, server::ClientHello},
    tokio_tungstenite::{
        Connector,
        tungstenite::{self, Message},
    },
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

pub const MAX_REQUEST: usize = 64 * 1024 * 1024;
/// As in Chrome. The default of 16 KB is too small for Gemini's replies and for the cookies of some sites.
const MAX_HEADERS: u32 = 256 * 1024;

/// Serves until the process ends.
/// Resolves names with IPv4 first; hyper still falls back to IPv6 after 300 ms. All requests to a
/// host share one TCP connection here, so a lossy IPv6 route stalls an app that would otherwise
/// have used QUIC.
#[derive(Clone)]
struct Ipv4First;

impl tower_service::Service<Name> for Ipv4First {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = std::io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(ipv4_first(found.collect()).into_iter())
        })
    }
}

fn ipv4_first(mut addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    addresses.sort_by_key(SocketAddr::is_ipv6);
    addresses
}

fn tls_config() -> Result<ClientConfig, hudsucker::rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    let builder = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into());
    Ok(builder.with_safe_default_protocol_versions()?.with_root_certificates(roots).with_no_client_auth())
}

pub async fn serve(state: Arc<Shared>, listener: TcpListener, ca: &Ca) -> Result<(), String> {
    prepare(state, listener, ca).await?.await
}

/// Everything that can fail happens here, before any traffic is sent to the proxy. The result runs it.
pub async fn prepare(
    state: Arc<Shared>,
    listener: TcpListener,
    ca: &Ca,
) -> Result<impl Future<Output = Result<(), String>> + Send + use<>, String> {
    let mock_addr = mock::spawn().await.map_err(|e| format!("Mock LLM did not start: {e}"))?;
    let handler = Handler { state, mock_addr, tls: None, exchange: None, ws_records: Arc::default() };
    let tls = tls_config().map_err(|e| e.to_string())?;
    let mut tcp = HttpConnector::new_with_resolver(Ipv4First);
    tcp.enforce_http(false);
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls.clone())
        .https_or_http()
        .enable_all_versions()
        .wrap_connector(tcp);
    let mut client = Client::builder(TokioExecutor::new());
    client.http1_title_case_headers(true).http1_preserve_header_case(true).http2_max_header_list_size(MAX_HEADERS);
    let mut server = ServerBuilder::new(TokioExecutor::new());
    server.http1().title_case_headers(true).preserve_header_case(true);
    server.http2().max_header_list_size(MAX_HEADERS);
    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(ca.authority().map_err(|e| e.to_string())?)
        .with_http_connector(https)
        .with_websocket_connector(Connector::Rustls(tls.into()))
        .with_http_handler(handler.clone())
        .with_websocket_handler(handler)
        .with_client(client)
        .with_server(server)
        .build()
        .map_err(|e| e.to_string())?;
    Ok(async move { proxy.start().await.map_err(|e| e.to_string()) })
}

#[derive(Clone)]
pub struct Handler {
    state: Arc<Shared>,
    mock_addr: SocketAddr,
    /// Shared by every request of one decrypted connection.
    tls: Option<Arc<TlsWatch>>,
    /// Set while a request to an AI host is in flight.
    exchange: Option<Exchange>,
    /// The latest client message per WebSocket connection, which the replies belong to.
    ws_records: Arc<Mutex<HashMap<SocketAddr, u64>>>,
}

/// Goes with a request from `outbound` to its `Exchange`.
#[derive(Clone)]
struct Announced(usize);

#[derive(Clone)]
struct Exchange {
    host: String,
    /// None for requests without a body, which are not listed.
    record: Option<u64>,
    service: Service,
    /// The reply is a WebChannel, which says so in the address.
    channel: bool,
    /// The size that this request announced for a file.
    announced: Option<usize>,
    _open: Arc<Unanswered>,
}

/// Marks a request as failed when the client hangs up before the reply starts.
struct Unanswered {
    state: Arc<Shared>,
    record: Option<u64>,
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        self.state.update(self.record, |r| {
            if r.phase == Phase::Waiting {
                r.phase = Phase::Failed;
                r.note = Some("The app closed the connection before the reply started.".into());
            }
        });
    }
}

/// Detects certificate pinning. hudsucker does not report a failed client handshake, but a
/// client that rejects our certificate hangs up quickly without ever sending a request.
struct TlsWatch {
    state: Arc<Shared>,
    host: String,
    started: Instant,
    used: AtomicBool,
}

impl Drop for TlsWatch {
    fn drop(&mut self) {
        // An idle preconnect that times out after a while is normal browser behaviour.
        if !self.used.load(Relaxed) && self.started.elapsed() < Duration::from_secs(10) {
            self.state.tls_refused(&self.host);
        }
    }
}

/// How a body is packed, by its content type.
#[derive(PartialEq)]
enum Wire {
    Text,
    Proto,
    /// Connect and gRPC: frames that hold protobuf messages.
    Frames,
}

fn wire(headers: &header::HeaderMap) -> Wire {
    let kind = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default().to_ascii_lowercase();
    match kind {
        k if k.starts_with("application/grpc") || k.starts_with("application/connect+proto") => Wire::Frames,
        k if k.contains("proto") => Wire::Proto,
        _ => Wire::Text,
    }
}

/// Packs a masked body the way the app had packed it. Sent plain, a long prompt or a batch of
/// usage data is ten times larger and holds up everything else on the same connection.
async fn pack(encoding: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    use async_compression::{Level::Fastest, tokio::bufread::*};
    if body.len() < 4096 {
        return None;
    }
    let mut out = vec![];
    match encoding {
        b"gzip" | b"x-gzip" => GzipEncoder::with_quality(body, Fastest).read_to_end(&mut out).await,
        b"deflate" => ZlibEncoder::with_quality(body, Fastest).read_to_end(&mut out).await,
        b"br" => BrotliEncoder::with_quality(body, Fastest).read_to_end(&mut out).await,
        b"zstd" => ZstdEncoder::with_quality(body, Fastest).read_to_end(&mut out).await,
        _ => return None,
    }
    .ok()?;
    Some(out)
}

/// What separates the parts of a form.
fn boundary(headers: &header::HeaderMap) -> Option<String> {
    let kind = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    let name = kind.to_ascii_lowercase().starts_with("multipart/").then_some("boundary=")?;
    let value = &kind[kind.to_ascii_lowercase().find(name)? + name.len()..];
    match value.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next(),
        None => value.split([';', ' ']).next(),
    }
    .map(str::to_owned)
}

/// The same test as in hudsucker, which carries such a request on as a WebSocket and drops its body.
fn is_websocket(headers: &header::HeaderMap) -> bool {
    let holds = |name, word: &str| {
        let all = headers.get_all(name).iter().flat_map(|v| v.as_bytes().split(|b| *b == b','));
        all.into_iter().any(|v| v.trim_ascii().eq_ignore_ascii_case(word.as_bytes()))
    };
    holds(header::CONNECTION, "upgrade") && holds(header::UPGRADE, "websocket")
}

fn unreadable(why: &str) -> hudsucker::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, why).into()
}

fn refuse(status: StatusCode, message: &str) -> Response<Body> {
    let body = json!({"error": {"type": "ghostprompt_error", "message": message}});
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("static response")
}

impl Handler {
    /// Masks the request. On any doubt it is refused, never forwarded unmasked.
    #[allow(clippy::result_large_err)] // the error is the response, sent once per refused request
    async fn outbound(&self, req: Request<Body>, host: &str) -> Result<(Request<Body>, Option<u64>), Response<Body>> {
        let encoding = req.headers().get(header::CONTENT_ENCODING).cloned();
        let req = decode_request(req).map_err(|_| {
            refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, "GhostPrompt cannot decode this request, so it was not sent.")
        })?;
        let (mut parts, body) = req.into_parts();
        let kind = wire(&parts.headers);
        if kind == Wire::Frames {
            let packed = ["connect-content-encoding", "grpc-encoding"].iter().find_map(|h| parts.headers.get(*h));
            let packed = packed.map(|v| v.as_bytes());
            if !matches!(packed, None | Some(b"identity" | b"gzip")) {
                return Err(refuse(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "GhostPrompt cannot decode this request, so it was not sent.",
                ));
            }
            let gzip = packed == Some(b"gzip");
            parts.headers.remove("connect-accept-encoding");
            parts.headers.remove("grpc-accept-encoding");
            parts.headers.remove(header::CONTENT_LENGTH);
            let id = self.state.add_record(self.state.blank(parts.method.as_str(), host, parts.uri.path()));
            let body = Body::from(StreamBody::new(mask_frames(
                body,
                self.state.clone(),
                id,
                host.into(),
                Service::of(parts.uri.path()),
                gzip,
            )));
            return Ok((Request::from_parts(parts, body), Some(id)));
        }
        let bytes = Limited::new(body, MAX_REQUEST)
            .collect()
            .await
            .map_err(|_| {
                refuse(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "GhostPrompt could not read this request (64 MB limit), so it was not sent.",
                )
            })?
            .to_bytes();
        // Replies are rewritten as text, so ask for them uncompressed.
        parts.headers.insert(header::ACCEPT_ENCODING, header::HeaderValue::from_static("identity"));
        if bytes.is_empty() {
            return Ok((Request::from_parts(parts, Body::empty()), None));
        }
        let (method, path) = (parts.method.as_str(), parts.uri.path());
        let roomy = std::str::from_utf8(&bytes)
            .ok()
            .filter(|_| path == upload::ANNOUNCED_AT && self.state.is_ai_host(upload::SENT_TO))
            .and_then(upload::announce);
        let bytes = match roomy {
            Some((body, size)) => {
                parts.extensions.insert(Announced(size));
                body.into()
            }
            None => bytes,
        };
        let expected = self.state.upload_size(&format!("{host}{path}"));
        let (body, id) = match std::str::from_utf8(&bytes) {
            _ if kind == Wire::Proto && proto::is_message(&bytes) => {
                let id = self.state.add_record(self.state.blank(method, host, path));
                (self.state.outbound_proto(id, host, Service::of(path), &bytes), id)
            }
            Ok(text) if boundary(&parts.headers).is_none() && !body::is_file(&bytes) => {
                let (sent, id) = self.state.outbound(method, host, path, text);
                (sent.map(String::into_bytes), id)
            }
            _ => self.state.outbound_bytes((method, host, path), boundary(&parts.headers).as_deref(), None, &bytes),
        };
        let body = body.map(|mut body| {
            if let Some(size) = expected {
                upload::fill(&mut body, size);
            }
            Bytes::from(body)
        });
        let Some(body) = body else {
            return Err(refuse(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "A file in this request shows private data that cannot be replaced there, or GhostPrompt could not unpack it, so nothing was sent.",
            ));
        };
        parts.headers.remove(header::TRANSFER_ENCODING);
        let body = match encoding {
            Some(encoding) => match pack(encoding.as_bytes(), &body).await {
                Some(packed) => {
                    parts.headers.insert(header::CONTENT_ENCODING, encoding);
                    packed.into()
                }
                None => body,
            },
            None => body,
        };
        parts.headers.insert(header::CONTENT_LENGTH, body.len().into());
        Ok((Request::from_parts(parts, Body::from(http_body_util::Full::new(body))), Some(id)))
    }

    /// Not every WebSocket message gets a reply, so it does not wait for one forever.
    fn answered(&self, record: Option<u64>) {
        self.state.update(record, |r| {
            if r.phase == Phase::Waiting {
                r.phase = Phase::Done;
            }
        });
    }

    fn blocks(&self) -> bool {
        self.state.shield.load(Relaxed) && self.state.config().block_injections
    }

    async fn inbound(&self, res: Response<Body>, exchange: Exchange) -> Response<Body> {
        let Ok(res) = decode_response(res) else {
            return refuse(StatusCode::BAD_GATEWAY, "GhostPrompt cannot decode the compression of this reply.");
        };
        let (mut parts, body) = res.into_parts();
        let kind = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let status = parts.status.as_u16();
        let Exchange { host, record, service, .. } = &exchange;
        let (host, record, service, announced) = (host.clone(), *record, *service, exchange.announced);
        self.state.update(record, |r| {
            r.status = status;
            r.phase = Phase::Streaming;
        });
        let session = Session { state: self.state.clone(), host, record, blocked: self.blocks(), reported: 0 };
        let redact = self.state.config().redact_secrets;

        if kind.contains("event-stream") {
            parts.headers.remove(header::CONTENT_LENGTH);
            let sse = SseRewriter::new(self.state.vault.clone(), redact, session.blocked);
            let body = StreamBody::new(rewrite(body, Reply::Sse(sse), session));
            return Response::from_parts(parts, Body::from(body));
        }
        if exchange.channel && kind.starts_with("text/plain") {
            parts.headers.remove(header::CONTENT_LENGTH);
            let channel = ChannelRewriter::new(self.state.vault.clone(), redact, session.blocked);
            let body = StreamBody::new(rewrite(body, Reply::Channel(channel), session));
            return Response::from_parts(parts, Body::from(body));
        }
        let format = wire(&parts.headers);
        if format == Wire::Frames {
            if body.is_end_stream() {
                // gRPC reports an error like this. Clients miss it if an empty body follows.
                return Response::from_parts(parts, body);
            }
            parts.headers.remove(header::CONTENT_LENGTH);
            let reply = ProtoReply::new(self.state.vault.clone(), redact, session.blocked, service);
            let body = StreamBody::new(rewrite(body, Reply::Proto(reply), session));
            return Response::from_parts(parts, Body::from(body));
        }
        if format == Wire::Proto {
            let Ok(bytes) = body.collect().await.map(|b| b.to_bytes()) else {
                return refuse(StatusCode::BAD_GATEWAY, "The connection to the AI service broke off.");
            };
            if service == Service::Rpc {
                self.state.note_issued(&session.host, &crate::proto::readable(&bytes));
            }
            let mut reply = ProtoReply::new(self.state.vault.clone(), redact, session.blocked, service);
            let clean = reply.message(&bytes);
            let mut session = session;
            session.sync(&reply.inner);
            parts.headers.remove(header::TRANSFER_ENCODING);
            parts.headers.insert(header::CONTENT_LENGTH, clean.len().into());
            return Response::from_parts(parts, Body::from(http_body_util::Full::new(Bytes::from(clean))));
        }
        if !kind.contains("json") && !kind.starts_with("text/plain") {
            // Pages, scripts, images: nothing in them came from a masked prompt.
            return Response::from_parts(parts, body);
        }
        let Ok(bytes) = body.collect().await.map(|b| b.to_bytes()) else {
            return refuse(StatusCode::BAD_GATEWAY, "The connection to the AI service broke off.");
        };
        parts.headers.remove(header::TRANSFER_ENCODING);
        let text = String::from_utf8_lossy(&bytes);
        if service == Service::Rpc {
            self.state.note_issued(&session.host, &text);
        }
        if let (Some(size), Some(address)) = (announced, upload::address(&text)) {
            self.state.expect_upload(address, size);
        }
        let mut rewriter = Rewriter::new(self.state.vault.clone(), redact, session.blocked);
        let clean = rewriter.whole(&text);
        rewriter.raw = snippet(&text);
        rewriter.clean = snippet(&clean);
        let mut session = session;
        session.sync(&rewriter);
        let body = if clean == text { bytes } else { Bytes::from(clean) };
        parts.headers.insert(header::CONTENT_LENGTH, body.len().into());
        Response::from_parts(parts, Body::from(http_body_util::Full::new(body)))
    }
}

/// Keeps the dashboard in step with one reply; marks it finished however the reply ends.
struct Session {
    state: Arc<Shared>,
    host: String,
    record: Option<u64>,
    blocked: bool,
    reported: usize,
}

impl Session {
    fn sync(&mut self, rewriter: &Rewriter) {
        for finding in &rewriter.findings[self.reported..] {
            self.state.raise(self.record, &self.host, finding);
        }
        self.reported = rewriter.findings.len();
        self.state.show_reply(self.record, &rewriter.raw, &rewriter.clean);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.state.update(self.record, |r| {
            // The rest of the request may have been refused while the reply was arriving.
            if r.phase != Phase::Failed {
                r.phase = Phase::Done;
            }
        });
    }
}

/// Masks a request that is still being written while its reply arrives. A message that cannot be
/// read breaks the request off, so nothing goes out unmasked.
fn mask_frames(
    body: Body,
    state: Arc<Shared>,
    id: u64,
    host: String,
    service: Service,
    gzip: bool,
) -> impl Stream<Item = Result<Piece<Bytes>, hudsucker::Error>> + Send + Sync {
    stream::unfold(Some((body, Frames::default(), state, id, host)), move |open| async move {
        let (mut body, mut frames, state, id, host) = open?;
        loop {
            let mut out = vec![];
            let broken = loop {
                match frames.take() {
                    Ok(Some(frame)) if frame.is_end() => frame.write(&mut out),
                    Ok(Some(frame)) if service.is_packed(&frame.data) => break Some("it holds a compressed prompt"),
                    Ok(Some(Frame { flags, data })) => match state.outbound_proto(id, &host, service, &data) {
                        Some(data) if gzip => Frame { flags, data }.packed().write(&mut out),
                        Some(data) => Frame { flags, data }.write(&mut out),
                        None => break Some("a message is not protobuf, or a file in it shows private data"),
                    },
                    Ok(None) => break None,
                    Err(why) => break Some(why),
                }
            };
            if let Some(why) = broken {
                let note = format!("GhostPrompt could not read this request ({why}), so it was not sent.");
                state.update(Some(id), |r| {
                    r.phase = Phase::Failed;
                    r.note.get_or_insert(note);
                });
                return Some((Err(unreadable(why)), None));
            }
            if !out.is_empty() {
                return Some((Ok(Piece::data(out.into())), Some((body, frames, state, id, host))));
            }
            match body.frame().await? {
                Ok(frame) => match frame.into_data() {
                    Ok(data) => frames.push(&data),
                    Err(trailers) => return Some((Ok(trailers), None)),
                },
                Err(error) => return Some((Err(error), None)),
            }
        }
    })
}

/// A streamed reply being restored.
enum Reply {
    Sse(SseRewriter),
    Channel(ChannelRewriter),
    Proto(ProtoReply),
}

/// How long the start of a ghost token waits for the rest of it. The service may be waiting for
/// the app to answer the very message that is held back.
const HOLD: Duration = Duration::from_millis(400);

impl Reply {
    fn inner(&self) -> &Rewriter {
        match self {
            Reply::Sse(sse) => &sse.inner,
            Reply::Channel(channel) => &channel.inner,
            Reply::Proto(proto) => &proto.inner,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
        match self {
            Reply::Sse(sse) => Ok(sse.push(bytes)),
            Reply::Channel(channel) => Ok(channel.push(bytes)),
            Reply::Proto(proto) => proto.push(bytes),
        }
    }

    fn finish(&mut self) -> Vec<u8> {
        match self {
            Reply::Sse(sse) => sse.finish(),
            Reply::Channel(channel) => channel.finish(),
            Reply::Proto(proto) => proto.release(),
        }
    }

    fn holding(&self) -> bool {
        matches!(self, Reply::Proto(proto) if proto.holding())
    }
}

/// What is left to do for a streamed reply.
enum Live {
    Open(Box<(Body, Reply, Session)>),
    /// The upstream broke off or sent its trailers; pass that on after the text we still held.
    Last(Result<Piece<Bytes>, hudsucker::Error>),
    Ended,
}

fn rewrite(
    body: Body,
    reply: Reply,
    session: Session,
) -> impl Stream<Item = Result<Piece<Bytes>, hudsucker::Error>> + Send + Sync {
    stream::unfold(Live::Open(Box::new((body, reply, session))), |live| async move {
        let mut open = match live {
            Live::Open(open) => open,
            Live::Last(last) => return Some((last, Live::Ended)),
            Live::Ended => return None,
        };
        let (body, reply, session) = &mut *open;
        loop {
            let wait = if reply.holding() { HOLD } else { Duration::MAX };
            let (out, end) = match tokio::time::timeout(wait, body.frame()).await {
                Err(_) => (reply.finish(), None),
                Ok(Some(Ok(frame))) => match frame.into_data().map(|d| reply.push(&d)) {
                    Ok(Ok(out)) => (out, None),
                    Ok(Err(why)) => (reply.finish(), Some(Live::Last(Err(unreadable(why))))),
                    Err(trailers) => (reply.finish(), Some(Live::Last(Ok(trailers)))),
                },
                Ok(Some(Err(error))) => (reply.finish(), Some(Live::Last(Err(error)))),
                Ok(None) => (reply.finish(), Some(Live::Ended)),
            };
            session.sync(reply.inner());
            match end {
                Some(end) => return Some((Ok(Piece::data(out.into())), end)),
                None if !out.is_empty() => return Some((Ok(Piece::data(out.into())), Live::Open(open))),
                None => {}
            }
        }
    })
}

impl HttpHandler for Handler {
    async fn handle_request(&mut self, _: &HttpContext, mut req: Request<Body>) -> RequestOrResponse {
        if req.method() == Method::CONNECT {
            return req.into();
        }
        if let Some(tls) = &self.tls {
            tls.used.store(true, Relaxed);
            self.state.tls_accepted(&tls.host);
        }
        let Some(host) = req.uri().host().map(str::to_ascii_lowercase) else {
            // Addressed to the proxy itself.
            return match req.uri().path() {
                "/proxy.pac" => Response::builder()
                    .header(header::CONTENT_TYPE, "application/x-ns-proxy-autoconfig")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Body::from(self.state.pac()))
                    .expect("static response")
                    .into(),
                _ => refuse(StatusCode::NOT_FOUND, "GhostPrompt proxy. The PAC file is at /proxy.pac.").into(),
            };
        };
        if !self.state.is_ai_host(&host) {
            return req.into();
        }
        if !is_websocket(req.headers()) {
            // Nothing else can be switched to: the proxy could not read it.
            req.headers_mut().remove(header::UPGRADE);
        } else {
            // The relay speaks plain frames, so compression must not be negotiated.
            req.headers_mut().remove(header::SEC_WEBSOCKET_EXTENSIONS);
            return req.into();
        }
        let service = Service::of(req.uri().path());
        let channel = req.uri().query().is_some_and(|q| q.split('&').any(|pair| pair == "VER=8"));
        let (mut req, record) = match self.outbound(req, &host).await {
            Ok(done) => done,
            Err(response) => return response.into(),
        };
        if host == DEMO_HOST {
            let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
            match format!("http://{}{path}", self.mock_addr).parse::<Uri>() {
                Ok(uri) => *req.uri_mut() = uri,
                Err(_) => return refuse(StatusCode::BAD_REQUEST, "Invalid path.").into(),
            }
        }
        let open = Arc::new(Unanswered { state: self.state.clone(), record });
        let announced = req.extensions().get().map(|Announced(size)| *size);
        self.exchange = Some(Exchange { host, record, service, channel, announced, _open: open });
        req.into()
    }

    async fn handle_response(&mut self, _: &HttpContext, res: Response<Body>) -> Response<Body> {
        match self.exchange.take() {
            Some(exchange) => self.inbound(res, exchange).await,
            None => res,
        }
    }

    async fn handle_error(&mut self, _: &HttpContext, err: hyper_util::client::legacy::Error) -> Response<Body> {
        if let Some(exchange) = self.exchange.take() {
            self.state.update(exchange.record, |r| {
                r.status = 502;
                r.phase = Phase::Failed;
                r.note = Some(format!("Could not reach {}: {err}", exchange.host));
            });
        }
        refuse(StatusCode::BAD_GATEWAY, "GhostPrompt could not reach the server.")
    }

    /// Decides between decrypting and tunnelling a CONNECT.
    async fn should_intercept_connect(&mut self, _: &HttpContext, req: &Request<Body>) -> bool {
        let host = req.uri().host().unwrap_or_default().to_ascii_lowercase();
        let watch = host == DEMO_HOST
            || (self.state.shield.load(Relaxed) && self.state.is_ai_host(&host) && !self.state.is_bypassed(&host));
        if watch {
            self.tls = Some(Arc::new(TlsWatch {
                state: self.state.clone(),
                host,
                started: Instant::now(),
                used: AtomicBool::new(false),
            }));
        }
        watch
    }

    async fn should_intercept_tls(&mut self, _: &HttpContext, _: ClientHello<'_>) -> bool {
        true
    }
}

impl WebSocketHandler for Handler {
    async fn handle_websocket(
        self,
        ctx: WebSocketContext,
        mut stream: impl Stream<Item = Result<Message, tungstenite::Error>> + Unpin + Send + 'static,
        mut sink: impl Sink<Message, Error = tungstenite::Error> + Unpin + Send + 'static,
    ) {
        let (uri, client, outgoing) = match &ctx {
            WebSocketContext::ClientToServer { src, dst, .. } => (dst, *src, true),
            WebSocketContext::ServerToClient { src, dst, .. } => (src, *dst, false),
        };
        let host = uri.host().unwrap_or_default().to_ascii_lowercase();
        let path = uri.path().to_owned();
        let watched = self.state.is_ai_host(&host);
        let mut session = Session {
            state: self.state.clone(),
            host: host.clone(),
            record: None,
            blocked: self.blocks(),
            reported: 0,
        };
        let mut rewriter = Rewriter::new(self.state.vault.clone(), self.state.config().redact_secrets, session.blocked);

        // Sound and other binary messages come many times a second: they share one record.
        let mut binary = None;

        while let Some(message) = stream.next().await {
            let is_binary = matches!(message, Ok(Message::Binary(_)));
            let pack = |text: String| if is_binary { Message::binary(text) } else { Message::text(text) };
            let message = match message {
                Ok(Message::Binary(bytes)) if watched && !outgoing => match std::str::from_utf8(&bytes) {
                    Ok(text) if proto::is_text(&bytes) || !proto::is_message(&bytes) => Ok(Message::text(text)),
                    _ => {
                        let vault = self.state.vault.clone();
                        let redact = self.state.config().redact_secrets;
                        let clean = ProtoReply::new(vault, redact, session.blocked, Service::Other).message(&bytes);
                        Ok(Message::binary(clean))
                    }
                },
                other => other,
            };
            let replies = match message {
                Ok(Message::Binary(bytes)) if watched && outgoing => {
                    let (sent, id) = self.state.outbound_bytes(("WS", &host, &path), None, binary, &bytes);
                    if !proto::is_text(&bytes) {
                        binary = Some(id);
                    }
                    let before = self.ws_records.lock().held().insert(client, id);
                    self.answered(before.filter(|b| *b != id));
                    match sent {
                        Some(sent) => vec![Message::binary(sent)],
                        None => {
                            let _ = sink.send(Message::Close(None)).await;
                            return;
                        }
                    }
                }
                Ok(Message::Text(text)) if watched && outgoing => {
                    let (sent, id) = self.state.outbound("WS", &host, &path, &text);
                    let before = self.ws_records.lock().held().insert(client, id);
                    self.answered(before);
                    match sent {
                        Some(sent) => vec![Message::text(sent)],
                        None => {
                            let _ = sink.send(Message::Close(None)).await;
                            return;
                        }
                    }
                }
                Ok(Message::Text(text)) if watched => {
                    let record = self.ws_records.lock().held().get(&client).copied();
                    if record != session.record {
                        // A new question on the same socket starts a new transcript.
                        (rewriter.raw, rewriter.clean) = Default::default();
                        self.state.update(session.record, |r| r.phase = Phase::Done);
                        self.state.update(record, |r| {
                            r.status = 101;
                            r.phase = Phase::Streaming;
                        });
                        session.record = record;
                    }
                    let texts: Vec<String> = match serde_json::from_str::<Value>(&text) {
                        Ok(json) if json.is_object() => {
                            rewriter.event("", json).into_iter().map(|(_, j)| j.to_string()).collect()
                        }
                        _ => vec![rewriter.whole(&text)],
                    };
                    session.sync(&rewriter);
                    texts.into_iter().map(pack).collect()
                }
                Ok(Message::Close(frame)) => {
                    let mut last: Vec<_> =
                        rewriter.finish().into_iter().map(|(_, j)| Message::text(j.to_string())).collect();
                    last.push(Message::Close(frame));
                    last
                }
                Ok(other) => vec![other],
                Err(_) => {
                    let _ = sink.send(Message::Close(None)).await;
                    break;
                }
            };
            for reply in replies {
                if sink.send(reply).await.is_err() {
                    return;
                }
            }
        }
        if !outgoing {
            let last = self.ws_records.lock().held().remove(&client);
            self.answered(last);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_is_tried_first_and_ipv6_is_kept() {
        let found = ["[::1]:0", "127.0.0.1:0", "[::2]:0"].map(|a| a.parse().unwrap()).to_vec();
        let sorted: Vec<_> = ipv4_first(found).iter().map(|a| a.ip().to_string()).collect();
        assert_eq!(sorted, ["127.0.0.1", "::1", "::2"]);
    }
}
