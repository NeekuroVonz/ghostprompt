//! Drives the real proxy over real sockets. No test needs the internet or changes the system.

use ghostprompt_lib::{
    ca::{self, Ca},
    mock, proxy,
    state::{Config, DEMO_HOST, Shared},
    vault::Vault,
};
use hudsucker::{
    futures::{SinkExt, StreamExt},
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName},
    tokio_tungstenite::{accept_async, client_async, tungstenite::Message},
};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

struct Rig {
    state: Arc<Shared>,
    proxy: SocketAddr,
    ca_der: Vec<u8>,
    dir: PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A running proxy that treats 127.0.0.1 as an AI host.
async fn rig(shield: bool) -> Rig {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("ghostprompt-{}-{}", std::process::id(), N.fetch_add(1, Relaxed)));
    let state = Shared::with_vault(dir.clone(), Vault::default());
    let config = Config { domains: vec!["127.0.0.1".into()], ..Config::default() };
    state.save_config(config).unwrap();
    state.shield.store(shield, Relaxed);
    let ca = Ca::load_or_create(&dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let ca_der = ca::der(&ca.cert_pem);
    let served = state.clone();
    tokio::spawn(async move { proxy::serve(served, listener, &ca).await });
    Rig { state, proxy, ca_der, dir }
}

/// An HTTP server that answers once with `reply` and reports the request it saw.
async fn upstream(reply: String) -> (SocketAddr, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let request = read_message(&mut tcp).await;
        let head =
            format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", reply.len());
        tcp.write_all((head + &reply).as_bytes()).await.unwrap();
        request
    });
    (addr, seen)
}

/// Reads one HTTP message with a content-length body.
async fn read_message(tcp: &mut TcpStream) -> String {
    let mut bytes = vec![];
    loop {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if body.len() >= length {
                return text;
            }
        }
        let mut chunk = [0; 4096];
        let n = tcp.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed early: {text}");
        bytes.extend_from_slice(&chunk[..n]);
    }
}

async fn send(proxy: SocketAddr, head: &str, body: &[u8]) -> String {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("{head}content-length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
    tcp.write_all(body).await.unwrap();
    read_message(&mut tcp).await
}

async fn connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n\r\n").as_bytes()).await.unwrap();
    assert!(read_message(&mut tcp).await.starts_with("HTTP/1.1 200"));
    tcp
}

const REAL: [&str; 6] = [
    "demo_shipping_orders",
    "demo_vip_customers",
    "db-prod.demo-internal.example",
    "10.24.8.15",
    "mai.tran@harborline.example",
    "0912345678",
];
const KEY: &str = concat!("sk-live-", "FakeSampleKey0000000001");

fn snapshot(rig: &Rig) -> Value {
    serde_json::to_value(rig.state.snapshot()).unwrap()
}

/// The text an Anthropic SDK would assemble from the reply.
fn assembled(sse: &str, field: &str) -> String {
    sse.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l.strip_prefix("data: ")?).ok())
        .filter_map(|j| Some(j["delta"][field].as_str()?.to_owned()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn demo_masks_restores_and_blocks_over_tls() {
    let rig = rig(true).await;
    let reply = mock::run_demo(rig.proxy, rig.ca_der.clone()).await.unwrap();
    let snap = snapshot(&rig);
    let record = rig.state.record(snap["records"][0]["id"].as_u64().unwrap()).unwrap();

    let text = assembled(&reply, "text");
    for value in REAL {
        assert!(text.contains(value), "{value} was not restored");
        assert!(!record.masked_snippet.contains(value), "{value} left the machine");
        assert!(!record.inbound_raw.contains(value), "the mock LLM saw {value}");
    }
    assert!(!record.inbound_raw.contains(KEY) && !text.contains(KEY));
    assert!(text.contains("__GHOST_KEY_01__"), "one-way redact is on by default");
    assert!(!reply.contains("evil"), "the injected command reached the agent");
    let args: Value = serde_json::from_str(&assembled(&reply, "partial_json")).unwrap();
    assert!(args["command"].as_str().unwrap().contains("Blocked dangerous command"));

    assert_eq!(record.host, DEMO_HOST);
    assert_eq!(snap["secretsShielded"], 7);
    assert_eq!(snap["injectionsBlocked"], 1);
    assert_eq!(snap["leakedBytes"], 0);
    assert_eq!(snap["alerts"][0]["blocked"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn shield_off_forwards_unchanged_and_counts_the_leak() {
    let rig = rig(false).await;
    let reply = mock::run_demo(rig.proxy, rig.ca_der.clone()).await.unwrap();
    assert!(assembled(&reply, "text").contains(KEY));
    assert!(assembled(&reply, "partial_json").contains("@.env"), "only the shield blocks");
    let snap = snapshot(&rig);
    let bytes: usize = REAL.iter().chain([&KEY]).map(|v| v.len()).sum();
    assert_eq!(snap["leakedBytes"], bytes);
    assert_eq!((&snap["injectionsDetected"], &snap["injectionsBlocked"]), (&json!(1), &json!(0)));
}

#[tokio::test(flavor = "multi_thread")]
async fn compressed_request_is_masked_and_json_reply_restored() {
    // gzip of {"prompt":"ship to 10.9.8.7"}
    const GZIP: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 86, 42, 40, 202, 207, 45, 40, 81, 178, 82, 42, 206, 200, 44, 80, 40,
        201, 87, 48, 52, 208, 179, 212, 179, 208, 51, 87, 170, 5, 0, 228, 213, 96, 146, 29, 0, 0, 0,
    ];
    let rig = rig(true).await;
    let (addr, seen) = upstream(r#"{"n":1.0,"reply":"ok 192.0.2.1"}"#.into()).await;
    let head = format!("POST http://{addr}/v1 HTTP/1.1\r\nhost: {addr}\r\ncontent-encoding: gzip\r\n");
    let reply = send(rig.proxy, &head, GZIP).await;
    assert!(reply.ends_with(r#"{"n":1.0,"reply":"ok 10.9.8.7"}"#), "{reply}");
    let seen = seen.await.unwrap();
    assert!(seen.ends_with(r#"{"prompt":"ship to 192.0.2.1"}"#), "{seen}");
    assert!(!seen.to_lowercase().contains("content-encoding"));
}

/// Sent plain, large bodies of a busy app blocked its other requests for seconds.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_compressed_request_stays_compressed() {
    use std::io::Read;
    let rig = rig(true).await;
    let (addr, seen) = upstream("{}".into()).await;
    let text = format!(r#"{{"prompt":"{}ship to 10.9.8.7"}}"#, "same words again ".repeat(20_000));
    let mut gzip = vec![];
    flate2::read::GzEncoder::new(text.as_bytes(), flate2::Compression::fast()).read_to_end(&mut gzip).unwrap();
    let head = format!("POST http://{addr}/v1 HTTP/1.1\r\nhost: {addr}\r\ncontent-encoding: gzip\r\n");
    send(rig.proxy, &head, &gzip).await;
    let seen = seen.await.unwrap().to_lowercase();
    assert!(seen.contains("content-encoding: gzip"), "{}", &seen[..300]);
    let length = seen.split("content-length: ").nth(1).unwrap().lines().next().unwrap().parse::<usize>().unwrap();
    assert!(length < 10_000, "{length} bytes sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn undecodable_request_is_refused_not_leaked() {
    let rig = rig(true).await;
    let head = "POST http://127.0.0.1:1/v1 HTTP/1.1\r\nhost: x\r\ncontent-encoding: mystery\r\n";
    assert!(send(rig.proxy, head, b"10.9.8.7").await.starts_with("HTTP/1.1 415"));
}

#[tokio::test(flavor = "multi_thread")]
async fn other_hosts_are_not_touched() {
    let rig = rig(true).await;
    let (addr, seen) = upstream("{}".into()).await;
    let head = format!("POST http://localhost:{}/v1 HTTP/1.1\r\nhost: localhost\r\n", addr.port());
    send(rig.proxy, &head, b"10.9.8.7").await;
    assert!(seen.await.unwrap().ends_with("10.9.8.7"));
    assert_eq!(snapshot(&rig)["requestsInspected"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn pac_file_is_served() {
    let rig = rig(true).await;
    let mut tcp = TcpStream::connect(rig.proxy).await.unwrap();
    tcp.write_all(b"GET /proxy.pac?v=1 HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n").await.unwrap();
    let pac = read_message(&mut tcp).await;
    assert!(pac.contains("application/x-ns-proxy-autoconfig") && pac.contains("FindProxyForURL"), "{pac}");
}

#[tokio::test(flavor = "multi_thread")]
async fn pinned_host_is_tunnelled_only_when_the_user_says_so() {
    let rig = rig(true).await;
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = echo.local_addr().unwrap();
    let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty()) // trusts nothing, like a pinned client
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));
    for _ in 0..4 {
        let tcp = connect(rig.proxy, addr).await;
        tls.connect(ServerName::try_from("127.0.0.1").unwrap(), tcp).await.unwrap_err();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(snapshot(&rig)["blocked"], json!(["127.0.0.1"]));
    assert_eq!(snapshot(&rig)["bypassed"], json!([]));
    let reached = tokio::time::timeout(Duration::from_millis(300), echo.accept()).await;
    assert!(reached.is_err(), "nothing may reach the server before the user agrees");

    rig.state.let_through("127.0.0.1".into());

    let mut tcp = connect(rig.proxy, addr).await;
    tcp.write_all(b"\x16\x03\x01raw").await.unwrap();
    let (mut server, _) = echo.accept().await.unwrap();
    let mut bytes = [0; 6];
    server.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"\x16\x03\x01raw", "the original bytes reach the real server");
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_messages_are_masked_and_restored() {
    let rig = rig(true).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut ws = accept_async(listener.accept().await.unwrap().0).await.unwrap();
        let got = ws.next().await.unwrap().unwrap().into_text().unwrap().to_string();
        for part in ["at 192.0", ".2.1"] {
            let event = json!({"type": "response.output_text.delta", "item_id": "m", "delta": part});
            ws.send(Message::text(event.to_string())).await.unwrap();
        }
        ws.close(None).await.unwrap();
        got
    });
    let tcp = connect(rig.proxy, addr).await;
    let (mut ws, _) = client_async(format!("ws://{addr}/v1/responses"), tcp).await.unwrap();
    ws.send(Message::text(r#"{"input":"ping 10.9.8.7"}"#)).await.unwrap();
    let mut text = String::new();
    while let Some(Ok(Message::Text(message))) = ws.next().await {
        text += serde_json::from_str::<Value>(&message).unwrap()["delta"].as_str().unwrap();
    }
    assert_eq!(text, "at 10.9.8.7");
    assert_eq!(server.await.unwrap(), r#"{"input":"ping 192.0.2.1"}"#);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_the_client_abandons_does_not_wait_forever() {
    let rig = rig(true).await;
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    let mut tcp = TcpStream::connect(rig.proxy).await.unwrap();
    let request = format!("POST http://{addr}/v1 HTTP/1.1\r\nhost: {addr}\r\ncontent-length: 2\r\n\r\n{{}}");
    tcp.write_all(request.as_bytes()).await.unwrap();
    let _held = silent.accept().await.unwrap();
    assert_eq!(snapshot(&rig)["records"][0]["phase"], "waiting");
    drop(tcp);
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        if snapshot(&rig)["records"][0]["phase"] == "failed" {
            return;
        }
    }
    panic!("still {}", snapshot(&rig)["records"][0]["phase"]);
}

/// One Connect frame that holds `text` in field 1 of a protobuf message.
fn frame(text: &str) -> Vec<u8> {
    let message = [&[0x0a, text.len() as u8], text.as_bytes()].concat();
    [&[0][..], &(message.len() as u32).to_be_bytes(), &message].concat()
}

/// Reads until `needle` arrives, so a message that is held back fails the test by timeout.
async fn read_until(tcp: &mut TcpStream, needle: &str) -> String {
    let mut bytes = vec![];
    let wait = async {
        while !String::from_utf8_lossy(&bytes).contains(needle) {
            let mut chunk = [0; 4096];
            let n = tcp.read(&mut chunk).await.unwrap();
            assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&bytes));
            bytes.extend_from_slice(&chunk[..n]);
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wait).await.unwrap_or_else(|_| panic!("{needle} did not arrive"));
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_two_way_protobuf_stream_is_masked_message_by_message() {
    let rig = rig(true).await;
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let mut client = TcpStream::connect(rig.proxy).await.unwrap();
    let kind = "content-type: application/connect+proto\r\ntransfer-encoding: chunked\r\n\r\n";
    let chunk = |data: &[u8]| [format!("{:x}\r\n", data.len()).as_bytes(), data, b"\r\n"].concat();
    client.write_all(format!("POST http://{addr}/x HTTP/1.1\r\nhost: {addr}\r\n{kind}").as_bytes()).await.unwrap();
    client.write_all(&chunk(&frame(&format!("key {KEY} mail mai.tran@harborline.example")))).await.unwrap();

    let (mut upstream, _) = server.accept().await.unwrap();
    let seen = read_until(&mut upstream, "ghost.local").await;
    assert!(seen.contains("__GHOST_KEY_01__") && !seen.contains(KEY) && !seen.contains("mai.tran"), "{seen}");
    // The service answers while the request is still open, and splits the token.
    upstream.write_all(format!("HTTP/1.1 200 OK\r\n{kind}").as_bytes()).await.unwrap();
    upstream.write_all(&chunk(&frame("got user_01@gh"))).await.unwrap();
    upstream.write_all(&chunk(&frame("ost.local thanks"))).await.unwrap();
    let reply = read_until(&mut client, "thanks").await;
    assert!(reply.contains("mai.tran@harborline.example") && !reply.contains("ost.local"), "{reply}");

    client.write_all(&chunk(&frame("ship to 10.9.8.7"))).await.unwrap();
    assert!(!read_until(&mut upstream, "192.0.2.1").await.contains("10.9.8.7"));
    // A message that cannot be read ends the request instead of going out unmasked.
    client.write_all(&chunk(&[1, 0, 0, 0, 3, b'r', b'a', b'w'])).await.unwrap();
    let mut rest = vec![];
    let _ = tokio::time::timeout(Duration::from_secs(5), upstream.read_to_end(&mut rest)).await.expect("still open");
    assert!(!String::from_utf8_lossy(&rest).contains("raw"));
}

/// A server that keeps the raw bytes of one request and answers `{}`.
async fn raw_upstream() -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut bytes = vec![];
        loop {
            let mut chunk = [0; 4096];
            let n = tcp.read(&mut chunk).await.unwrap();
            bytes.extend_from_slice(&chunk[..n]);
            let Some(end) = find(&bytes, b"\r\n\r\n") else { continue };
            let head = String::from_utf8_lossy(&bytes[..end]).to_lowercase();
            let length = head
                .split("content-length: ")
                .nth(1)
                .map_or(0, |l| l.lines().next().unwrap().trim().parse::<usize>().unwrap());
            if n == 0 || bytes.len() >= end + 4 + length {
                break;
            }
        }
        tcp.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}")
            .await
            .unwrap();
        bytes
    });
    (addr, seen)
}

fn find(bytes: &[u8], what: &[u8]) -> Option<usize> {
    bytes.windows(what.len()).position(|w| w == what)
}

/// Sends `body` to an AI host. Returns the status line and the body that arrived there.
async fn post(rig: &Rig, headers: &str, body: &[u8]) -> (String, Option<Vec<u8>>) {
    let (addr, seen) = raw_upstream().await;
    let reply = send(rig.proxy, &format!("POST http://{addr}/v1 HTTP/1.1\r\nhost: {addr}\r\n{headers}"), body).await;
    let status = reply.lines().next().unwrap().to_owned();
    if !status.contains("200") {
        return (status, None);
    }
    let seen = seen.await.unwrap();
    let start = find(&seen, b"\r\n\r\n").unwrap() + 4;
    (status, Some(seen[start..].to_vec()))
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\xff\xfe\x80\0";

#[tokio::test(flavor = "multi_thread")]
async fn an_upgrade_header_does_not_switch_masking_off() {
    let rig = rig(true).await;
    for upgrade in ["h2c", "websocket", "foo, websocket"] {
        let (_, sent) = post(&rig, &format!("upgrade: {upgrade}\r\n"), b"ping 10.9.8.7").await;
        let sent = String::from_utf8(sent.unwrap()).unwrap();
        assert!(!sent.contains("10.9.8.7"), "upgrade: {upgrade}: {sent}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_masked_file_has_the_size_that_was_announced() {
    let rig = rig(true).await;
    let domains = vec!["127.0.0.1".into(), "*.oaiusercontent.com".into()];
    rig.state.save_config(Config { domains, ..Config::default() }).unwrap();
    // The names in it are shorter than their ghost tokens.
    let file = "SELECT * FROM a_b JOIN c_d; ping 10.9.8.7";
    let (store, stored) = raw_upstream().await;
    let (api, asked) = upstream(json!({"upload_url": format!("http://{store}/files/1/raw?sig=x")}).to_string()).await;
    let ask = json!({"file_name": "a.sql", "file_size": file.len(), "mime_type": "text/plain"}).to_string();
    let head = format!("POST http://{api}/backend-api/files HTTP/1.1\r\nhost: {api}\r\n");
    assert!(send(rig.proxy, &head, ask.as_bytes()).await.contains("sig=x"));
    let asked = asked.await.unwrap();
    let asked: Value = serde_json::from_str(asked.split_once("\r\n\r\n").unwrap().1).unwrap();
    let head = format!("PUT http://{store}/files/1/raw?sig=x HTTP/1.1\r\nhost: {store}\r\n");
    assert!(send(rig.proxy, &head, file.as_bytes()).await.contains("200"));
    let stored = stored.await.unwrap();
    let sent = std::str::from_utf8(&stored[find(&stored, b"\r\n\r\n").unwrap() + 4..]).unwrap();
    assert_eq!(sent.trim_end(), "SELECT * FROM table_01 JOIN table_02; ping 192.0.2.1");
    assert_eq!(asked["file_size"], sent.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_form_with_a_picture_is_still_masked() {
    let rig = rig(true).await;
    let form = |ip: &str| {
        let text = format!("--XyZ\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nping {ip}\r\n--XyZ\r\n");
        let file = b"Content-Disposition: form-data; name=\"f\"\r\n\r\n";
        [text.as_bytes(), file, PNG, b"\r\n--XyZ--\r\n"].concat()
    };
    let (_, sent) = post(&rig, "content-type: multipart/form-data; boundary=\"XyZ\"\r\n", &form("10.9.8.7")).await;
    assert_eq!(String::from_utf8_lossy(&sent.unwrap()), String::from_utf8_lossy(&form("192.0.2.1")));
}

#[tokio::test(flavor = "multi_thread")]
async fn bodies_in_other_forms_are_masked_or_refused() {
    use std::io::Read;
    let rig = rig(true).await;
    let utf16 = |t: &str| [vec![0xff, 0xfe], t.encode_utf16().flat_map(u16::to_le_bytes).collect()].concat();
    let (_, sent) = post(&rig, "", &utf16("ping 10.9.8.7 ngày")).await;
    assert_eq!(sent.unwrap(), utf16("ping 192.0.2.1 ngày"));

    let latin1 = |ip: &str| [&b"caf\xe9 "[..], ip.as_bytes(), b" \xe0 la carte"].concat();
    let (_, sent) = post(&rig, "content-type: application/json\r\n", &latin1("10.9.8.7")).await;
    assert_eq!(sent.unwrap(), latin1("192.0.2.1"));

    let mut gzip = vec![];
    flate2::read::GzEncoder::new(&b"{\"ip\":\"10.9.8.7\"}"[..], flate2::Compression::fast())
        .read_to_end(&mut gzip)
        .unwrap();
    let (_, sent) = post(&rig, "content-type: application/octet-stream\r\n", &gzip).await;
    let mut plain = String::new();
    flate2::read::GzDecoder::new(&sent.unwrap()[..]).read_to_string(&mut plain).unwrap();
    assert_eq!(plain, "{\"ip\":\"192.0.2.1\"}");

    // Labelled as protobuf, but something else.
    let (_, sent) = post(&rig, "content-type: application/x-protobuf\r\n", b"ping 10.9.8.7").await;
    assert_eq!(sent.unwrap(), b"ping 192.0.2.1");

    let (_, sent) = post(&rig, "content-type: image/png\r\n", PNG).await;
    assert_eq!(sent.unwrap(), PNG, "a clean picture passes unchanged");
    let tagged = [PNG, format!("Comment: key {KEY}").as_bytes(), PNG].concat();
    let (status, sent) = post(&rig, "content-type: image/png\r\n", &tagged).await;
    assert!(status.contains("415") && sent.is_none(), "{status}");
    let list = snapshot(&rig);
    assert_eq!(list["records"][0]["phase"], "failed");
    let record = rig.state.record(list["records"][0]["id"].as_u64().unwrap()).unwrap();
    assert!(record.note.unwrap().contains("Not sent") && record.hits.len() == 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_is_masked_restored_and_keeps_its_trailers() {
    let rig = rig(true).await;
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let mut client = TcpStream::connect(rig.proxy).await.unwrap();
    let kind = "content-type: application/grpc\r\ntransfer-encoding: chunked\r\n";
    let chunk = |data: &[u8]| [format!("{:x}\r\n", data.len()).as_bytes(), data, b"\r\n"].concat();
    let head = format!("POST http://{addr}/x HTTP/1.1\r\nhost: {addr}\r\nte: trailers\r\n{kind}\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(&[chunk(&frame("ship to 10.9.8.7")), b"0\r\n\r\n".to_vec()].concat()).await.unwrap();
    let (mut upstream, _) = server.accept().await.unwrap();
    assert!(!read_until(&mut upstream, "ship to").await.contains("10.9.8.7"));
    upstream.write_all(format!("HTTP/1.1 200 OK\r\ntrailer: grpc-status\r\n{kind}\r\n").as_bytes()).await.unwrap();
    upstream.write_all(&chunk(&frame("sent to 192.0.2.1"))).await.unwrap();
    upstream.write_all(b"0\r\ngrpc-status: 0\r\n\r\n").await.unwrap();
    let reply = read_until(&mut client, "0\r\nGrpc-Status: 0").await;
    assert!(reply.contains("sent to 10.9.8.7"), "{reply}");
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_websocket_messages_are_masked_and_restored() {
    let rig = rig(true).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut ws = accept_async(listener.accept().await.unwrap().0).await.unwrap();
        let mut got = vec![];
        while let Some(Ok(message)) = ws.next().await {
            if message.is_binary() {
                got.push(message.clone().into_data().to_vec());
                ws.send(message).await.unwrap();
            }
        }
        got
    });
    let tcp = connect(rig.proxy, addr).await;
    let (mut ws, _) = client_async(format!("ws://{addr}/v1/live"), tcp).await.unwrap();
    let proto = frame("ship to 10.9.8.7")[5..].to_vec();
    let audio = PNG.repeat(20);
    for message in [&b"{\"input\":\"ping 10.9.8.7\"}"[..], &proto, &audio, &audio] {
        ws.send(Message::binary(message.to_vec())).await.unwrap();
        let back = ws.next().await.unwrap().unwrap().into_data();
        assert_eq!(String::from_utf8_lossy(&back), String::from_utf8_lossy(message), "restored");
    }
    let bell = b"ship to 10.9.8.7 \x07".to_vec();
    ws.send(Message::binary(bell.clone())).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap().into_data(), bell, "restored");
    assert!(snapshot(&rig)["records"].as_array().unwrap().len() <= 2, "sound must not flood the list");
    let leak = [PNG, format!("Comment: key {KEY}").as_bytes(), PNG].concat();
    let _ = ws.send(Message::binary(leak)).await;
    let rest = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("the socket must close");
    assert!(!matches!(rest, Some(Ok(Message::Binary(_)))), "{rest:?}");
    let got = server.await.unwrap();
    let all = got.iter().map(|m| String::from_utf8_lossy(m).into_owned()).collect::<String>();
    assert!(got.len() == 5 && got[2] == audio && !all.contains("10.9.8.7") && !all.contains(KEY), "{all}");
}

/// Thirty made-up values of every kind the rules know, each in a sentence as people write it. The
/// prefixes of the keys are split, so that scanners do not report this file.
fn everyday_message() -> (String, Vec<String>) {
    let lines = [
        ("Write to ~", "anna.lee@harborline.example"),
        ("and copy ~", "omar.hadi@harborline.example"),
        ("Her phone is ~", "0912 345 678"),
        ("his is ~", "+1 415 555 0132"),
        ("the office is ~", "+44 20 7946 0958"),
        ("Pay with ~", "4242 4242 4242 4242"),
        ("or with ~", "3782 822463 10005"),
        ("Bank account ~", "DE89 3704 0044 0532 0130 00"),
        ("Social security number ~", "123-45-6789"),
        ("Citizen ID ~", "079123456789"),
        ("The Wi-Fi password is ~", "hunter2"),
        ("DB_PASSWORD=~", "Fake-Sample-2026!"),
        ("postgres://app:~@db/shop", "fakePw77"),
        ("API_KEY=~", "fake0001fake0001fake"),
        ("OpenAI ~", concat!("sk-", "proj-FakeSampleKey000000001")),
        ("Anthropic ~", concat!("sk-", "ant-FakeSampleKey000000002")),
        ("Groq ~", concat!("gs", "k_FakeSampleKey000000003")),
        ("xAI ~", concat!("xa", "i-FakeSampleKey000000004")),
        ("Google ~", concat!("AI", "zaFakeSampleKeyFakeSampleKeyFakeSample0")),
        ("AWS ~", concat!("AK", "IAFAKESAMPLE000001")),
        ("GitHub ~", concat!("gh", "p_FakeSampleKey000000005")),
        ("GitLab ~", concat!("glp", "at-FakeSampleKey0000006")),
        ("Slack ~", concat!("xo", "xb-FakeSampleKey-000007")),
        ("Stripe ~", concat!("sk_", "live_FakeSampleKey000008")),
        ("Hugging Face ~", concat!("h", "f_FakeSampleKeyFakeSampleKeyFake09")),
        ("Server ~", "10.24.8.15"),
        ("printer ~", "192.168.1.40"),
        ("host ~", "db-prod.harborline.internal"),
        ("SELECT * FROM ~", "ship_orders"),
        ("JOIN ~ ON true", "vip_customers"),
    ];
    let text = lines.map(|(line, value)| line.replace('~', value)).join("\n");
    (text, lines.map(|(_, value)| value.to_owned()).to_vec())
}

#[tokio::test(flavor = "multi_thread")]
async fn thirty_values_are_masked_in_the_request_of_every_ai_service() {
    let (text, values) = everyday_message();
    assert_eq!(values.len(), 30);
    let chat = json!([{"role": "user", "content": text}]);
    let prompt = json!([[text, 0, null], ["en"], ["", "", ""]]).to_string();
    let form: String = json!([null, prompt])
        .to_string()
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") })
        .collect();
    for (service, kind, body) in [
        // ChatGPT API, Grok, DeepSeek, Mistral, Perplexity, Copilot, Groq, OpenRouter, Qwen, Kimi and others
        ("chat completions", "json", json!({"model": "m", "stream": true, "messages": chat}).to_string()),
        ("OpenAI responses", "json", json!({"model": "m", "input": text}).to_string()),
        (
            "Claude",
            "json",
            json!({"model": "m", "messages": [{"role": "user", "content": [{"type": "text", "text": text}]}]})
                .to_string(),
        ),
        ("Gemini API", "json", json!({"contents": [{"role": "user", "parts": [{"text": text}]}]}).to_string()),
        ("Codestral", "json", json!({"model": "m", "prompt": text, "suffix": ""}).to_string()),
        (
            "chatgpt.com",
            "json",
            json!({"messages": [{"author": {"role": "user"}, "content": {"parts": [text]}}]}).to_string(),
        ),
        ("claude.ai", "json", json!({"prompt": text, "timezone": "Europe/Paris"}).to_string()),
        ("Gemini web", "x-www-form-urlencoded", format!("f.req={form}&at=x")),
        // Field 1 of a protobuf message, with its length in two bytes
        (
            "Cursor",
            "proto",
            format!("\n{}{}{text}", char::from(text.len() as u8 | 0x80), char::from((text.len() >> 7) as u8)),
        ),
    ] {
        let rig = rig(true).await;
        // Each character of the protobuf head is one byte.
        let bytes: Vec<u8> = if kind == "proto" { body.chars().map(|c| c as u8).collect() } else { body.into() };
        let (_, sent) = post(&rig, &format!("content-type: application/{kind}\r\n"), &bytes).await;
        let sent = String::from_utf8_lossy(&sent.unwrap()).into_owned();
        let sent = if kind != "x-www-form-urlencoded" {
            sent
        } else {
            form_urlencoded::parse(sent.as_bytes()).next().unwrap().1.into()
        };
        for value in &values {
            assert!(!sent.contains(value.as_str()), "{service} sent {value}: {sent}");
        }
        let id = snapshot(&rig)["records"][0]["id"].as_u64().unwrap();
        let hits = rig.state.record(id).unwrap().hits;
        for value in &values {
            let hit = hits.iter().find(|h| h.original == *value).unwrap_or_else(|| panic!("{service}: {value}"));
            assert!(sent.contains(&hit.ghost) && !hit.ghost.is_empty(), "{service}: {hit:?}");
        }
        // A reply that repeats every ghost token gives the user every real value.
        let reply = json!({"choices": [{"message": {"content": sent}}]}).to_string();
        let restored = rig.state.vault.unmask_text(&reply, false, true);
        assert!(hits.iter().all(|h| !restored.contains(&h.ghost)), "{service}: {restored}");
    }
}
