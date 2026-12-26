//! Everything the proxy and the dashboard share. Captured traffic lives in RAM only; the config
//! file holds rules and switches, never intercepted values.

use crate::{
    body,
    guard::Finding,
    proto::{self, Service},
    stream::push_capped,
    vault::{Detector, Held, Hit, Kind, Vault},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering::Relaxed},
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// The first free one is used, because other developer tools like 8787 too.
pub const PORTS: std::ops::RangeInclusive<u16> = 8787..=8796;
static PORT: AtomicU16 = AtomicU16::new(*PORTS.start());

pub fn port() -> u16 {
    PORT.load(Relaxed)
}

/// Takes the first free port for the proxy.
pub fn listen() -> std::io::Result<std::net::TcpListener> {
    let addresses: Vec<_> = PORTS.map(|port| std::net::SocketAddr::from(([127, 0, 0, 1], port))).collect();
    let listener = std::net::TcpListener::bind(&addresses[..])?;
    listener.set_nonblocking(true)?;
    PORT.store(listener.local_addr()?.port(), Relaxed);
    Ok(listener)
}

pub fn pac_url() -> String {
    // The changing query makes the system fetch the script again after an edit.
    format!("http://127.0.0.1:{}/proxy.pac?v={}", port(), now_ms())
}

/// Also true for the address of an earlier run that used another port.
pub fn is_our_pac(url: &str) -> bool {
    let port = url.strip_prefix("http://127.0.0.1:").and_then(|rest| rest.split_once("/proxy.pac"));
    port.and_then(|(port, _)| port.parse().ok()).is_some_and(|port| PORTS.contains(&port))
}
/// Answered by the built-in mock LLM; never leaves this machine.
pub const DEMO_HOST: &str = "echo.ghostprompt.local";
const MAX_RECORDS: usize = 200;
const MAX_ALERTS: usize = 200;
const MAX_SNIPPET: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Config {
    pub domains: Vec<String>,
    pub keywords: Vec<String>,
    pub redact_secrets: bool,
    pub block_injections: bool,
}

/// Sign-in calls of the AI hosts. They need the real email and token, and never carry a prompt.
/// A path that ends in `/` covers everything below it.
const SIGN_IN: [(&str, &str); 4] = [
    ("claude.ai", "/api/auth/"),
    ("chatgpt.com", "/api/auth/"),
    ("api.anthropic.com", "/v1/oauth/token"),
    ("api2.cursor.sh", "/auth/"),
];

/// OAuth requires `grant_type` in every request for a token, whoever the provider is. A masked
/// refresh token makes the service sign the user out, so such a request always goes out as it is.
fn asks_for_token(body: &str) -> bool {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(json) => json["grant_type"].is_string(),
        Err(_) => !body.contains(char::is_whitespace) && body.split('&').any(|pair| pair.starts_with("grant_type=")),
    }
}

fn is_sign_in(host: &str, path: &str) -> bool {
    // `/api/auth/../chat` and its escaped forms may reach another endpoint, so they stay masked.
    !path.contains("..")
        && !path.contains(['%', '\\'])
        && SIGN_IN.iter().any(|(h, p)| {
            host.eq_ignore_ascii_case(h) && if p.ends_with('/') { path.starts_with(p) } else { path == *p }
        })
}

impl Default for Config {
    fn default() -> Self {
        let list = |items: &[&str]| items.iter().map(|s| s.to_string()).collect();
        Self {
            domains: list(&[
                "api.openai.com",
                "chatgpt.com",
                "*.chatgpt.com",
                "api.anthropic.com",
                "claude.ai",
                "generativelanguage.googleapis.com",
                // Antigravity and Gemini Code Assist
                "*cloudcode-pa.googleapis.com",
                "*.antigravity.*",
                // Cursor, but not its sign-in pages
                "api*.cursor.sh",
                "*.api*.cursor.sh",
                DEMO_HOST,
            ]),
            // Everything common is detected by the rules; keywords are for names only the company knows.
            keywords: vec![],
            redact_secrets: true,
            block_injections: true,
        }
    }
}

impl Config {
    /// Cleans user input. Domains end up inside the PAC script, so only host characters pass.
    pub fn checked(mut self) -> Result<Self, String> {
        let tidy = |list: Vec<String>| {
            let mut out: Vec<String> = vec![];
            for item in list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                if !out.iter().any(|o| o.eq_ignore_ascii_case(item)) {
                    out.push(item.into());
                }
            }
            out
        };
        self.domains = tidy(self.domains).iter().map(|d| d.to_ascii_lowercase()).collect();
        for d in &self.domains {
            let ok = d.chars().all(|c| c.is_ascii_alphanumeric() || ".-*".contains(c));
            let named = d.split('.').any(|label| label.len() > 2 && !label.contains('*'));
            if !ok || !named || !d.contains('.') {
                return Err(format!("“{d}” is not a host name. Use api.example.com or *.example.com."));
            }
        }
        self.keywords = tidy(self.keywords);
        for k in &self.keywords {
            if k.chars().count() < 3 {
                return Err(format!("“{k}” is too short. Use at least 3 characters."));
            }
            let lower = k.to_lowercase();
            let ghosts = ["__ghost_key_01__", "user_01@ghost.local", "host_01.local", "table_01", "personal_id_01"];
            if ghosts.iter().any(|g| g.contains(&lower)) {
                return Err(format!("“{k}” is part of GhostPrompt’s own tokens. Use a more specific keyword."));
            }
        }
        Ok(self)
    }
}

/// `*` matches any run of characters, exactly like `shExpMatch` in the PAC file.
fn glob(pattern: &str, host: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == host,
        Some((head, rest)) => host
            .strip_prefix(head)
            .is_some_and(|tail| (0..=tail.len()).any(|i| tail.is_char_boundary(i) && glob(rest, &tail[i..]))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Waiting,
    Streaming,
    Done,
    Failed,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub id: u64,
    pub time: u64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub phase: Phase,
    /// False when it went out unmasked because the shield was off.
    pub shielded: bool,
    pub hits: Vec<Hit>,
    pub alerts: Vec<&'static str>,
    pub note: Option<String>,
    #[serde(skip)]
    pub sign_in: bool,
    pub original_snippet: String,
    pub masked_snippet: String,
    pub inbound_raw: String,
    pub inbound_clean: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordSummary {
    id: u64,
    time: u64,
    method: String,
    host: String,
    path: String,
    status: u16,
    phase: Phase,
    shielded: bool,
    hits: usize,
    alerts: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub id: u64,
    pub time: u64,
    pub record: Option<u64>,
    pub host: String,
    pub rule: &'static str,
    pub detail: String,
    pub command: String,
    pub blocked: bool,
    pub network: bool,
}

#[derive(Default)]
struct Log {
    records: VecDeque<Record>,
    alerts: VecDeque<Alert>,
}

#[derive(Default)]
pub struct Stats {
    pub secrets: AtomicU64,
    pub requests: AtomicU64,
    pub detected: AtomicU64,
    pub blocked: AtomicU64,
    pub leaked: AtomicU64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    shield: bool,
    os: &'static str,
    ca_trusted: bool,
    port: u16,
    proxy_error: Option<String>,
    config: Config,
    secrets_shielded: u64,
    requests_inspected: u64,
    injections_detected: u64,
    injections_blocked: u64,
    leaked_bytes: u64,
    vault_size: usize,
    records: Vec<RecordSummary>,
    alerts: Vec<Alert>,
    /// Hosts that refused the certificate and wait for the user's decision.
    blocked: Vec<String>,
    /// Hosts that the user lets through without masking.
    bypassed: Vec<String>,
    crashes: u64,
}

/// Called on every change, with the title and text of a notification if there is one.
type Listener = Box<dyn Fn(Option<(&str, &str)>) + Send + Sync>;

pub struct Shared {
    dir: PathBuf,
    pub vault: Arc<Vault>,
    config: RwLock<Config>,
    rules: RwLock<Arc<Detector>>,
    pub shield: AtomicBool,
    pub ca_trusted: AtomicBool,
    pub proxy_error: Mutex<Option<String>>,
    pub stats: Stats,
    next_id: AtomicU64,
    log: Mutex<Log>,
    /// Tokens that a service handed out itself, with its host. It knows them already and needs
    /// them back unchanged.
    issued: Mutex<HashSet<(String, String)>>,
    /// Handshakes in a row that a client gave up on, per host.
    refusals: Mutex<HashMap<String, u32>>,
    let_through: Mutex<HashSet<String>>,
    crashes: AtomicU64,
    listener: OnceLock<Listener>,
}

/// One refusal can be a cancelled page load; two in a row are a pattern.
const REFUSALS_TO_ASK: u32 = 2;

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

impl Shared {
    pub fn new(dir: PathBuf) -> Arc<Self> {
        Self::with_vault(dir, Vault::fresh())
    }

    pub fn with_vault(dir: PathBuf, vault: Vault) -> Arc<Self> {
        let config: Config = std::fs::read(dir.join("config.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Config>(&bytes).ok())
            .and_then(|c| c.checked().ok())
            .unwrap_or_default();
        Arc::new(Self {
            dir,
            vault: Arc::new(vault),
            rules: RwLock::new(Arc::new(Detector::new(&config.keywords))),
            config: RwLock::new(config),
            shield: AtomicBool::new(false),
            ca_trusted: AtomicBool::new(false),
            proxy_error: Mutex::default(),
            stats: Stats::default(),
            next_id: AtomicU64::new(1),
            log: Mutex::default(),
            issued: Mutex::default(),
            refusals: Mutex::default(),
            let_through: Mutex::default(),
            crashes: AtomicU64::new(0),
            listener: OnceLock::new(),
        })
    }

    pub fn on_change(&self, f: impl Fn(Option<(&str, &str)>) + Send + Sync + 'static) {
        let _ = self.listener.set(Box::new(f));
    }

    pub fn changed(&self) {
        self.tell(None);
    }

    fn tell(&self, note: Option<(&str, &str)>) {
        if let Some(f) = self.listener.get() {
            f(note);
        }
    }

    /// Changes the screen and shows a notification, because the window is usually closed.
    pub fn notify(&self, title: &str, text: &str) {
        self.tell(Some((title, text)));
    }

    pub fn config(&self) -> Config {
        self.config.read().held().clone()
    }

    pub fn rules(&self) -> Arc<Detector> {
        self.rules.read().held().clone()
    }

    pub fn save_config(&self, config: Config) -> Result<(), String> {
        let config = config.checked()?;
        std::fs::create_dir_all(&self.dir)
            .and_then(|_| std::fs::write(self.dir.join("config.json"), serde_json::to_vec_pretty(&config)?))
            .map_err(|e| format!("Could not save the settings: {e}"))?;
        *self.rules.write().held() = Arc::new(Detector::new(&config.keywords));
        *self.config.write().held() = config;
        self.changed();
        Ok(())
    }

    pub fn is_ai_host(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        host == DEMO_HOST || self.config.read().held().domains.iter().any(|d| glob(d, &host))
    }

    pub fn pac(&self) -> String {
        let (mut tests, port) = (String::new(), port());
        if self.shield.load(Relaxed) {
            for d in &self.config.read().held().domains {
                tests += &format!("  if (shExpMatch(host, \"{d}\")) return \"PROXY 127.0.0.1:{port}\";\n");
            }
        }
        format!(
            "function FindProxyForURL(url, host) {{\n  host = host.toLowerCase();\n{tests}  return \"DIRECT\";\n}}\n"
        )
    }

    // --- traffic log -------------------------------------------------------------------------

    /// Masks an outgoing payload, or only measures the exposure when the shield is off.
    /// Returns the payload to send and the id of its record.
    pub fn outbound(&self, method: &str, host: &str, path: &str, body: &str) -> (String, u64) {
        if is_sign_in(host, path) || asks_for_token(body) {
            return (body.to_owned(), self.add_sign_in(method, host, path));
        }
        let shielded = self.shield.load(Relaxed);
        let rules = self.rules();
        let (sent, hits) = if shielded {
            let masked = self.vault.mask_body(&rules, body);
            self.stats.secrets.fetch_add(masked.1.len() as u64, Relaxed);
            masked
        } else {
            let hits = Vault::exposed(&rules, body);
            self.stats.leaked.fetch_add(hits.iter().map(|h| h.original.len() as u64).sum(), Relaxed);
            (body.to_owned(), hits)
        };
        let id = self.add_record(Record {
            shielded,
            hits: unique(vec![], hits),
            original_snippet: snippet(body),
            masked_snippet: snippet(&sent),
            ..self.blank(method, host, path)
        });
        (sent, id)
    }

    fn add_sign_in(&self, method: &str, host: &str, path: &str) -> u64 {
        let note = "Sign-in request: sent without masking. Its content is not shown or kept.";
        self.add_record(Record { note: Some(note.into()), sign_in: true, ..self.blank(method, host, path) })
    }

    /// The same for a body that may be something else than text. `boundary` splits a form.
    /// `record` is set when the body belongs to a request that is already listed. Returns None
    /// instead of the body if it holds a value that cannot be replaced, so it must not be sent.
    pub fn outbound_bytes(
        &self,
        (method, host, path): (&str, &str, &str),
        boundary: Option<&str>,
        record: Option<u64>,
        bytes: &[u8],
    ) -> (Option<Vec<u8>>, u64) {
        if is_sign_in(host, path) {
            return (Some(bytes.to_vec()), record.unwrap_or_else(|| self.add_sign_in(method, host, path)));
        }
        if proto::is_text(bytes)
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            let (sent, id) = self.outbound(method, host, path, text);
            return (Some(sent.into()), id);
        }
        let id = record.unwrap_or_else(|| self.add_record(self.blank(method, host, path)));
        let sent = self.rewrite(id, host, Service::of(path), bytes, &|b, f| body::edit(b, boundary, f), &|b| {
            body::readable(b, boundary)
        });
        let binary = body::binary(bytes, boundary);
        let note = match &sent {
            None => {
                "Not sent: a file in it shows private data that cannot be replaced there, or could not be unpacked."
                    .into()
            }
            Some(_) if binary > 0 => {
                format!("Binary data ({binary} bytes): only the texts visible in it were checked.")
            }
            Some(_) => return (sent, id),
        };
        self.update(Some(id), |r| {
            r.note = Some(note);
            if sent.is_none() {
                r.phase = Phase::Failed;
            }
        });
        (sent, id)
    }

    fn is_issued(&self, host: &str, text: &str) -> bool {
        self.issued.lock().held().contains(&(host.to_owned(), text.to_owned()))
    }

    /// Remembers the tokens in a reply of `host`. In RAM only, like the vault.
    pub fn note_issued(&self, host: &str, reply: &str) {
        let tokens = Vault::exposed(&self.rules(), reply).into_iter().filter(|h| h.kind == Kind::Secret);
        let mut issued = self.issued.lock().held();
        if issued.len() < 1000 {
            issued.extend(tokens.map(|h| (host.to_owned(), h.original)));
        }
    }

    /// The same for one protobuf message of request `id`. None if the message cannot be read.
    pub fn outbound_proto(&self, id: u64, host: &str, service: Service, message: &[u8]) -> Option<Vec<u8>> {
        self.rewrite(id, host, service, message, &proto::edit, &proto::readable)
    }

    fn rewrite(
        &self,
        id: u64,
        host: &str,
        service: Service,
        message: &[u8],
        edit: &proto::Walk,
        readable: &dyn Fn(&[u8]) -> String,
    ) -> Option<Vec<u8>> {
        let shielded = self.shield.load(Relaxed);
        let rules = self.rules();
        let pass = |hits: &mut Vec<Hit>| {
            edit(message, &mut |path, text| {
                if service.is_signed(true, path) || self.is_issued(host, text) {
                    return (text.into(), 0);
                }
                let (new, found) = if shielded {
                    self.vault.mask_body(&rules, text)
                } else {
                    (text.into(), Vault::exposed(&rules, text))
                };
                let n = if shielded { found.len() } else { 0 };
                hits.extend(found);
                (new, n)
            })
        };
        // First learn from the whole message: a name may be used before the SQL that reveals it.
        let mut hits = vec![];
        if pass(&mut hits).is_none() {
            self.update(Some(id), |r| r.hits = unique(std::mem::take(&mut r.hits), hits));
            return None;
        }
        let mut hits = vec![];
        let sent = pass(&mut hits)?;
        let hits = unique(vec![], hits);
        if shielded {
            self.stats.secrets.fetch_add(hits.len() as u64, Relaxed);
        } else {
            self.stats.leaked.fetch_add(hits.iter().map(|h| h.original.len() as u64).sum(), Relaxed);
        }
        let (original, masked) = (readable(message), readable(&sent));
        if !original.is_empty() {
            self.update(Some(id), |r| {
                r.hits = unique(std::mem::take(&mut r.hits), hits);
                for (shown, text) in [(&mut r.original_snippet, original), (&mut r.masked_snippet, masked)] {
                    if shown.is_empty() {
                        *shown = snippet(&text);
                    } else {
                        push_capped(shown, &format!("\n\n{text}"));
                    }
                }
            });
        }
        Some(sent)
    }

    /// Shows a reply in the log. Replies to a sign-in hold session tokens and stay out of it.
    pub fn show_reply(&self, id: Option<u64>, raw: &str, clean: &str) {
        self.update(id, |r| {
            if !r.sign_in && !is_sign_in(&r.host, &r.path) {
                raw.clone_into(&mut r.inbound_raw);
                clean.clone_into(&mut r.inbound_clean);
            }
        });
    }

    pub fn blank(&self, method: &str, host: &str, path: &str) -> Record {
        Record {
            id: 0,
            time: now_ms(),
            method: method.into(),
            host: host.into(),
            path: path.into(),
            status: 0,
            phase: Phase::Waiting,
            shielded: self.shield.load(Relaxed),
            hits: vec![],
            alerts: vec![],
            note: None,
            sign_in: false,
            original_snippet: String::new(),
            masked_snippet: String::new(),
            inbound_raw: String::new(),
            inbound_clean: String::new(),
        }
    }

    pub fn add_record(&self, mut record: Record) -> u64 {
        record.id = self.next_id.fetch_add(1, Relaxed);
        let id = record.id;
        self.stats.requests.fetch_add(1, Relaxed);
        {
            let mut log = self.log.lock().held();
            log.records.push_front(record);
            log.records.truncate(MAX_RECORDS);
        }
        self.changed();
        id
    }

    pub fn update(&self, id: Option<u64>, f: impl FnOnce(&mut Record)) {
        {
            let mut log = self.log.lock().held();
            if let Some(r) = log.records.iter_mut().find(|r| Some(r.id) == id) {
                f(r);
            }
        }
        self.changed();
    }

    pub fn record(&self, id: u64) -> Option<Record> {
        self.log.lock().held().records.iter().find(|r| r.id == id).cloned()
    }

    pub fn raise(&self, record: Option<u64>, host: &str, finding: &Finding) {
        self.stats.detected.fetch_add(!finding.network as u64, Relaxed);
        self.stats.blocked.fetch_add(finding.blocked as u64, Relaxed);
        let alert = Alert {
            id: self.next_id.fetch_add(1, Relaxed),
            time: now_ms(),
            record,
            host: host.into(),
            rule: finding.rule,
            command: finding.command.chars().take(600).collect(),
            detail: finding.detail.clone(),
            blocked: finding.blocked,
            network: finding.network,
        };
        {
            let mut log = self.log.lock().held();
            if !finding.network
                && let Some(r) = log.records.iter_mut().find(|r| Some(r.id) == record)
            {
                r.alerts.push(finding.rule);
            }
            log.alerts.push_front(alert.clone());
            log.alerts.truncate(MAX_ALERTS);
        }
        match &alert {
            a if a.network => self.notify("Your agent is calling out", &a.detail),
            a => {
                let what = if a.blocked { "blocked" } else { "detected" };
                let text = format!("{} in a reply from {}. {}", a.rule, a.host, a.detail);
                self.notify(&format!("Dangerous command {what}"), &text);
            }
        }
    }

    /// Forgets every captured value: the token map and the traffic log that quotes it.
    pub fn clear_vault(&self) {
        self.vault.clear();
        self.issued.lock().held().clear();
        *self.log.lock().held() = Log::default();
        self.changed();
    }

    // --- certificate pinning -----------------------------------------------------------------

    /// Only the user decides this. Until then the host stays blocked: the app that refused the
    /// certificate gets no connection, so nothing leaves.
    pub fn let_through(&self, host: String) {
        self.refusals.lock().held().remove(&host);
        self.let_through.lock().held().insert(host);
        self.changed();
    }

    pub fn is_bypassed(&self, host: &str) -> bool {
        self.let_through.lock().held().contains(host)
    }

    pub fn tls_accepted(&self, host: &str) {
        self.refusals.lock().held().remove(host);
    }

    pub fn tls_refused(&self, host: &str) {
        let refusals = {
            let mut all = self.refusals.lock().held();
            let count = all.entry(host.into()).or_default();
            *count += 1;
            *count
        };
        // Without a trusted CA every host refuses, and the answer is to install it.
        if refusals == REFUSALS_TO_ASK && self.ca_trusted.load(Relaxed) && !self.is_bypassed(host) {
            let text = "An app refused the local certificate, so nothing was sent. Open GhostPrompt to decide.";
            self.notify(&format!("{host} is blocked"), text);
        } else {
            self.changed();
        }
    }

    /// Inspect again: one host, or all of them after the CA becomes trusted.
    pub fn clear_bypass(&self, host: Option<&str>) {
        self.refusals.lock().held().retain(|h, _| host.is_some_and(|host| host != h));
        self.let_through.lock().held().retain(|h| host.is_some_and(|host| host != h));
        self.changed();
    }

    /// An error inside the app stopped one task. The shield stays on, so nothing leaves unmasked.
    pub fn crashed(&self) {
        // Once: if showing the notification is what fails, this must not go on forever.
        if self.crashes.fetch_add(1, Relaxed) == 0 {
            self.notify("GhostPrompt had an internal error", "One connection was stopped. The shield is still on.");
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let log = self.log.lock().held();
        let get = |n: &AtomicU64| n.load(Relaxed);
        let mut bypassed: Vec<_> = self.let_through.lock().held().iter().cloned().collect();
        let refusals = self.refusals.lock().held();
        let asks = refusals.iter().filter(|(h, n)| **n >= REFUSALS_TO_ASK && !bypassed.contains(h));
        let mut blocked: Vec<_> = asks.map(|(h, _)| h.clone()).collect();
        bypassed.sort();
        blocked.sort();
        Snapshot {
            shield: self.shield.load(Relaxed),
            os: std::env::consts::OS,
            ca_trusted: self.ca_trusted.load(Relaxed),
            port: port(),
            proxy_error: self.proxy_error.lock().held().clone(),
            config: self.config(),
            secrets_shielded: get(&self.stats.secrets),
            requests_inspected: get(&self.stats.requests),
            injections_detected: get(&self.stats.detected),
            injections_blocked: get(&self.stats.blocked),
            leaked_bytes: get(&self.stats.leaked),
            vault_size: self.vault.size(),
            records: log
                .records
                .iter()
                .map(|r| RecordSummary {
                    id: r.id,
                    time: r.time,
                    method: r.method.clone(),
                    host: r.host.clone(),
                    path: r.path.clone(),
                    status: r.status,
                    phase: r.phase,
                    shielded: r.shielded,
                    hits: r.hits.len(),
                    alerts: r.alerts.len(),
                })
                .collect(),
            alerts: log.alerts.iter().cloned().collect(),
            blocked,
            bypassed,
            crashes: get(&self.crashes),
        }
    }
}

fn unique(mut all: Vec<Hit>, new: Vec<Hit>) -> Vec<Hit> {
    for hit in new {
        if !all.contains(&hit) {
            all.push(hit);
        }
    }
    all
}

/// Readable form of a payload for the inspector: indented JSON with real line breaks.
pub fn snippet(body: &str) -> String {
    let pretty = serde_json::from_str::<serde_json::Value>(body)
        .and_then(|v| serde_json::to_string_pretty(&v))
        .map(|s| s.replace("\\n", "\n").replace("\\\"", "\""));
    let text = pretty.as_deref().unwrap_or(body);
    if text.len() <= MAX_SNIPPET {
        return text.into();
    }
    // Agents put long instructions first and the user's own message last.
    let head = &text[..text.floor_char_boundary(MAX_SNIPPET / 4)];
    let tail = &text[text.ceil_char_boundary(text.len() - MAX_SNIPPET * 3 / 4)..];
    let hidden = (text.len() - head.len() - tail.len()) / 1024;
    format!("{head}\n\n[… {hidden} KB not shown …]\n\n{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_patterns_match_like_the_pac_file() {
        assert!(glob("api.openai.com", "api.openai.com"));
        assert!(!glob("api.openai.com", "api.openai.com.evil.vn"));
        assert!(glob("*.antigravity.*", "cloud.antigravity.google"));
        assert!(!glob("*.antigravity.*", "antigravity.google"));
    }

    #[test]
    fn pac_routes_only_ai_hosts_and_only_while_shielded() {
        let state = Shared::new(std::env::temp_dir().join("ghostprompt-none"));
        assert!(!state.pac().contains("PROXY"));
        state.shield.store(true, Relaxed);
        let pac = state.pac();
        assert!(pac.contains(r#"shExpMatch(host, "claude.ai")) return "PROXY 127.0.0.1:87"#));
        assert!(pac.trim_end().ends_with("return \"DIRECT\";\n}"));
    }

    #[test]
    fn a_taken_port_is_skipped_and_our_pac_is_recognised() {
        let (a, b) = (listen().unwrap(), listen().unwrap());
        assert_ne!(a.local_addr().unwrap(), b.local_addr().unwrap());
        assert_eq!(b.local_addr().unwrap().port(), port());
        PORT.store(8787, Relaxed);
        assert!(is_our_pac(&pac_url()) && is_our_pac("http://127.0.0.1:8790/proxy.pac?v=1"));
        assert!(!is_our_pac("http://127.0.0.1:9000/proxy.pac") && !is_our_pac("http://proxy.corp/proxy.pac"));
    }

    #[test]
    fn config_rejects_script_injection_and_unsafe_keywords() {
        let with = |domain: &str, keyword: &str| {
            Config { domains: vec![domain.into()], keywords: vec![keyword.into()], ..Config::default() }.checked()
        };
        assert!(with("a.vn\") || alert(\"", "orders").is_err());
        assert!(with("*", "orders").is_err() && with("*.*", "orders").is_err());
        assert!(with("api.x.vn", "ab").is_err() && with("api.x.vn", "Table").is_err());
        assert!(with(" API.example.vn ", "orders").is_ok_and(|c| c.domains == ["api.example.vn"]));
    }

    /// A made-up token in parts, because code scanners take it for a real one.
    const TOKEN: &str =
        concat!("eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiJmYWtlLXNhbXBsZS11c2VyIn0", ".ZmFrZS1zaWduYXR1cmUtdmFsdWU");

    #[test]
    fn a_token_renewal_of_any_service_is_sent_as_it_is_and_not_kept() {
        let state = Shared::new(std::env::temp_dir().join("ghostprompt-none"));
        state.shield.store(true, Relaxed);
        for body in [
            format!(r#"{{"grant_type":"refresh_token","client_id":"abc","refresh_token":"{TOKEN}"}}"#),
            format!("grant_type=refresh_token&client_id=abc&refresh_token={TOKEN}"),
        ] {
            let (sent, id) = state.outbound("POST", "api2.cursor.sh", "/oauth/token", &body);
            assert_eq!(sent, body);
            state.show_reply(Some(id), TOKEN, TOKEN);
            assert!(!format!("{:?}", state.record(id)).contains(TOKEN));
        }
        for prompt in [
            format!(r#"{{"prompt":"why does grant_type=refresh_token fail with {TOKEN}?"}}"#),
            format!("grant_type=refresh_token fails with {TOKEN}"),
        ] {
            assert!(!state.outbound("POST", "api2.cursor.sh", "/oauth/token", &prompt).0.contains(TOKEN));
        }
    }

    #[test]
    fn a_token_goes_back_unchanged_only_to_the_service_that_issued_it() {
        let state = Shared::new(std::env::temp_dir().join("ghostprompt-none"));
        state.shield.store(true, Relaxed);
        state.note_issued("api2.cursor.sh", &format!(r#"{{"token":"{TOKEN}"}}"#));
        let message = [&[0x0a, TOKEN.len() as u8], TOKEN.as_bytes()].concat();
        let sent = |host: &str| {
            let id = state.add_record(state.blank("POST", host, "/x"));
            state.outbound_proto(id, host, Service::Rpc, &message).unwrap()
        };
        assert_eq!(sent("api2.cursor.sh"), message);
        assert_ne!(sent("api.openai.com"), message);
        state.clear_vault();
        assert_ne!(sent("api2.cursor.sh"), message);
    }

    #[test]
    fn only_sign_in_calls_of_ai_hosts_are_not_masked() {
        let state = Shared::new(std::env::temp_dir().join("ghostprompt-none"));
        state.shield.store(true, Relaxed);
        let body = r#"{"email_address":"mai.tran@harborline.example"}"#;
        let sent = |host: &str, path: &str| state.outbound("POST", host, path, body);

        for (host, path) in [
            ("claude.ai", "/api/auth/send_magic_link"),
            ("Claude.ai", "/api/auth/verify_google"),
            ("chatgpt.com", "/api/auth/signin/openai"),
            ("api.anthropic.com", "/v1/oauth/token"),
        ] {
            let (text, id) = sent(host, path);
            assert_eq!(text, body, "{host}{path}");
            state.show_reply(Some(id), "session-token", "session-token");
            let record = serde_json::to_string(&state.record(id).unwrap()).unwrap();
            assert!(!record.contains("mai.tran") && !record.contains("session-token"), "{record}");
        }
        for (host, path) in [
            ("claude.ai", "/api/organizations/1/chat_conversations/2/completion"),
            ("claude.ai", "/api/authors"),
            ("claude.ai", "/x/api/auth/send_magic_link"),
            ("claude.ai", "/api/auth/../organizations/1/completion"),
            ("claude.ai", "/api/auth/%2e%2e/organizations/1/completion"),
            ("claude.ai", "/api/auth/..\\organizations"),
            ("claude.ai.evil.vn", "/api/auth/send_magic_link"),
            ("api.anthropic.com", "/v1/oauth/token/more"),
            ("api.anthropic.com", "/v1/messages"),
            ("ai.harborline.example", "/api/auth/login"),
        ] {
            assert!(!sent(host, path).0.contains("mai.tran"), "{host}{path} was not masked");
        }
        let (_, id) = sent("claude.ai", "/api/chat");
        state.show_reply(Some(id), "raw", "clean");
        assert_eq!(state.record(id).unwrap().inbound_clean, "clean");
    }

    #[test]
    fn a_long_payload_shows_its_start_and_its_end() {
        let long = format!("start{}câu hỏi cuối", "ệ".repeat(MAX_SNIPPET));
        let shown = snippet(&long);
        assert!(shown.starts_with("start") && shown.ends_with("câu hỏi cuối") && shown.contains("KB not shown"));
        assert!(shown.len() < MAX_SNIPPET + 100);
    }

    #[test]
    fn the_hosts_that_real_apps_use_are_covered() {
        let state = Shared::new(std::env::temp_dir().join("ghostprompt-none"));
        for host in [
            "chatgpt.com",
            "ab.chatgpt.com",
            "api2.cursor.sh",
            "agent.api5.cursor.sh",
            "daily-cloudcode-pa.googleapis.com",
        ] {
            assert!(state.is_ai_host(host), "{host}");
        }
        // A public echo service would hand the real values to any web page that asks it.
        for host in ["httpbin.org", "www.googleapis.com", "oauth2.googleapis.com", "prod.authentication.cursor.sh"] {
            assert!(!state.is_ai_host(host), "{host}");
        }
    }

    #[test]
    fn a_host_that_refuses_twice_is_blocked_until_the_user_lets_it_through() {
        let state = Shared::new(std::env::temp_dir().join("ghostprompt-none"));
        let notes = Arc::new(Mutex::new(vec![]));
        let seen = notes.clone();
        state.on_change(move |note| seen.lock().unwrap().extend(note.map(|(title, _)| title.to_owned())));
        let lists = || {
            let s = state.snapshot();
            (s.blocked, s.bypassed)
        };
        let host = || vec!["pinned.vn".to_owned()];
        state.tls_refused("pinned.vn");
        state.tls_accepted("pinned.vn");
        state.tls_refused("pinned.vn");
        assert_eq!(lists(), (vec![], vec![]), "one cancelled connection is no pattern");
        state.tls_refused("pinned.vn");
        assert_eq!(lists(), (host(), vec![]));
        assert!(notes.lock().unwrap().is_empty(), "without a trusted CA the question makes no sense");

        state.clear_bypass(None);
        state.ca_trusted.store(true, Relaxed);
        for _ in 0..5 {
            state.tls_refused("pinned.vn");
        }
        assert_eq!(*notes.lock().unwrap(), ["pinned.vn is blocked"], "asked once, not at every try");
        assert!(!state.is_bypassed("pinned.vn"));

        state.let_through("pinned.vn".into());
        state.tls_accepted("pinned.vn"); // a connection from before the answer
        state.tls_refused("pinned.vn");
        state.tls_refused("pinned.vn");
        assert_eq!(lists(), (vec![], host()));
        state.clear_bypass(Some("pinned.vn"));
        assert_eq!(lists(), (vec![], vec![]));
        assert!(!state.is_bypassed("pinned.vn"));
    }
}
