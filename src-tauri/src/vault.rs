//! Detection rules and the in-memory two-way map between real values and ghost tokens.
//! Nothing in this module is ever written to disk.

use crate::{body, guard, proto, sql};
use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use regex::{Captures, Regex, RegexBuilder};
use serde::Serialize;
use serde_json::Value;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, VecDeque},
    hash::{BuildHasher, Hasher, RandomState},
    ops::Range,
    sync::{Arc, LazyLock, LockResult, PoisonError, RwLock},
};

/// An error inside the app stops one request. A lock that the request held must not stop the next ones.
pub(crate) trait Held<T> {
    fn held(self) -> T;
}

impl<T> Held<T> for LockResult<T> {
    fn held(self) -> T {
        self.unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Secret,
    Ip,
    Email,
    Phone,
    Table,
    Host,
    /// Citizen ID and bank card numbers.
    Id,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Secret => "key or password",
            Kind::Ip => "internal IP address",
            Kind::Email => "email address",
            Kind::Phone => "phone number",
            Kind::Table => "table name",
            Kind::Host => "internal host name",
            Kind::Id => "ID or card number",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Hit {
    pub kind: Kind,
    pub original: String,
    /// Empty if the value was not replaced.
    pub ghost: String,
}

/// A file inside a text, as base64 alone or in a `data:` URL.
struct File<'a> {
    before: &'a str,
    bytes: Vec<u8>,
    engine: GeneralPurpose,
}

impl<'a> File<'a> {
    fn in_text(key: &str, text: &'a str) -> Option<Self> {
        // Encrypted or signed by the service, which needs it back unchanged.
        let key = key.to_ascii_lowercase();
        if key.contains("signature") || key.contains("encrypted") {
            return None;
        }
        let start = if text.starts_with("data:") { text.find(";base64,")? + 8 } else { 0 };
        let (before, data) = text.split_at(start);
        // The shortest private values have ten characters.
        if data.len() < 14 || !data.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/-_=\r\n".contains(&b)) {
            return None;
        }
        let alphabet = if data.contains(['-', '_']) { alphabet::URL_SAFE } else { alphabet::STANDARD };
        let config = GeneralPurposeConfig::new()
            .with_encode_padding(data.ends_with('='))
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent);
        let engine = GeneralPurpose::new(&alphabet, config);
        let bytes = if data.contains(['\r', '\n']) {
            engine.decode(data.replace(['\r', '\n'], ""))
        } else {
            engine.decode(data)
        };
        Some(Self { before, bytes: bytes.ok()?, engine })
    }

    fn pack(&self, bytes: &[u8]) -> String {
        self.before.to_owned() + &self.engine.encode(bytes)
    }
}

/// Fields whose string value is itself a JSON document (streamed or whole).
pub fn holds_json(key: &str) -> bool {
    matches!(key, "arguments" | "partial_json" | "payloadJson")
}

const SECRET: &str = concat!(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----",
    r"|\bsk-[A-Za-z0-9_-]{16,}",
    r"|\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}",
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}",
    r"|\bgl(?:pat|ptt|dt|rt|cbt|oas|soat|ft|imt|agent)-[A-Za-z0-9_-]{20,}(?:\.[0-9a-z]{2,}\.[0-9a-z]{6,})?",
    r"|\bhf_[A-Za-z0-9]{30,}|\bnpm_[A-Za-z0-9]{36}",
    r"|\bAIza[A-Za-z0-9_-]{35,}|\bGOCSPX-[A-Za-z0-9_-]{20,}",
    // Groq, xAI, Perplexity and Replicate
    r"|\b(?:gsk_|xai-|pplx-|r8_)[A-Za-z0-9]{20,}",
    r"|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
    r"|\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}|\bdop_v1_[a-f0-9]{64}",
    // Telegram bots, and webhook addresses that let anyone post
    r"|\b\d{8,10}:AA[A-Za-z0-9_-]{33,}",
    r"|\bhooks\.slack\.com/services/[A-Za-z0-9/]{20,}|\bdiscord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}",
    r"|\bxox[abeoprs]-[A-Za-z0-9-]{10,}",
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
);
const BEARER: &str = r"(?i:\bBearer\s+)(?<bearer>[A-Za-z0-9._~+/-]{16,}=*)";
const EMAIL: &str = r"\b[A-Za-z0-9][A-Za-z0-9._%+-]*@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b";
const IP: &str = r"\b(?:10\.OCT|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.OCT\.OCT\b";
const PHONE: &str = concat!(
    r"(?:\b0|\+84[ .-]?)[35789](?:\d{8}|\d{2}[ .-]\d{3}[ .-]\d{3}|\d[ .-]\d{3}[ .-]\d{4})\b",
    // Written in groups, with a real country code, so that `+2024-12-26` in a diff is not a phone.
    r"|\+1\)?SEP?\(?\d{3}\)?SEP?\d{3}SEP?\d{4}\b",
    r"|\+(?:7|2[07]|3[0-469]|4[013-9]|5[1-8]|6[0-6]|8[1246]|9[0-58]|(?:2[1-69]|3[578]|42|5[09]|6[7-9]|8[0578]|9[679])\d)",
    r"(?:\)SEP?|SEP\(?|\()\d{1,4}\)?(?:SEP?\d{2,4}){1,5}\b",
    r"|\+[1-9]\d{8,13}\b",
);

/// `scheme://user:password@host`
const URL_PASSWORD: &str = r#"(?i:\b[a-z][a-z0-9+.-]*://)[^\s:/@"'<>]*:(?<urlpass>[^\s/?"'<>\\]+)@"#;
/// `password = value` and `api_key = value`. `Detector::assigned` decides whether it is a real one.
const ASSIGNED: &str = concat!(
    r"(?:(?<key>(?i:[\w.-]*(?:password|passwd|passphrase|pwd|mật khẩu|mat khau)|(?:[\w.-]*[_.-]|\b)pass))",
    r"|(?<name>(?i:[\w.-]*(?:secret|token|api[_-]?key",
    r#"|(?:access|account|secret|private|shared|encryption|signing|master|auth|license|subscription)[_-]?key))))\\?["'`]?"#,
    r"(?<sep>\s*(?:=>|:=|=|:|\bis\b|\blà\b)\s*)",
    r#"(?:\\?(?<quote>["'`])(?<quoted>[^\s"'`]+)|(?<plain>[^\s"'`\\,;&<>(){}\[\]|]{4,}))"#,
);
/// Server names in connection strings: ADO.NET, Oracle TNS and JDBC.
const SERVER: &str = concat!(
    r"(?<via>(?i:\bdata source\s*=\s*|\b(?:server|host)=|\(\s*host\s*=\s*|\bjdbc:[\w:]+(?:@|//)+))",
    r"(?<server>[A-Za-z0-9][\w.-]{2,})",
);
const CARD: &str = r"\b[2-6]\d{3}(?:[ -]?\d{4}){3}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b";
/// Vietnamese citizen ID: province 001 to 096, then century and gender.
const CITIZEN: &str = r"\b0\d{2}[0-3]\d{8}\b";
/// US social security number.
const SSN: &str = r"\b\d{3}-\d{2}-\d{4}\b";
/// Bank account number. Only countries that use it, then its check digits decide.
const IBAN: &str = concat!(
    r"\b(?:A[DELTZ]|B[AEGHRY]|C[HRYZ]|D[EKO]|E[EGS]|F[IOR]|G[BEILRT]|H[RU]|I[ELQST]|JO|K[WZ]|L[BCITUVY]|M[CDEKRTU]",
    r"|N[LO]|P[KLST]|QA|R[OSU]|S[ACEIKMV]|T[LNR]|UA|VA|VG|XK)\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b",
);
const HOST: &str = concat!(
    r"(?i:\b(?:LABEL\.)+(?:LABEL-)?(?:internal|intranet|corp)(?:-LABEL)?(?:\.[a-z]{2,}){1,2}\b",
    r"|\b(?:LABEL\.)+(?:internal|intranet|corp|lan|local|localdomain|home\.arpa)\b)",
);

static PASSWORD_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new("(?i)(?:password|passwd|passphrase|pwd)$").unwrap());
/// Only names that the AI services do not use for their own fields. `token` is one they do.
static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new("(?i)(?:api[_-]?key|client[_-]?secret|(?:access|account|secret|private)[_-]?key)$").unwrap()
});
static TABLE_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new("(?i)^(?:db_)?table(?:_?name)?$").unwrap());
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\p{L}_][\p{L}\p{N}_$]*$").unwrap());
/// What follows the server name in `Server=x;Database=y`.
static NEXT_SETTING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^;\s?[A-Za-z][\w ]*=").unwrap());

/// A JSON field such as `"password": "…"`, where the whole value is the secret.
fn is_secret_field(key: &str, value: &str) -> bool {
    let plain = value.len() >= 4 && !value.contains(char::is_whitespace) && !is_placeholder(value);
    plain && (PASSWORD_KEY.is_match(key) || SECRET_KEY.is_match(key) && looks_random(value, 1))
}

fn count(value: &str, of: fn(char) -> bool) -> usize {
    value.chars().filter(|c| of(*c)).count()
}

fn looks_random(value: &str, digits: usize) -> bool {
    value.len() >= 12 && count(value, |c| c.is_ascii_digit()) >= digits && value.contains(char::is_alphabetic)
}

/// A secret that cannot be an ordinary word or number, so it is masked wherever it appears.
fn is_unmistakable(secret: &str) -> bool {
    let odd = secret.contains(|c: char| c.is_ascii_digit() || "!@#$%^&*+~?".contains(c));
    odd && (6..=200).contains(&secret.len()) && (secret.len() >= 8 || secret.contains(char::is_alphabetic))
}

fn passes_luhn(card: &str) -> bool {
    let sum: u32 = card
        .chars()
        .rev()
        .filter_map(|c| c.to_digit(10))
        .enumerate()
        .fold(0, |sum, (i, d)| sum + if i % 2 == 0 { d } else { d * 2 / 10 + d * 2 % 10 });
    sum.is_multiple_of(10)
}

/// The check digits of a bank account number: the remainder of 97 is 1.
fn passes_iban(iban: &str) -> bool {
    let plain = iban.replace(' ', "");
    let moved = plain[4..].bytes().chain(plain[..4].bytes());
    let rest = moved.fold(0, |rest: u32, b| match b {
        b'0'..=b'9' => (rest * 10 + u32::from(b - b'0')) % 97,
        _ => (rest * 100 + u32::from(b - b'A') + 10) % 97,
    });
    plain.len() >= 15 && rest == 1
}

/// `$DB_PASS`, `${DB_PASS}`, `!Ref`, `C:\src` (PWD is also a folder).
static CODE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\$[A-Za-z_][\w:.]*$|\$[({]|![A-Za-z]+$|[A-Za-z]:[\\/]|0x[0-9a-fA-F]+$)").unwrap()
});

/// Types, variables and samples that stand where a password would.
fn is_placeholder(value: &str) -> bool {
    const WORDS: &str = " string text password passwd passphrase pass null none nil true false undefined required \
        optional empty secret admin_password user_password db_password sha1 sha256 sha512 md5 base64 bcrypt argon2 \
        argon2id utf8 utf-8 int32 int64 uint8 uint32 uint64 float32 float64 varchar2 nvarchar2 ";
    let lower = value.to_lowercase();
    let word = lower.trim_end_matches(['!', '?', '.', ':']);
    let first = value.chars().next();
    first.is_none_or(|c| "%{<*/=".contains(c))
        || CODE_VALUE.is_match(value)
        || value.chars().all(|c| Some(c) == first)
        || WORDS.contains(&format!(" {word} "))
        || lower.contains("your")
        || lower.starts_with("example")
}

/// Colors of a terminal, also as they are written in JSON and in code.
static COLOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\x1b|\\u001[bB]|\\x1[bB]|\\033|\\e)\[[0-9;]*[A-Za-z]").unwrap());

/// The text without colors, which would hide the start of a value or cut it in two, and a function
/// that finds a range of it in the original.
fn without_colors(text: &str) -> (Cow<'_, str>, impl Fn(Range<usize>) -> Range<usize>) {
    // Where each color was in the plain text, and where the original goes on behind it.
    let (mut plain, mut cuts, mut last) = (String::new(), vec![], 0);
    for m in COLOR.find_iter(text) {
        plain.push_str(&text[last..m.start()]);
        cuts.push((plain.len(), m.end()));
        last = m.end();
    }
    let plain = if last == 0 { Cow::Borrowed(text) } else { Cow::Owned(plain + &text[last..]) };
    (plain, move |range| {
        let back = |at, colors: usize| colors.checked_sub(1).map_or(at, |i| cuts[i].1 + at - cuts[i].0);
        let start = back(range.start, cuts.partition_point(|(at, _)| *at <= range.start));
        start..back(range.end, cuts.partition_point(|(at, _)| *at < range.end))
    })
}

/// Line breaks and punctuation as JSON writes them. JSON inside a text keeps them like that.
static ESCAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\+(?:([nrtbf])|u00([2-7][0-9a-fA-F]))").unwrap());

/// The text with those characters put back, each behind spaces, so that every range stays the same.
/// `\nsk-…` would otherwise read as one word that starts with an n.
fn without_escapes(text: &str) -> Cow<'_, str> {
    ESCAPE.replace_all(text, |c: &Captures| {
        let char = match (c.get(1).map(|m| m.as_str()), c.get(2)) {
            (Some("n"), _) => '\n',
            (None, Some(code)) => u8::from_str_radix(code.as_str(), 16).map_or(' ', char::from),
            _ => ' ',
        };
        if char.is_ascii_alphanumeric() { c[0].into() } else { format!("{char:>0$}", c[0].len()) }
    })
}

/// Adds what another reading of `text` found.
fn merge(text: &str, known: &mut Vec<(Range<usize>, Kind)>, more: Vec<(Range<usize>, Kind)>) {
    for (range, kind) in more {
        match known.iter_mut().find(|(r, _)| r.start < range.end && range.start < r.end) {
            None => known.push((range, kind)),
            // The first reading took the letter of an escape for the start of the value.
            Some((r, _)) if r.end == range.end && r.start < range.start && text[..r.start].ends_with('\\') => {
                r.start = range.start;
            }
            Some(_) => {}
        }
    }
    known.sort_by_key(|(r, _)| r.start);
}

/// All rules compiled into one leftmost-first pattern, so overlapping rules never double-mask.
pub struct Detector {
    all: Regex,
    keywords: Option<Regex>,
}

impl Detector {
    pub fn new(keywords: &[String]) -> Self {
        let ip = IP.replace("OCT", r"(?:25[0-5]|2[0-4]\d|1?\d?\d)");
        let phone = PHONE.replace("SEP", r"[ .\u{a0}-]");
        let host = HOST.replace("LABEL", "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?");
        let mut keywords: Vec<&str> = keywords.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).collect();
        // Leftmost-first alternation: a longer keyword must win over its own prefix.
        keywords.sort_by_key(|k| std::cmp::Reverse(k.len()));
        let list: Vec<_> = keywords.iter().map(|k| regex::escape(k)).collect();
        // Trailing digits join the match, or `orders7` would become an ambiguous `table_017`.
        let custom = (!list.is_empty()).then(|| format!(r"(?<custom>(?i:{})\d*)", list.join("|")));
        let build = |pattern: &str| Regex::new(pattern).expect("rules are static and keywords are escaped");
        Self {
            all: build(&format!(
                "(?<secret>{SECRET})|{BEARER}|{URL_PASSWORD}|(?<email>{EMAIL})|(?<ip>{ip})|(?<iban>{IBAN})|(?<ssn>{SSN})|(?<card>{CARD})\
                 |(?<citizen>{CITIZEN})|(?<phone>{phone})|{SERVER}|{ASSIGNED}|(?<host>{host}){}",
                custom.iter().map(|c| format!("|{c}")).collect::<String>()
            )),
            keywords: custom.as_deref().map(build),
        }
    }

    /// Every sensitive value in `text`, in order and without overlaps.
    fn spans(&self, text: &str) -> Vec<(Range<usize>, Kind)> {
        let mut out = vec![];
        let mut at = 0;
        while let Some(caps) = self.all.captures_at(text, at) {
            let whole = caps.get(0).unwrap();
            let (value, mut span) = Self::classify(text, &caps);
            // `postgres://user:` or `my_key_password=` in front of the value has its own names.
            out.extend(
                self.spans(&text[whole.start()..value])
                    .into_iter()
                    .map(|(r, kind)| (whole.start() + r.start..whole.start() + r.end, kind)),
            );
            // After a false alarm, look again inside it: it may cover a keyword.
            if span.is_none() && value == whole.start() {
                let keyword = self.keywords.as_ref().and_then(|k| k.find_at(text, value));
                span = keyword.filter(|k| k.start() == value).map(|k| (k.range(), Kind::Table));
            }
            let next = whole.start() + text[whole.start()..].chars().next().map_or(1, char::len_utf8);
            at = span.as_ref().map_or(next.max(value), |(r, _)| r.end);
            out.extend(span);
        }
        out
    }

    /// Where the matched value starts, and its range unless it was a false alarm.
    fn classify(text: &str, caps: &Captures) -> (usize, Option<(Range<usize>, Kind)>) {
        let groups = [
            ("secret", Kind::Secret),
            ("bearer", Kind::Secret),
            ("urlpass", Kind::Secret),
            ("quoted", Kind::Secret),
            ("plain", Kind::Secret),
            ("server", Kind::Host),
            ("iban", Kind::Id),
            ("ssn", Kind::Id),
            ("card", Kind::Id),
            ("citizen", Kind::Id),
            ("email", Kind::Email),
            ("ip", Kind::Ip),
            ("phone", Kind::Phone),
            ("host", Kind::Host),
        ];
        let Some((name, kind, m)) = groups.iter().find_map(|(name, kind)| Some((*name, *kind, caps.name(name)?)))
        else {
            let m = caps.name("custom").expect("one group always matches");
            let kind = if m.as_str().contains('.') { Kind::Host } else { Kind::Table };
            return (m.start(), Some((m.range(), kind)));
        };
        let range = match name {
            // The decimals of 0.0912345678 are not a phone number.
            "phone" | "card" | "citizen" | "ssn"
                if !m.as_str().starts_with('+') && text[..m.start()].ends_with(['.', '-']) =>
            {
                None
            }
            "phone" => Self::phone(m),
            "card" => passes_luhn(m.as_str()).then(|| m.range()),
            "iban" => Self::iban(m),
            // Some numbers are never given out.
            "ssn" => {
                let (area, rest) = m.as_str().split_at(3);
                let given = area != "000" && area != "666" && !area.starts_with('9');
                let given = given && !rest.starts_with("-00") && !rest.ends_with("-0000");
                (given && !text[m.end()..].starts_with('-')).then(|| m.range())
            }
            "citizen" => {
                let varied = m.as_str().chars().collect::<std::collections::HashSet<_>>().len() > 3;
                (varied && (1..=96).contains(&m.as_str()[..3].parse().unwrap_or(0))).then(|| m.range())
            }
            "server" => {
                let real = Self::is_server(&caps["via"], m.as_str(), &text[m.end()..]);
                // Look again from the start: `jdbc:x://user:password@host` is for another rule.
                return (if real { m.start() } else { caps.get(0).unwrap().start() }, real.then(|| (m.range(), kind)));
            }
            "host" => Self::is_host(text, m.range()).then(|| m.range()),
            "urlpass" => (!is_placeholder(m.as_str())).then(|| m.range()),
            "quoted" => Self::quoted(text, caps, m.start()),
            "plain" => Self::assigned(text, caps, m),
            _ => Some(m.range()),
        };
        (m.start(), range.map(|r| (r, kind)))
    }

    /// A longer match has swallowed a word in capitals behind the number.
    fn iban(m: regex::Match) -> Option<Range<usize>> {
        let mut number = m.as_str();
        while !passes_iban(number) {
            number = &number[..number.rfind(' ')?];
            if number.len() < 15 {
                return None;
            }
        }
        Some(m.start()..m.start() + number.len())
    }

    /// An international number has 8 to 15 digits. A longer match has swallowed the numbers behind it.
    fn phone(m: regex::Match) -> Option<Range<usize>> {
        let mut number = m.as_str();
        let digits = |s: &str| count(s, |c| c.is_ascii_digit());
        while digits(number) > 15 {
            number = &number[..number.rfind([' ', '.', '-', '\u{a0}'])?];
        }
        let is_ip = number[1..].parse::<std::net::Ipv4Addr>().is_ok(); // `+66.249.64.10` in a diff
        (digits(number) >= 8 && !is_ip).then(|| m.start()..m.start() + number.len())
    }

    /// Tells `db-1.corp` from `settings.local.json`, `this.local` and `com.sun.internal.misc`.
    fn is_host(text: &str, range: Range<usize>) -> bool {
        let (name, before, after) = (&text[range.clone()], &text[..range.start], &text[range.end..]);
        let next = |mark: char, then: fn(char) -> bool| after.strip_prefix(mark).is_some_and(|r| r.starts_with(then));
        // Java packages and object paths: `com.sun.internal.misc`, `this.db.internal`.
        const NOT_HOSTS: &str = " com org net io java javax jdk sun kotlin android androidx this self std crate super ";
        let addressed = before.ends_with("://") || before.ends_with('@') || next(':', |c| c.is_ascii_digit());
        let lower = name.to_ascii_lowercase();
        if next('.', char::is_alphanumeric) || after.starts_with(['(', '_', '-']) {
            return false;
        }
        addressed
            || !before.ends_with(['.', '/', '_', '-', '$'])
                && !NOT_HOSTS.contains(&format!(" {} ", lower.split('.').next().unwrap_or_default()))
                && (name.contains(|c: char| c == '-' || c.is_ascii_digit())
                    || lower.ends_with(".cluster.local")
                    || !lower.ends_with(".local") && name.split('.').count() > 2)
    }

    fn is_server(via: &str, name: &str, after: &str) -> bool {
        let (via, name) = (via.to_lowercase(), name.to_lowercase());
        let is_file =
            [".db", ".db3", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".xlsx"].iter().any(|e| name.ends_with(e));
        let known = name == "localhost" || name.chars().all(|c| c.is_ascii_digit() || c == '.');
        let fits = if via.starts_with("jdbc") {
            !after.split(['/', ' ', '"', '\n']).next().unwrap_or_default().contains('@')
        } else if via.starts_with('(') {
            after.trim_start().strip_prefix(')').is_some_and(|r| r.trim_start().starts_with('('))
        } else {
            via.starts_with("data") || NEXT_SETTING.is_match(after)
        };
        fits && !is_file && !known
    }

    /// Whether the value fits the name in front of it. `pass` and `token` are also ordinary words,
    /// so what follows them must look like a secret.
    fn fits_name(caps: &Captures, value: &str, digits: usize) -> bool {
        match caps.name("key") {
            None => looks_random(value, digits) && !value.contains("://"),
            Some(key) if key.as_str().to_lowercase().ends_with("pass") => {
                value.len() >= 6 && count(value, |c| c.is_ascii_digit()) > 0 && value.contains(char::is_alphabetic)
            }
            Some(_) => value.len() >= 4,
        }
    }

    fn quoted(text: &str, caps: &Captures, start: usize) -> Option<Range<usize>> {
        let value = &text[start..start + text[start..].find(&caps["quote"])?];
        let value = value.trim_end_matches('\\');
        let real = Self::fits_name(caps, value, 1) && !is_placeholder(value) && !value.contains(char::is_whitespace);
        real.then(|| start..start + value.len())
    }

    /// The literal password behind `password =`, or nothing for `password: string` and other code.
    fn assigned(text: &str, caps: &Captures, m: regex::Match) -> Option<Range<usize>> {
        let value = m.as_str().trim_end_matches(['.', ':']);
        let is_name = |part: &str| part.starts_with(|c: char| c.is_alphabetic() || c == '_');
        let is_path = value.contains('.') && value.split('.').all(is_name) && !value.contains(['@', '!', '#', '$']);
        let is_call = text[m.end()..].starts_with(['(', '[']);
        // `DB_PASSWORD=letters` is an environment file; `password=letters` is mostly code.
        let name = caps.name("key").or(caps.name("name")).map_or("", |m| m.as_str());
        // One-time value that sets up a voice call (WebRTC). The call fails if it changes.
        if name == "ice-pwd" {
            return None;
        }
        let is_env = &caps["sep"] == "=" && !name.contains(|c: char| c.is_lowercase());
        let is_literal = value.contains(|c: char| c.is_ascii_digit() || "!@#$%^*+~?".contains(c));
        // Two digits, because `token: Uint8ClampedArray` is a type.
        let fits = Self::fits_name(caps, value, if is_env { 1 } else { 2 });
        (fits && !is_placeholder(value) && !is_path && !is_call && (is_literal || is_env))
            .then(|| m.start()..m.start() + value.len())
    }
}

/// A name that cannot be an ordinary word, such as `ship_orders` or `ShipOrders`. It is masked
/// wherever it appears. Other table names, such as `users`, are masked only inside SQL.
fn is_distinctive(name: &str) -> bool {
    let camel = name.chars().zip(name.chars().skip(1)).any(|(a, b)| a.is_lowercase() && b.is_uppercase());
    name.len() >= 5 && (name.trim_matches('_').contains('_') || camel)
}

/// Collects the words the API itself uses: object keys and values such as `"type": "tool_use"`.
/// Free-form tool input is not part of the protocol.
fn protocol_words(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                out.push_str(&key.to_lowercase());
                out.push('\n');
                let fixed =
                    ["type", "role", "model", "status", "object", "stop_reason", "finish_reason", "tool_choice"];
                if let (true, Some(word)) = (fixed.contains(&key.as_str()), v.as_str()) {
                    out.push_str(&word.to_lowercase());
                    out.push('\n');
                }
                let free = ["args", "arguments", "response", "input_schema", "parameters", "schema"];
                if !free.contains(&key.as_str()) && !(key == "input" && v.is_object()) {
                    protocol_words(v, out);
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|v| protocol_words(v, out)),
        _ => {}
    }
}

/// The shape of every ghost token this module can mint.
static GHOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)__GHOST_KEY_\d+__|personal_id_\d+|user_\d+@ghost\.local|host_\d+\.local|table_\d+|0900\d{6}",
        r"|(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}|198\.1[89]\.\d{1,3}\.\d{1,3}",
    ))
    .unwrap()
});

/// The AI may change the case, as in `SELECT * FROM TABLE_01`.
fn canonical(ghost: &str) -> String {
    if ghost.starts_with("__") { ghost.to_ascii_uppercase() } else { ghost.to_ascii_lowercase() }
}

fn is_ghost(text: &str) -> bool {
    GHOST.find(text).is_some_and(|m| m.as_str() == text)
}

fn mint(kind: Kind, n: usize) -> String {
    match kind {
        Kind::Secret => format!("__GHOST_KEY_{n:02}__"),
        Kind::Email => format!("user_{n:02}@ghost.local"),
        Kind::Phone => format!("0900{n:06}"),
        Kind::Table => format!("table_{n:02}"),
        Kind::Id => format!("personal_id_{n:02}"),
        Kind::Host => format!("host_{n:02}.local"),
        // Three documentation /24s (RFC 5737), then the benchmarking /15 (RFC 2544).
        Kind::Ip => match (n - 1) / 254 {
            0 => format!("192.0.2.{n}"),
            1 => format!("198.51.100.{}", n - 254),
            2 => format!("203.0.113.{}", n - 508),
            _ => {
                let i = n - 763;
                format!("198.{}.{}.{}", 18 + (i >> 16) % 2, (i >> 8) & 255, i & 255)
            }
        },
    }
}

#[derive(Default)]
struct Maps {
    by_original: HashMap<String, String>,
    by_ghost: BTreeMap<String, (Kind, String)>,
    counters: HashMap<Kind, usize>,
    /// Where the numbers of the tokens start.
    first: usize,
    /// Distinctive table names and secrets seen so far, and the pattern that finds them anywhere.
    names: Vec<(Kind, String)>,
    names_pattern: Option<Arc<Regex>>,
}

/// shortcut: later names are masked only where a rule finds them, raise it if one session sees more.
const MAX_NAMES: usize = 1_000;

#[derive(Default)]
pub struct Vault(RwLock<Maps>);

/// What the rules found in one string.
struct Found {
    spans: Vec<(Range<usize>, Kind)>,
    tables: Vec<Range<usize>>,
}

impl Vault {
    /// A vault that starts at a random number. A chat of an earlier run still holds the tokens of that
    /// run, and they must not turn into the values of this one.
    pub fn fresh() -> Self {
        let random = RandomState::new().build_hasher().finish() as usize;
        Self(RwLock::new(Maps { first: 100_000 + random % 800_000, ..Maps::default() }))
    }

    pub fn size(&self) -> usize {
        self.0.read().held().by_ghost.len()
    }

    pub fn clear(&self) {
        let mut maps = self.0.write().held();
        *maps = Maps { counters: std::mem::take(&mut maps.counters), first: maps.first, ..Maps::default() };
    }

    /// `body` is the whole payload in lower case: a ghost that already occurs in it as real text is not minted.
    fn ghost_for(&self, kind: Kind, original: &str, body: &str) -> Option<String> {
        let mut maps = self.0.write().held();
        if maps.by_ghost.contains_key(&canonical(original)) {
            return None; // a token we issued, coming back in the conversation history
        }
        if let Some(ghost) = maps.by_original.get(original) {
            return Some(ghost.clone());
        }
        loop {
            // There are fewer addresses than numbers.
            let first = if kind == Kind::Ip { maps.first % 100_000 } else { maps.first };
            let counter = maps.counters.entry(kind).or_insert(first);
            *counter += 1;
            let ghost = mint(kind, *counter);
            if body.contains(&ghost.to_ascii_lowercase())
                || maps.by_original.contains_key(&ghost)
                || maps.by_ghost.contains_key(&ghost)
            {
                continue;
            }
            maps.by_original.insert(original.into(), ghost.clone());
            maps.by_ghost.insert(ghost.clone(), (kind, original.into()));
            return Some(ghost);
        }
    }

    /// Remembers table names and passwords, so that they are also masked where nothing around
    /// them gives them away. A password that a tool call wrote into a file comes back like that.
    fn learn(&self, rules: &Detector, key: &str, text: &str) -> Found {
        let (plain, original) = without_colors(text);
        let read = |text: &str| {
            let tables = sql::tables(text).into_iter().map(|r| (r, Kind::Table)).collect::<Vec<_>>();
            [rules.spans(text), tables]
        };
        let mut found = read(&plain).map(|list| list.into_iter().map(|(r, kind)| (original(r), kind)).collect());
        let mut add = |more: [Vec<_>; 2]| found.iter_mut().zip(more).for_each(|(known, more)| merge(text, known, more));
        if let Cow::Owned(unescaped) = without_escapes(&plain) {
            add(read(&unescaped).map(|list| list.into_iter().map(|(r, kind)| (original(r), kind)).collect()));
        }
        if matches!(plain, Cow::Owned(_)) {
            // A color can also be all that separates a value from the next word.
            let spaced = COLOR.replace_all(text, |c: &Captures| " ".repeat(c[0].len()));
            add(read(&without_escapes(&spaced)));
        }
        let [spans, tables] = found;
        let found = Found { spans, tables: tables.into_iter().map(|(r, _)| r).collect() };
        let mut names: Vec<(Kind, &str)> = found.tables.iter().map(|r| (Kind::Table, &text[r.clone()])).collect();
        if TABLE_KEY.is_match(key) && IDENTIFIER.is_match(text) {
            names.push((Kind::Table, text));
        }
        names.retain(|(_, name)| is_distinctive(name));
        let secrets = found.spans.iter().filter(|(_, kind)| *kind == Kind::Secret).map(|(r, _)| &text[r.clone()]);
        let secrets = secrets.chain(is_secret_field(key, text).then_some(text));
        names.extend(secrets.filter(|s| is_unmistakable(s)).map(|s| (Kind::Secret, s)));
        names.retain(|(_, name)| !is_ghost(name));
        if names.is_empty() {
            return found;
        }

        let mut maps = self.0.write().held();
        let known = maps.names.len();
        for (kind, name) in names {
            let same = |(k, n): &(Kind, String)| {
                *k == kind && if kind == Kind::Table { n.eq_ignore_ascii_case(name) } else { n == name }
            };
            if maps.names.len() < MAX_NAMES && !maps.names.iter().any(same) {
                maps.names.push((kind, name.into()));
            }
        }
        if maps.names.len() > known {
            maps.names.sort_by_key(|(_, n)| std::cmp::Reverse(n.len()));
            let list = |kind| {
                let of_kind = maps.names.iter().filter(|(k, _)| *k == kind);
                of_kind.map(|(_, n)| regex::escape(n)).collect::<Vec<_>>().join("|")
            };
            let mut parts = vec![];
            for (kind, open, close) in [(Kind::Secret, "(?<secret>", ")"), (Kind::Table, "(?i:", r")\d*")] {
                let list = list(kind);
                if !list.is_empty() {
                    parts.push(format!("{open}{list}{close}"));
                }
            }
            let built = RegexBuilder::new(&parts.join("|")).size_limit(64 << 20).build();
            maps.names_pattern = built.ok().map(Arc::new);
        }
        found
    }

    /// `protocol` holds the words that must survive, or the AI service would refuse the request.
    fn mask_text(&self, found: Found, text: &str, body: &str, protocol: &str, hits: &mut Vec<Hit>) -> String {
        let mut spans = found.spans;
        let mut add = |range: Range<usize>, kind: Kind| {
            if !spans.iter().any(|(r, _)| r.start < range.end && range.start < r.end) {
                spans.push((range, kind));
            }
        };
        let pattern = self.0.read().held().names_pattern.clone();
        for caps in pattern.iter().flat_map(|p| p.captures_iter(text)) {
            let m = caps.get(0).unwrap();
            if !protocol.contains(&m.as_str().to_lowercase()) {
                add(m.range(), if caps.name("secret").is_some() { Kind::Secret } else { Kind::Table });
            }
        }
        found.tables.into_iter().filter(|r| !is_ghost(&text[r.clone()])).for_each(|r| add(r, Kind::Table));
        spans.sort_by_key(|(r, _)| r.start);

        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for (range, kind) in spans {
            let original = &text[range.clone()];
            let Some(ghost) = self.ghost_for(kind, original, body) else { continue };
            out.push_str(&text[last..range.start]);
            out.push_str(&ghost);
            last = range.end;
            hits.push(Hit { kind, original: original.into(), ghost });
        }
        out.push_str(&text[last..]);
        out
    }

    /// Masks the file that `text` holds as base64. None if there is none, or nothing to mask in it.
    /// A value that cannot be replaced gives a hit without a ghost, and the request must not be sent.
    fn mask_file(&self, rules: &Detector, key: &str, text: &str, hits: &mut Vec<Hit>) -> Option<String> {
        let file = File::in_text(key, text)?;
        let mut found = vec![];
        let new = body::edit(&file.bytes, None, &mut |_, text| {
            let (new, more) = self.mask_body(rules, text);
            let changes = more.iter().map(|h| (h.original.clone(), h.ghost.clone())).collect();
            found.extend(more);
            (new, changes)
        });
        let Some(new) = new else {
            if found.is_empty() {
                found.push(Hit {
                    kind: Kind::Id,
                    original: "a file that cannot be unpacked".into(),
                    ghost: String::new(),
                });
            }
            hits.extend(found.into_iter().map(|h| Hit { ghost: String::new(), ..h }));
            return Some(text.into());
        };
        hits.extend(found);
        (new != file.bytes).then(|| file.pack(&new))
    }

    /// Masks a request body. JSON is masked string by string, so escapes such as `\n` in front of
    /// a secret cannot hide it. An untouched body comes back byte for byte.
    pub fn mask_body(&self, rules: &Detector, body: &str) -> (String, Vec<Hit>) {
        let mut hits = Vec::new();
        let lower = body.to_lowercase();
        let masked = match serde_json::from_str::<Value>(body) {
            Ok(mut json) if json.is_object() || json.is_array() => {
                let mut protocol = String::new();
                protocol_words(&json, &mut protocol);
                // First learn from the whole body: a name may be used before the SQL that reveals it.
                let mut found = VecDeque::new();
                map_strings("", &mut json, &mut |key, s| {
                    if let Some(file) = File::in_text(key, s) {
                        let _ = body::edit(&file.bytes, None, &mut |_, text| {
                            self.learn(rules, "", text);
                            (text.into(), vec![])
                        });
                    }
                    found.push_back(self.learn(rules, key, s));
                    s.into()
                });
                map_strings("", &mut json, &mut |key, s| {
                    let found = found.pop_front().expect("both passes visit the same strings");
                    if let Some(masked) = self.mask_file(rules, key, s, &mut hits) {
                        return masked;
                    }
                    if is_secret_field(key, s) {
                        let Some(ghost) = self.ghost_for(Kind::Secret, s, &lower) else { return s.into() };
                        hits.push(Hit { kind: Kind::Secret, original: s.into(), ghost: ghost.clone() });
                        return ghost;
                    }
                    self.mask_text(found, s, &lower, &protocol, &mut hits)
                });
                json.to_string()
            }
            _ => self.mask_file(rules, "", body, &mut hits).unwrap_or_else(|| {
                if let Some(form) = self.mask_form(rules, body, &mut hits) {
                    return form;
                }
                let found = self.learn(rules, "", body);
                self.mask_text(found, body, &lower, "", &mut hits)
            }),
        };
        if hits.is_empty() { (body.into(), hits) } else { (masked, hits) }
    }

    /// `q=mai.tran%40harborline.example&page=1`, where the rules cannot see the address. Returns None if
    /// `body` is no such form or holds nothing private.
    fn mask_form(&self, rules: &Detector, body: &str, hits: &mut Vec<Hit>) -> Option<String> {
        let fits = |b: u8| b.is_ascii_alphanumeric() || b"%+=&-._~*!'(),;:@/?$[]".contains(&b);
        if !body.contains('=') || !body.contains(['%', '+']) || !body.bytes().all(fits) {
            return None;
        }
        let encode = |text: &str| form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
        let pairs: Vec<_> = body.split('&').map(|raw| (raw, form_urlencoded::parse(raw.as_bytes()).next())).collect();
        // `token=…` is for the rules of a text, but the name must not hide a password or a file.
        let fields = pairs.iter().map(|(_, pair)| match pair {
            Some((key, value)) if is_secret_field(key, value) || File::in_text(key, value).is_some() => {
                serde_json::json!({ &**key: value })
            }
            Some((key, value)) => format!("{key}={value}").into(),
            None => Value::Null,
        });
        let fields: Vec<Value> = fields.collect();
        let (masked, found) = self.mask_body(rules, &Value::from(fields.clone()).to_string());
        let masked: Vec<Value> = serde_json::from_str(&masked).ok().filter(|_| !found.is_empty())?;
        hits.extend(found);
        let out = pairs.iter().zip(fields.iter().zip(&masked)).map(|((raw, _), (old, new))| match new {
            _ if old == new => raw.to_string(),
            Value::Object(field) => {
                field.iter().map(|(k, v)| format!("{}={}", encode(k), encode(v.as_str().unwrap_or_default()))).collect()
            }
            _ => {
                let (key, value) = new.as_str().and_then(|s| s.split_once('=')).unwrap_or_default();
                format!("{}={}", encode(key), encode(value))
            }
        });
        Some(out.collect::<Vec<_>>().join("&"))
    }

    /// Restores real values. `redact_secrets` leaves key tokens in place; `in_json` escapes the
    /// restored value because the surrounding text is raw JSON.
    pub fn unmask_text(&self, text: &str, redact_secrets: bool, in_json: bool) -> String {
        let maps = self.0.read().held();
        if maps.by_ghost.is_empty() {
            return text.into();
        }
        GHOST
            .replace_all(text, |caps: &Captures| {
                let m = caps.get(0).unwrap();
                let numeric = m.as_str().starts_with(|c: char| c.is_ascii_digit());
                let before = &text[..m.start()];
                // `\u0027` in front is a quote, not a number.
                let escape = before.len().checked_sub(6).and_then(|at| before.get(at..));
                let before = if escape.is_some_and(|e| ESCAPE.is_match(e)) { "" } else { before };
                // 192.0.2.1 inside 1192.0.2.1 or 192.0.2.1.5 is some other number.
                let glued = numeric
                    && (before.strip_suffix('.').unwrap_or(before).ends_with(|c: char| c.is_ascii_digit())
                        || text[m.end()..].starts_with(|c: char| c.is_ascii_digit())
                        || text[m.end()..]
                            .strip_prefix('.')
                            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit())));
                match maps.by_ghost.get(&canonical(m.as_str())) {
                    Some((Kind::Secret, _)) if redact_secrets => m.as_str().into(),
                    Some((_, original)) if !glued && in_json => {
                        let quoted = Value::from(original.as_str()).to_string();
                        quoted[1..quoted.len() - 1].to_owned()
                    }
                    Some((_, original)) if !glued => original.clone(),
                    _ => m.as_str().into(),
                }
            })
            .into_owned()
    }

    /// Tool calls always get the real values: an agent that saves `PASSWORD=__GHOST_KEY_01__` to a
    /// file would destroy the password.
    pub fn unmask_json(&self, json: &mut Value, redact_secrets: bool) {
        if redact_secrets {
            guard::each_tool_input(json, &mut |key, input| {
                map_strings(key, input, &mut |_, s| self.unmask_text(s, false, false));
            });
        }
        map_strings("", json, &mut |_, s| self.unmask_text(s, redact_secrets, false));
    }

    /// Restores real values in protobuf messages that stand in JSON as base64.
    pub fn unmask_files(&self, json: &mut Value, redact_secrets: bool) {
        map_strings("", json, &mut |key, text| {
            let file = File::in_text(key, text).filter(|f| proto::is_message(&f.bytes));
            let new = file.as_ref().and_then(|file| {
                proto::edit_all(&file.bytes, &mut |_, text| {
                    let new = self.unmask_text(text, redact_secrets, false);
                    let changes = if new == text { vec![] } else { vec![Default::default()] };
                    (new, changes)
                })
            });
            match (file, new) {
                (Some(file), Some(new)) if new != file.bytes => file.pack(&new),
                _ => text.into(),
            }
        });
    }

    /// What kinds of real values the ghost tokens in `text` stand for.
    pub fn kinds_in(&self, text: &str) -> Vec<Kind> {
        let maps = self.0.read().held();
        let mut kinds = vec![];
        for (kind, _) in GHOST.find_iter(text).filter_map(|m| maps.by_ghost.get(&canonical(m.as_str()))) {
            if !kinds.contains(kind) {
                kinds.push(*kind);
            }
        }
        kinds
    }

    /// Whether `text` spells out a known secret, for an AI that learned it some other way.
    pub fn holds_secret(&self, text: &str) -> bool {
        let maps = self.0.read().held();
        maps.by_ghost.values().any(|(k, s)| *k == Kind::Secret && is_unmistakable(s) && text.contains(s.as_str()))
    }

    /// Byte length of the longest suffix of `text` that may still grow into a known ghost token.
    /// A complete token counts too: the next chunk may turn `192.0.2.1` into `192.0.2.12`.
    pub fn pending_suffix(&self, text: &str) -> usize {
        let maps = self.0.read().held();
        let longest = maps.by_ghost.keys().map(String::len).max().unwrap_or(0);
        text.char_indices()
            .map(|(i, _)| &text[i..])
            .skip_while(|s| s.len() > longest)
            .find(|s| {
                let start = canonical(s);
                maps.by_ghost.range(start.clone()..).next().is_some_and(|(g, _)| g.starts_with(&start))
            })
            .map_or(0, str::len)
    }

    /// Sensitive values in a payload that goes out unmasked. Nothing is stored in the vault.
    pub fn exposed(rules: &Detector, body: &str) -> Vec<Hit> {
        Vault::default().mask_body(rules, body).1.into_iter().map(|hit| Hit { ghost: String::new(), ..hit }).collect()
    }
}

/// Rewrites every string and object key. JSON documents nested in strings (OpenAI tool
/// `arguments`) are rewritten as JSON, not as text.
fn map_strings(key: &str, value: &mut Value, f: &mut dyn FnMut(&str, &str) -> String) {
    match value {
        Value::String(s) => {
            if holds_json(key)
                && let Ok(mut inner) = serde_json::from_str::<Value>(s)
                && (inner.is_object() || inner.is_array())
            {
                let before = inner.clone();
                map_strings("", &mut inner, f);
                if inner != before {
                    *s = inner.to_string();
                }
            } else {
                *s = f(key, s);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| map_strings(key, v, f)),
        // Anthropic signs the model's thinking and refuses the next request if a character differs.
        // The model wrote it from masked text, so it passes unchanged in both directions.
        Value::Object(map) if map.get("type").is_some_and(|t| t == "thinking") && map.contains_key("signature") => {}
        Value::Object(map) => {
            *map = std::mem::take(map)
                .into_iter()
                .map(|(k, mut v)| {
                    map_strings(&k, &mut v, f);
                    (f("", &k), v)
                })
                .collect();
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Vault, Detector) {
        let keywords = ["demo_shipping_orders", "demo_vip_customers", "db-prod.demo-internal.example"];
        (Vault::default(), Detector::new(&keywords.map(String::from)))
    }

    #[test]
    fn files_in_base64_are_masked() {
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
        let rules = Detector::new(&[]);
        let notes = "Ghi ch\u{fa} \u{1f600}\u{fb}\u{ff}: SELECT * FROM ship_orders -- mai.tran@harborline.example\n";
        let whole = STANDARD.encode(notes);
        let wrapped = whole.as_bytes().chunks(76).map(|l| str::from_utf8(l).unwrap()).collect::<Vec<_>>();
        for (before, data) in [
            ("", STANDARD.encode(notes)),
            ("", STANDARD_NO_PAD.encode(notes)),
            ("", URL_SAFE.encode(notes)),
            ("", wrapped.join("\r\n")),
            ("data:text/plain;charset=utf-8;base64,", STANDARD.encode(notes)),
        ] {
            let vault = Vault::default();
            // The name of the table stands before the file that reveals it.
            let body = serde_json::json!({"text": "What is in ship_orders?", "data": format!("{before}{data}")});
            let (masked, hits) = vault.mask_body(&rules, &body.to_string());
            let json: Value = serde_json::from_str(&masked).unwrap();
            assert_eq!(json["text"], "What is in table_01?");
            let file = File::in_text("data", json["data"].as_str().unwrap()).unwrap();
            assert_eq!(file.before, before);
            let text = String::from_utf8(file.bytes).unwrap();
            assert_eq!(
                text,
                notes.replace("ship_orders", "table_01").replace("mai.tran@harborline.example", "user_01@ghost.local")
            );
            assert!(hits.iter().all(|h| !h.ghost.is_empty()), "{hits:?}");
        }
        // Clean files, ids and data that a service signed or encrypted stay as they are.
        let signed = STANDARD.encode(notes);
        for (key, value) in [
            ("data", STANDARD.encode("Nothing private is in here.")),
            ("id", "6b2f503a-9ff4-83ec-b8e3-2d0d48ba35e2".into()),
            ("name", "watchConversationTopics".into()),
            ("encrypted_content", signed.clone()),
            ("thoughtSignature", signed),
        ] {
            let body = serde_json::json!({ key: value }).to_string();
            assert_eq!(Vault::default().mask_body(&rules, &body), (body, vec![]), "{key}");
        }
    }

    #[test]
    fn encoded_forms_are_masked_and_the_rest_keeps_its_bytes() {
        let rules = Detector::new(&[]);
        for (body, want) in [
            (
                "a=1%2c2&q=Write+to+mai.tran%40harborline.example%21&z=",
                "a=1%2c2&q=Write+to+user_01%40ghost.local%21&z=",
            ),
            ("f.req=%5B%22call%200912%20345%20678%22%5D&at=x%3A1", "f.req=%5B%22call+0900000001%22%5D&at=x%3A1"),
            ("u=x%20y&password=hunterx&token=fake01fake02", "u=x%20y&password=__GHOST_KEY_01__&token=__GHOST_KEY_02__"),
            ("q=%5B%5C%22a%5C%5Cn10.9.8.7%5C%22%5D", "q=%5B%5C%22a%5C%5Cn192.0.2.1%5C%22%5D"),
            ("q=nothing%20private&x=%zz", "q=nothing%20private&x=%zz"),
        ] {
            assert_eq!(Vault::default().mask_body(&rules, body).0, want);
        }
    }

    #[test]
    fn a_request_that_crashed_does_not_stop_the_next_one() {
        let vault = Vault::default();
        std::thread::scope(|s| {
            let crash = s.spawn(|| {
                let _held = vault.0.write().unwrap();
                panic!("a made-up error");
            });
            crash.join().unwrap_err();
        });
        assert!(vault.0.is_poisoned());
        let (sent, _) = vault.mask_body(&Detector::new(&[]), r#"{"content":"mail mai.tran@harborline.example"}"#);
        assert!(!sent.contains("mai.tran"), "{sent}");
    }

    #[test]
    fn two_way_round_trip_covers_every_rule() {
        let (vault, rules) = setup();
        let text = concat!(
            "SELECT * FROM demo_shipping_orders JOIN demo_vip_customers; \
            host db-prod.demo-internal.example at 10.20.30.40, 192.168.1.5 and 172.31.0.9; \
            mail mai.tran@harborline.example, call 0912345678 or +84 987 654 321; \
            sk-live-fake-sample-0001 AKIAIOSFODNN7EXAMPLE ",
            concat!("ghp_", "FakeSampleKey00000000000000000000001"),
            concat!(" Authorization: Bearer ", "fake0123456789fake0123"),
            concat!(" eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiJmYWtlIn0", ".FakeSampleSignature001"),
        );
        let (masked, hits) = vault.mask_body(&rules, text);
        assert_eq!(hits.len(), 14, "{hits:#?}");
        for hit in &hits {
            assert!(!masked.contains(&hit.original), "leaked {}", hit.original);
        }
        assert!(masked.contains("Bearer __GHOST_KEY_"));
        assert_eq!(vault.unmask_text(&masked, false, false), text);
    }

    #[test]
    fn ghosts_keep_the_format_of_the_original() {
        let (vault, rules) = setup();
        let text = "10.0.0.1 a@b.vn 0381234567 +84912345678 demo_vip_customers db-prod.demo-internal.example sk-fake-sample-key-00001";
        assert_eq!(
            vault.mask_body(&rules, text).0,
            "192.0.2.1 user_01@ghost.local 0900000001 0900000002 table_01 host_01.local __GHOST_KEY_01__"
        );
    }

    #[test]
    fn international_phone_numbers_are_masked_in_every_common_format() {
        for phone in [
            "+1 202 555 0143",
            "+1 (202) 555-0143",
            "+1-202-555-0143",
            "+1.202.555.0143",
            "+12025550143",
            "+44 20 7946 0958",
            "+44 (0)20 7946 0958",
            "+49 (0) 30 123456",
            "+33 1 23 45 67 89",
            "+65 6123 4567",
            "+81 3-1234-5678",
            "+86 138 0013 8000",
            "+358 9 1234567",
            "+84 28 3822 1234",
            "+84 912 345 678",
            "+1\u{a0}202\u{a0}555\u{a0}0143",
        ] {
            for (before, after) in [("call ", " now"), ("Tel.", ", ext 5"), ("(", ")"), ("", " 24h"), ("a: ", ".\nb")] {
                let (vault, rules) = setup();
                let text = format!("{before}{phone}{after}");
                let masked = vault.mask_body(&rules, &text).0;
                assert_eq!(masked, format!("{before}0900000001{after}"), "{phone}");
                assert_eq!(vault.unmask_text(&masked, false, false), text);
            }
        }
    }

    #[test]
    fn numbers_after_a_plus_are_not_always_phones() {
        // Added lines of a diff, time zones, sums and versions.
        for text in [
            "+2024-12-26 10:30",
            "+66.249.64.10 crawler",
            "+100 200 300 400",
            "+  44 20 7946 0958",
            "+12 345 678 901",
            "10:30:00+07:00",
            "2026-12-26 10:30 +0700",
            "x +1 200",
            "a +20 30",
            "+1.20.3",
            "+44 20",
            "+v1.2.3-4567",
        ] {
            let (vault, rules) = setup();
            assert_eq!(vault.mask_body(&rules, text).0, text);
        }
    }

    #[test]
    fn masking_is_deterministic_and_idempotent() {
        let (vault, rules) = setup();
        let (once, _) = vault.mask_body(&rules, "10.0.0.1 0912345678 x@y.vn 10.0.0.1");
        assert_eq!(once, "192.0.2.1 0900000001 user_01@ghost.local 192.0.2.1");
        // Ghosts returning in the history must not be masked a second time.
        let (twice, hits) = vault.mask_body(&rules, &once);
        assert_eq!((twice, hits.len()), (once, 0));
    }

    #[test]
    fn json_escapes_cannot_hide_a_secret() {
        let (vault, rules) = setup();
        let body =
            r#"{"n":1.10,"content":"key:\nsk-live-fake-sample-0001","tool":{"arguments":"{\"q\":\"a\\n10.1.2.3\"}"}}"#;
        let (masked, hits) = vault.mask_body(&rules, body);
        assert_eq!(hits.len(), 2);
        assert_eq!(
            masked,
            r#"{"n":1.10,"content":"key:\n__GHOST_KEY_01__","tool":{"arguments":"{\"q\":\"a\\n192.0.2.1\"}"}}"#
        );
        let mut json = serde_json::from_str(&masked).unwrap();
        vault.unmask_json(&mut json, false);
        assert_eq!(json.to_string(), body);
    }

    #[test]
    fn clean_body_is_untouched() {
        let (vault, rules) = setup();
        let body = "{ \"version\": \"1.2.3.4\",  \"ip\": \"8.8.8.8\", \"date\": \"09-12-2024 10:00\", \"f\": \"0.0912345678\" }";
        let (masked, hits) = vault.mask_body(&rules, body);
        assert_eq!((masked.as_str(), hits.len()), (body, 0));
    }

    #[test]
    fn one_way_redact_keeps_keys_but_restores_the_rest() {
        let (vault, rules) = setup();
        let (masked, _) = vault.mask_body(&rules, "sk-live-fake-sample-0001 on 10.0.0.1");
        assert_eq!(vault.unmask_text(&masked, true, false), "__GHOST_KEY_01__ on 10.0.0.1");
    }

    #[test]
    fn similar_numbers_are_not_confused() {
        let (vault, rules) = setup();
        vault.mask_body(&rules, "10.0.0.1");
        let text = "192.0.2.12 1192.0.2.1 192.0.2.1.5";
        assert_eq!(vault.unmask_text(text, false, false), text);
        assert_eq!(vault.unmask_text("at 192.0.2.1.", false, false), "at 10.0.0.1.");
    }

    #[test]
    fn a_ghost_never_collides_with_real_text() {
        let (vault, rules) = setup();
        let (masked, _) = vault.mask_body(&rules, "table_01 joins demo_vip_customers");
        assert_eq!(masked, "table_01 joins table_02");
        assert_eq!(vault.unmask_text(&masked, false, false), "table_01 joins demo_vip_customers");
    }

    #[test]
    fn ip_pool_does_not_run_out_or_repeat() {
        let all: std::collections::HashSet<_> = (1..5000).map(|n| mint(Kind::Ip, n)).collect();
        assert_eq!(all.len(), 4999);
        assert!(all.iter().all(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok()));
        assert!(all.iter().all(|ip| GHOST.find(ip).is_some_and(|m| m.as_str() == ip)));
    }

    #[test]
    fn restored_values_are_escaped_inside_json_text() {
        let (vault, rules) = (Vault::default(), Detector::new(&[r"CORP\svc_admin".into()]));
        vault.mask_body(&rules, r"CORP\svc_admin");
        assert_eq!(vault.unmask_text(r#"{"u":"table_01"}"#, false, true), r#"{"u":"CORP\\svc_admin"}"#);
    }

    // Code scanners report `password=value` even if the value is made up. So the tests write `~`
    // for the value and put it in when they run.

    /// The values that the rules find without any company keyword.
    fn found(text: &str) -> Vec<String> {
        let (vault, rules) = (Vault::default(), Detector::new(&[]));
        let (masked, hits) = vault.mask_body(&rules, text);
        assert_eq!(vault.unmask_text(&masked, false, false), text, "round trip");
        hits.into_iter().map(|h| h.original).collect()
    }

    #[test]
    fn escapes_in_front_of_a_value_do_not_hide_it() {
        let key = concat!("sk-live-", "FakeSampleKey0001");
        for (text, want) in [
            ("~", key),
            ("~", "10.1.2.3"),
            ("~", "0912345678"),
            ("~", "mai.tran@harborline.example"),
            ("~", "db-main.demo.internal"),
            ("pass=~", "Fake2026!"),
            ("SELECT * FROM ~ WHERE id = 1", "demo_orders"),
            ("UPDATE ~\nSET id = 1", "demo_orders"),
            ("SELECT id\nFROM\n~\nWHERE id = 1", "demo_orders"),
        ] {
            for before in ["\n", "\r\n", "\t", "<", "'"] {
                let mut text = format!("made up{before}{}\n", text.replace('~', want));
                // The output of a command, in the JSON of a tool, in the JSON of a request.
                for depth in 1..4 {
                    text = serde_json::json!({ "output": text })
                        .to_string()
                        .replace('<', "\\u003c")
                        .replace('\'', "\\u0027");
                    let body = serde_json::json!({ "text": text }).to_string();
                    assert_eq!(found(&body), [want], "{depth}: {body}");
                    assert_eq!(found(&format!("log: {text}")), [want], "{depth}: {text}");
                }
            }
        }
        assert_eq!(found("made up\npass=fakesample"), [""; 0], "too plain, with a real line break too");
        // A value that has such letters itself stays in one piece.
        assert_eq!(found(r#"password: "ab\ncd12""#), [r"ab\ncd12"]);
    }

    #[test]
    fn coloured_terminal_output_does_not_hide_a_value() {
        for (text, want) in [
            ("\u{1b}[31msk-live-fake-sample-0001\u{1b}[0m", "sk-live-fake-sample-0001"),
            ("\u{1b}[01;31m\u{1b}[Kmai@harborline.example\u{1b}[m\u{1b}[K", "mai@harborline.example"),
            (
                "mai@\u{1b}[01;31m\u{1b}[Kharborline\u{1b}[m\u{1b}[K.example",
                "mai@\u{1b}[01;31m\u{1b}[Kharborline\u{1b}[m\u{1b}[K.example",
            ),
            ("host \u{1b}[1m10.1.2.3\u{1b}[0m", "10.1.2.3"),
            ("\u{1b}[1m10.1.2.3\u{1b}[0mup", "10.1.2.3"),
            ("call \u{1b}[32m0912345678\u{1b}[0m", "0912345678"),
            ("API_KEY=\u{1b}[32m~\u{1b}[0m", "fake-sample-key-0001"),
            ("\u{1b}[32mDB_PASSWORD\u{1b}[0m=~", "fakesample"),
        ] {
            let text = &text.replace('~', want);
            assert_eq!(found(text), [want], "{text:?}");
            let json = serde_json::json!({ "a": text }).to_string();
            assert_eq!(Vault::exposed(&Detector::new(&[]), &json)[0].original, want, "in JSON: {text:?}");
            let escaped = Vault::exposed(&Detector::new(&[]), &format!("log: {json}")).len();
            assert_eq!(escaped, 1, "in JSON inside a text: {text:?}");
        }
    }

    #[test]
    fn passwords_and_gitlab_tokens_are_found_without_keywords() {
        for (text, want) in [
            ("~", concat!("glpat", "-FakeSampleKey0000001")),
            ("~", concat!("glpat", "-FakeSampleKey000000001.01.0fakekey1")),
            ("password=~", "Fake2026!"),
            ("Server=x;User Id=app;Password=~;Port=1", "fake01"),
            ("DB_PASSWORD=~\nX=1", "fakesample"),
            ("const password = 'hunter two';", ""),
            (r#"{ "password": "~" "#, "fakesample"),
            (r#"x = "{\"password\": \"~\"}""#, "fakesample"),
            ("db.password: \"~\"", "f(a)ke;w"),
            ("password: '~'", "$2b$12$fakeFAKE"),
            ("password=\"~\"", "#Fake-Fake!"),
            ("Mật khẩu là ~.", "Fake@1234"),
            ("mysql --password=~ -u root", "fake0sample"),
            ("postgres://app:~@db/x", "f@ke1"),
            ("redis://:~@cache:6379", "fake01"),
        ] {
            let text = &text.replace('~', want);
            let want: Vec<&str> = if want.is_empty() { vec![] } else { vec![want] };
            assert_eq!(found(text), want, "{text}");
        }
        let (vault, rules) = (Vault::default(), Detector::new(&[]));
        let (masked, _) = vault.mask_body(&rules, &r#"{"input":{"password":"~"}}"#.replace('~', "fakesample"));
        assert_eq!(masked, r#"{"input":{"password":"__GHOST_KEY_01__"}}"#);
    }

    #[test]
    fn named_secrets_are_found_without_keywords() {
        for (text, want) in [
            ("API_KEY=~", "fake0001fake0001fake"),
            ("client_secret: \"~\"", "fake0002fake0002fake"),
            ("x-api-key: ~", "0003fake0003fake0003"),
            ("AccountName=x;AccountKey=~;E=1", "FakeFakeFakeFake0001=="),
            ("AWS_SECRET_ACCESS_KEY=~", "FakeFakeFake1/Fake/FakeFa"),
            ("pass: ~", "Fake2026!"),
            ("SMTP_PASS=~", "fake2026"),
            ("~", concat!("hf_", "FakeFakeFakeFakeFakeFakeFake0001")),
            ("Data Source=ORAPROD01;User=x", "ORAPROD01"),
            ("Server=SQLPROD;Database=x", "SQLPROD"),
            ("(ADDRESS=(PROTOCOL=TCP)(HOST=oraprod)(PORT=1521))", "oraprod"),
            ("jdbc:oracle:thin:@ORAPROD01:1521:XE", "ORAPROD01"),
            ("jdbc:postgresql://app:~@db/x", "fakePw77"),
            ("CCCD 079123456789", "079123456789"),
            ("card 4111 1111 1111 1111.", "4111 1111 1111 1111"),
            ("pay DE89 3704 0044 0532 0130 00 ASAP PLEASE", "DE89 3704 0044 0532 0130 00"),
            ("IBAN GB82WEST12345698765432.", "GB82WEST12345698765432"),
            ("SSN 123-45-6789, thanks", "123-45-6789"),
            ("~", concat!("gs", "k_FakeSampleKey000000001")),
            ("~", concat!("xa", "i-FakeSampleKey000000001")),
            ("~", concat!("pp", "lx-FakeSampleKey000000001")),
            ("~", concat!("S", "G.FakeSampleKey0001.FakeSampleKey0001")),
            ("bot ~", concat!("123456789", ":AAFakeSampleKeyFakeSampleKeyFakeSampl")),
            ("https://~", concat!("hooks.slack", ".com/services/T0FAKE000/B0FAKE000/FakeSample")),
        ] {
            let text = &text.replace('~', want);
            assert_eq!(found(text), [want], "{text}");
        }
        for text in [
            "token: Uint8ClampedArray; const token = await getToken2024(x); max_tokens: 4096",
            "secret: String, apiKey: process.env.OPENAI_API_KEY_2, api_key=\"YOUR_API_KEY_1234\"",
            "tests pass: 123 ok, bypass=abc123, compass: north12, the token is invalid",
            "Data Source=app.db; server = http; host=config; x() Server=localhost;Database=x",
            "DE89 3704 0044 0532 0130 01, part 000-12-3456, 2026-123-45-6789, 123-45-6789-01",
            "id 000123456789 or 001000000001, order 4111 1111 1111 1112, 0.079123456789",
        ] {
            assert_eq!(found(text), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn a_known_secret_is_masked_without_its_name() {
        let (vault, rules) = (Vault::default(), Detector::new(&[]));
        let body = r#"{"messages":[{"content":"connect('~')"},{"content":"DB_PASSWORD=~"}]}"#.replace('~', "Fake2026!");
        assert!(!vault.mask_body(&rules, &body).0.contains("Fake2026!"));
        assert_eq!(vault.mask_body(&rules, "x Fake2026! y").0, "x __GHOST_KEY_01__ y");
        // A password that is an ordinary word must not hide that word everywhere.
        vault.mask_body(&rules, "DB_PASSWORD=postgres");
        assert_eq!(vault.mask_body(&rules, "start postgres").0, "start postgres");
    }

    #[test]
    fn a_changed_case_is_restored() {
        let (vault, rules) = (Vault::default(), Detector::new(&[]));
        vault.mask_body(&rules, "SELECT * FROM ship_orders -- db-1.corp");
        assert_eq!(
            vault.unmask_text("FROM TABLE_01, Table_01, HOST_01.LOCAL", true, false),
            "FROM ship_orders, ship_orders, db-1.corp"
        );
        // A real TABLE_02 in the request is not reused as a token.
        assert_eq!(vault.mask_body(&rules, "TABLE_02 SELECT * FROM port_rates").0, "TABLE_02 SELECT * FROM table_03");
    }

    #[test]
    fn code_about_passwords_is_left_alone() {
        for text in [
            "password: string; pwd?: string; password: String!",
            "const password = req.body.password;",
            "login(user, password=password)",
            "password = hash2(raw)",
            "kFormatPassword = 0x00000002",
            "password=os.environ['DB_PASSWORD']",
            "DB_PASSWORD=${SECRET} password=$PW password: <your-password> PWD=/home/app",
            "if password == None or password === '': the password is required!",
            "password: \"string\", password: 'your_password1', password=****",
            "The password is hashed with sha256. password: varchar(255)",
            r#"{"pwd":"C:\\src\\app1","cwd":"/x"} password: !Ref DbPass"#,
            r"a=ice-ufrag:SS+z\r\na=ice-pwd:FAKE1fakeFAKE2fake/Fakes\r\n",
            "https://example.com:8080/a@b postgres://app:${PW}@db/x",
        ] {
            assert_eq!(found(text), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn internal_hosts_are_found_and_file_names_are_not() {
        for host in [
            "db-1.corp",
            "ip-10-0-1-5.ec2.internal",
            "grafana.ops.lan",
            "db-prod.demo-internal.example",
            "orders.prod.svc.cluster.local",
        ] {
            assert_eq!(found(&format!("ping {host}, then")), [host]);
        }
        assert_eq!(found("http://wiki.local/x and jenkins.lan:8080"), ["wiki.local", "jenkins.lan"]);
        let not = ".claude/settings.local.json .env.local this.local com.sun.internal.misc.Unsafe jdk.internal() \
            org.acme.internal.Bar1 self.db.internal state.internal docs/a-1.local-dev api.example.com localhost:3000 127.0.0.1";
        assert_eq!(found(not), Vec::<String>::new());
    }

    #[test]
    fn a_table_learned_from_sql_is_masked_everywhere() {
        let (vault, rules) = (Vault::default(), Detector::new(&[]));
        let body = r#"{"messages":[{"role":"user","content":"Is ship_orders big?"},{"role":"user","content":"SELECT users.id FROM ship_orders JOIN users ON idx_ship_orders_eta"}],"tool":{"input":{"ship_orders":"SHIP_ORDERS"}}}"#;
        let (masked, _) = vault.mask_body(&rules, body);
        assert!(!masked.to_lowercase().contains("ship_orders") && !masked.contains("users"), "{masked}");
        assert!(masked.contains("SELECT table_02.id FROM table_01 JOIN table_02 ON idx_table_01_eta"), "{masked}");
        let mut json = serde_json::from_str(&masked).unwrap();
        vault.unmask_json(&mut json, true);
        assert_eq!(json.to_string(), body);
        // The next message has no SQL, and ghosts in the history stay as they are.
        assert_eq!(vault.mask_body(&rules, "drop ship_orders").0, "drop table_01");
        assert_eq!(vault.mask_body(&rules, "SELECT * FROM table_01").0, "SELECT * FROM table_01");
    }

    #[test]
    fn tables_named_like_the_protocol_do_not_break_the_request() {
        let (vault, rules) = (Vault::default(), Detector::new(&[]));
        let body = r#"{"messages":[{"role":"user","content":"SELECT * FROM user JOIN tool_calls ON 1=1 JOIN messages"},{"role":"assistant","tool_calls":[{"type":"function","tool_call_id":"1"}]}]}"#;
        let want = body
            .replace("FROM user", "FROM table_01")
            .replace("JOIN tool_calls", "JOIN table_02")
            .replace("JOIN messages", "JOIN table_03");
        assert_eq!(vault.mask_body(&rules, body).0, want);
    }

    #[test]
    fn signed_thinking_passes_unchanged_in_both_directions() {
        let (vault, rules) = setup();
        vault.mask_body(&rules, "10.0.0.1");
        let body = r#"{"content":[{"type":"thinking","thinking":"192.0.2.1 SELECT * FROM users","signature":"x"}]}"#;
        assert_eq!(vault.mask_body(&rules, body), (body.into(), vec![]));
        let mut json = serde_json::from_str(body).unwrap();
        vault.unmask_json(&mut json, false);
        assert_eq!(json.to_string(), body);
        // Only the signed block is exempt, not every field of that name.
        assert!(!vault.mask_body(&rules, r#"{"thinking":"10.0.0.1"}"#).0.contains("10.0.0.1"));
    }

    #[test]
    fn a_false_alarm_does_not_hide_a_keyword() {
        let (vault, rules) = (Vault::default(), Detector::new(&["acme-api".into(), "acme_app".into()]));
        let (masked, _) =
            vault.mask_body(&rules, concat!("x.acme-api.local.json postgres://acme_app:", "pw12@db password=acme_app"));
        assert!(!masked.contains("acme"), "{masked}");
    }

    #[test]
    fn a_token_in_an_old_chat_never_gets_another_value() {
        let rules = Detector::new(&["acme-api".into()]);
        let old = "10.0.0.1 a@b.vn 0912345678 demo_orders db-1.corp acme-api sk-fake-sample-key-00001";
        let new = "10.0.0.2 c@d.vn 0987654321 demo_rates db-2.corp acme_app sk-fake-sample-key-00002";
        let (old, new) = (format!("SELECT * FROM {old}"), format!("SELECT * FROM {new}"));
        let vault = Vault::fresh();
        let chat = vault.mask_body(&rules, &old).0;
        // The app was started again, or the user cleared the vault.
        vault.clear();
        for vault in [Vault::fresh(), Vault::fresh(), vault] {
            let (masked, hits) = vault.mask_body(&rules, &new);
            assert!(hits.len() >= 5, "{hits:#?}");
            assert_eq!(vault.unmask_text(&masked, false, false), new);
            assert_eq!(vault.unmask_text(&chat, false, false), chat);
        }
    }

    #[test]
    fn clear_forgets_everything() {
        let (vault, rules) = setup();
        vault.mask_body(&rules, "10.0.0.1 SELECT * FROM ship_orders");
        vault.clear();
        assert_eq!(vault.size(), 0);
        assert_eq!(vault.mask_body(&rules, "ship_orders").0, "ship_orders");
        assert_eq!(vault.unmask_text("192.0.2.1", false, false), "192.0.2.1");
    }
}
