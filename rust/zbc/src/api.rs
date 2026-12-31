// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! The node/gateway HTTP client (spec/api.md): node info, submit, status, transaction, account, latest block.

use crate::commands::whole_of;
use crate::custom::ReferenceBlock;
use crate::encoding::is_hex;
use crate::errors::{classify_node_error, dumps, internal, ToolError, ANSWER_TOO_LONG, INTERNAL, NODE_BUSY, NODE_UNREACHABLE, NOT_FOUND, NO_CHAIN_NAMED, REJECTED, TIMEOUT, USAGE};
use crate::node_key::typed_node_keys;
use crate::transaction::{Payload, SigningContext};
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// An answer of a node is read up to 4 MiB; a longer one is no answer of a node (api.md).
pub const ANSWER_LIMIT: usize = 4 * 1024 * 1024;

const NO_MACHINE_HEAD: &str = "the node URL is refused: it is nothing but ";

/// Why a URL whose host is nothing but `n` hex characters is refused. A host that is nothing but hex characters, 48 or more,
/// with or without 0x before them, names no machine: it is a value from another place, and asking it would carry it to a name
/// server (cli-contract.md 2).
fn no_machine(n: usize) -> String {
    format!("{NO_MACHINE_HEAD}{n} hex characters, which names no machine. They are not repeated: they may be a key \
             given in the wrong place. Nothing was asked of it")
}

fn hex_host(host: &str) -> bool {
    let h = host.strip_prefix("0x").or_else(|| host.strip_prefix("0X")).unwrap_or(host);
    h.len() >= 48 && h.bytes().all(|c| c.is_ascii_hexdigit())
}

/// The URL is refused because its host is nothing but hex characters: so also when nothing would be asked of it (--offline).
pub fn url_may_be_a_key(url: &str) -> bool {
    node_url(url).is_err_and(|why| why.starts_with(NO_MACHINE_HEAD))
}

/// A node's URL as every tool reads it (cli-contract.md 2): the URL that is asked, or why it is refused, in the C++ tools'
/// words. http or https, and http when the text has no scheme; a host; a port from 1 to 65535 in digits, else the scheme's; a
/// path, kept as the API's prefix. Refused: another scheme, no host, '@', '?', '#', a backslash, a space or a control
/// character, a port that is no number, an IPv6 address without its closing bracket, and a host that is nothing but 48 or
/// more hex characters (a key in the place of the address: it is never looked up, and the refusal does not repeat it).
pub fn node_url(url: &str) -> Result<String, String> {
    let refused = |why: &str| Err(format!("the node URL {url} {why}"));
    let starts = |p: &str| url.len() >= p.len() && url.is_char_boundary(p.len()) && url[..p.len()].eq_ignore_ascii_case(p);
    let (scheme, rest) = if starts("https://") {
        ("https", &url[8..])
    } else if starts("http://") {
        ("http", &url[7..])
    } else if url.contains("://") {
        return refused("is neither http:// nor https://");
    } else {
        ("http", url)
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let bad = |c: char| (c as u32) < 0x21 || c as u32 == 0x7f || c == '\\';
    if authority.chars().any(|c| bad(c) || "@?#".contains(c)) {
        return refused("is refused: its host part holds '@', '?', '#', a backslash, a space or a control character");
    }
    if path.chars().any(|c| bad(c) || "?#".contains(c)) {
        return refused("is refused: its path holds '?', '#', a backslash, a space or a control character");
    }
    let mut port: Option<&str> = None;
    let (host, named);
    if let Some(inner) = authority.strip_prefix('[') {
        let Some(close) = inner.find(']') else {
            return refused("opens an IPv6 address with '[' and does not close it");
        };
        host = &inner[..close];
        let after = &inner[close + 1..];
        if !after.is_empty() {
            if !after.starts_with(':') {
                return refused("has something after its IPv6 address that is not a port");
            }
            port = Some(&after[1..]);
        }
        if !host.bytes().all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.') {
            return refused("has a malformed IPv6 address");
        }
        named = format!("[{}]", host.to_lowercase());
    } else {
        match authority.find(':') {
            Some(i) => {
                host = &authority[..i];
                let text = &authority[i + 1..];
                if text.contains(':') {
                    return refused("has more than one ':' (an IPv6 address goes in brackets)");
                }
                port = Some(text);
            }
            None => host = authority,
        }
        named = host.to_lowercase();
    }
    if host.is_empty() {
        return refused("names no host");
    }
    if hex_host(host) {
        return Err(no_machine(host.len()));
    }
    let mut port_text = String::new();
    if let Some(p) = port {
        let n = if (1..=5).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit()) { p.parse::<u32>().unwrap_or(0) } else { 0 };
        if !(1..=65535).contains(&n) {
            return refused("has a port that is not a number from 1 to 65535");
        }
        port_text = format!(":{n}");
    }
    Ok(format!("{scheme}://{named}{port_text}{}", path.trim_end_matches('/')))
}

/// The upper-case code of a gateway's own refusal, made before it forwards anything; "" for anything else.
fn gateway_code(answer: &Value) -> &str {
    let Some(m) = answer.as_object() else { return "" };
    if m.contains_key("success") || m.contains_key("code") {
        return "";
    }
    let code = m.get("error").and_then(Value::as_str).unwrap_or("");
    let b = code.as_bytes();
    let good = !b.is_empty() && b.len() <= 64 && b[0].is_ascii_uppercase() && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_');
    if good { code } else { "" }
}

fn first_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// What the answer to a submission says (api.md 2a): (outcome, exit code, words). `answer` is the parsed JSON, or the text as a
/// JSON string; `api` the address the submission went to and `location` the header of a redirect, for the words. The outcome
/// is "accepted", "refused", "not_sent" or "unknown". An empty `tx_hash` asks for no naming of the transaction.
pub fn judge_post(status: u16, answer: &Value, tx_hash: &str, api: &str, location: &str) -> (&'static str, i32, String) {
    let said = answer.as_object().and_then(|m| m.get("error")).and_then(Value::as_str).unwrap_or("");
    let code = gateway_code(answer);
    if (200..300).contains(&status) {
        let named = answer.as_object().and_then(|m| m.get("transaction_hash")).map(|h| match h {
            Value::String(s) => s.to_lowercase(),
            other => other.to_string().to_lowercase(),
        });
        if tx_hash.is_empty() || named.as_deref() == Some(tx_hash) {
            return ("accepted", 0, String::new());
        }
        return ("unknown", REJECTED, format!("the API answered HTTP {status} without naming this transaction (no matching transaction_hash): it may not be a ZooBC node"));
    }
    let text = if !said.is_empty() {
        said.to_string()
    } else if let Value::String(s) = answer {
        s.clone()
    } else {
        dumps(answer)
    };
    if (300..400).contains(&status) {
        let to = if location.is_empty() { "no Location" } else { location };
        return ("not_sent", NODE_UNREACHABLE, format!("the API at {api} answered a redirect (HTTP {status} to {to}) and took nothing; give the address it names as --api"));
    }
    if status >= 500 {
        return (if status == 503 && !said.is_empty() && code.is_empty() { "not_sent" } else { "unknown" }, NODE_BUSY, text);
    }
    if status == 429 {
        return ("not_sent", NODE_BUSY, text);
    }
    if !code.is_empty() {
        let message = match answer.get("message") {
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
            None => String::new(),
        };
        return ("not_sent", NODE_UNREACHABLE, format!("the gateway did not forward it (HTTP {status} {code}: {message}): no node received it from this request"));
    }
    if !said.is_empty() {
        return ("refused", classify_node_error(status, said), said.to_string());
    }
    ("unknown", NODE_UNREACHABLE, format!("the API answered HTTP {status} in no node's words ({}): whether a node received it is unknown", first_chars(&text, 200)))
}

// ---- one request, one answer -----------------------------------------------------------------------
//
// The exchange is written here, byte for byte, so that the end of every answer is this file's to judge: an HTTP library
// that reads the chunks itself ends the body without an error where the connection closes inside a chunk, and the part that
// came would be taken for the whole answer (api.md: an answer cut short of the length it names is no answer).

/// Where an exchange stopped: before the request left, before the answer's head was read, or inside its body.
#[derive(PartialEq)]
enum Stage {
    NotSent,
    Head,
    Body,
}

/// No answer: where it stopped, whether a wait ran out, and why.
struct NoAnswer {
    stage: Stage,
    timed_out: bool,
    words: String,
}

impl NoAnswer {
    fn new(stage: Stage, words: impl Into<String>) -> NoAnswer {
        NoAnswer { stage, timed_out: false, words: words.into() }
    }

    fn io(stage: Stage, what: &str, e: &std::io::Error) -> NoAnswer {
        let timed_out = matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock);
        NoAnswer { stage, timed_out, words: format!("{what}: {e}") }
    }
}

/// An answer as it came: the status, the Location header ("" without one) and the body, all of it or its first
/// `ANSWER_LIMIT` + 1 bytes.
struct Answered {
    status: u16,
    location: String,
    body: Vec<u8>,
}

trait Wire: Read + Write {}
impl<T: Read + Write> Wire for T {}

/// The certificates of the web's authorities, TLS 1.2 and 1.3.
fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let config = rustls::ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
            .expect("the provider has the suites of TLS 1.2 and 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }).clone()
}

/// A URL that `node_url` made, in its parts: https or not, the host (an IPv6 address without its brackets), the port, the
/// host as the Host header names it, and the path before every route.
fn url_parts(url: &str) -> (bool, String, u16, String, String) {
    let (tls, rest) = match url.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (false, url.strip_prefix("http://").unwrap_or(url)),
    };
    let (authority, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (host, port) = match authority.rfind(':').filter(|i| !authority[*i..].contains(']')) {
        Some(i) => (&authority[..i], authority[i + 1..].parse().unwrap_or(0)),
        None => (authority, if tls { 443 } else { 80 }),
    };
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    (tls, host.to_string(), port, authority.to_string(), prefix.to_string())
}

/// One line of an answer's head or of its chunk framing, without its line end; None where the stream ends before any byte of
/// it. A line without its line end, or longer than `most`, is an error.
fn line_of(from: &mut impl BufRead, most: usize) -> std::io::Result<Option<String>> {
    let mut raw = Vec::new();
    from.by_ref().take(most as u64 + 1).read_until(b'\n', &mut raw)?;
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.pop() != Some(b'\n') {
        // (the byte taken off was the line's last, or the one beyond `most`)
        return Err(if raw.len() >= most {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "a line of it is too long")
        } else {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "it ends inside a line")
        });
    }
    if raw.last() == Some(&b'\r') {
        raw.pop();
    }
    Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
}

/// Read until `into` holds `want` bytes more, or the stream ends: the number of bytes that came.
fn read_up_to(from: &mut impl Read, want: usize, into: &mut Vec<u8>) -> std::io::Result<usize> {
    from.by_ref().take(want as u64).read_to_end(into)
}

/// The body of an answer in chunks (RFC 9112, 7.1), read to its last chunk. The stream ending anywhere before the chunk of
/// length 0 (inside a length, inside a chunk's bytes, before the line end after them) means the answer was not received.
fn chunked_body(from: &mut impl BufRead) -> Result<Vec<u8>, NoAnswer> {
    let cut = |what: &str| NoAnswer::new(Stage::Body, format!("the answer in chunks {what}: it was not received whole"));
    let failed = |e: std::io::Error| NoAnswer::io(Stage::Body, "the answer in chunks was not received whole", &e);
    let mut body = Vec::new();
    loop {
        let line = line_of(from, 1024).map_err(failed)?.ok_or_else(|| cut("ends before its last chunk"))?;
        let digits = line.split(';').next().unwrap_or("").trim_matches(|c| c == ' ' || c == '\t');
        if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(cut("has a chunk whose length is no hex number"));
        }
        let size = u64::from_str_radix(digits, 16).map_err(|_| cut("has a chunk whose length is no hex number"))?;
        if size == 0 {
            // the trailer: lines up to an empty one. All chunks came, so a stream that ends here took nothing of the body.
            for _ in 0..100 {
                match line_of(from, 16 * 1024) {
                    Ok(Some(l)) if !l.is_empty() => continue,
                    Ok(_) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(failed(e)),
                }
            }
            return Ok(body);
        }
        // never more than the limit and a byte: the caller refuses a longer answer
        let room = ANSWER_LIMIT + 1 - body.len();
        let want = size.min(room as u64) as usize;
        if read_up_to(from, want, &mut body).map_err(failed)? < want {
            return Err(cut("ends inside a chunk"));
        }
        if body.len() > ANSWER_LIMIT {
            return Ok(body);
        }
        let mut end = Vec::new();
        read_up_to(from, 2, &mut end).map_err(failed)?;
        if end != b"\r\n" {
            return Err(cut(if end.is_empty() { "ends inside a chunk, before its line end" } else { "has a chunk without its line end" }));
        }
    }
}

/// Send one request and read its answer. No redirect is followed and no connection is kept.
fn exchange(url: &str, method: &str, path: &str, body: Option<&str>, timeout: Duration) -> Result<Answered, NoAnswer> {
    let (tls, host, port, authority, prefix) = url_parts(url);
    if !host.is_ascii() {
        // nothing here turns such a name into the form a name server knows
        return Err(NoAnswer::new(Stage::NotSent, "the host name has characters outside ASCII: give its xn-- form"));
    }
    let addresses = (host.as_str(), port).to_socket_addrs().map_err(|e| NoAnswer::io(Stage::NotSent, "cannot find the address of the host", &e))?;
    let mut socket = Err(NoAnswer::new(Stage::NotSent, "the host has no address"));
    for address in addresses {
        socket = TcpStream::connect_timeout(&address, timeout).map_err(|e| NoAnswer::io(Stage::NotSent, "cannot connect", &e));
        if socket.is_ok() {
            break;
        }
    }
    let mut socket = socket?;
    let _ = socket.set_nodelay(true);
    socket.set_read_timeout(Some(timeout)).and_then(|_| socket.set_write_timeout(Some(timeout))).map_err(|e| NoAnswer::io(Stage::NotSent, "cannot set the time-out", &e))?;
    let mut wire: Box<dyn Wire> = if tls {
        let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| NoAnswer::new(Stage::NotSent, format!("the host is no name for TLS: {e}")))?;
        let mut session = rustls::ClientConnection::new(tls_config(), name).map_err(|e| NoAnswer::new(Stage::NotSent, format!("TLS could not start: {e}")))?;
        while session.is_handshaking() {
            session.complete_io(&mut socket).map_err(|e| NoAnswer::io(Stage::NotSent, "the TLS handshake failed", &e))?;
        }
        Box::new(rustls::StreamOwned::new(session, socket))
    } else {
        Box::new(socket)
    };

    // the path with every byte outside printable ASCII escaped (a prefix of the URL may hold such)
    let target: String = format!("{prefix}{path}").bytes().map(|b| if (0x21..0x7f).contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    let mut request = format!("{method} {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: zbc-cli/1.0\r\nAccept: application/json\r\nConnection: close\r\n");
    if let Some(b) = body {
        request.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    request.push_str("\r\n");
    request.push_str(body.unwrap_or(""));
    // from here on a node may have taken what was sent
    wire.write_all(request.as_bytes()).and_then(|_| wire.flush()).map_err(|e| NoAnswer::io(Stage::Head, "the request was not sent whole", &e))?;

    let mut from = BufReader::new(wire);
    let no_http = |what: &str| NoAnswer::new(Stage::Head, format!("the answer is no HTTP answer: {what}"));
    let failed = |e: std::io::Error| NoAnswer::io(Stage::Head, "the answer's head was not received", &e);
    // (an interim answer, HTTP 100, may stand before the answer; never ten of them)
    for _ in 0..10 {
        let first = line_of(&mut from, 16 * 1024).map_err(failed)?.ok_or_else(|| no_http("the connection closed without one"))?;
        let mut words = first.splitn(3, ' ');
        let (version, code) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        if !(version == "HTTP/1.1" || version == "HTTP/1.0") || code.len() != 3 || !code.bytes().all(|c| c.is_ascii_digit()) {
            return Err(no_http("its first line names no HTTP/1.1 status"));
        }
        let status: u16 = code.parse().unwrap_or(0);
        let (mut location, mut length, mut coding) = (None, None, None);
        for count in 0.. {
            let line = line_of(&mut from, 16 * 1024).map_err(failed)?.ok_or_else(|| no_http("it ends inside its head"))?;
            if line.is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':').filter(|(name, _)| !name.is_empty() && count < 200) else {
                return Err(no_http("a line of its head is no header"));
            };
            let value = value.trim_matches(|c| c == ' ' || c == '\t').to_string();
            // the first of each name counts
            match name.to_ascii_lowercase().as_str() {
                "location" if location.is_none() => location = Some(value),
                "content-length" if length.is_none() => length = Some(value),
                "transfer-encoding" => coding = Some(match coding { Some(c) => format!("{c},{value}"), None => value }),
                _ => {}
            }
        }
        if status == 100 {
            continue; // an interim answer: the answer follows
        }
        let mut body = Vec::new();
        if (100..200).contains(&status) || status == 204 || status == 304 {
            // no body by its status: a length in its head names nothing that is owed
        } else if let Some(coding) = coding.filter(|_| version == "HTTP/1.1") {
            if !coding.rsplit(',').next().unwrap_or("").trim().eq_ignore_ascii_case("chunked") {
                return Err(NoAnswer::new(Stage::Body, "the answer names a Transfer-Encoding that is not chunked: where it ends cannot be told"));
            }
            body = chunked_body(&mut from)?;
        } else if let Some(named) = length.as_deref().filter(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())).and_then(|n| n.parse::<u64>().ok()) {
            let want = named.min(ANSWER_LIMIT as u64 + 1) as usize;
            let came = read_up_to(&mut from, want, &mut body).map_err(|e| NoAnswer::io(Stage::Body, "the answer was not received whole", &e))?;
            if came < want {
                return Err(NoAnswer::new(Stage::Body, format!("the answer ends after {came} of the {named} bytes its Content-Length names: it was not received whole")));
            }
        } else {
            // no length is named: the answer ends where the connection does
            read_up_to(&mut from, ANSWER_LIMIT + 1, &mut body).map_err(|e| NoAnswer::io(Stage::Body, "the answer was not received whole", &e))?;
        }
        return Ok(Answered { status, location: location.unwrap_or_default(), body });
    }
    Err(no_http("it is interim answers (HTTP 100) without end"))
}

pub struct Client {
    /// The address as it was given: the words of an error name it so.
    pub given_api: String,
    /// The URL that is asked; empty when the address is refused.
    pub api: String,
    /// Why the address is refused ("" when it is not): no request is ever made then.
    pub refused: String,
    pub timeout: Duration,
    location: RefCell<String>,
}

/// One HTTP answer.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub text: String,
    /// The body when it is JSON: UTF-8, without NaN or Infinity, all of it.
    pub json: Option<Value>,
}

impl Reply {
    /// The parsed body, or the text when it was not JSON.
    pub fn body(&self) -> Value {
        self.json.clone().unwrap_or_else(|| Value::String(self.text.clone()))
    }
}

fn percent_encode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

impl Client {
    /// `timeout_seconds` bounds each wait on the node (to connect, to send, for the next part of its answer), not the whole call.
    pub fn new(api: &str, timeout_seconds: u64) -> Client {
        let timeout = Duration::from_secs(timeout_seconds.max(1));
        let (url, refused) = match node_url(api) {
            Ok(u) => (u, String::new()),
            Err(why) => (String::new(), why),
        };
        Client { given_api: api.to_string(), api: url, refused, timeout, location: RefCell::new(String::new()) }
    }

    /// The header Location of the last answer: where a redirect points, which is reported and never followed.
    pub fn location(&self) -> String {
        self.location.borrow().clone()
    }

    fn call(&self, method: &str, path: &str, body: Option<&str>) -> Result<Reply, ToolError> {
        if !self.refused.is_empty() {
            return Err(ToolError::new(USAGE, format!("--api: {}", self.refused)).with("outcome", json!("not_sent")));
        }
        // A redirect is an answer, not a place to go, whatever the method (api.md): the chain to sign for and the price are
        // learned from the address that was given, never from one a Location names, and a submission is not sent on.
        // An answer that ends before the length its header names, or before its last chunk, was not received, whatever part
        // arrived; and at most ANSWER_LIMIT and one byte of an answer are read.
        let Answered { status, location, body: raw } = match exchange(&self.api, method, path, body, self.timeout) {
            Ok(answered) => answered,
            Err(no) if no.timed_out => return Err(ToolError::new(TIMEOUT, format!("Timed out: {path} on {}", self.api))),
            Err(no) => {
                let e = ToolError::new(NODE_UNREACHABLE, format!("Connection failed: {path} on {}: {}", self.api, no.words));
                // never connected: nothing was sent; it broke after connecting: whether a node took it is not known
                return Err(match no.stage {
                    Stage::NotSent => e.with("outcome", json!("not_sent")),
                    Stage::Head => e.with("outcome", json!("unknown")),
                    Stage::Body => e,
                });
            }
        };
        *self.location.borrow_mut() = if (200..300).contains(&status) { String::new() } else { location };
        if raw.len() > ANSWER_LIMIT {
            // whether a node took what was sent is not known
            let route = path.split('?').next().unwrap_or(path);
            return Err(ToolError::new(NODE_UNREACHABLE, format!("the answer of {} to {route} is longer than 4 MiB ({ANSWER_LIMIT} bytes) and was not read to its end: \
                                                               that is no answer of a ZooBC node", self.given_api)).of_kind(ANSWER_TOO_LONG));
        }
        // a body that is not wholly JSON (api.md 1) is read as one that is no JSON at all
        let (text, json) = match String::from_utf8(raw) {
            Ok(text) => {
                let json = read_json(&text);
                (text, json)
            }
            Err(e) => (String::from_utf8_lossy(e.as_bytes()).into_owned(), None),
        };
        Ok(Reply { status, text, json })
    }

    /// GET a route: (HTTP status, the JSON or None). `quiet`: no answer at all is status 0 instead of an error.
    pub fn get_json(&self, path: &str, quiet: bool) -> Result<(u16, Option<Value>), ToolError> {
        match self.call("GET", path, None) {
            Ok(r) => Ok((r.status, r.json)),
            Err(_) if quiet => Ok((0, None)),
            Err(e) => Err(e),
        }
    }

    /// GET a route whose answer is a JSON object; any other answer is an error with the contract's exit code.
    pub fn get_or_fail(&self, path: &str) -> Result<Map<String, Value>, ToolError> {
        let r = self.call("GET", path, None)?;
        if let (200, Some(Value::Object(m))) = (r.status, &r.json) {
            return Ok(m.clone());
        }
        let why = match r.json.as_ref().and_then(Value::as_object).and_then(|m| m.get("error")) {
            Some(e) => dumps(e),
            None => first_chars(&r.text, 200).to_string(),
        };
        let code = if r.status >= 500 { NODE_BUSY } else if r.status == 404 { NOT_FOUND } else { REJECTED };
        Err(ToolError::new(code, format!("the node answered HTTP {}: {why}", r.status)).with("http_code", json!(r.status)))
    }

    /// DELETE /api/v1/transactions/pending/<hash> (commands.md 12.6): (HTTP status, the JSON or the text).
    pub fn cancel_pending(&self, tx_hash: &str, signature: &[u8], timestamp: i64) -> Result<(u16, Value), ToolError> {
        let body = dumps(&json!({"signature": hex::encode(signature), "timestamp": timestamp}));
        let r = self.call("DELETE", &format!("/api/v1/transactions/pending/{tx_hash}"), Some(&body))?;
        Ok((r.status, r.body()))
    }

    /// GET /api/v1/node/info: the JSON as the node gave it (an empty object when it is none).
    pub fn node_info(&self) -> Result<Value, ToolError> {
        let r = self.call("GET", "/api/v1/node/info", None)?;
        if r.status != 200 {
            let code = if r.status >= 500 { NODE_BUSY } else { NODE_UNREACHABLE };
            return Err(ToolError::new(code, format!("cannot read /api/v1/node/info from {} (HTTP {}) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain", self.given_api, r.status)).with("http_code", json!(r.status)));
        }
        Ok(r.json.unwrap_or_else(|| json!({})))
    }

    /// GET /api/v1/blockchain/fee-params, for `typed_node_keys`; None when it cannot be read.
    pub fn fee_params(&self) -> Option<Value> {
        self.call("GET", "/api/v1/blockchain/fee-params", None).ok().filter(|r| r.status == 200).and_then(|r| r.json).filter(Value::is_object)
    }

    /// GET /api/v1/blockchain/estimate-fee: the least fee of a transaction of these sizes (api.md 3c); None when it cannot be
    /// read. A price is a whole number from 0 up that fits 64 bits, written as a JSON integer: -1, "5", 1e30, 5.5 and true are
    /// no answer, never a low price.
    pub fn estimate_fee(&self, query: &[(&str, String)]) -> Option<u64> {
        let q: Vec<String> = query.iter().map(|(k, v)| format!("{k}={}", percent_encode(v))).collect();
        let r = self.call("GET", &format!("/api/v1/blockchain/estimate-fee?{}", q.join("&")), None).ok()?;
        if r.status != 200 {
            return None;
        }
        whole_u64(r.json.as_ref()?.as_object()?.get("minimum_fee")?)
    }

    /// The chain to sign for, as the node names it (api.md 1): `signing_version`, a JSON integer of 2 or more that fits 64 bits
    /// (read at its full width), and a genesis hash of 64 hex characters. Any other answer names no chain: an error of kind
    /// `NO_CHAIN_NAMED`, exit 3. Never the legacy digest: a signature over it is valid on no chain of today, and an answer
    /// without signing_version 2 is not a node of one (`--genesis v1` asks for it by name).
    pub fn signing_rule(&self) -> Result<SigningContext, ToolError> {
        let info = self.node_info()?;
        let empty = Map::new();
        let m = info.as_object().unwrap_or(&empty);
        let version = m.get("signing_version").and_then(whole_u64);
        let genesis = m.get("genesis_hash").and_then(Value::as_str).filter(|g| is_hex(g, 64));
        match (version, genesis) {
            (Some(v), Some(g)) if v >= 2 => Ok(SigningContext { version: 2, genesis_hash: hex::decode(g).unwrap(), typed_node_keys: typed_node_keys(m, None) }),
            _ => Err(ToolError::new(NODE_UNREACHABLE, format!("the API at {} does not name a chain to sign for (no signing_version 2 and genesis hash in \
                                                             /api/v1/node/info); pass --genesis <hex> to sign for a known chain", self.given_api)).of_kind(NO_CHAIN_NAMED)),
        }
    }

    /// POST /api/v1/transactions -> (HTTP status, the JSON or the text); `judge_post` says what it means. An error without an answer.
    pub fn submit(&self, payload: &Payload) -> Result<(u16, Value), ToolError> {
        let r = self.call("POST", "/api/v1/transactions", Some(&serde_json::to_string(payload).unwrap()))?;
        Ok((r.status, r.body()))
    }

    /// The node's answer to an accepted transaction. Give its hash (hex): an answer that does not name it is no acceptance.
    pub fn submit_or_fail(&self, payload: &Payload, tx_hash: &str) -> Result<Value, ToolError> {
        let (status, body) = self.submit(payload)?;
        let (outcome, code, words) = judge_post(status, &body, tx_hash, &self.given_api, &self.location());
        if outcome != "accepted" {
            return Err(ToolError::new(code, words).with("http_code", json!(status)).with("api_response", body).with("outcome", json!(outcome)));
        }
        Ok(body)
    }

    fn rejection(r: &Reply) -> ToolError {
        ToolError::new(classify_node_error(r.status, &r.text), r.text.clone()).with("http_code", json!(r.status)).with("api_response", r.body())
    }

    /// GET /api/v1/transactions/<hash>/status; a 404 answers status not_found rather than failing.
    pub fn status(&self, hash: &str) -> Result<Map<String, Value>, ToolError> {
        let r = self.call("GET", &format!("/api/v1/transactions/{hash}/status"), None)?;
        if r.status != 200 && r.status != 404 {
            return Err(Self::rejection(&r));
        }
        let mut out = Map::new();
        out.insert("transaction_hash".into(), json!(hash));
        out.insert("status".into(), json!(if r.status == 404 { "not_found" } else { "unknown" }));
        if let Some(Value::Object(m)) = &r.json {
            for (k, v) in m {
                out.insert(k.clone(), v.clone());
            }
        }
        out.insert("http_code".into(), json!(r.status));
        Ok(out)
    }

    /// GET /api/v1/transactions/<hash>; exit 7 when unknown.
    pub fn transaction(&self, hash: &str) -> Result<Value, ToolError> {
        let r = self.call("GET", &format!("/api/v1/transactions/{hash}"), None)?;
        if r.status != 200 {
            let mut e = Self::rejection(&r);
            if r.status == 404 {
                e.code = NOT_FOUND;
                e.message = "Transaction not found".into();
            }
            return Err(e);
        }
        Ok(r.body())
    }

    /// GET /api/v1/accounts/<address>; exit 7 when unknown.
    pub fn account(&self, address: &str) -> Result<Value, ToolError> {
        let r = self.call("GET", &format!("/api/v1/accounts/{}", percent_encode(address)), None)?;
        if r.status != 200 {
            let mut e = Self::rejection(&r);
            if r.status == 404 {
                e.code = NOT_FOUND;
                e.message = "Account not found".into();
            }
            return Err(e);
        }
        Ok(r.body())
    }

    /// GET /api/v1/nodes: the node registry, each node with its node_public_key (the key hash on a chain with typed node keys)
    /// and owner account_address (hex).
    pub fn nodes(&self) -> Result<Value, ToolError> {
        let r = self.call("GET", "/api/v1/nodes", None)?;
        if r.status != 200 {
            return Err(internal(format!("Failed to fetch the registered node owner from {}", self.api)).with("http_code", json!(r.status)));
        }
        r.json.ok_or_else(|| internal("Cannot read the registered node owner: the reply is not JSON"))
    }

    /// GET /api/v1/blocks/latest: the reference block for a proof of ownership (`block_hash`, or a gateway's `hash` where that is
    /// not there or empty). Both are signed: a text of 64 hex and a whole number of 32 bits, or it is no answer.
    pub fn latest_block(&self) -> Result<ReferenceBlock, ToolError> {
        let r = self.call("GET", "/api/v1/blocks/latest", None)?;
        let m = r.json.as_ref().and_then(Value::as_object);
        let h = m.and_then(|m| m.get("block_hash").filter(|v| !v.is_null() && v.as_str() != Some("")).or_else(|| m.get("hash"))).and_then(Value::as_str).unwrap_or("");
        let height = m.and_then(|m| m.get("height")).and_then(whole_of).and_then(|n| u32::try_from(n).ok());
        let (true, Some(height)) = (r.status == 200 && is_hex(h, 64), height) else {
            return Err(ToolError::new(INTERNAL, format!("Failed to fetch latest block from {}", self.api)).with("http_code", json!(r.status)));
        };
        Ok(ReferenceBlock { hash: hex::decode(h).unwrap(), height })
    }
}

/// A JSON text as a value; None when it is no JSON (api.md 1): NaN, Infinity and half of a surrogate pair are none. Every JSON
/// this crate takes is read here, from text that is UTF-8. serde_json hands a number of any width on as an object with one member of
/// a name of its own, so an object that somebody wrote with that name would be read as a number, and signed as one: a text with
/// such a member is no JSON here.
pub fn read_json(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok().filter(|_| !names_a_number(text))
}

/// Whether a member of the JSON `text` has the name serde_json gives a number, written with or without escapes.
fn names_a_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < bytes.len() && bytes[i] != b'"' {
            i += if bytes[i] == b'\\' { 2 } else { 1 };
        }
        i += 1;
        let is_a_name = bytes.get(i..).unwrap_or_default().iter().find(|c| !c.is_ascii_whitespace()) == Some(&b':');
        if is_a_name && serde_json::from_str::<String>(&text[start..i]).is_ok_and(|name| name == "$serde_json::private::Number") {
            return true;
        }
    }
    false
}

/// A JSON integer from 0 up that fits 64 bits, as it was written: no fraction, no exponent, no text, no true.
pub fn whole_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => {
            let text = n.to_string();
            if text.bytes().all(|c| c.is_ascii_digit()) { text.parse().ok() } else { None }
        }
        _ => None,
    }
}
