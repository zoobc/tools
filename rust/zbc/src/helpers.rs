// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! The commands that send no transaction (spec/helpers.json; what each does: spec/commands.md 12).

use crate::address::{parse_account, parse_key32};
use crate::api::{read_json, Client};
use crate::body::{encode_field, BodyContext, Params};
use crate::commands::{account, answered_holder, answered_rows, need_genesis, sender_entry, whole_of, Kind, ENTRY_NEEDS_CHAIN};
use crate::custom::{registry_key_proof_kind, registry_key_proof_message};
use crate::encoding::is_hex;
use crate::errors::{dumps, error_class, usage, ToolError, INTERNAL, NODE_BUSY, NOT_FOUND, OK, REJECTED, VERIFY_FAILED};
use crate::keys::{ed25519_verify, KeyPair};
use crate::message::public_key_of_address;
use crate::spec::command;
use crate::transaction::SigningContext;
use serde_json::{json, Map, Value};
use sha3::{Digest, Sha3_256};

/// Exit code, the JSON answer, the text of --verbose.
pub type Answer = (i32, Value, String);
/// The chain to sign for, asked only when a command needs it.
pub type Context<'a> = &'a dyn Fn() -> Result<SigningContext, ToolError>;

fn get<'a>(v: &'a Params, k: &str) -> &'a str {
    v.get(k).map(String::as_str).unwrap_or("")
}

fn pretty(v: &Value) -> String {
    format!("{}\n", serde_json::to_string_pretty(v).unwrap_or_default())
}

fn text_of(m: &Map<String, Value>, k: &str) -> String {
    match m.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

fn two(v: &Params, a: &str, b: &str, chain: &str) -> Result<(Vec<u8>, Vec<u8>), ToolError> {
    Ok((account(get(v, a), chain, &format!("not an address: {}", get(v, a)), "")?, account(get(v, b), chain, &format!("not an address: {}", get(v, b)), "")?))
}

fn entry(command: &str, ctx: &SigningContext, holder: &[u8], sender: &[u8]) -> Result<Answer, ToolError> {
    let genesis = need_genesis(ctx, ENTRY_NEEDS_CHAIN)?;
    let entry = hex::encode(sender_entry(&genesis, holder, sender));
    let mut out = Map::new();
    out.insert("holder".into(), json!(hex::encode(holder)));
    out.insert("sender".into(), json!(hex::encode(sender)));
    out.insert("genesis_hash".into(), json!(hex::encode(&genesis)));
    out.insert("entry".into(), json!(entry));
    if command == "block-entry" {
        out.insert("property".into(), json!(format!("block:funds:{entry}")));
        return Ok((OK, Value::Object(out), format!("Entry:    {entry}\nProperty: block:<kind>:{entry}\n")));
    }
    let (accept, refuse) = (format!("senders:accept:{entry}"), format!("senders:refuse:{entry}"));
    out.insert("accept_property".into(), json!(accept));
    out.insert("refuse_property".into(), json!(refuse));
    Ok((OK, Value::Object(out), format!("Entry:   {entry}\nAccept:  {accept}\nRefuse:  {refuse}\n")))
}

fn check(command: &str, v: &Params, client: &Client, chain: &str) -> Result<Answer, ToolError> {
    let (recipient, sender) = two(v, "recipient", "sender", chain)?;
    let (recipient, sender) = (hex::encode(recipient), hex::encode(sender));
    if command == "sender-list-check" {
        let j = client.get_or_fail(&format!("/api/v1/accounts/{recipient}/sender-list/check?sender={sender}"))?;
        let ok = j.get("accepted") == Some(&Value::Bool(true));
        let text = format!("{} ({}): {}\n", if ok { "ACCEPTED" } else { "REFUSED" }, text_of(&j, "mode"), text_of(&j, "reason"));
        return Ok((if ok { OK } else { REJECTED }, Value::Object(j), text));
    }
    let kind = if get(v, "type").is_empty() { "1" } else { get(v, "type") };
    if !kind.bytes().all(|c| c.is_ascii_digit()) {
        return Err(usage("the type is a transaction type number"));
    }
    let j = client.get_or_fail(&format!("/api/v1/accounts/{recipient}/block-lines/check?sender={sender}&type={kind}"))?;
    let blocked = j.get("blocked") == Some(&Value::Bool(true));
    let text = format!("{}{}\n", if blocked { "BLOCKED: " } else { "ARRIVES: " }, text_of(&j, "reason"));
    Ok((if blocked { REJECTED } else { OK }, Value::Object(j), text))
}

fn show(command: &str, v: &Params, client: &Client, context: Context, chain: &str) -> Result<Answer, ToolError> {
    let lists = command == "sender-list-show";
    let who = hex::encode(account(get(v, "account"), chain, &format!("not an address: {}", get(v, "account")), "")?);
    let (route, member) = if lists { ("sender-list?limit=2001", "entries") } else { ("block-lines?limit=2000", "lines") };
    let kinds: &[(&str, Kind)] = if lists { &[("list", Kind::Text), ("entry", Kind::Text)] } else { &[("action", Kind::Text), ("kind", Kind::Text), ("who", Kind::Text)] };
    let mut rows: Vec<Value> = Vec::new();
    let mut out: Map<String, Value> = Map::new();
    let mut after = String::new();
    for _ in 0..10 {
        let page = client.get_or_fail(&format!("/api/v1/accounts/{who}/{route}{}", if after.is_empty() { String::new() } else { format!("&after={after}") }))?;
        rows.extend(answered_rows(&page, member, kinds)?);
        if out.is_empty() {
            out = page.clone();
        }
        match page.get("next") {
            Some(Value::String(next)) => after = next.clone(),
            _ => break,
        }
    }
    out.insert(member.into(), Value::Array(rows.clone()));
    out.remove("next");
    if let Some(name) = v.get("--test") {
        let genesis = need_genesis(&context()?, ENTRY_NEEDS_CHAIN)?;
        let content = std::fs::read(name).map_err(|_| usage(format!("--test: cannot read {name}")))?;
        let holder = answered_holder(&out, "holder")?;
        let mut tested = Vec::new();
        for text in String::from_utf8_lossy(&content).split('\n').map(|x| x.trim_matches(|c| c == ' ' || c == '\t' || c == '\r')) {
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            let Ok(listed) = parse_account(text, chain, "") else {
                tested.push(json!({"address": text, "error": "not an address"}));
                continue;
            };
            let entry = hex::encode(sender_entry(&genesis, &holder, &listed.bytes()));
            let mine = |key: &str| rows.iter().filter_map(Value::as_object).filter(|r| r.get(key).and_then(Value::as_str) == Some(&entry)).cloned().collect::<Vec<_>>();
            if lists {
                let on: Vec<Option<String>> = mine("entry").iter().map(|r| r.get("list").and_then(Value::as_str).map(String::from)).collect();
                tested.push(json!({"address": text, "entry": entry, "on_accept_list": on.iter().any(|x| x.as_deref() == Some("accept")),
                                   "on_refuse_list": on.iter().any(|x| x.as_deref() != Some("accept"))}));
            } else {
                let lines: Vec<String> = mine("who").iter().map(|r| format!("{} {}", text_of(r, "action"), text_of(r, "kind"))).collect();
                tested.push(json!({"address": text, "entry": entry, "lines": lines}));
            }
        }
        out.insert("tested".into(), Value::Array(tested));
    }
    let out = Value::Object(out);
    let text = pretty(&out);
    Ok((OK, out, text))
}

fn storage_duty(v: &Params, client: &Client) -> Result<Answer, ToolError> {
    let mut node = get(v, "node").to_string();
    if let Some(named) = v.get("--node") {
        if !node.is_empty() && &node != named {
            return Err(usage("the node is named twice (an argument and --node)"));
        }
        node = named.clone();
    }
    if node.starts_with("ZNK_") {
        node = hex::encode(parse_key32(&node).map_err(|e| usage(format!("--node: {e}")))?);
    }
    if !node.is_empty() && !node.bytes().all(|c| c.is_ascii_digit()) && !is_hex(&node, 64) {
        return Err(usage(format!("--node must be a node id, its ZNK_ name or its key hash (64 hex): {node}")));
    }
    let j = Value::Object(client.get_or_fail(&format!("/api/v1/storage/duty{}", if node.is_empty() { String::new() } else { format!("?node={node}") }))?);
    let text = pretty(&j);
    Ok((OK, j, text))
}

/// What a cancel answered 405 is told (commands.md 12.6).
pub const CANCEL_AT_A_GATEWAY: &str = "this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080";

/// What the sender of a pending transaction signs to have one node drop it.
pub fn cancel_pending_digest(genesis_hash: &[u8], transaction_hash: &[u8], timestamp: i64) -> [u8; 32] {
    Sha3_256::new().chain_update(b"ZBC-CANCEL-v2").chain_update(genesis_hash).chain_update(transaction_hash).chain_update(timestamp.to_le_bytes()).finalize().into()
}

fn cancel_pending(v: &Params, client: &Client, context: Context, offline: bool, timestamp: i64) -> Result<Answer, ToolError> {
    let kp = KeyPair::from_hex(get(v, "sender_privkey")).map_err(|_| usage("sender_privkey must be 64 hex characters (a 32-byte private key)"))?;
    if !is_hex(get(v, "transaction_hash"), 64) {
        return Err(usage("transaction hash must be 64 hex characters"));
    }
    if offline {
        return Err(usage("cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction"));
    }
    let genesis = need_genesis(&context()?, "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")?;
    let tx_hash = get(v, "transaction_hash").to_lowercase();
    let digest = cancel_pending_digest(&genesis, &hex::decode(&tx_hash).unwrap(), timestamp);
    let signature = kp.sign(&digest);
    let (status, answer) = client.cancel_pending(&tx_hash, &signature, timestamp)?;
    let code = match status {
        200 => OK,
        404 => NOT_FOUND,
        403 => VERIFY_FAILED,
        s if s >= 500 => NODE_BUSY,
        _ => REJECTED,
    };
    let mut out = match &answer {
        Value::Object(m) => m.clone(),
        other => {
            let mut m = Map::new();
            m.insert("raw".into(), other.clone());
            m
        }
    };
    out.insert("http_code".into(), json!(status));
    out.insert("timestamp".into(), json!(timestamp));
    out.insert("digest".into(), json!(hex::encode(digest)));
    out.insert("signature".into(), json!(hex::encode(signature)));
    if status == 405 {
        // a gateway: the way out is named, in the answer and for a person on standard error
        out.insert("hint".into(), json!(CANCEL_AT_A_GATEWAY));
    }
    Ok((code, Value::Object(out), format!("Signed at: {timestamp}\nDigest:    {}\n{}\n", hex::encode(digest), dumps(&answer))))
}

fn registration_proof(v: &Params, context: Context) -> Result<Answer, ToolError> {
    let kind = get(v, "kind");
    if !matches!(kind, "gateway" | "relay") {
        return Err(usage(format!("kind must be gateway or relay, got \"{kind}\"")));
    }
    let owner = parse_account(get(v, "owner"), "", "").map_err(|e| usage(format!("owner: {e}")))?;
    let (domain, url, mut gateway) = (get(v, "domain"), get(v, "url"), get(v, "gateway_key").to_string());
    if !(1..=256).contains(&domain.len()) {
        return Err(usage("domain length must be 1-256"));
    }
    if !(1..=1024).contains(&url.len()) {
        return Err(usage("url length must be 1-1024"));
    }
    if kind == "gateway" && !gateway.is_empty() {
        return Err(usage("a gateway's registration names no gateway key: leave gateway_key empty"));
    }
    if kind == "relay" && gateway.is_empty() {
        return Err(usage("a relay's registration names the gateway it serves: give gateway_key"));
    }
    if kind == "relay" {
        gateway = hex::encode(parse_key32(&gateway).map_err(|e| usage(format!("gateway_key: {e}")))?);
    }
    let key_text = get(v, "registered_privkey");
    if key_text.is_empty() {
        return Err(usage(format!("the {kind} key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin")));
    }
    let kp = KeyPair::from_hex(key_text).map_err(|_| usage("registered_privkey: Private key must be 64 hex characters (32 bytes)"))?;
    let genesis = need_genesis(&context()?, "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1")?;
    let mut registration = Map::new();
    registration.insert(format!("{kind}_key"), json!(hex::encode(kp.public_key)));
    if kind == "relay" {
        registration.insert("gateway_key".into(), json!(gateway));
    }
    registration.insert("domain".into(), json!(domain));
    registration.insert("url".into(), json!(url));
    let def = command(&format!("register-{kind}")).ok_or_else(|| ToolError::new(INTERNAL, "no such registration"))?;
    let tag = registry_key_proof_kind(&def.command).map(|k| k.1).unwrap_or("");
    let params: Params = registration.iter().map(|(k, x)| (k.clone(), x.as_str().unwrap_or("").to_string())).collect();
    let bc = BodyContext { sender: Some(kp.clone()), ..Default::default() };
    let mut body = Vec::new();
    for f in def.body.iter().filter(|f| f.name != "key_proof") {
        body.extend(encode_field(f, &params, &bc)?);
    }
    let message = registry_key_proof_message(tag, &genesis, &owner.bytes(), &body);
    let proof = hex::encode(kp.sign(&message));
    registration.insert("key_proof".into(), json!(proof));
    let registration = Value::Object(registration);
    let out = json!({"success": true, "kind": kind, "tag": tag, "genesis_hash": hex::encode(&genesis), "owner": owner.display, "owner_account_hex": hex::encode(owner.bytes()),
                     "registered_key": hex::encode(kp.public_key), "signed_message_bytes": message.len(), "proof": proof, "registration": registration});
    let text = format!("Key proof:    {proof}\nRegistration: {}\n(the owner adds sender_privkey and sends it: zbc-cli register-{kind} --json-input)\n", dumps(&registration));
    Ok((OK, out, text))
}

// ---- the wallet's update notice --------------------------------------------------------------------

const NOTICE_FUTURE_SLACK: i128 = 600;
const MILLISECONDS_FROM: i128 = 100_000_000_000;

/// An account as its 64-hex key, from ZBC_..., 64 hex or 72 hex; "" when it is none of those.
fn publisher_key(text: Option<&Value>) -> String {
    let Some(Value::String(text)) = text else { return String::new() };
    if text.starts_with("ZBC_") {
        return public_key_of_address(text).map(hex::encode).unwrap_or_default();
    }
    let low = text.to_lowercase();
    let h = if low.len() == 72 && low.starts_with("00000000") { &low[8..] } else { &low[..] };
    if is_hex(h, 64) { h.to_string() } else { String::new() }
}

fn https_address(u: &str) -> bool {
    if u.chars().count() > 512 || !u.starts_with("https://") || !u.chars().all(|c| (0x21..0x7f).contains(&(c as u32)) && !"\"'\\<>`".contains(c)) {
        return false;
    }
    let rest = &u[8..];
    let host = rest.split(|c| c == '/' || c == '?' || c == '#').next().unwrap_or("");
    !matches!(rest.chars().next(), None | Some('/') | Some(':') | Some('@')) && !host.is_empty() && !host.contains('@')
}

/// A JSON integer, at any width that fits 128 bits; None for a fraction, an exponent, a text or true.
fn whole(v: Option<&Value>) -> Option<i128> {
    match v {
        Some(Value::Number(n)) => {
            let t = n.to_string();
            let d = t.strip_prefix('-').unwrap_or(&t);
            if !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) { t.parse().ok() } else { None }
        }
        _ => None,
    }
}

/// ("ok", the notice's fields), ("none", why) or ("refused", why): the newest wallet.release the publisher set on itself.
/// `answer` is a node's answer to the dataset question (None when it is no JSON), `now` the clock in Unix seconds.
pub fn check_wallet_notice(answer: Option<&Value>, publisher: &str, now: i64) -> (&'static str, Map<String, Value>) {
    fn why(verdict: &'static str, reason: String) -> (&'static str, Map<String, Value>) {
        let mut m = Map::new();
        m.insert("reason".into(), json!(reason));
        (verdict, m)
    }
    let refused = |reason: &str| why("refused", reason.to_string());
    let key = publisher_key(Some(&json!(publisher)));
    if key.is_empty() {
        return refused("the publisher is not an account address");
    }
    let mut one_row: Option<Value> = None;
    if let Some(Value::Object(m)) = answer {
        if m.contains_key("found") && !m.contains_key("datasets") {
            let Some(found) = m["found"].as_bool() else { return refused("the node's answer is not one row") };
            if found && !(publisher_key(m.get("setter")) == key && key == publisher_key(m.get("recipient"))) {
                let setter: String = match m.get("setter") {
                    Some(Value::String(s)) => s.chars().take(16).collect(),
                    Some(Value::Null) | None => String::new(),
                    Some(other) => other.to_string().chars().take(16).collect(),
                };
                return why("refused", format!("the node answered a row the publisher did not set on itself (setter {setter}…): not the publisher's notice"));
            }
            one_row = Some(json!({"datasets": if found { vec![Value::Object(m.clone())] } else { vec![] }}));
        }
    }
    let answer = one_row.as_ref().or(answer);
    let Some(rows) = answer.and_then(Value::as_object).and_then(|m| m.get("datasets")).and_then(Value::as_array) else {
        return refused("the node's answer holds no datasets list");
    };
    let value_of = |row: &Map<String, Value>| row.get("value").cloned().unwrap_or(json!(""));
    let (mut newest, mut tie, mut others): (Option<(&Map<String, Value>, i64)>, bool, usize) = (None, false, 0);
    for row in rows.iter().filter_map(Value::as_object) {
        if row.get("property").and_then(Value::as_str) != Some("wallet.release") {
            continue;
        }
        if publisher_key(row.get("setter")) != key {
            others += 1;
            continue;
        }
        let Some(height) = row.get("height").and_then(whole_of).filter(|h| *h >= 0) else { continue };
        match newest {
            Some((_, h)) if height < h => {}
            Some((n, h)) if height == h => {
                if value_of(row) != value_of(n) {
                    tie = true;
                }
            }
            _ => (newest, tie) = (Some((row, height)), false),
        }
    }
    let Some((newest, height)) = newest else {
        let ignored = if others > 0 { format!(" ({others} row(s) set by other accounts ignored)") } else { String::new() };
        return why("none", format!("no wallet.release set by the publisher{ignored}"));
    };
    if tie {
        return refused("two different notices set at one height");
    }
    let n: Option<Value> = newest.get("value").and_then(Value::as_str).and_then(read_json);
    let Some(Value::Object(n)) = n else { return refused("the notice is not a JSON object") };
    let field = |k: &str| n.get(k).and_then(Value::as_str).unwrap_or("\u{1}").to_string();
    let (version, sha256, url, sig) = (field("version"), field("sha256"), field("url"), field("sig"));
    let vb = version.as_bytes();
    let word = |c: &u8| c.is_ascii_alphanumeric() || b"._-".contains(c);
    if !((1..=32).contains(&vb.len()) && vb[0].is_ascii_alphanumeric() && vb.iter().all(word)) {
        return refused("the notice's version is not a version");
    }
    if !is_hex(&sha256, 64) {
        return refused("the notice's sha256 is not 64 hex");
    }
    if !https_address(&url) {
        return refused("the notice's url is not an https address");
    }
    let Some(published) = whole(n.get("published")).filter(|p| *p > 0) else { return refused("the notice's published is not a time") };
    if published >= MILLISECONDS_FROM {
        return refused("the notice's published time reads as milliseconds, not seconds");
    }
    if published > now as i128 + NOTICE_FUTURE_SLACK {
        return why("refused", format!("the notice is published {} s after this box's clock (more than 10 minutes ahead)", published - now as i128));
    }
    if !is_hex(&sig, 128) {
        return refused("the notice carries no signature");
    }
    let text = format!("ZBC-UPDATE-NOTICE-v1|{version}|{}|{url}|{published}", sha256.to_lowercase());
    if !ed25519_verify(text.as_bytes(), &hex::decode(&sig).unwrap(), &hex::decode(&key).unwrap()) {
        return refused("the notice's signature is not the publisher's");
    }
    let mut m = Map::new();
    m.insert("version".into(), json!(version));
    m.insert("sha256".into(), json!(sha256.to_lowercase()));
    m.insert("url".into(), json!(url));
    m.insert("published".into(), json!(published as i64));
    m.insert("height".into(), json!(height));
    ("ok", m)
}

fn verify_wallet_notice(v: &Params, now: i64) -> Result<Answer, ToolError> {
    let name = get(v, "answer_file");
    let raw = std::fs::read(name).map_err(|_| usage(format!("cannot read the answer file {name}")))?;
    if raw.len() > 16 * 1024 * 1024 {
        return Err(usage("the answer file is larger than 16 MiB"));
    }
    let answer: Option<Value> = String::from_utf8(raw).ok().and_then(|t| read_json(&t));
    let (verdict, fields) = check_wallet_notice(answer.as_ref(), get(v, "publisher"), now);
    let code = match verdict {
        "ok" => OK,
        "none" => NOT_FOUND,
        _ => VERIFY_FAILED,
    };
    let mut out = Map::new();
    out.insert("success".into(), json!(verdict == "ok"));
    out.insert("verdict".into(), json!(verdict));
    out.insert("exit_code".into(), json!(code));
    out.insert("error_class".into(), json!(error_class(code)));
    let line = if verdict == "ok" {
        format!("ok {} {} {} {} {}", text_of(&fields, "version"), text_of(&fields, "sha256"), text_of(&fields, "published"), text_of(&fields, "height"), text_of(&fields, "url"))
    } else {
        format!("{verdict} {}", text_of(&fields, "reason"))
    };
    out.extend(fields);
    Ok((code, Value::Object(out), format!("{line}\n")))
}

/// Run one command of spec/helpers.json. `context` gives the chain to sign for when the command needs it; `now` is the clock.
#[allow(clippy::too_many_arguments)]
pub fn run(command: &str, v: &Params, client: &Client, context: Context, offline: bool, chain: &str, timestamp: i64, now: i64) -> Result<Answer, ToolError> {
    match command {
        "sender-list-entry" | "block-entry" => {
            let (holder, sender) = two(v, "holder", "sender", chain)?;
            return entry(command, &context()?, &holder, &sender);
        }
        "registration-proof" => return registration_proof(v, context),
        "verify-wallet-notice" => return verify_wallet_notice(v, now),
        "cancel-pending" => return cancel_pending(v, client, context, offline, timestamp),
        _ => {}
    }
    if offline {
        return Err(usage(format!("{command} reads the node; it does not run --offline")));
    }
    match command {
        "sender-list-check" | "block-check" => check(command, v, client, chain),
        "sender-list-show" | "block-show" => show(command, v, client, context, chain),
        "storage-duty" => storage_duty(v, client),
        _ => Err(ToolError::new(INTERNAL, format!("no such helper: {command}"))),
    }
}
