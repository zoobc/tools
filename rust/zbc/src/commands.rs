// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! The commands of spec/commands.md whose body, recipient or answer a table row cannot say.
//!
//! `build` makes one transaction's parts; what a node has to say first is asked through the `Client` given, and offline (no
//! `Client`) nothing is asked. The refusals are those of the C++ tools, with their words.

use crate::address::{is_node_account_error, parse_account};
use crate::api::{read_json, whole_u64, Client};
use crate::body::{parse_integer, shown, Params};
use crate::encoding::is_hex;
use crate::errors::{longest_hex_run, note_typed, usage, without_typed_keys, ToolError, INTERNAL, NODE_BUSY, NOT_FOUND, REJECTED};
use crate::keys::KeyPair;
use crate::spec::TxDef;
use crate::transaction::{Escrow, SigningContext, Writer, SEND_ZBC};
use serde_json::{json, Map, Value};
use sha3::{Digest, Sha3_256};

pub const SETUP_ACCOUNT_DATASET: u32 = 3;
pub const REMOVE_ACCOUNT_DATASET: u32 = 259;

/// One transaction's parts. `fee`: what is paid when the caller gave no fee; None = the default fee.
#[derive(Debug, Clone, Default)]
pub struct Built {
    pub tx_type: u32,
    pub recipient: Vec<u8>,
    pub body: Vec<u8>,
    pub extra: Map<String, Value>,
    pub escrow: Option<Escrow>,
    pub fee: Option<i64>,
    /// The default fee is paid so many times (one per line, payment or voucher).
    pub fee_times: i64,
}

impl Built {
    pub fn new(tx_type: u32, recipient: Vec<u8>, body: Vec<u8>) -> Built {
        Built { tx_type, recipient, body, extra: Map::new(), escrow: None, fee: None, fee_times: 1 }
    }
    fn with(mut self, extra: Value) -> Built {
        if let Value::Object(m) = extra {
            self.extra = m;
        }
        self
    }
}

// ---- what several commands share -------------------------------------------------------------------

/// The typed account of an address in any form; a node's name and anything else are a usage error.
pub(crate) fn account(text: &str, chain: &str, refusal: &str, role: &str) -> Result<Vec<u8>, ToolError> {
    match parse_account(text, chain, role) {
        Ok(p) => Ok(p.bytes()),
        Err(e) if is_node_account_error(&e) => Err(usage(e)),
        Err(_) => Err(usage(refusal)),
    }
}

fn whole(text: &str, name: &str, least: i64, most: i64) -> Result<i64, ToolError> {
    let n = parse_integer(text, "int64", name)?;
    if text.starts_with('-') && least >= 0 {
        // the minus, not the value: -0 too (cli-contract.md 7)
        return Err(usage(format!("{name} must not be negative, got: {text}")));
    }
    if n < least || n > most {
        return Err(usage(format!("{name} must be between {least} and {most}")));
    }
    Ok(n)
}

fn str8(b: &[u8]) -> Vec<u8> {
    Writer::new().u8(b.len() as u8).bytes(b).finish()
}

fn str16(b: &[u8]) -> Vec<u8> {
    Writer::new().u16(b.len() as u16).bytes(b).finish()
}

fn str32(b: &[u8]) -> Vec<u8> {
    Writer::new().u32(b.len() as u32).bytes(b).finish()
}

fn printable(s: &str) -> bool {
    s.chars().all(|c| (0x20..=0x7e).contains(&(c as u32)))
}

pub(crate) fn need_genesis(ctx: &SigningContext, words: &str) -> Result<Vec<u8>, ToolError> {
    if ctx.version != 2 || ctx.genesis_hash.len() != 32 {
        return Err(usage(words));
    }
    Ok(ctx.genesis_hash.clone())
}

fn get<'a>(v: &'a Params, k: &str) -> &'a str {
    v.get(k).map(String::as_str).unwrap_or("")
}

fn hex_of(v: Option<&Value>) -> Vec<u8> {
    match v {
        Some(Value::String(s)) if is_hex(s, 0) => hex::decode(s).unwrap_or_default(),
        _ => Vec::new(),
    }
}

// ---- what a node's answer holds (spec/commands.md, the preface) -------------------------------------

/// The kind a member of a node's answer has to be of.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    /// A JSON integer from -2^63 to 2^63 - 1: never a text, a fraction or true.
    Whole,
    TrueOrFalse,
}

/// A whole number of a node's answer: a JSON integer of 64 bits, and nothing else.
pub fn whole_of(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => {
            let text = n.to_string();
            if text.strip_prefix('-').unwrap_or(&text).bytes().all(|c| c.is_ascii_digit()) { text.parse().ok() } else { None }
        }
        _ => None,
    }
}

/// Whether the members of a node's answer are of the kinds the node writes. A member that is not there says nothing. What a
/// command signs is read from an answer only when this holds: nothing is cut to fit.
pub fn of_kinds(row: &Map<String, Value>, kinds: &[(&str, Kind)]) -> bool {
    kinds.iter().all(|(name, kind)| match (row.get(*name), kind) {
        (None, _) => true,
        (Some(x), Kind::Text) => x.is_string(),
        (Some(x), Kind::Whole) => whole_of(x).is_some(),
        (Some(x), Kind::TrueOrFalse) => x.is_boolean(),
    })
}

/// The rows of one page of a list: objects whose members are of these kinds (null, or not there: no rows).
pub fn answered_rows(page: &Map<String, Value>, name: &str, kinds: &[(&str, Kind)]) -> Result<Vec<Value>, ToolError> {
    match page.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(rows)) if rows.iter().all(|row| row.as_object().is_some_and(|row| of_kinds(row, kinds))) => Ok(rows.clone()),
        _ => Err(no_answer("list")),
    }
}

fn no_answer(about: &str) -> ToolError {
    ToolError::new(INTERNAL, format!("the node's answer about the {about} is not the expected JSON"))
}

/// The fee a node names for a claim (4.2) or a reply (5): the first of `members` its answer holds, a whole number a fee can
/// be, 0 to 2^63 - 1. Anything else is no answer, and nothing is signed with it.
pub fn named_fee(answer: &Map<String, Value>, members: &[&str], about: &str) -> Result<i64, ToolError> {
    members.iter().find_map(|m| answer.get(*m)).and_then(whole_of).filter(|fee| *fee >= 0).ok_or_else(|| no_answer(about))
}

/// The account a node's answer names as the holder of a list, in hex. An entry made for another holder does nothing and looks
/// as if it did.
pub fn answered_holder(answer: &Map<String, Value>, name: &str) -> Result<Vec<u8>, ToolError> {
    match answer.get(name) {
        // 1 to 255 bytes: its length is one byte in the entry's hash
        Some(Value::String(h)) if (2..=510).contains(&h.len()) && is_hex(h, 0) => Ok(hex::decode(h).unwrap_or_default()),
        _ => Err(no_answer("list")),
    }
}

// ---- small checks of generic commands (spec/commands.md 1) -----------------------------------------

/// What a row does not say: an order's expiry lies ahead, an on-chain path begins with /, a spending limit has its window.
pub fn check_values(command: &str, params: &Params, timestamp: i64) -> Result<(), ToolError> {
    if matches!(command, "swap-create" | "order-place" | "place-stop-order") {
        let number = |k: &str| get(params, k).parse::<i128>().unwrap_or(0);
        let expiry = number("expiry");
        let market = command == "order-place" && number("flags") & 1 == 1; // a market order never rests: its expiry does nothing
        if expiry != 0 && expiry <= timestamp as i128 && !market {
            return Err(usage(format!("expiry {expiry} is not after the transaction's time {timestamp}: it is a Unix time in seconds (for example now + 3600), 0 = until cancelled")));
        }
    }
    if matches!(command, "dfs-create-file" | "dfs-update-file" | "dfs-delete-file") && !get(params, "path").starts_with('/') {
        return Err(usage("path must start with /"));
    }
    let number = |k: &str| get(params, k).parse::<i128>().unwrap_or(0);
    if command == "set-member-permissions" && number("spend_limit") > 0 && number("period_blocks") == 0 {
        return Err(usage("period_blocks is required with a spend_limit"));
    }
    Ok(())
}

// ---- batches from a file (3) -----------------------------------------------------------------------

/// How many lines one transaction of a batch command carries.
pub fn batch_max(command: &str) -> usize {
    if command == "transfer-token-batch" { 32 } else { 25 }
}
pub const BATCH_MAX_LINES: usize = 10000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchAction {
    pub line: usize,
    pub token: i64,
    pub recipient: Vec<u8>,
    pub amount: i64,
}

/// A spreadsheet puts double quotes around a field: one pair around a field of two characters or more is taken off.
fn unquoted(field: &str) -> &str {
    if field.len() > 1 && field.starts_with('"') && field.ends_with('"') { &field[1..field.len() - 1] } else { field }
}

/// A blank parts two fields: a private key with a blank in it (pasted from a wrapped line) is two of them, each too short to be
/// known as one. True when the line holds a run of 48 or more hex characters that only its blanks and tabs break.
fn blank_breaks_a_key(line: &str) -> bool {
    let joined: String = line.chars().filter(|c| !matches!(c, ' ' | '\t')).collect();
    longest_hex_run(&joined) > longest_hex_run(line)
}

/// Every line of the file, checked: a bad line is a usage error that names it, and nothing is sent. A line counts as typed:
/// what may be a key in it, in whatever column, is not repeated. A list saved by a spreadsheet is read as it is: the
/// byte-order mark at the start of the file is dropped, and one pair of double quotes around a field.
pub fn read_batch(command: &str, name: &str, content: &[u8], chain: &str) -> Result<Vec<BatchAction>, ToolError> {
    let tokens = command == "transfer-token-batch";
    let form = if tokens { "expected token_id,recipient,amount" } else { "expected recipient,amount" };
    let mut acts: Vec<BatchAction> = Vec::new();
    let text = String::from_utf8_lossy(content.strip_prefix(b"\xef\xbb\xbf").unwrap_or(content));
    for (i, raw) in text.split('\n').enumerate() {
        let n = i + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw).trim_start_matches(|c| c == ' ' || c == '\t');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        note_typed(line);
        let f: Vec<&str> = line.split(|c| c == ',' || c == '\t' || c == ' ').filter(|x| !x.is_empty()).map(unquoted).collect();
        let read = || -> Result<BatchAction, ToolError> {
            if f.len() != if tokens { 3 } else { 2 } {
                return Err(usage(format!("{form} ({} fields given)", f.len())));
            }
            let token = if tokens { parse_integer(f[0], "int64", "token_id")? } else { 0 };
            if tokens && token == 0 {
                return Err(usage("token_id 0 is ZBC: use send-zbc-batch"));
            }
            let to = if tokens { f[1] } else { f[0] };
            let recipient = account(to, chain, &format!("invalid recipient {to}"), "recipient")?;
            let amount = whole(f[f.len() - 1], "amount", 0, i64::MAX)?;
            if amount <= 0 {
                return Err(usage("amount must be > 0"));
            }
            Ok(BatchAction { line: n, token, recipient, amount })
        };
        acts.push(read().map_err(|e| {
            // only where a line is refused: a good line is never refused for its run of hex characters
            let why = if blank_breaks_a_key(line) {
                format!("{form}; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key")
            } else {
                without_typed_keys(&e.message)
            };
            usage(format!("{name} line {n}: {why}"))
        })?);
        if acts.len() > BATCH_MAX_LINES {
            return Err(usage(format!("{name}: more than {BATCH_MAX_LINES} lines; split the file")));
        }
    }
    if acts.is_empty() {
        return Err(usage(format!("{name}: no {} in the file", if tokens { "transfers" } else { "payments" })));
    }
    Ok(acts)
}

pub fn batch_body(command: &str, acts: &[BatchAction]) -> Vec<u8> {
    let mut w = Writer::new().u16(acts.len() as u16);
    for a in acts {
        if command == "transfer-token-batch" {
            w = w.i64(a.token);
        }
        w = w.bytes(&str8(&a.recipient)).i64(a.amount);
    }
    w.finish()
}

// ---- vouchers (4) ---------------------------------------------------------------------------------

pub const VOUCHER_MIN_AMOUNT: i64 = 10000000;
pub const VOUCHER_CREATE: u32 = 63;
pub const VOUCHER_CLAIM: u32 = 64;

/// A voucher's QR text. Whoever holds it can claim the voucher: it is a private key.
pub fn voucher_qr(genesis_hash: &[u8], seed: &[u8]) -> String {
    format!("ZBCV1:{}:{}", hex::encode(&genesis_hash[..4]), hex::encode(seed)).to_uppercase()
}

/// (the first 8 hex digits of the voucher's chain, the claim key's seed); a usage error that repeats nothing of the text.
pub fn parse_voucher_qr(text: &str) -> Result<(String, Vec<u8>), ToolError> {
    let low = text.to_lowercase();
    let lower_hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    let parts: Vec<&str> = low.split(':').collect();
    if parts.len() != 3 || parts[0] != "zbcv1" || !lower_hex(parts[1], 8) || !lower_hex(parts[2], 64) {
        return Err(usage("not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)"));
    }
    Ok((parts[1].to_string(), hex::decode(parts[2]).unwrap()))
}

/// `entries`: each voucher's claim key (32 bytes, public) and amount.
pub fn voucher_create_body(lifetime_blocks: u32, token_id: i64, entries: &[(Vec<u8>, i64)]) -> Vec<u8> {
    let mut w = Writer::new().u32(lifetime_blocks).u16(entries.len() as u16);
    if token_id != 0 {
        w = w.i64(token_id);
    }
    for (key, amount) in entries {
        w = w.bytes(key).i64(*amount);
    }
    w.finish()
}

pub fn check_voucher_amount(amount: i64, token_id: i64) -> Result<(), ToolError> {
    if token_id != 0 && amount <= 0 {
        return Err(usage("amount: a token voucher holds at least one step of its token"));
    }
    if token_id == 0 && amount < VOUCHER_MIN_AMOUNT {
        return Err(usage(format!("amount: a voucher holds at least {VOUCHER_MIN_AMOUNT} units (0.1 ZBC)")));
    }
    Ok(())
}

/// The vouchers under a claim key a claim can be sent for now, in the node's order (open ones come first).
pub fn open_vouchers(client: &Client, claim_key: &[u8], create_tx_id: &str) -> Result<Vec<Map<String, Value>>, ToolError> {
    let mut found: Vec<Map<String, Value>> = Vec::new();
    let (mut why, mut listed, mut cursor) = (String::new(), 0usize, String::new());
    for _ in 0..100 {
        let after = if cursor.is_empty() { String::new() } else { format!("&cursor={cursor}") };
        let (status, j) = client.get_json(&format!("/api/v1/vouchers/{}?limit=1000{after}", hex::encode(claim_key)), false)?;
        if status == 404 {
            return Err(ToolError::new(NOT_FOUND, "no voucher is held under this claim key (never made, or finished and forgotten)"));
        }
        if status != 200 {
            return Err(ToolError::new(if status >= 500 { NODE_BUSY } else { REJECTED }, format!("the node answered HTTP {status} for the voucher")));
        }
        let unexpected = || no_answer("voucher");
        let j = j.ok_or_else(unexpected)?;
        let vouchers = j.get("vouchers").and_then(Value::as_array).ok_or_else(unexpected)?;
        let mut past_open = false;
        for c in vouchers {
            // every voucher of the list, also one that is not claimed: an answer is of its kind or it is none
            let c = c.as_object().ok_or_else(unexpected)?;
            let kinds = [("create_tx_id", Kind::Text), ("status", Kind::Text), ("why_not", Kind::Text), ("claimable", Kind::TrueOrFalse), ("blocks_left", Kind::Whole),
                         ("amount", Kind::Whole), ("claim_yield", Kind::Whole)];
            let id = c.get("create_tx_id").and_then(Value::as_str).unwrap_or("");
            if !of_kinds(c, &kinds) || parse_integer(id, "int64", "create_tx_id").is_err() {
                return Err(unexpected());
            }
            listed += 1;
            let text = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("");
            if !(text("status") == "open" && c.get("blocks_left").and_then(whole_of).unwrap_or(0) > 0) {
                past_open = true;
            }
            if !create_tx_id.is_empty() && id != create_tx_id {
                continue;
            }
            if c.get("claimable") == Some(&Value::Bool(true)) {
                found.push(c.clone());
            } else if why.is_empty() {
                why = [text("why_not"), text("status"), "not claimable"].into_iter().find(|w| !w.is_empty()).unwrap_or("").to_string();
            }
        }
        let next = j.get("next_cursor").and_then(Value::as_str);
        let enough = if create_tx_id.is_empty() { past_open } else { !found.is_empty() };
        let Some(next) = next.filter(|_| !enough) else { break };
        cursor = next.to_string();
        if !cursor.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c) || c == b'.' || c == b'-') {
            return Err(ToolError::new(INTERNAL, "the node's page cursor is not the expected text"));
        }
    }
    if found.is_empty() {
        if !create_tx_id.is_empty() {
            return Err(ToolError::new(REJECTED, format!("the voucher cannot be claimed now: {}", if why.is_empty() { "no voucher of that creation under this key" } else { &why })));
        }
        let first = if why.is_empty() { String::new() } else { format!("; the first: {why}") };
        return Err(ToolError::new(REJECTED, format!("no voucher under this claim key can be claimed now ({listed} listed{first})")));
    }
    Ok(found)
}

// ---- sender lists and blocking lines (10, 11) ------------------------------------------------------

/// The hash that stands for `sender` on the lists of `holder`, on one chain only.
pub fn sender_entry(genesis_hash: &[u8], holder: &[u8], sender: &[u8]) -> [u8; 32] {
    Sha3_256::new().chain_update(b"ZBC-SENDERS-1").chain_update(genesis_hash).chain_update(str8(holder)).chain_update(str8(sender)).finalize().into()
}

pub const ENTRY_NEEDS_CHAIN: &str = "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)";

/// An entry as the remove commands take it: 64 lower-case hex characters.
fn is_entry(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Whose list the key writes: --holder, else the node's answer for the key's account (its group for a member), else its own.
pub fn list_holder(v: &Params, sender: &KeyPair, chain: &str, client: Option<&Client>) -> Result<Vec<u8>, ToolError> {
    if let Some(h) = v.get("--holder") {
        return account(h, chain, "--holder is not an address", "");
    }
    let Some(client) = client else { return Ok(sender.account_bytes()) };
    let me = hex::encode(sender.account_bytes());
    let answer = client.get_or_fail(&format!("/api/v1/sender-list/entry?holder={me}&sender={me}"))?;
    // a node without the member: the key's own account; a member of another kind is no answer
    if answer.contains_key("list_holder") { answered_holder(&answer, "list_holder") } else { Ok(sender.account_bytes()) }
}

fn sender_list(command: &str, v: &Params, sender: &KeyPair, ctx: &SigningContext, chain: &str, client: Option<&Client>) -> Result<Built, ToolError> {
    if command == "sender-list-mode" {
        let mode = get(v, "mode");
        if !matches!(mode, "accept" | "refuse" | "off") {
            return Err(usage("the mode is accept, refuse or off"));
        }
        let off = mode == "off";
        let body = [str32(b"senders:mode"), str32(if off { b"" } else { mode.as_bytes() })].concat();
        return Ok(Built::new(if off { REMOVE_ACCOUNT_DATASET } else { SETUP_ACCOUNT_DATASET }, Vec::new(), body).with(json!({"property": "senders:mode", "mode": mode})));
    }
    let (which, who) = (get(v, "list"), get(v, "sender"));
    if !matches!(which, "accept" | "refuse") {
        return Err(usage("the list is accept or refuse"));
    }
    let mut extra = Map::new();
    extra.insert("list".into(), json!(which));
    let entry = if command == "sender-list-remove" && is_entry(who) {
        who.to_string()
    } else {
        let listed = account(who, chain, &format!("not an address (any format the chain holds), nor a 64-hex entry: {who}"), "")?;
        let holder = list_holder(v, sender, chain, client)?;
        extra.insert("holder".into(), json!(hex::encode(&holder)));
        hex::encode(sender_entry(&need_genesis(ctx, ENTRY_NEEDS_CHAIN)?, &holder, &listed))
    };
    let prop = format!("senders:{which}:{entry}");
    extra.insert("entry".into(), json!(entry));
    extra.insert("property".into(), json!(prop));
    let mut b = Built::new(if command == "sender-list-add" { SETUP_ACCOUNT_DATASET } else { REMOVE_ACCOUNT_DATASET }, Vec::new(), [str32(prop.as_bytes()), str32(b"")].concat());
    b.extra = extra;
    Ok(b)
}

pub const BLOCK_KINDS: [&str; 12] = ["everything", "funds", "tokens", "messages", "games", "trading", "records", "escrows", "requests", "nodes", "bridge", "governance"];
pub const BLOCK_MAX_LINES: usize = 32;
pub const SET_BLOCK_LINES: u32 = 66;

fn block_lines(command: &str, v: &Params, sender: &KeyPair, ctx: &SigningContext, chain: &str, client: Option<&Client>) -> Result<Built, ToolError> {
    let setting = command == "block-set";
    let mut holder: Option<Vec<u8>> = None;
    let mut lines: Vec<(u8, u8, u8, Vec<u8>)> = Vec::new();
    let mut about: Vec<Value> = Vec::new();
    for part in get(v, "lines").split(',') {
        let mut w: Vec<&str> = part.split_whitespace().collect();
        if w.is_empty() {
            continue;
        }
        let (op, op_name);
        if setting {
            if w.len() != 3 || !matches!(w[0], "block" | "allow") {
                return Err(usage(format!("a line is \"block|allow <kind|everything> <everybody|me|address>\": {part}")));
            }
            (op, op_name) = (if w[0] == "block" { 1u8 } else { 2u8 }, w[0]);
            w.remove(0);
        } else {
            if w.len() != 2 {
                return Err(usage(format!("a removal is \"<kind|everything> <everybody|me|address|64-hex entry>\": {part}")));
            }
            (op, op_name) = (0u8, "remove");
        }
        let (kind_name, who) = (w[0], w[1]);
        let Some(kind) = BLOCK_KINDS.iter().position(|k| *k == kind_name) else {
            return Err(usage(format!("the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: {kind_name}")));
        };
        let (mut code, mut entry, mut text) = (2u8, Vec::new(), String::new());
        if who == "everybody" {
            (code, text) = (0, "*".into());
        } else if who == "me" {
            (code, text) = (1, "me".into());
        } else if !setting && is_entry(who) {
            entry = hex::decode(who).unwrap();
        } else {
            let listed = account(who, chain, &format!("not everybody, me, an address (any format the chain holds){}: {who}", if setting { "" } else { " nor a 64-hex entry" }), "")?;
            if holder.is_none() {
                holder = Some(list_holder(v, sender, chain, client)?);
            }
            entry = sender_entry(&need_genesis(ctx, ENTRY_NEEDS_CHAIN)?, holder.as_ref().unwrap(), &listed).to_vec();
        }
        if text.is_empty() {
            text = hex::encode(&entry);
        }
        about.push(json!({"op": op_name, "kind": kind_name, "property": format!("block:{kind_name}:{text}")}));
        lines.push((op, kind as u8, code, entry));
    }
    let refuse = |why: String| usage(format!("SetBlockLines: {why} (rule block_lines)"));
    if !(1..=BLOCK_MAX_LINES).contains(&lines.len()) {
        return Err(refuse(format!("a body carries 1 to {BLOCK_MAX_LINES} lines, not {}", lines.len())));
    }
    for (i, (op, kind, code, entry)) in lines.iter().enumerate() {
        if *code == 1 && *kind == 0 {
            return Err(refuse(format!("line {i}: an account cannot block itself from sending everything")));
        }
        if *code == 1 && *op == 2 {
            return Err(refuse(format!("line {i}: a line about the account's own sending only blocks")));
        }
        if lines[..i].iter().any(|x| x.1 == *kind && x.2 == *code && x.3 == *entry) {
            return Err(refuse(format!("line {i}: the body already names this line")));
        }
    }
    let mut w = Writer::new().u8(lines.len() as u8);
    for (op, kind, code, entry) in &lines {
        w = w.u8(*op).u8(*kind).u8(*code).bytes(entry);
    }
    let mut b = Built::new(SET_BLOCK_LINES, Vec::new(), w.finish()).with(json!({"lines": about}));
    b.fee_times = lines.len() as i64;
    Ok(b)
}

// ---- escrow requests (6) ---------------------------------------------------------------------------

pub const DECLINE_REASON_MAX: usize = 512;

/// A bare legacy key is the ZBC account with that key.
fn typed(who: Vec<u8>) -> Vec<u8> {
    if who.len() == 32 { [&[0u8; 4][..], &who[..]].concat() } else { who }
}

/// The other side of a decline, read from the node: an open request's row, else the sender of the transaction named.
fn counterparty(client: &Client, target_id: i64, target: &str, me: &[u8]) -> Result<Vec<u8>, ToolError> {
    let ask = if target == "escrow" {
        "name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)".to_string()
    } else {
        format!("name the counterparty as the 5th argument: the requester's address, the account that sent escrow request {target_id} (its requester_address on \
                 /api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told")
    };
    if target == "request" {
        let (status, j) = client.get_json(&format!("/api/v1/escrow_requests?address={}", hex::encode(me)), true)?;
        if let (200, Some(rows)) = (status, j.as_ref().and_then(|j| j.get("escrow_requests")).and_then(Value::as_array)) {
            for row in rows.iter().filter_map(Value::as_object) {
                let who = typed(hex_of(row.get("requester_address")));
                if row.get("id_str").and_then(Value::as_str) == Some(&target_id.to_string()) && who.len() == 36 {
                    return Ok(who);
                }
            }
        }
    }
    let (status, j) = client.get_json(&format!("/api/v1/transactions/{target_id}"), true)?;
    if status == 0 {
        return Err(usage(format!("cannot reach the node at {} to read {target} {target_id} (who to tell): {ask}", client.api)));
    }
    if status != 200 {
        return Err(usage(format!("the node lists no open escrow request {target_id} of yours and answered HTTP {status} for its transaction (a node keeps a transaction for about a day): {ask}")));
    }
    let m = j.as_ref().and_then(Value::as_object);
    let is_request = m.and_then(|m| m.get("transaction_type")).and_then(whole_u64) == Some(260);
    let Some(m) = m.filter(|m| m.contains_key("sender_account_address") && (target != "request" || is_request)) else {
        return Err(usage(format!("transaction {target_id} on the node is not {}: {ask}", if target == "escrow" { "an escrowed transaction" } else { "an escrow request" })));
    };
    let who = typed(hex_of(m.get("sender_account_address")));
    if who.len() != 36 {
        return Err(usage(format!("the node's transaction {target_id} names no sender: {ask}")));
    }
    Ok(who)
}

fn refuses_escrow(client: &Client, who: &[u8]) -> Result<bool, ToolError> {
    let (status, j) = client.get_json(&format!("/api/v1/accounts/{}", hex::encode(who)), true)?;
    let policy = if status == 200 { j.as_ref().and_then(Value::as_object).and_then(|m| m.get("transact_policy")).and_then(whole_u64) } else { None };
    Ok(policy.is_some_and(|p| p >> 5 & 1 == 1))
}

fn decline(v: &Params, sender: &KeyPair, chain: &str, client: Option<&Client>) -> Result<Built, ToolError> {
    let target_id = parse_integer(get(v, "target_id"), "int64", "target_id")?;
    let reason = get(v, "reason").as_bytes();
    let target = if get(v, "target").is_empty() { "request" } else { get(v, "target") };
    let who = get(v, "counterparty");
    if !matches!(target, "request" | "escrow") {
        return Err(usage("target must be 'request' or 'escrow'"));
    }
    if reason.len() > DECLINE_REASON_MAX {
        return Err(usage(format!("reason is longer than {DECLINE_REASON_MAX} bytes")));
    }
    let mut body = Writer::new().i64(target_id).bytes(&str16(reason));
    if target == "escrow" {
        body = body.u8(1);
    }
    let (mut recipient, mut note) = (Vec::new(), String::new());
    if who == "-" {
        note = "left empty on purpose: the other side is not told".into();
    } else if !who.is_empty() {
        recipient = account(who, chain, "invalid counterparty address", "recipient")?;
    } else if let Some(client) = client {
        recipient = counterparty(client, target_id, target, &sender.account_bytes())?;
        if refuses_escrow(client, &recipient)? {
            note = format!("left empty: {} refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused", hex::encode(&recipient));
            recipient = Vec::new();
        }
    } else {
        note = "--offline: the other side is not told; name it as the counterparty to tell it".into();
    }
    let mut extra = Map::new();
    extra.insert("target_id".into(), json!(target_id.to_string()));
    extra.insert("target".into(), json!(target));
    extra.insert("recipient".into(), json!(hex::encode(&recipient)));
    if !note.is_empty() {
        extra.insert("recipient_note".into(), json!(note));
    }
    let mut b = Built::new(516, recipient, body.finish());
    b.extra = extra;
    Ok(b)
}

fn fund_request(v: &Params, sender: &KeyPair, client: Option<&Client>, escrow_given: bool) -> Result<Built, ToolError> {
    let (request_id, me) = (parse_integer(get(v, "request_id"), "int64", "request_id")?, sender.address());
    if escrow_given {
        return Err(usage("--escrow-* options are not used: the request fixes the escrow terms"));
    }
    let route = format!("/api/v1/escrow_requests?address={me}");
    let rows: Vec<Value> = if let Some(name) = v.get("--request") {
        // the node's answer, or one row of it, saved to a file
        let raw = std::fs::read(name).map_err(|_| usage(format!("--request: cannot read {name}")))?;
        let j: Option<Value> = String::from_utf8(raw).ok().and_then(|t| read_json(&t));
        let rows = match j {
            Some(Value::Object(m)) if !m.contains_key("escrow_requests") => Some(vec![Value::Object(m)]),
            Some(Value::Object(m)) => m.get("escrow_requests").and_then(Value::as_array).cloned(),
            Some(Value::Array(a)) => Some(a),
            _ => None,
        };
        rows.ok_or_else(|| usage(format!("--request: {name} holds no escrow request (GET {route})")))?
    } else if let Some(client) = client {
        let (status, j) = client.get_json(&route, false)?;
        if status != 200 {
            return Err(ToolError::new(if status >= 500 { NODE_BUSY } else { REJECTED }, format!("the node answered HTTP {status} for the escrow requests")));
        }
        j.as_ref().and_then(|j| j.get("escrow_requests")).and_then(Value::as_array).cloned()
            .ok_or_else(|| ToolError::new(INTERNAL, "unexpected escrow_requests answer from the node"))?
    } else {
        return Err(usage(format!("fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET {route} (or run it without --offline)")));
    };
    let id = request_id.to_string();
    let Some(row) = rows.iter().filter_map(Value::as_object).find(|r| r.get("id_str").and_then(Value::as_str) == Some(&id)) else {
        return Err(ToolError::new(NOT_FOUND, format!("no escrow request {request_id} names {me} as the payer")));
    };
    let incomplete = || ToolError::new(INTERNAL, format!("the node's escrow request {request_id} is incomplete"));
    let kinds = [("status_name", Kind::Text), ("requester_address", Kind::Text), ("approver_address", Kind::Text), ("proposed_amount", Kind::Whole), ("commission", Kind::Whole),
                 ("timeout", Kind::Whole), ("instruction_hex", Kind::Text), ("instruction", Kind::Text)];
    if !of_kinds(row, &kinds) {
        return Err(incomplete());
    }
    let text = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or("");
    let number = |k: &str| row.get(k).and_then(whole_of).unwrap_or(0);
    if text("status_name") != "pending" {
        return Err(ToolError::new(REJECTED, format!("escrow request {request_id} is {}, not pending", text("status_name"))));
    }
    let (requester, approver) = (typed(hex_of(row.get("requester_address"))), hex_of(row.get("approver_address")));
    let (amount, commission, timeout, sealed) = (number("proposed_amount"), number("commission"), number("timeout"), text("instruction_hex"));
    if requester.is_empty() || approver.is_empty() || amount <= 0 || commission < 0 || timeout < 0 || !is_hex(sealed, 0) {
        return Err(incomplete());
    }
    // the hex of UTF-8 bytes: a payload cannot carry anything else
    let instruction = if sealed.is_empty() { text("instruction").to_string() } else { String::from_utf8(hex::decode(sealed).unwrap_or_default()).map_err(|_| incomplete())? };
    let escrow = Escrow { approver: String::new(), commission, timeout, instruction, approver_bytes: approver, escrow_request_id: request_id };
    let mut b = Built::new(SEND_ZBC, requester, amount.to_le_bytes().to_vec())
        .with(json!({"escrow_request_id": id, "amount": row["proposed_amount"], "requester": row["requester_address"]}));
    b.escrow = Some(escrow);
    Ok(b)
}

// ---- an escrow approved by a fact (7) ----------------------------------------------------------------

fn escrow_fact(v: &Params, chain: &str) -> Result<Built, ToolError> {
    let refuse = |why: &str| usage(format!("ApproveEscrowWhen: {why}"));
    let escrow_hash = hex::decode(get(v, "escrow_hash")).map_err(|_| usage("escrow_hash must be 64 hex characters (32 bytes)"))?;
    let until = parse_integer(get(v, "until_height"), "uint32", "until_height")? as u32;
    let (fact, a, b, c, d) = (get(v, "fact"), get(v, "a"), get(v, "b"), get(v, "c"), get(v, "d"));
    let (mut fields, mut height, mut least) = (Vec::new(), 0i64, 0i64);
    let code = match fact {
        "height" => {
            height = whole(a, "height", 0, u32::MAX as i64)?;
            fields = (height as u32).to_le_bytes().to_vec();
            1
        }
        "event" => 2,
        "app" => {
            // the arguments are read in their order, as the C++ tool reads them: with two faults the first one speaks
            let app_id = parse_integer(a, "int64", "app_id")?;
            let winner = if b.is_empty() { Vec::new() } else { account(b, chain, "invalid winner", "")? };
            fields = Writer::new().i64(app_id).bytes(&str8(&winner)).finish();
            3
        }
        "payment" => {
            let token_id = parse_integer(a, "int64", "token_id")?;
            least = whole(b, "b", 0, i64::MAX)?;
            fields = Writer::new().i64(token_id).i64(least)
                .bytes(&str8(&account(c, chain, "invalid payer", "")?)).bytes(&str8(&account(d, chain, "invalid payee", "")?)).finish();
            4
        }
        "escrow" => {
            if !is_hex(a, 64) {
                return Err(usage("the other escrow's hash must be 64 hex characters"));
            }
            fields = hex::decode(a).unwrap();
            5
        }
        _ => return Err(usage("fact must be height, event, app, payment or escrow")),
    };
    if until == 0 {
        return Err(refuse("until_height is the last block the trigger waits in, above 0"));
    }
    if fact == "height" && height == 0 {
        return Err(refuse("fact 1 names a height above 0"));
    }
    if fact == "event" {
        let (event_id, value) = (a.as_bytes(), b.as_bytes());
        if !(1..=128).contains(&event_id.len()) {
            return Err(refuse("fact 2: the event id is 1 to 128 bytes"));
        }
        if value.len() > 128 {
            return Err(refuse("fact 2: the value is at most 128 bytes"));
        }
        if !(printable(a) && printable(b)) {
            return Err(refuse("fact 2: the event id and the value are printable ASCII (0x20-0x7e)"));
        }
        fields = [str8(event_id), str8(value)].concat();
    }
    if fact == "payment" && least == 0 {
        return Err(refuse("fact 4: the payment's least amount is above 0"));
    }
    if fact == "escrow" && fields == escrow_hash {
        return Err(refuse("fact 5 names another escrow, not this one"));
    }
    let body = Writer::new().bytes(&escrow_hash).u32(until).u8(code).bytes(&fields).finish();
    let extra = json!({"escrow_hash": get(v, "escrow_hash"), "until_height": until, "fact": fact, "body_hex": hex::encode(&body)});
    Ok(Built::new(68, Vec::new(), body).with(extra))
}

// ---- an outside source (8) -------------------------------------------------------------------------

fn is_label(x: &str) -> bool {
    let b = x.as_bytes();
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&b.len()) && alnum(b[0]) && alnum(b[b.len() - 1]) && b.iter().all(|&c| alnum(c) || c == b'-')
}

/// The host a source's URL names, or "" when the URL is not one the chain takes.
pub fn source_host(url: &str) -> &str {
    let Some(rest) = url.strip_prefix("https://") else { return "" };
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };
    let labels: Vec<&str> = host.split('.').collect();
    if host.len() > 253 || labels.len() < 2 || !labels.iter().all(|x| is_label(x)) || labels[labels.len() - 1].bytes().all(|c| c.is_ascii_digit()) {
        return "";
    }
    if path.chars().any(|c| !(0x21..=0x7e).contains(&(c as u32)) || c == '#' || c == '\\') { "" } else { host }
}

fn outside_source(v: &Params) -> Result<Built, ToolError> {
    let refuse = |why: &str| usage(format!("DeclareSource: {why}"));
    let (url, pointer, form) = (get(v, "url"), get(v, "pointer"), get(v, "form"));
    let first = parse_integer(get(v, "first_height"), "uint32", "first_height")?;
    let interval = parse_integer(get(v, "interval"), "uint32", "interval")?;
    let rounds = parse_integer(get(v, "rounds"), "uint32", "rounds")?;
    if rounds > 65535 {
        return Err(usage("rounds must be between 1 and 1000"));
    }
    let decimals = parse_integer(if get(v, "decimals").is_empty() { "0" } else { get(v, "decimals") }, "uint8", "decimals")?;
    if !matches!(form, "number" | "text") {
        return Err(usage("form must be number or text"));
    }
    if !(1..=256).contains(&url.len()) {
        return Err(refuse("the URL is 1 to 256 bytes"));
    }
    if source_host(url).is_empty() {
        return Err(refuse("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, \
                           no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'"));
    }
    if pointer.len() > 128 {
        return Err(refuse("the JSON pointer is at most 128 bytes"));
    }
    if !printable(pointer) || (!pointer.is_empty() && !pointer.starts_with('/')) {
        return Err(refuse("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII"));
    }
    if !(1..=1000).contains(&rounds) {
        return Err(refuse("rounds is 1 to 1000"));
    }
    if first == 0 {
        return Err(refuse("the first round's height is above 0"));
    }
    if rounds == 1 && interval != 0 {
        return Err(refuse("one round has interval 0"));
    }
    if rounds > 1 && interval < 4 {
        return Err(refuse("the rounds are at least 4 blocks apart"));
    }
    if first + interval * (rounds - 1) > 0xFFFF_FFFF {
        return Err(refuse("the last round's height does not fit 4 bytes"));
    }
    if form == "number" && decimals > 18 {
        return Err(refuse("a number is rounded to 0 to 18 decimals"));
    }
    if form == "text" && decimals != 0 {
        return Err(refuse("a text source has decimals 0"));
    }
    let body = Writer::new().bytes(&str16(url.as_bytes())).bytes(&str8(pointer.as_bytes())).u32(first as u32).u32(interval as u32).u16(rounds as u16)
        .u8(if form == "number" { 0 } else { 1 }).u8(decimals as u8).finish();
    let extra = json!({"url": url, "pointer": pointer, "first_height": first, "interval": interval, "rounds": rounds, "form": form,
                       "decimals": decimals, "body_hex": hex::encode(&body)});
    Ok(Built::new(69, Vec::new(), body).with(extra))
}

// ---- account groups (9) ----------------------------------------------------------------------------

/// (the parameter that names the second account, the tag its key signs under, the transaction type) of a group consent command.
pub fn group_consent_kind(command: &str) -> Option<(&'static str, &'static [u8], u32)> {
    match command {
        "link-account" => Some(("member", b"ZBC-GROUP-LINK", 55)),
        "transfer-group-control" => Some(("new_controller", b"ZBC-GROUP-CONTROL", 58)),
        _ => None,
    }
}

/// What the address that joins a group, or takes its control, signs.
pub fn group_consent_digest(tag: &[u8], genesis_hash: &[u8], controller: &[u8], second: &[u8], valid_until_height: u32, link_seq: u32) -> [u8; 32] {
    Sha3_256::new().chain_update(tag).chain_update(genesis_hash).chain_update(str8(controller)).chain_update(str8(second))
        .chain_update(valid_until_height.to_le_bytes()).chain_update(link_seq.to_le_bytes()).finalize().into()
}

fn group_consent(command: &str, v: &Params, sender: &KeyPair, ctx: &SigningContext) -> Result<Built, ToolError> {
    let (who, tag, tx_type) = group_consent_kind(command).ok_or_else(|| ToolError::new(INTERNAL, format!("no builder for {command}")))?;
    let other = KeyPair::from_hex(get(v, &format!("{who}_privkey"))).map_err(|_| usage(format!("{who}_privkey must be 64 hex characters (a 32-byte private key)")))?;
    let until = parse_integer(get(v, "valid_until_height"), "uint32", "valid_until_height")? as u32;
    let seq = parse_integer(if get(v, "link_seq").is_empty() { "0" } else { get(v, "link_seq") }, "uint32", "link_seq")? as u32;
    let genesis = need_genesis(ctx, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")?;
    let signature = other.sign(&group_consent_digest(tag, &genesis, &sender.account_bytes(), &other.account_bytes(), until, seq));
    let body = Writer::new().u8(1).bytes(&str8(&other.account_bytes())).u32(until).u32(seq).u8(0).bytes(&str16(&signature)).finish();
    let mut b = Built::new(tx_type, Vec::new(), body);
    b.extra.insert(who.into(), json!(other.address()));
    b.extra.insert("valid_until_height".into(), json!(until));
    b.extra.insert("link_seq".into(), json!(seq));
    Ok(b)
}

// ---- the rest --------------------------------------------------------------------------------------

pub const POLICY_CATEGORIES: [&str; 9] = ["payments", "apps", "tokens", "exchange", "data", "escrow", "node", "bridge", "governance"];

fn transact_policy(v: &Params) -> Result<Built, ToolError> {
    let (mut mask, mut refused) = (0u16, Vec::new());
    for c in get(v, "categories").split(',').map(|x| x.trim_matches(|c| c == ' ' || c == '\t')) {
        if matches!(c, "" | "none" | "0") {
            continue;
        }
        let Some(i) = POLICY_CATEGORIES.iter().position(|k| *k == c) else {
            return Err(usage(format!("unknown category '{c}' ({})", POLICY_CATEGORIES.join(","))));
        };
        mask |= 1 << i;
        refused.push(c);
    }
    Ok(Built::new(50, Vec::new(), mask.to_le_bytes().to_vec()).with(json!({"mask": mask, "refused": refused})))
}

fn allowance_reply(v: &Params, client: Option<&Client>, message_bytes: usize, fee_given: bool) -> Result<Built, ToolError> {
    let offer = parse_integer(get(v, "offer_tx_id"), "int64", "offer_tx_id")?;
    let Some(client) = client else {
        return Err(usage("allowance-reply asks the node for the allowance; it does not run --offline"));
    };
    let (status, a) = client.get_json(&format!("/api/v1/allowances/{offer}?message_bytes={message_bytes}"), false)?;
    if status == 404 {
        return Err(ToolError::new(NOT_FOUND, "no reply allowance of this offer (never offered, or finished and forgotten)"));
    }
    if status != 200 {
        return Err(ToolError::new(if status >= 500 { NODE_BUSY } else { REJECTED }, format!("the node answered HTTP {status} for the allowance")));
    }
    let kinds = [("giver", Kind::Text), ("can_reply", Kind::TrueOrFalse), ("why_not", Kind::Text), ("left", Kind::Whole), ("replies_left", Kind::Whole)];
    let Some(a) = a.as_ref().and_then(Value::as_object).filter(|a| of_kinds(a, &kinds) && !hex_of(a.get("giver")).is_empty()) else {
        return Err(no_answer("allowance"));
    };
    if a.get("can_reply") != Some(&Value::Bool(true)) {
        let why = a.get("why_not").and_then(Value::as_str).filter(|w| !w.is_empty()).unwrap_or("unknown");
        return Err(ToolError::new(REJECTED, format!("the allowance cannot pay a reply now: {why}")));
    }
    let mut b = Built::new(71, hex_of(a.get("giver")), offer.to_le_bytes().to_vec())
        .with(json!({"offer_tx_id": offer.to_string(), "left": a.get("left").cloned().unwrap_or(json!(0)), "replies_left": a.get("replies_left").cloned().unwrap_or(json!(0))}));
    // a fee the caller gave stands: the node's is not looked at
    b.fee = if fee_given { None } else { Some(named_fee(a, &["reply_minimum_fee"], "allowance")?) };
    Ok(b)
}

/// The labels of `custom` this module builds. batch, voucher_create and voucher_claim have their own run (cli.rs).
pub const CUSTOM: [&str; 10] = ["send_message", "sender_list", "block_lines", "transact_policy", "decline", "fund_escrow_request", "escrow_fact", "outside_source", "group_consent", "allowance_reply"];

/// The parts of one transaction whose description has a `custom` label of `CUSTOM`. `client` None: nothing is asked of a node.
/// `message_bytes`: the length of the message the envelope will carry; `escrow_given`: the caller gave escrow terms;
/// `fee_given`: the caller gave a fee, and none is read from a node's answer.
#[allow(clippy::too_many_arguments)]
pub fn build(def: &TxDef, v: &Params, sender: &KeyPair, ctx: &SigningContext, chain: &str, client: Option<&Client>, message_bytes: usize, escrow_given: bool,
             fee_given: bool) -> Result<Built, ToolError> {
    let command = def.command.as_str();
    match def.custom.as_deref().unwrap_or("") {
        "send_message" => {
            if message_bytes == 0 {
                return Err(usage("send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)"));
            }
            let to = get(v, "recipient");
            Ok(Built::new(0, account(to, chain, &format!("invalid recipient address: {}", shown(to)), "recipient")?, Vec::new()))
        }
        "sender_list" => sender_list(command, v, sender, ctx, chain, client),
        "block_lines" => block_lines(command, v, sender, ctx, chain, client),
        "transact_policy" => transact_policy(v),
        "decline" => decline(v, sender, chain, client),
        "fund_escrow_request" => fund_request(v, sender, client, escrow_given),
        "escrow_fact" => escrow_fact(v, chain),
        "outside_source" => outside_source(v),
        "group_consent" => group_consent(command, v, sender, ctx),
        "allowance_reply" => allowance_reply(v, client, message_bytes, fee_given),
        _ => Err(ToolError::new(INTERNAL, format!("no builder for {command}"))),
    }
}
