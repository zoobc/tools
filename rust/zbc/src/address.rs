// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! Account addresses: the ZBC_/ZBQ_/ZNK_/ZBS_ text form and every recipient form of spec/addresses.md.

use crate::encoding::*;
use sha3::{Digest, Keccak256, Sha3_256};

pub const ZOOBC: i32 = 0;
pub const BITCOIN: i32 = 1;
pub const EMPTY: i32 = 2;
pub const ESTONIA_EID: i32 = 3;
pub const ETHEREUM: i32 = 4;
pub const BITCOIN_P2PKH: i32 = 5;
pub const BITCOIN_P2SH: i32 = 6;
pub const BITCOIN_P2WPKH: i32 = 7;
pub const BITCOIN_P2WSH: i32 = 8;
pub const BITCOIN_TAPROOT: i32 = 9;
pub const DATASET: i32 = 10;
pub const SOLANA: i32 = 11;
pub const POLKADOT: i32 = 12;
pub const CARDANO: i32 = 13;
pub const RIPPLE: i32 = 14;
pub const TRON: i32 = 15;
pub const TEZOS: i32 = 16;
/// A node's own account on a chain with typed node keys (node_key.rs).
pub const NODE: i32 = 17;
/// An account that signs with Ed25519 and ML-DSA-44 (addresses.md 2a); these tools pay it, and do not sign for it.
pub const QUANTUM: i32 = 18;

pub fn account_type_name(t: i32) -> String {
    match t {
        0 => "ZooBC",
        1 => "Bitcoin",
        3 => "Estonia eID",
        4 => "Ethereum",
        5 => "Bitcoin P2PKH",
        6 => "Bitcoin P2SH",
        7 => "Bitcoin P2WPKH",
        8 => "Bitcoin P2WSH",
        9 => "Bitcoin Taproot",
        10 => "DataSet",
        11 => "Solana",
        12 => "Polkadot",
        13 => "Cardano",
        14 => "Ripple",
        15 => "Tron",
        16 => "Tezos",
        17 => "Node",
        18 => "Quantum",
        _ => return format!("type {t}"),
    }
    .to_string()
}

/// The 4-byte little-endian type followed by the payload.
pub fn typed_address(t: i32, payload: &[u8]) -> Vec<u8> {
    let mut out = t.to_le_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

/// SHA3-256(payload || prefix)[..3]; of a ZBQ_ text the four type bytes 12000000 come first (addresses.md 2a).
fn zbc_checksum(payload: &[u8], prefix: &str) -> [u8; 3] {
    let mut h = Sha3_256::new();
    if prefix == "ZBQ" {
        h.update(QUANTUM.to_le_bytes());
    }
    h.update(payload);
    h.update(prefix.as_bytes());
    let sum = h.finalize();
    [sum[0], sum[1], sum[2]]
}

/// PREFIX_ + base32(payload || checksum) in seven groups of eight.
pub fn encode_zbc_address(payload: &[u8], prefix: &str) -> Result<String, String> {
    if payload.len() != 32 || prefix.len() != 3 {
        return Err("address payload must be 32 bytes and the prefix 3 characters".into());
    }
    let mut raw = payload.to_vec();
    raw.extend_from_slice(&zbc_checksum(payload, prefix));
    let s = base32_encode(&raw);
    let mut out = prefix.to_string();
    for i in 0..7 {
        out.push('_');
        out.push_str(&s[8 * i..8 * i + 8]);
    }
    Ok(out)
}

/// The 59 significant characters of a ZooBC address: separators (_ -) and whitespace dropped, upper case (addresses.md 2).
pub fn zbc_significant(text: &str) -> String {
    text.chars().filter(|c| *c != '_' && *c != '-' && !c.is_whitespace()).collect::<String>().to_uppercase()
}

/// (upper-case prefix, 32-byte payload) of a ZooBC address in any spelling, or None.
pub fn decode_zbc_address(text: &str) -> Option<(String, Vec<u8>)> {
    let norm = zbc_significant(text);
    if norm.len() < 3 || !norm.is_ascii() {
        return None;
    }
    let prefix = &norm[..3];
    let body = &norm[3..];
    if body.len() != 56 {
        return None;
    }
    let raw = base32_decode(&body)?;
    if raw.len() != 35 {
        return None;
    }
    if zbc_checksum(&raw[..32], prefix)[..] != raw[32..] {
        return None;
    }
    Some((prefix.to_string(), raw[..32].to_vec()))
}

/// An address as the envelope carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAddress {
    pub account_type: i32,
    pub payload: Vec<u8>,
    pub display: String,
    /// How the text was read, when that is not obvious (a Cardano base address); else empty.
    pub note: String,
}

impl ParsedAddress {
    /// The typed bytes: 4-byte type LE then the payload (36 bytes for a ZooBC account).
    pub fn bytes(&self) -> Vec<u8> {
        typed_address(self.account_type, &self.payload)
    }
    /// The recipient_type the tools print: the account type's name.
    pub fn type_name(&self) -> String {
        account_type_name(self.account_type)
    }
}

fn pa(account_type: i32, payload: Vec<u8>, display: impl Into<String>) -> ParsedAddress {
    ParsedAddress { account_type, payload, display: display.into(), note: String::new() }
}

/// Payload length by account type, as the node parses an envelope.
pub fn payload_length(t: i32) -> usize {
    match t {
        1 | 4 | 5 | 6 | 7 | 14 | 15 | 16 => 20,
        13 => 28,
        _ => 32,
    }
}

/// The chain each account type is written in: a --chain btc/ada/xrp/trx/xtz reading must agree with it.
fn chain_of_type(t: i32) -> &'static str {
    match t {
        ZOOBC | QUANTUM => "zbc",
        DATASET => "zbs",
        BITCOIN | BITCOIN_P2PKH | BITCOIN_P2SH | BITCOIN_P2WPKH | BITCOIN_P2WSH | BITCOIN_TAPROOT => "btc",
        ETHEREUM => "eth",
        SOLANA => "sol",
        POLKADOT => "dot",
        CARDANO => "ada",
        RIPPLE => "xrp",
        TRON => "trx",
        TEZOS => "xtz",
        _ => "",
    }
}

fn chain_name(hint: &str) -> &'static str {
    match hint {
        "btc" => "Bitcoin",
        "ada" => "Cardano",
        "xrp" => "Ripple",
        "trx" => "Tron",
        "xtz" => "Tezos",
        _ => "matching",
    }
}

/// The chain a `--chain` word names, or None: a word that is no chain's is no hint.
pub fn chain_of(name: &str) -> Option<&'static str> {
    Some(match name.to_lowercase().as_str() {
        "zbc" | "zoobc" => "zbc",
        "btc" | "bitcoin" => "btc",
        "eth" | "ethereum" | "evm" => "eth",
        "sol" | "solana" => "sol",
        "dot" | "polkadot" | "substrate" => "dot",
        "ada" | "cardano" => "ada",
        "xrp" | "ripple" => "xrp",
        "trx" | "tron" => "trx",
        "xtz" | "tezos" => "xtz",
        "zbs" | "dataset" => "zbs",
        _ => return None,
    })
}

/// The first `n` characters (all of it when it is shorter).
fn head(a: &str, n: usize) -> &str {
    match a.char_indices().nth(n) {
        Some((i, _)) => &a[..i],
        None => a,
    }
}

fn hex_n(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn has_0x(a: &str) -> bool {
    a.starts_with("0x") || a.starts_with("0X")
}

/// Shape only: PREFIX then a separator, or the bare form: 59 significant characters, ZBC/ZBQ/ZBS prefix, base32 body.
fn looks_zbc(a: &str) -> bool {
    if a.chars().count() > 4 && matches!(a.chars().nth(3), Some('_') | Some('-')) {
        return true;
    }
    let n = zbc_significant(a);
    n.len() == 59
        && n.is_ascii()
        && (n.starts_with("ZBC") || n.starts_with("ZBQ") || n.starts_with("ZBS"))
        && n[3..].bytes().all(|c| b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".contains(&c))
}

fn zbc_form(a: &str) -> Result<ParsedAddress, String> {
    let (prefix, payload) = decode_zbc_address(a).ok_or("invalid ZooBC address checksum")?;
    let t = match prefix.as_str() {
        "ZBS" => DATASET,
        "ZBQ" => QUANTUM,
        _ => ZOOBC,
    };
    Ok(pa(t, payload, a))
}

fn bech32_bitcoin(a: &str) -> Result<ParsedAddress, String> {
    let (_, version, prog) = segwit_decode(a).ok_or("invalid Bitcoin bech32 address")?;
    match (version, prog.len()) {
        (0, 20) => Ok(pa(BITCOIN_P2WPKH, prog, a)),
        (0, 32) => Ok(pa(BITCOIN_P2WSH, prog, a)),
        (1, 32) => Ok(pa(BITCOIN_TAPROOT, prog, a)),
        _ => Err("unsupported Bitcoin witness program".into()),
    }
}

fn base58_bitcoin(a: &str) -> Option<ParsedAddress> {
    let raw = base58_decode(a, BITCOIN_ALPHABET)?;
    if raw.len() != 25 {
        return None;
    }
    let body = base58check_decode(a, BITCOIN_ALPHABET)?;
    match (body.len(), body.first()) {
        (21, Some(0x00)) => Some(pa(BITCOIN_P2PKH, body[1..].to_vec(), a)),
        (21, Some(0x05)) => Some(pa(BITCOIN_P2SH, body[1..].to_vec(), a)),
        _ => None,
    }
}

/// The main network's enterprise address (addr1v...) of a 28-byte payment key hash.
pub fn cardano_enterprise(key_hash: &[u8]) -> String {
    let mut raw = vec![0x61u8];
    raw.extend_from_slice(key_hash);
    bech32_encode_plain("addr", &raw)
}

fn cardano(a: &str) -> Result<ParsedAddress, String> {
    let raw = match bech32_decode_plain(a) {
        Some((hrp, raw)) if hrp == "addr" && !raw.is_empty() => raw,
        _ => return Err("invalid Cardano address (a typo or a wrong checksum)".into()),
    };
    let (kind, network) = (raw[0] >> 4, raw[0] & 0x0f);
    if network != 1 {
        return Err(format!("a Cardano address of another network than the main network (network id {network})"));
    }
    if kind == 6 && raw.len() == 29 {
        return Ok(pa(CARDANO, raw[1..29].to_vec(), a));
    }
    if (kind == 0 || kind == 2) && raw.len() == 57 {
        // a base address (payment key + stake part) is the account of its payment key, written as its enterprise address
        let shown = cardano_enterprise(&raw[1..29]);
        let note = format!("{a} is read as the account {shown} (the enterprise address of its payment key)");
        return Ok(ParsedAddress { account_type: CARDANO, payload: raw[1..29].to_vec(), display: shown, note });
    }
    Err(match kind {
        1 | 3 => "a Cardano base address whose payment part is a script: no key signs for it",
        4 => "a Cardano pointer address: give the base (addr1q…) or enterprise (addr1v…) address of the payment key",
        5 => "a Cardano pointer address of a script: no key signs for it",
        7 => "a Cardano enterprise address of a script: no key signs for it",
        14 | 15 => "a Cardano reward (stake) address: it holds no payment key, so it names no account",
        _ => "invalid Cardano address (a header or a length no Cardano address has)",
    }
    .into())
}

const ONE_CASE: &str = "read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and lower case letters, \
and this text is in one case (but for at most one letter), as a mistyped Bitcoin bech32 address is";

/// addresses.md 3, step 6: the reading the chain named asks for, or detection.
fn hinted(a: &str, hint: Option<&str>) -> Result<ParsedAddress, String> {
    if a.is_empty() {
        return Err("empty address".into());
    }
    match hint {
        Some("eth") => {
            let h = if a.len() > 2 && has_0x(a) { &a[2..] } else { a };
            if !hex_n(h, 40) {
                return Err("not a 20-byte Ethereum address".into());
            }
            Ok(pa(ETHEREUM, hex::decode(h).unwrap(), a))
        }
        Some("sol") => match base58_decode(a, BITCOIN_ALPHABET) {
            Some(d) if d.len() == 32 => Ok(pa(SOLANA, d, a)),
            _ => Err("not a 32-byte Solana address".into()),
        },
        Some("dot") => match ss58_decode(a) {
            Some((_, id)) => Ok(pa(POLKADOT, id, a)),
            None => Err("not a valid SS58 address".into()),
        },
        Some("zbc") | Some("zbs") => zbc_form(a),
        // btc, ada, xrp, trx, xtz: detection reads the address; the hint is a check, never a reading
        _ => {
            let p = auto(a)?;
            if let Some(h) = hint {
                if chain_of_type(p.account_type) != h {
                    return Err(format!("not a {} address: it reads as {}", chain_name(h), account_type_name(p.account_type)));
                }
            }
            Ok(p)
        }
    }
}

/// Detection (addresses.md 3, step 7). A text that begins like one form's address and is refused as it goes on to the
/// forms below that carry a checksum; the forms without one (Solana, 64 hex) are never tried for such a text.
fn auto(a: &str) -> Result<ParsedAddress, String> {
    let mut refusal: Vec<String> = Vec::new();
    let first = a.chars().next().unwrap_or(' ');
    let n = a.chars().count();
    if a.len() == 42 && has_0x(a) && hex_n(&a[2..], 40) {
        return Ok(pa(ETHEREUM, hex::decode(&a[2..]).unwrap(), a));
    }
    if looks_zbc(a) {
        return zbc_form(a);
    }
    let low5 = head(a, 5).to_lowercase();
    if low5.starts_with("bc1") || low5.starts_with("tb1") || low5.starts_with("bcrt1") {
        match bech32_bitcoin(a) {
            Ok(p) => return Ok(p),
            Err(e) => refusal.push(e),
        }
    }
    if (first == '1' || first == '3') && (26..=35).contains(&n) {
        if let Some(p) = base58_bitcoin(a) {
            return Ok(p);
        }
    }
    let low = head(a, 11).to_lowercase();
    let decided = n > 5 && matches!(head(a, 5), "addr1" | "ADDR1");
    let mut cardano_note = "";
    if low.starts_with("addr_test1") {
        cardano_note = "a Cardano testnet address: the account is the main network's addr1… address of the same key";
    } else if low.starts_with("stake1") || low.starts_with("stake_test1") {
        cardano_note = "a Cardano reward (stake) address: it holds no payment key, so it names no account";
    } else if !decided && n > 5 && low.starts_with("addr1") {
        cardano_note = "invalid Cardano address (a typo or a wrong checksum)";
    }
    if decided {
        match cardano(a) {
            Ok(p) => return Ok(p),
            Err(e) => refusal.push(e),
        }
    }
    if first == 'T' && n == 34 {
        match base58check_decode(a, BITCOIN_ALPHABET) {
            Some(body) if body.len() == 21 && body[0] == 0x41 => return Ok(pa(TRON, body[1..].to_vec(), a)),
            _ => refusal.push("invalid Tron address".into()),
        }
    }
    if first == 'r' && (25..=35).contains(&n) {
        match base58check_decode(a, RIPPLE_ALPHABET) {
            Some(body) if body.len() == 21 && body[0] == 0x00 => return Ok(pa(RIPPLE, body[1..].to_vec(), a)),
            _ => refusal.push("invalid Ripple address".into()),
        }
    }
    if a.starts_with("tz1") {
        match base58check_decode(a, BITCOIN_ALPHABET) {
            Some(body) if body.len() == 23 && body[..3] == [0x06, 0xa1, 0x9f] => return Ok(pa(TEZOS, body[3..].to_vec(), a)),
            _ => refusal.push("invalid Tezos address".into()),
        }
    }
    if let Some((_, id)) = ss58_decode(a) {
        if id.len() == 32 {
            return Ok(pa(POLKADOT, id, a));
        }
    }
    if refusal.is_empty() && (32..=44).contains(&n) {
        if let Some(d) = base58_decode(a, BITCOIN_ALPHABET) {
            if d.len() == 32 {
                let lower = a.bytes().filter(u8::is_ascii_lowercase).count();
                let upper = a.bytes().filter(u8::is_ascii_uppercase).count();
                if lower.min(upper) > 1 {
                    return Ok(pa(SOLANA, d, a));
                }
                refusal.push(ONE_CASE.into());
            }
        }
    }
    if refusal.is_empty() && hex_n(a, 64) {
        return Ok(pa(ZOOBC, hex::decode(a).unwrap(), a));
    }
    if !refusal.is_empty() {
        return Err(refusal.join("; "));
    }
    if let Some(raw) = base58_decode(a, BITCOIN_ALPHABET) {
        if raw.len() > 40 && raw[..3] == [0x82, 0xd8, 0x18] {
            return Err("a Cardano Byron (legacy) address: give the Shelley address (addr1…) of the account".into());
        }
    }
    if !cardano_note.is_empty() {
        return Err(cardano_note.into());
    }
    Err("unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos. \
         Use --chain to force one."
        .into())
}

/// Keccak-256 as Ethereum uses it: the EIP-55 checksum of an address in mixed case.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// Whether 40 hex digits are in mixed case and their EIP-55 checksum does not match. One case only carries no checksum.
pub fn eip55_fails(digits: &str) -> bool {
    let lower = digits.bytes().any(|c| (b'a'..=b'f').contains(&c));
    let upper = digits.bytes().any(|c| (b'A'..=b'F').contains(&c));
    if !(lower && upper) {
        return false;
    }
    let h = hex::encode(keccak256(digits.to_lowercase().as_bytes())).into_bytes();
    digits.bytes().enumerate().any(|(i, c)| c.is_ascii_alphabetic() && (h[i] >= b'8') != c.is_ascii_uppercase())
}

/// Read an address as spec/addresses.md section 3 says; `chain` names the chain (--chain). A node's name (ZNK_) reads as the
/// node's own account, type 17: `parse_account` refuses it. What is refused is refused: there is no second reading.
pub fn parse_address(text: &str, chain: &str) -> Result<ParsedAddress, String> {
    let a = text.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
    let hint = if chain.is_empty() { None } else { chain_of(chain) }; // a name that is no chain's is no hint
    let zoobc_hint = matches!(hint, Some("zbc") | Some("zbs"));
    if (hint.is_none() || zoobc_hint) && looks_zbc(a) {
        let prefix: String = zbc_significant(a).chars().take(3).collect();
        match prefix.as_str() {
            "ZTX" => return Err("ZTX_ is a transaction id, not an account".into()),
            "ZBG" => return Err("ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address".into()),
            "ZBR" => return Err("ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address".into()),
            "ZBC" | "ZBQ" | "ZBS" => {}
            "ZNK" => {
                let p = hinted(a, hint)?;
                return Ok(if p.account_type == ZOOBC { pa(NODE, p.payload, a) } else { p });
            }
            _ => return Err(format!("the prefix {prefix}_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)")),
        }
    }
    if hex_n(a, 64) {
        if hint == Some("zbc") {
            return Ok(pa(ZOOBC, hex::decode(a).unwrap(), a));
        }
        if hint.is_none() {
            return Err("64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain is ZooBC \
                        to pay the account of that key"
                .into());
        }
    }
    if matches!(hint, None | Some("eth")) && a.len() == 42 && has_0x(a) && hex_n(&a[2..], 40) && eip55_fails(&a[2..]) {
        return Err("the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does not match: \
                    a character is wrong"
            .into());
    }
    hinted(a, hint)
}

pub(crate) fn is_node_name(text: &str) -> bool {
    zbc_significant(text).starts_with("ZNK")
}

/// Why `parse_account` refuses a node's name where no role says more.
pub const NODE_NAME: &str = "this is a node's name, not an account: name its owner's ZBC_ account";
/// The node's own words for the two places of an envelope where a node's account may not stand (addresses.md 3).
pub const NODE_RECEIVES_NOTHING: &str = "a node's own account (type 17) receives nothing: name its owner's account";
pub const NODE_APPROVES_NO_ESCROW: &str = "a node's own account (type 17) approves no escrow";

fn role_words(role: &str) -> &'static str {
    match role {
        "recipient" | "new_recipient" | "receiver" | "proposed_sender" => NODE_RECEIVES_NOTHING,
        "approver" => NODE_APPROVES_NO_ESCROW,
        _ => NODE_NAME,
    }
}

/// Whether an error of `parse_account` says the text is a node's name or account: such words are shown as they are,
/// without anything before them.
pub fn is_node_account_error(e: &str) -> bool {
    e == NODE_NAME || e == NODE_RECEIVES_NOTHING || e == NODE_APPROVES_NO_ESCROW
}

/// Whether typed account bytes are a node's own account (type 17).
pub fn is_node_account(account: &[u8]) -> bool {
    account.len() >= 4 && account[..4] == NODE.to_le_bytes()
}

/// `parse_address` for text that names an account to pay, to approve or to write into a body: refuses a node's name (ZNK_).
///
/// `parse_address` reads such a name as the node's own account (type 17), which receives nothing: the chain refuses a
/// transfer to it (spec/node-keys.md 5, addresses.md 3). `role`: the parameter it is for; a recipient and an escrow
/// approver are refused in the node's own words (`is_node_account_error` knows them).
pub fn parse_account(text: &str, chain: &str, role: &str) -> Result<ParsedAddress, String> {
    if zbc_significant(text).starts_with("ZNK") {
        return Err(role_words(role).into());
    }
    let p = parse_address(text, chain)?;
    if p.account_type == NODE {
        return Err(role_words(role).into());
    }
    Ok(p)
}

/// A registry key parameter: 64 hex (optionally 0x) or a ZNK_/ZBG_/ZBR_/ZBC_ text address; 32 bytes.
pub fn parse_key32(text: &str) -> Result<Vec<u8>, String> {
    if text.chars().count() == 66 && text.chars().nth(3) == Some('_') {
        // a registry key, never an account's address: its 32 bytes would be signed as a key nobody registered
        let prefix: String = text.chars().take(3).collect::<String>().to_uppercase();
        if !matches!(prefix.as_str(), "ZNK" | "ZBG" | "ZBR") {
            return Err(format!("a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a {prefix}_ address"));
        }
        return decode_zbc_address(text).map(|(_, p)| p).ok_or_else(|| "invalid address checksum".into());
    }
    let h = if has_0x(text) { &text[2..] } else { text };
    if !is_hex(h, 64) {
        return Err("key must be a 64-hex string or a ZNK_/ZBG_/ZBR_ address".into());
    }
    Ok(hex::decode(h).unwrap())
}
