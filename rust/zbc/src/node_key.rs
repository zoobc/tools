// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! Typed node keys: the layout of a chain that has them (spec/node-keys.md).
//!
//! A chain with bare node keys names a node by its Ed25519 public key; everything outside this module keeps that
//! layout. ML-DSA-44 keys are data here: their type, length, hash, name and account, and the bodies built from a typed
//! key and a proof made elsewhere. This crate does not sign with them.

use crate::address::{encode_zbc_address, is_node_name, parse_key32, typed_address, NODE};
use crate::body::Params;
use crate::custom::{CustomInput, ReferenceBlock};
use crate::encoding::is_hex;
use crate::errors::{usage, ToolError, VERIFY_FAILED};
use crate::keys::KeyPair;
use crate::spec::TxDef;
use crate::transaction::Writer;
use serde_json::{json, Map, Value};
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;

pub const NODE_KEY_ED25519: u8 = 1;
pub const NODE_KEY_ML_DSA_44: u8 = 2;
pub const NODE_OWNER_DOMAIN: &[u8] = b"ZBC-NODE-OWNER-V1";
pub const NODE_DUTY_DOMAIN: &[u8] = b"ZBC-DUTY-V1";
const NODE_KEY_HASH_TAG: &[u8] = b"ZBC-NODE-KEY-V1";
/// The commands a node's own account may send; the first four only a node may send on a chain with typed node keys.
pub const DUTY_COMMANDS: [&str; 5] = ["fee-vote-commit", "fee-vote-reveal", "governance-vote", "queue-attendance", "attest-event"];
/// Those of them an ordinary account may not send on a chain with typed node keys.
pub const NODE_ONLY_COMMANDS: [&str; 4] = ["fee-vote-commit", "fee-vote-reveal", "governance-vote", "queue-attendance"];
/// The one a node's own account pays a fee for (a queued node's comes from its stake).
pub const PAID_BY_THE_NODE: [&str; 1] = ["queue-attendance"];
/// The commands that take the node's key as `node_privkey` and name the node in their body.
pub const NODE_KEY_COMMANDS: [&str; 4] = ["register-node", "update-node", "remove-node", "claim-node"];

/// What begins a proof line (spec/node-keys.md 8).
pub const NODE_PROOF_WORD: &str = "ZBCNODE1:";
/// How many blocks a proof of ownership stays good after the block it names.
pub const NODE_PROOF_LIFE_BLOCKS: u64 = 720;
/// What the output of a key change says.
pub const KEY_CHANGE_NOTE: &str = "The change takes effect node_key_change_delay_blocks after its block (GET /api/v1/blockchain/fee-params); until then the node \
works with its old key. The replaced key can never be used again.";

/// The length of a typed signature of a key type, its type byte included.
fn signature_size(key_type: u8) -> usize {
    if key_type == NODE_KEY_ML_DSA_44 { 2421 } else { 65 }
}

fn kind(key_type: u8) -> Option<(&'static str, usize)> {
    match key_type {
        NODE_KEY_ED25519 => Some(("ed25519", 32)),
        NODE_KEY_ML_DSA_44 => Some(("ml-dsa-44", 1312)),
        _ => None,
    }
}

/// A node's public key with its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeKey {
    typed: Vec<u8>,
}

impl NodeKey {
    /// Reads type byte || key; an unknown type or a length that is not the type's is an error.
    pub fn from_typed(typed: &[u8]) -> Result<NodeKey, String> {
        let key_type = *typed.first().ok_or("empty node key")?;
        let (word, length) = kind(key_type).ok_or_else(|| format!("unknown node key type {key_type}"))?;
        if typed.len() != 1 + length {
            return Err(format!("a node key of type {word} has {length} bytes, got {}", typed.len() - 1));
        }
        Ok(NodeKey { typed: typed.to_vec() })
    }
    fn ed25519(public_key: &[u8; 32]) -> NodeKey {
        NodeKey { typed: [&[NODE_KEY_ED25519], &public_key[..]].concat() }
    }
    pub fn key_type(&self) -> u8 {
        self.typed[0]
    }
    /// `ed25519` or `ml-dsa-44`.
    pub fn type_name(&self) -> &'static str {
        kind(self.typed[0]).unwrap().0
    }
    /// The key without its type byte.
    pub fn key(&self) -> &[u8] {
        &self.typed[1..]
    }
    /// Type byte || key: what a registration carries.
    pub fn typed(&self) -> &[u8] {
        &self.typed
    }
    /// SHA3-256("ZBC-NODE-KEY-V1" || typed key): what names the node on the chain.
    pub fn hash(&self) -> [u8; 32] {
        Sha3_256::new().chain_update(NODE_KEY_HASH_TAG).chain_update(&self.typed).finalize().into()
    }
    /// The node's ZNK_ text, over the key hash.
    pub fn name(&self) -> String {
        encode_zbc_address(&self.hash(), "ZNK").unwrap()
    }
    /// The node's own account: type 17 || key hash (36 bytes). It sends duties and receives nothing.
    pub fn account_bytes(&self) -> Vec<u8> {
        typed_address(NODE, &self.hash())
    }
    pub fn id(&self) -> i64 {
        i64::from_le_bytes(self.hash()[..8].try_into().unwrap()) & i64::MAX
    }
}

/// A typed Ed25519 signature: 01 || Ed25519(seed, domain || 00 || message).
pub fn node_sign(domain: &[u8], message: &[u8], kp: &KeyPair) -> Vec<u8> {
    let sig = kp.sign(&[domain, &[0], message].concat());
    [&[NODE_KEY_ED25519], &sig[..]].concat()
}

/// Whether a key text is meant as a typed node key, well written or not: it begins with a type word and a colon.
pub fn is_node_key_text(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.starts_with("ed25519:") || t.starts_with("ml-dsa-44:")
}

impl KeyPair {
    /// Reads `ed25519:<64 hex>`: the node on a chain with typed node keys; as the sender of a transaction it is the node's own account.
    /// The text is a secret: no error repeats it.
    pub fn from_node_key_text(text: &str) -> Result<KeyPair, String> {
        if text.starts_with("ml-dsa-44:") {
            return Err("ML-DSA-44 node keys are data only here: this tool does not sign with them".into());
        }
        let secret = text.strip_prefix("ed25519:").filter(|s| is_hex(s, 64)).ok_or("a node's key must be written ed25519:<64 hex characters>")?;
        let mut kp = KeyPair::from_hex(secret)?;
        if kp.seed == [0; 32] {
            return Err("a node's key cannot be zero".into());
        }
        kp.typed_node = true;
        Ok(kp)
    }
    /// The typed key of a pair made by `from_node_key_text`; None for an ordinary key pair.
    pub fn node_key(&self) -> Option<NodeKey> {
        self.typed_node.then(|| NodeKey::ed25519(&self.public_key))
    }
}

/// What a node's key signs, under ZBC-NODE-OWNER-V1, to be owned by an account.
pub fn ownership_message(owner_account: &[u8], block: &ReferenceBlock) -> Vec<u8> {
    Writer::new().bytes(owner_account).bytes(&block.hash).u32(block.height).finish()
}

pub fn typed_proof_of_ownership(owner_account: &[u8], node: &KeyPair, block: &ReferenceBlock) -> Vec<u8> {
    let msg = ownership_message(owner_account, block);
    let sig = node_sign(NODE_OWNER_DOMAIN, &msg, node);
    [msg, sig].concat()
}

pub fn register_node_body(node: &NodeKey, owner_account: &[u8], locked_balance: i64, proof: &[u8]) -> Vec<u8> {
    Writer::new().bytes(node.typed()).bytes(owner_account).i64(locked_balance).bytes(proof).finish()
}

/// `new_key` changes the node's key; the proof is then the new key's.
pub fn update_node_body(current_key_hash: &[u8; 32], locked_balance: i64, proof: &[u8], new_key: Option<&NodeKey>) -> Vec<u8> {
    Writer::new().bytes(current_key_hash).i64(locked_balance).bytes(new_key.map_or(&[0], |k| k.typed())).bytes(proof).finish()
}

pub fn remove_node_body(key_hash: &[u8; 32]) -> Vec<u8> {
    key_hash.to_vec()
}

pub fn claim_node_body(key_hash: &[u8; 32], proof: &[u8]) -> Vec<u8> {
    [key_hash, proof].concat()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize] as char);
        out.push(B64[(n >> 12 & 63) as usize] as char);
        out.push(if c.len() > 1 { B64[(n >> 6 & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { B64[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Strict: the standard alphabet, `=` padding at the end only, a length that is a multiple of four.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let t = text.as_bytes();
    if t.len() % 4 != 0 {
        return None;
    }
    let pad = t.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(t.len() / 4 * 3);
    for (i, c) in t.chunks(4).enumerate() {
        let mut n = 0u32;
        for (k, &ch) in c.iter().enumerate() {
            let in_pad = i * 4 + k >= t.len() - pad;
            let v = if in_pad { 0 } else { B64.iter().position(|&b| b == ch)? as u32 };
            n = n << 6 | v;
        }
        out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    out.truncate(out.len() - pad);
    (base64_encode(&out) == text).then_some(out) // no bits left over in the last character
}

fn ed25519_verifies(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    crate::keys::ed25519_verify(message, signature, public_key)
}

/// A proof line read: the node's typed key and the proof of ownership it made. Nothing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeProof {
    pub key: NodeKey,
    pub message: Vec<u8>,
    /// Typed: its type byte first.
    pub signature: Vec<u8>,
    pub block_height: u32,
}

impl NodeProof {
    /// What a body carries: message || typed signature.
    pub fn proof(&self) -> Vec<u8> {
        [&self.message[..], &self.signature[..]].concat()
    }
    /// Whether `check_node_proof` verifies the signature: an Ed25519 one. An ML-DSA-44 one is for the C++ tools and the chain.
    pub fn verified_here(&self) -> bool {
        self.key.key_type() == NODE_KEY_ED25519
    }
}

/// Whether a text is meant as a proof line, well written or not.
pub fn is_node_proof_text(text: &str) -> bool {
    text.trim().starts_with(NODE_PROOF_WORD)
}

/// The proof line of a typed key and its proof of ownership (message || typed signature).
pub fn write_node_proof(key: &NodeKey, proof: &[u8]) -> String {
    let b = [key.typed(), proof].concat();
    let check: [u8; 32] = Sha3_256::digest(&b).into();
    format!("{NODE_PROOF_WORD}{}", base64_encode(&[&b[..], &check[..4]].concat()))
}

/// Reads a proof line. The signature inside is not checked here: `check_node_proof` does that.
pub fn read_node_proof(line: &str) -> Result<NodeProof, String> {
    let damaged = || "the node's proof is damaged: copy the whole line again".to_string();
    let text = line.trim().strip_prefix(NODE_PROOF_WORD).ok_or_else(|| format!("this is not a node's proof: it begins with {NODE_PROOF_WORD}"))?;
    let all = base64_decode(text).filter(|a| a.len() >= 5).ok_or_else(damaged)?;
    let (b, check) = all.split_at(all.len() - 4);
    let sum: [u8; 32] = Sha3_256::digest(b).into();
    if sum[..4] != *check {
        return Err(damaged());
    }
    let (_, length) = kind(b[0]).ok_or("the node's proof names a key type this program does not know")?;
    let (key_size, sig_size) = (1 + length, signature_size(b[0]));
    if b.len() <= key_size + sig_size {
        return Err("the node's proof is too short for its key type".into());
    }
    let (message, signature) = b[key_size..].split_at(b.len() - key_size - sig_size);
    let m = message.len();
    let block_height = if m >= 4 { u32::from_le_bytes(message[m - 4..].try_into().unwrap()) } else { 0 };
    Ok(NodeProof { key: NodeKey::from_typed(&b[..key_size])?, message: message.to_vec(), signature: signature.to_vec(), block_height })
}

/// Refuse a proof that is not good for `account`, the typed account that signs the transaction. Usage error: made for
/// another account, or too old for a chain at `tip_height` (None = not asked). Exit 10: the signature is not the key's.
/// An ML-DSA-44 signature is not verified here (this crate does not hold that algorithm: `p.verified_here()` is false):
/// the caller says so, and the chain judges it.
pub fn check_node_proof(p: &NodeProof, account: &[u8], tip_height: Option<u32>) -> Result<(), ToolError> {
    if p.message.len() != account.len() + 36 || p.message[..account.len()] != *account {
        return Err(usage("this proof was made for another account than the one that signs here: make it again on the node for this account"));
    }
    let mut good = p.signature[0] == p.key.key_type();
    if good && p.key.key_type() == NODE_KEY_ED25519 {
        good = ed25519_verifies(p.key.key(), &[NODE_OWNER_DOMAIN, &[0], &p.message[..]].concat(), &p.signature[1..]);
    }
    if !good {
        return Err(ToolError::new(VERIFY_FAILED, "the proof's signature is not the node key's: make it again on the node"));
    }
    if let Some(tip) = tip_height {
        if tip as u64 + 1 > p.block_height as u64 + NODE_PROOF_LIFE_BLOCKS {
            return Err(usage(format!("this proof names block {} and the chain is at {tip}: it is too old ({NODE_PROOF_LIFE_BLOCKS} blocks at most); make it again on the node", p.block_height)));
        }
    }
    Ok(())
}

/// What stands in a node's place on the command line: its key (`pair`), its proof line (`proof`) or its name alone.
#[derive(Debug, Clone)]
pub struct NodeArg {
    pub hash: [u8; 32],
    pub name: String,
    pub key: Option<NodeKey>,
    pub pair: Option<KeyPair>,
    pub proof: Option<NodeProof>,
}

/// Reads `ed25519:<64 hex>`, a proof line, or (where nothing has to be proven) a `ZNK_` name. No error repeats the text.
pub fn node_arg(text: &str, name_will_do: bool) -> Result<NodeArg, String> {
    if is_node_proof_text(text) {
        let proof = read_node_proof(text)?;
        return Ok(NodeArg { hash: proof.key.hash(), name: proof.key.name(), key: Some(proof.key.clone()), pair: None, proof: Some(proof) });
    }
    if is_node_name(text) {
        if !name_will_do {
            return Err("a node's name proves nothing: give the node's proof line or its key".into());
        }
        let hash: [u8; 32] = parse_key32(text).ok().and_then(|h| h.try_into().ok()).ok_or("not a valid ZNK_ name")?;
        return Ok(NodeArg { hash, name: encode_zbc_address(&hash, "ZNK").unwrap(), key: None, pair: None, proof: None });
    }
    let pair = KeyPair::from_node_key_text(text)?;
    let key = NodeKey::ed25519(&pair.public_key);
    Ok(NodeArg { hash: key.hash(), name: key.name(), key: Some(key), pair: Some(pair), proof: None })
}

/// Whether a node argument asks for the layout with typed node keys: a typed key or a proof line.
pub fn is_typed_node_text(text: &str) -> bool {
    is_node_key_text(text) || is_node_proof_text(text)
}

fn param<'a>(params: &'a Params, name: &str) -> &'a str {
    params.get(name).map(String::as_str).unwrap_or("")
}

/// Whether the parameters of a registration command ask for the layout with typed node keys (spec/node-keys.md 7).
pub fn typed_node_layout(command: &str, params: &Params) -> bool {
    if !NODE_KEY_COMMANDS.contains(&command) {
        return false;
    }
    let node = param(params, "node_privkey");
    is_typed_node_text(node) || is_node_name(node) || (command == "update-node" && !param(params, "new_node_privkey").is_empty())
}

/// Whether a proof of ownership is made here, from the latest block. A proof line names its own block.
pub fn needs_reference_block(def: &TxDef, params: &Params) -> bool {
    if !def.needs_node || !typed_node_layout(&def.command, params) {
        return def.needs_node;
    }
    if def.command == "claim-node" {
        return true; // the proof of ownership is made at the latest block
    }
    let new_text = param(params, "new_node_privkey");
    let proving = if def.command == "update-node" && !new_text.is_empty() { new_text } else { param(params, "node_privkey") };
    !is_node_proof_text(proving)
}

/// The node a registration command names and, in a key change, its new key.
fn node_args(command: &str, params: &Params) -> Result<(NodeArg, Option<NodeArg>), ToolError> {
    let new_text = if command == "update-node" { param(params, "new_node_privkey") } else { "" };
    let node = node_arg(param(params, "node_privkey"), command == "remove-node" || !new_text.is_empty()).map_err(|e| usage(format!("node_privkey: {e}")))?;
    if new_text.is_empty() {
        return Ok((node, None));
    }
    let next = node_arg(new_text, false).map_err(|e| usage(format!("new_node_privkey: {e}")))?;
    if next.hash == node.hash {
        return Err(usage("new_node_privkey is the node's present key: nothing to change"));
    }
    Ok((node, Some(next)))
}

/// Before anything is asked of a node: refuse node arguments that cannot be right, and a proof line that is not this sender's.
pub fn check_node_args(def: &TxDef, params: &Params, sender: &KeyPair) -> Result<(), ToolError> {
    if !typed_node_layout(&def.command, params) {
        return Ok(());
    }
    let (node, next) = node_args(&def.command, params)?;
    let proving = next.unwrap_or(node);
    match &proving.proof {
        Some(p) if def.command != "remove-node" => check_node_proof(p, &sender.account_bytes(), None),
        _ => Ok(()),
    }
}

/// Which node keys a chain has (spec/node-keys.md 6): true = typed, false = bare, None = not known. `info` is the node/info
/// reply, `fee_params` the fee-params reply (None = not read). No version number decides.
pub fn typed_node_keys(info: &Map<String, Value>, fee_params: Option<&Value>) -> Option<bool> {
    if info.get("node_key_type").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
        return Some(true);
    }
    fee_params.and_then(Value::as_object).map(|reply| reply.contains_key("node_key_change_delay_blocks"))
}

/// Whether a command signs for a node or names it in its body.
pub fn is_node_command(command: &str) -> bool {
    NODE_KEY_COMMANDS.contains(&command) || DUTY_COMMANDS.contains(&command)
}

/// Refuse (usage error) parameters that cannot be right for a chain whose layout is known (spec/node-keys.md 7).
pub fn check_layout(def: &TxDef, params: &Params, typed: Option<bool>) -> Result<(), ToolError> {
    let get = |k: &str| params.get(k).map(String::as_str).unwrap_or("");
    match typed {
        None => return Ok(()),
        Some(false) => {
            if def.params.iter().any(|p| p.kind == "privkey" && !p.list && is_typed_node_text(get(&p.name))) {
                return Err(usage("this chain has bare node keys: give the node's key as 64 hex characters, without a type word"));
            }
            if def.command == "update-node" && !get("new_node_privkey").is_empty() {
                return Err(usage("this chain has bare node keys: a node's key cannot be changed there"));
            }
            return Ok(());
        }
        Some(true) => {}
    }
    let command = def.command.as_str();
    let node = get("node_privkey");
    if (NODE_KEY_COMMANDS.contains(&command) && !(is_typed_node_text(node) || is_node_name(node))) || (NODE_ONLY_COMMANDS.contains(&command) && !is_node_key_text(get(&def.sender_key))) {
        return Err(usage("this chain has typed node keys: give the node's key as ed25519:<64 hex characters>"));
    }
    Ok(())
}

/// message || typed signature: made here with the node's key at the latest block, or the one of its proof line, checked.
fn ownership_proof(a: &NodeArg, input: &CustomInput) -> Result<Vec<u8>, ToolError> {
    if let Some(p) = &a.proof {
        check_node_proof(p, &input.sender.account_bytes(), input.block.map(|b| b.height))?;
        return Ok(p.proof());
    }
    let block = input.block.ok_or_else(|| ToolError::new(1, "proof of ownership needs the latest block"))?;
    Ok(typed_proof_of_ownership(&input.sender.account_bytes(), a.pair.as_ref().unwrap(), block))
}

/// Fill the fields of the registration bodies on a chain with typed node keys (spec/node-keys.md 4, 8 and 9); returns extra output fields.
pub(crate) fn typed_node_fields(input: &CustomInput, computed: &mut HashMap<String, Vec<u8>>) -> Result<Map<String, Value>, ToolError> {
    let command = input.def.command.as_str();
    let (node, next) = node_args(command, input.params)?;
    computed.insert("node_public_key".into(), if command == "register-node" { node.key.as_ref().unwrap().typed().to_vec() } else { node.hash.to_vec() });
    let mut extra = Map::new();
    extra.insert("node_znk".into(), json!(node.name));
    if let Some(key) = &node.key {
        extra.insert("node_key_type".into(), json!(key.type_name()));
        extra.insert("node_key_hash".into(), json!(hex::encode(node.hash)));
    }
    if command == "remove-node" {
        return Ok(extra);
    }
    extra.insert("owner_zbc".into(), json!(input.sender.address()));
    if let Some(next) = next {
        // a key change: the new key proves itself, the present one is only named
        let key = next.key.as_ref().unwrap();
        computed.insert("proof_of_ownership".into(), [key.typed(), &ownership_proof(&next, input)?[..]].concat());
        extra.insert("new_node_znk".into(), json!(next.name));
        extra.insert("new_node_key_type".into(), json!(key.type_name()));
        extra.insert("new_node_key_hash".into(), json!(hex::encode(next.hash)));
        extra.insert("key_change".into(), json!(KEY_CHANGE_NOTE));
        if let Some(p) = &next.proof {
            extra.insert("proof_verified".into(), json!(p.verified_here()));
        }
        return Ok(extra);
    }
    let mut proof = ownership_proof(&node, input)?;
    if command == "update-node" {
        proof.insert(0, 0); // an update says before the proof whether it changes the key: 00 = it does not
    }
    computed.insert("proof_of_ownership".into(), proof);
    if let Some(p) = &node.proof {
        extra.insert("proof_verified".into(), json!(p.verified_here()));
    }
    Ok(extra)
}
