// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! The hand-written parts the descriptions mark computed or custom (spec/transactions/README.md).

use crate::address::{encode_zbc_address, parse_account, typed_address, ZOOBC};
use crate::body::{encode_field, parse_integer, parse_whole, split_list, BodyContext, Params};
use crate::encoding::is_hex;
use crate::errors::{usage, ToolError, VERIFY_FAILED};
use crate::keys::KeyPair;
use crate::node_key::{typed_node_fields, typed_node_layout};
use crate::spec::TxDef;
use crate::transaction::{send_zbc_body, unsigned_bytes, SigningContext, Unsigned, Writer, SEND_ZBC};
use serde_json::{json, Map, Value};
use sha3::{Digest, Sha3_256};

/// The block a proof of ownership refers to.
#[derive(Debug, Clone)]
pub struct ReferenceBlock {
    pub hash: Vec<u8>,
    pub height: u32,
}

/// owner (36) || block hash (32) || height u32le, then the NODE key's signature over those bytes
/// (signing.md 6: the node consents to being owned; the chain verifies with the node's public key).
pub fn proof_of_ownership(owner: &KeyPair, node: &KeyPair, block: &ReferenceBlock) -> Vec<u8> {
    let msg = Writer::new().bytes(&owner.account_bytes()).bytes(&block.hash).u32(block.height).finish();
    let sig = node.sign(&msg);
    [msg, sig.to_vec()].concat()
}

pub struct CustomInput<'a> {
    pub def: &'a TxDef,
    pub params: &'a Params,
    pub sender: &'a KeyPair,
    pub ctx: &'a SigningContext,
    pub timestamp: i64,
    pub block: Option<&'a ReferenceBlock>,
}

/// How long another account's claim on a node waits for the owner, where the node does not say (node_claim_delay_blocks).
pub const NODE_CLAIM_DELAY_BLOCKS: u64 = 40320;

/// A whole number with a comma between each three digits: 40320 is written 40,320.
fn with_commas(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The recipient and message of a claim-node transaction: the node's registered owner and the notice it is sent.
///
/// `registry` is the reply of GET /api/v1/nodes, `claimer` the claiming account (36 typed bytes), `delay_blocks` the chain's
/// wait (node_claim_delay_blocks of GET /api/v1/blockchain/fee-params; `NODE_CLAIM_DELAY_BLOCKS` when the node does not say).
/// The recipient is the owner account the registry lists for the node key. When the claimer is someone else, the message is
/// "Claim on your node <node key hex>. It executes D blocks after the block that carries this claim, unless you remove the
/// node with your owner key." with D written 40,320; the owner's own claim carries none. On a chain with typed node keys
/// pass the node's key hash as `node_public_key`. An error when the node key is not in the registry, has no owner, or the
/// reply cannot be read.
pub fn claim_notice(registry: &Value, node_public_key: &[u8], claimer: &[u8], delay_blocks: u64) -> Result<(Vec<u8>, String), String> {
    let reply = registry.as_object().ok_or("Cannot read the registered node owner: the reply is not a JSON object")?;
    let empty = Vec::new();
    let nodes = match reply.get("nodes") {
        None | Some(Value::Null) => &empty,
        Some(n) => n.as_array().ok_or("Cannot read the registered node owner: nodes is not a list")?,
    };
    let wanted = hex::encode(node_public_key);
    for node in nodes {
        let node = node.as_object().ok_or("Cannot read the registered node owner: a node is not a JSON object")?;
        if node.get("node_public_key").and_then(Value::as_str).unwrap_or("") != wanted {
            continue;
        }
        let owner = match node.get("account_address") {
            None => "",
            Some(a) => a.as_str().ok_or("Cannot read the registered node owner: account_address is not hex")?,
        };
        if !is_hex(owner, 0) {
            return Err("Cannot read the registered node owner: account_address is not hex".into());
        }
        let recipient = hex::decode(owner).unwrap();
        if recipient == claimer {
            return Ok((recipient, String::new()));
        }
        if recipient.is_empty() {
            return Err("The registered node has no owner account".into());
        }
        return Ok((recipient, format!("Claim on your node {wanted}. It executes {} blocks after the block that carries this claim, unless you remove \
                                      the node with your owner key.", with_commas(delay_blocks))));
    }
    Err("The node key is not in the node's registry".into())
}

/// The commands whose body ends with the registered key's proof (rule registry_key_proof_of_possession): what the key
/// is, and the tag it signs under.
pub fn registry_key_proof_kind(command: &str) -> Option<(&'static str, &'static str)> {
    match command {
        "register-gateway" => Some(("gateway", "ZBC-REGISTER-GATEWAY")),
        "register-relay" => Some(("relay", "ZBC-REGISTER-RELAY")),
        _ => None,
    }
}

/// What the registered key signs in a RegisterGateway or RegisterRelay: tag || genesis hash || sender account || the
/// body before the proof.
pub fn registry_key_proof_message(tag: &str, genesis_hash: &[u8], sender_account: &[u8], body: &[u8]) -> Vec<u8> {
    [tag.as_bytes(), genesis_hash, sender_account, body].concat()
}

/// The 64 bytes a RegisterGateway or RegisterRelay body ends with: signed here by the registered key, or given and checked.
fn registry_key_proof(input: &CustomInput, ctx: &BodyContext, what: &str, tag: &str) -> Result<Vec<u8>, ToolError> {
    let get = |k: &str| input.params.get(k).cloned().unwrap_or_default();
    let (key_text, given) = (get(&format!("{what}_privkey")), get("key_proof"));
    if key_text.is_empty() == given.is_empty() {
        return Err(usage(format!("the {what} key signs its registration (rule registry_key_proof_of_possession): give {what}_privkey or the key_proof it made, one of the two")));
    }
    if input.ctx.version != 2 || input.ctx.genesis_hash.len() != 32 {
        return Err(usage(format!("the {what} key's proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1")));
    }
    let mut before = Vec::new();
    for f in input.def.body.iter().filter(|f| f.name != "key_proof") {
        before.extend(encode_field(f, input.params, ctx)?);
    }
    let message = registry_key_proof_message(tag, &input.ctx.genesis_hash, &input.sender.account_bytes(), &before);
    let registered: [u8; 32] = before[..32].try_into().unwrap();
    if !key_text.is_empty() {
        if !is_hex(&key_text, 64) {
            return Err(usage(format!("{what}_privkey must be 64 hex characters (a 32-byte private key)")));
        }
        let kp = KeyPair::from_hex(&key_text).map_err(|_| usage(format!("{what}_privkey is not a valid key")))?;
        if kp.public_key != registered {
            return Err(usage(format!("{what}_privkey is not the private key of the {what} key named; nothing was signed")));
        }
        return Ok(kp.sign(&message).to_vec());
    }
    if !is_hex(&given, 128) {
        return Err(usage("key_proof must be the 64-byte proof as 128 hex characters"));
    }
    let proof = hex::decode(&given).unwrap();
    if !crate::keys::ed25519_verify(&message, &proof, &registered) {
        return Err(ToolError::new(VERIFY_FAILED, format!("the key proof was not made by the {what} key for this registration (this sender, this chain, this key, domain and url); nothing was signed")));
    }
    Ok(proof)
}

/// Fill `ctx.computed` for the fields the generic serialiser cannot produce; returns extra output fields.
pub fn compute_fields(input: &CustomInput, ctx: &mut BodyContext) -> Result<Map<String, Value>, ToolError> {
    let p = input.params;
    let get = |k: &str| p.get(k).cloned().unwrap_or_default();
    if typed_node_layout(&input.def.command, p) {
        return typed_node_fields(input, &mut ctx.computed);
    }
    let mut extra = Map::new();
    if let Some((what, tag)) = registry_key_proof_kind(&input.def.command) {
        let proof = registry_key_proof(input, ctx, what, tag)?;
        extra.insert("key_proof".into(), json!(hex::encode(&proof)));
        ctx.computed.insert("key_proof".into(), proof);
        return Ok(extra);
    }
    match input.def.command.as_str() {
        "store-file" => return store_file(p, input.sender, ctx),
        "escrow-request" => {
            let given = get("expiry");
            let mut expiry = parse_whole(if given.is_empty() { "0" } else { &given }, "uint64", "expiry")? as u64;
            if expiry == 0 {
                // a number of blocks, from the real clock: the request closes at its own block's height + expiry
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                let left = (parse_integer(&get("timeout"), "int64", "timeout")? as i128 - now as i128).max(0) as u64;
                expiry = ((left + SMITHING_PERIOD - 1) / SMITHING_PERIOD).max(1);
            }
            ctx.computed.insert("expiry".into(), expiry.to_le_bytes().to_vec());
            extra.insert("expiry_blocks".into(), json!(expiry));
        }
        "register-node" | "update-node" | "claim-node" => {
            let block = input.block.ok_or_else(|| ToolError::new(1, "proof of ownership needs the latest block"))?;
            let node = KeyPair::from_hex(&get("node_privkey")).map_err(|_| usage("node_privkey must be 64 hex characters (32 bytes)"))?;
            ctx.computed.insert("proof_of_ownership".into(), proof_of_ownership(input.sender, &node, block));
            extra.insert("node_znk".into(), json!(node.node_address()));
            extra.insert("owner_zbc".into(), json!(input.sender.address()));
        }
        "fee-vote-reveal" if input.sender.typed_node => {
            ctx.computed.insert("voter_signature".into(), Vec::new()); // a chain with typed node keys: the envelope's signature is the voter's
        }
        "fee-vote-reveal" => {
            let h = hex::decode(get("recent_block_hash")).map_err(|_| usage("recent_block_hash must be hex"))?;
            let height = parse_integer(&get("recent_block_height"), "uint32", "recent_block_height")?;
            let vote = parse_integer(&get("fee_vote"), "int64", "fee_vote")?;
            let sig = input.sender.sign(&Writer::new().bytes(&h).u32(height as u32).i64(vote).finish());
            ctx.computed.insert("voter_signature".into(), Writer::new().u32(sig.len() as u32).bytes(&sig).finish());
        }
        "gateway-heartbeat" => {
            let gw = KeyPair::from_hex(&get("gateway_privkey")).map_err(|_| usage("gateway_privkey is not a valid key"))?;
            let height = parse_integer(&get("reference_height"), "uint32", "reference_height")?;
            let h = hex::decode(get("reference_block_hash")).unwrap_or_default();
            if h.len() != 32 {
                return Err(usage("reference_block_hash must be 32 bytes (64 hex)"));
            }
            let sig = gw.sign(&Writer::new().bytes(&gw.public_key).u32(height as u32).bytes(&h).finish());
            ctx.computed.insert("signature".into(), sig.to_vec());
            extra.insert("gateway_key".into(), json!(hex::encode(gw.public_key)));
            extra.insert("reference_height".into(), json!(height));
            extra.insert("reference_block_hash".into(), json!(get("reference_block_hash")));
        }
        _ => {}
    }
    Ok(extra)
}

/// Seconds a block.
pub const SMITHING_PERIOD: u64 = 15;
/// Rule stored_file_size_bound: every piece of a stored file is 1 MiB, the last may be shorter.
pub const STORED_PIECE_SIZE: i128 = 1 << 20;
pub const STORE_FILE_MAX_PIECES: usize = 100000;
pub const STORE_FILE_MAX_ALLOW: usize = 16;

/// What the upload route returns for a file: SHA3-256(piece_size u32le || total_size u64le || the piece ids).
pub fn stored_file_manifest_root(piece_size: u32, total_size: u64, piece_ids: &[u8]) -> [u8; 32] {
    Sha3_256::new().chain_update(piece_size.to_le_bytes()).chain_update(total_size.to_le_bytes()).chain_update(piece_ids).finalize().into()
}

/// The root a StoreFile body carries (rule stored_file_owner_root): the manifest root bound to its owner and its access block.
pub fn stored_file_owner_root(manifest_root: &[u8], owner: &[u8], access: &[u8]) -> [u8; 32] {
    Sha3_256::new().chain_update(b"ZBC-STORED-FILE").chain_update(manifest_root).chain_update([owner.len() as u8]).chain_update(owner).chain_update(access).finalize().into()
}

fn store_file(params: &Params, sender: &KeyPair, ctx: &mut BodyContext) -> Result<Map<String, Value>, ToolError> {
    let get = |k: &str| params.get(k).cloned().unwrap_or_default();
    let pieces = hex::decode(get("piece_ids")).map_err(|_| usage("piece_ids must be hex"))?;
    if pieces.is_empty() || pieces.len() % 32 != 0 {
        return Err(usage("piece_ids must be a nonzero multiple of 32 bytes"));
    }
    let count = pieces.len() / 32;
    let piece_size = parse_whole(&get("piece_size"), "uint32", "piece_size")?;
    let total = parse_whole(&get("total_size"), "int64", "total_size")?;
    if piece_size != STORED_PIECE_SIZE {
        return Err(usage(format!("piece_size must be {STORED_PIECE_SIZE} (1 MiB): the chain refuses another piece size (rule stored_file_size_bound)")));
    }
    if count > STORE_FILE_MAX_PIECES {
        return Err(usage(format!("too many pieces: at most {STORE_FILE_MAX_PIECES}")));
    }
    let (above, most) = ((count as i128 - 1) * STORED_PIECE_SIZE, count as i128 * STORED_PIECE_SIZE);
    if !(above < total && total <= most) {
        return Err(usage(format!("total_size does not fit {count} pieces of 1 MiB: it must be above {above} and at most {most} bytes (rule stored_file_size_bound)")));
    }
    let (private, allow_text) = (params.contains_key("--private"), params.get("--allow"));
    let (mut access, mut allow) = (Vec::new(), Vec::new());
    if private || allow_text.is_some() {
        allow = split_list(allow_text.map(String::as_str).unwrap_or(""));
        if allow_text.is_some() && allow.is_empty() {
            return Err(usage("--allow needs at least one account"));
        }
        if allow.len() > STORE_FILE_MAX_ALLOW {
            return Err(usage(format!("--allow takes at most {STORE_FILE_MAX_ALLOW} accounts")));
        }
        access.push(u8::from(private) | if allow.is_empty() { 0 } else { 2 });
        if !allow.is_empty() {
            access.push(allow.len() as u8);
            for a in &allow {
                let b = parse_account(a, "", "").map_err(|e| usage(format!("--allow: {e}")))?.bytes();
                access.push(b.len() as u8);
                access.extend(b);
            }
        }
    }
    let manifest = stored_file_manifest_root(piece_size as u32, total as u64, &pieces);
    let given = get("file_root");
    if given != "auto" && given != "AUTO" {
        if !is_hex(&given, 64) {
            return Err(usage("file_root must be 'auto' or the manifest root as 64 hex characters"));
        }
        if hex::decode(&given).unwrap() != manifest {
            return Err(usage(format!("file_root is not the manifest root of these pieces ({}): nothing was signed", hex::encode(manifest))));
        }
    }
    let root = stored_file_owner_root(&manifest, &sender.account_bytes(), &access);
    ctx.computed.insert("file_root".into(), root.to_vec());
    ctx.computed.insert("piece_count".into(), (count as u32).to_le_bytes().to_vec());
    ctx.computed.insert("access".into(), access);
    let mut extra = Map::new();
    extra.insert("file_root".into(), json!(hex::encode(root)));
    extra.insert("manifest_root".into(), json!(hex::encode(manifest)));
    extra.insert("root_form".into(), json!("owner-bound (rule stored_file_owner_root)"));
    extra.insert("piece_count".into(), json!(count));
    if private {
        extra.insert("access".into(), json!("private"));
    }
    if !allow.is_empty() {
        extra.insert("allow".into(), json!(allow));
    }
    Ok(extra)
}

/// What a participant of a multisig signs (rule multisig_participant_tag): bound to the chain and to the multisig account.
pub fn multisig_participant_digest(genesis_hash: &[u8], multisig_address: &[u8], inner: &[u8]) -> Result<[u8; 32], String> {
    if genesis_hash.len() != 32 {
        return Err("a participant's signature binds the chain's genesis hash (32 bytes)".into());
    }
    Ok(Sha3_256::new().chain_update(b"ZBC-MSIG").chain_update(genesis_hash).chain_update(multisig_address).chain_update(inner).finalize().into())
}

/// SHA3-256(min u32le || nonce u64le || count u32le || sorted participant addresses).
pub fn multisig_address(participants: &[Vec<u8>], nonce: i64, min_signatures: u32) -> [u8; 32] {
    let mut sorted = participants.to_vec();
    sorted.sort();
    let mut w = Writer::new().u32(min_signatures).i64(nonce).u32(sorted.len() as u32);
    for a in &sorted {
        w = w.bytes(a);
    }
    Sha3_256::digest(w.finish()).into()
}

/// The two fully custom bodies: multisig and app-settle.
pub fn custom_body(input: &CustomInput) -> Result<(Vec<u8>, Map<String, Value>), ToolError> {
    match input.def.command.as_str() {
        "multisig" => multisig_body(input),
        "app-settle" => settle_body(input),
        other => Err(ToolError::new(1, format!("no custom body for {other}"))),
    }
}

fn multisig_body(input: &CustomInput) -> Result<(Vec<u8>, Map<String, Value>), ToolError> {
    let p = input.params;
    let get = |k: &str| p.get(k).cloned().unwrap_or_default();
    let or = |k: &str, d: &str| { let v = get(k); if v.is_empty() { d.to_string() } else { v } };
    if input.ctx.genesis_hash.len() != 32 {
        return Err(usage("a multisig participant signature is bound to one chain (rule multisig_participant_tag): name the chain \
                          (--genesis <hex>, or a node), not v1"));
    }
    let mut participants = Vec::new();
    for a in split_list(&get("participants")) {
        participants.push(parse_account(&a, "", "").map_err(usage)?.bytes());
    }
    if participants.is_empty() {
        return Err(usage("Need at least one participant"));
    }
    let min_sigs = parse_integer(&get("min_signatures"), "uint32", "min_signatures")? as u32;
    let nonce = parse_integer(&or("nonce", "0"), "int64", "nonce")?;
    let signers = split_list(&get("signer_privkeys"));
    if signers.is_empty() {
        return Err(usage("Need at least one signer key"));
    }
    let recipient = parse_account(&get("recipient"), "", "recipient").map_err(usage)?;
    let amount = parse_integer(&get("amount"), "int64", "amount")?;
    let inner_fee = parse_integer(&or("inner_fee", "10000000"), "int64", "inner_fee")?;
    let ms = multisig_address(&participants, nonce, min_sigs);
    let inner = unsigned_bytes(&Unsigned {
        tx_type: SEND_ZBC, timestamp: input.timestamp, sender: typed_address(ZOOBC, &ms), recipient: recipient.bytes(),
        fee: inner_fee, body: send_zbc_body(amount), ..Default::default()
    }).map_err(usage)?;
    let inner_hash: [u8; 32] = Sha3_256::digest(&inner).into();
    let inner_digest = multisig_participant_digest(&input.ctx.genesis_hash, &ms, &inner).map_err(usage)?;
    let mut sigs: Vec<(String, [u8; 64])> = Vec::new();
    for sk in signers {
        let kp = KeyPair::from_hex(&sk).map_err(|_| usage("Invalid signer key"))?;
        sigs.push((hex::encode(kp.account_bytes()), kp.sign(&inner_digest)));
    }
    sigs.sort(); // the node keeps them in a map ordered by address hex
    let mut w = Writer::new().u32(1).u32(min_sigs).i64(nonce).u32(participants.len() as u32);
    for a in &participants {
        w = w.bytes(a);
    }
    w = w.u32(inner.len() as u32).bytes(&inner).u32(1).bytes(&inner_hash).u32(sigs.len() as u32);
    for (addr, sig) in &sigs {
        w = w.bytes(&hex::decode(addr).unwrap()).u32(sig.len() as u32).bytes(sig);
    }
    let mut extra = Map::new();
    extra.insert("multisig_address".into(), json!(hex::encode(ms)));
    extra.insert("multisig_zbc_address".into(), json!(encode_zbc_address(&ms, "ZBC").unwrap()));
    extra.insert("min_signatures".into(), json!(min_sigs));
    extra.insert("inner_tx_hash".into(), json!(hex::encode(inner_hash)));
    extra.insert("inner_fee".into(), json!(inner_fee));
    extra.insert("inner_timestamp".into(), json!(input.timestamp));
    extra.insert("digest_form".into(), json!("participant"));
    extra.insert("participant_digest".into(), json!(hex::encode(inner_digest)));
    extra.insert("fund_hint".into(), json!("send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool"));
    Ok((w.finish(), extra))
}

fn settle_body(input: &CustomInput) -> Result<(Vec<u8>, Map<String, Value>), ToolError> {
    let p = input.params;
    let get = |k: &str| p.get(k).cloned().unwrap_or_default();
    let app_id = parse_integer(&get("app_id"), "int64", "app_id")?;
    let seats = [KeyPair::from_hex(&get("p0_privkey")).map_err(|_| usage("seat keys must be 64 hex"))?,
                 KeyPair::from_hex(&get("p1_privkey")).map_err(|_| usage("seat keys must be 64 hex"))?];
    let turn_s = get("opening_turn");
    let turn = parse_integer(if turn_s.is_empty() { "0" } else { &turn_s }, "uint8", "opening_turn")?;
    if turn != 0 && turn != 1 {
        return Err(usage("opening_turn must be 0 or 1"));
    }
    let mut cells = Vec::new();
    for c in split_list(&get("moves")) {
        cells.push(parse_integer(&c, "uint8", "move")? as usize);
    }
    if cells.is_empty() {
        return Err(usage("no moves given"));
    }
    let mut state = [0u8; 9];
    let mut entries = Writer::new();
    for (k, &cell) in cells.iter().enumerate() {
        let seat = (turn as usize + k) % 2;
        if cell > 8 || state[cell] != 0 {
            return Err(usage(format!("illegal move at seq {}", k + 1)));
        }
        let mv = [cell as u8];
        let state_hash: [u8; 32] = Sha3_256::digest(state).into();
        let digest: [u8; 32] = Sha3_256::digest(Writer::new().i64(app_id).u32((k + 1) as u32).bytes(&state_hash).bytes(&mv).finish()).into();
        entries = entries.u8(seat as u8).u16(1).bytes(&mv).bytes(&seats[seat].sign(&digest));
        state[cell] = seat as u8 + 1;
    }
    let body = Writer::new().i64(app_id).u32(cells.len() as u32).u32(cells.len() as u32).bytes(&entries.finish()).finish();
    let mut extra = Map::new();
    extra.insert("app_id".into(), json!(app_id));
    extra.insert("opening_turn".into(), json!(turn));
    extra.insert("final_seq".into(), json!(cells.len()));
    Ok((body, extra))
}
