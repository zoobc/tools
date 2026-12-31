// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! Every file in spec/vectors, through the library and in-process through the CLI. The tests that need a node talk to a
//! stand-in on 127.0.0.1.

use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use zbc::body::{build_body, validate_param, BodyContext};
use zbc::cli::{run_with, Io};
use zbc::custom::{compute_fields, custom_body, CustomInput, ReferenceBlock};
use zbc::message::{message_digest_v1, verify_message_at, SCHEME, SCHEME_V1_ACCEPTED, V1_SUNSET};
use zbc::*;

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors").join(name);
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p:?}"))).unwrap()
}
fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}
fn plain_params(v: &Value) -> HashMap<String, String> {
    v["params"].as_object().unwrap().iter().map(|(k, x)| (k.clone(), x.as_str().unwrap().to_string())).collect()
}
/// The parameters with the command's own options beside them, under their names with the two dashes, as the CLI passes them.
fn params_of(v: &Value) -> HashMap<String, String> {
    let mut p = plain_params(v);
    for (k, x) in v["options"].as_object().into_iter().flatten() {
        p.insert(format!("--{k}"), match x {
            Value::Bool(true) => String::new(),
            Value::String(t) => t.clone(),
            other => panic!("an option that is neither true nor a text: {other}"),
        });
    }
    p
}
/// What a vector adds to the command line: the rules of its description stated as on, --chain, the command's own options.
fn option_args(v: &Value, def: &TxDef) -> Vec<String> {
    let mut args = Vec::new();
    for rule in &def.rules {
        args.extend(["--rule".to_string(), format!("{rule}=on")]);
    }
    if let Some(chain) = v["chain"].as_str().filter(|c| !c.is_empty()) {
        args.extend(["--chain".to_string(), chain.to_string()]);
    }
    for (k, x) in v["options"].as_object().into_iter().flatten() {
        args.push(format!("--{k}"));
        if let Value::String(t) = x {
            args.push(t.clone());
        }
    }
    args
}
/// The fields a recorded transaction may have: one this suite does not know is a failure, not a thing passed over.
const VECTOR_FIELDS: [&str; 16] = ["name", "command", "type", "key", "params", "options", "chain", "genesis", "timestamp", "fee", "message", "escrow", "files", "node_registry",
                                   "reference_block", "expected"];
fn recorded(files: &[(&str, &str)]) -> Vec<Value> {
    let mut all = Vec::new();
    for (file, member) in files {
        let list = load(file)[*member].as_array().unwrap_or_else(|| panic!("{file} has no {member}")).clone();
        assert!(!list.is_empty(), "{file}: no vectors");
        for v in &list {
            for k in v.as_object().unwrap().keys() {
                assert!(VECTOR_FIELDS.contains(&k.as_str()), "{file}, {}: a field this suite does not know: {k}", s(v, "name"));
            }
            assert!(command(&s(v, "command")).is_some(), "{file}, {}: a command this port does not know", s(v, "name"));
        }
        all.extend(list);
    }
    all
}
fn every_transaction() -> Vec<Value> {
    recorded(&[("transactions.json", "vectors"), ("transactions-all.json", "vectors"), ("node-keys.json", "transactions")])
}
fn obj(out: &str) -> Value {
    serde_json::from_str(out).unwrap_or_else(|_| panic!("no JSON: {out}"))
}
fn kp(seed_byte: &str) -> KeyPair {
    KeyPair::from_hex(&seed_byte.repeat(32)).unwrap()
}

fn cli(args: &[&str], stdin: &str, env: &[(&str, &str)]) -> (i32, String, String) {
    cli_bytes(args, stdin.as_bytes(), env)
}
fn cli_bytes(args: &[&str], stdin: &[u8], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut input = stdin;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let map: HashMap<String, String> = env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let getenv = |k: &str| map.get(k).cloned();
    let code = {
        let mut io = Io { stdin: &mut input, stdout: &mut out, stderr: &mut err, env: &getenv, is_tty: false };
        run_with(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), &mut io)
    };
    (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
}

#[test]
fn keys_and_wallets() {
    let d = load("keys.json");
    for x in d["seeds"].as_array().unwrap() {
        let kp = KeyPair::from_hex(&s(x, "seed")).unwrap();
        assert_eq!(hex::encode(kp.public_key), s(x, "public_key"));
        assert_eq!(kp.address(), s(x, "address"));
        assert_eq!(kp.node_address(), s(x, "node_address"));
    }
    for w in d["wallets"].as_array().unwrap() {
        assert!(validate_mnemonic(&s(w, "mnemonic")));
        for a in w["accounts"].as_array().unwrap() {
            let (kp, path) = wallet_account(&s(w, "mnemonic"), a["index"].as_u64().unwrap() as u32, &s(w, "passphrase")).unwrap();
            assert_eq!(path, s(a, "path"));
            assert_eq!(hex::encode(kp.seed), s(a, "seed"));
            assert_eq!(kp.address(), s(a, "address"));
            assert_eq!(kp.node_address(), s(a, "node_address"));
        }
    }
}

#[test]
fn addresses() {
    let mut seen_as_no_account = 0;
    for v in load("addresses.json")["vectors"].as_array().unwrap() {
        let input = s(v, "input");
        let chain = s(v, "chain");
        let r = parse_address(&input, &chain);
        if v["valid"].as_bool().unwrap() {
            let p = r.unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(p.account_type as i64, v["account_type"].as_i64().unwrap(), "{input}");
            assert_eq!(hex::encode(p.bytes()), s(v, "address_bytes"), "{input}");
            assert_eq!(p.type_name(), s(v, "type_label"), "{input} ({chain}): label");
            // `account` false: the plain reader reads it (a node's name), the account reader refuses it; every other text
            // is the same account to both
            let account = parse_account(&input, &chain, "recipient");
            assert_eq!(account.as_ref().ok(), v["account"].as_bool().unwrap_or(true).then_some(&p), "{input} ({chain}): as an account");
            seen_as_no_account += account.is_err() as usize;
        } else {
            assert!(r.is_err(), "{input} accepted, reference refuses it");
            assert!(parse_account(&input, &chain, "recipient").is_err(), "{input} accepted as an account, reference refuses it");
        }
    }
    assert_eq!(seen_as_no_account, 2, "the vectors with `account` false");
}

#[test]
fn messages() {
    let d = load("messages.json");
    let other_chain = hex::decode("090ab3c7e0ce0630f9b6a3d9694dc4d2d5e1ccd018352ef27de6cd8de0a61878").unwrap();
    for v in d["vectors"].as_array().unwrap() {
        let kp = KeyPair::from_hex(&s(v, "seed")).unwrap();
        let msg = hex::decode(s(v, "message_hex")).unwrap();
        let genesis = hex::decode(s(v, "genesis_hash")).unwrap();
        let sm = sign_message(&kp, &msg, &genesis);
        assert_eq!((sm.scheme, sm.genesis_hash), (SCHEME, s(v, "genesis_hash")));
        assert_eq!((sm.address, sm.public_key, sm.digest, sm.signature.clone()), (s(v, "address"), s(v, "public_key"), s(v, "digest"), s(v, "signature")));
        let sig = hex::decode(s(v, "signature")).unwrap();
        let r = verify_message_at(&s(v, "address"), &msg, &sig, Some(&genesis), V1_SUNSET + 1);
        assert!(r.valid && r.scheme == SCHEME && hex::encode(r.digest) == s(v, "digest"), "{}", s(v, "message"));
        assert!(verify_message(&s(v, "address"), &msg, &sig, Some(&genesis)));
        assert!(!verify_message(&s(v, "address"), &msg, &sig, None), "v2 needs the genesis");
        assert!(!verify_message(&s(v, "address"), &msg, &sig, Some(&other_chain)), "v2 is chain-bound");
    }
    for v in d["legacy_v1"].as_array().unwrap() {
        let msg = hex::decode(s(v, "message_hex")).unwrap();
        let sig = hex::decode(s(v, "signature")).unwrap();
        assert_eq!(hex::encode(message_digest_v1(&msg)), s(v, "digest"));
        let r = verify_message_at(&s(v, "address"), &msg, &sig, Some(&other_chain), V1_SUNSET - 1);
        assert!(r.valid && r.scheme == SCHEME_V1_ACCEPTED && hex::encode(r.digest) == s(v, "digest"), "{}", s(v, "message"));
        assert!(verify_message_at(&s(v, "address"), &msg, &sig, None, V1_SUNSET - 1).valid, "v1 needs no genesis");
        assert!(!verify_message_at(&s(v, "address"), &msg, &sig, Some(&other_chain), V1_SUNSET).valid, "v1 is refused from the sunset on");
    }
    for n in d["invalid"].as_array().unwrap() {
        let sig = hex::decode(s(n, "signature")).unwrap_or_default();
        let genesis = n["genesis_hash"].as_str().map(|g| hex::decode(g).unwrap());
        assert!(!verify_message(&s(n, "address"), s(n, "message").as_bytes(), &sig, genesis.as_deref()), "{}", s(n, "case"));
    }
}

fn sender_of(v: &Value) -> KeyPair {
    let key = s(v, "key");
    if is_node_key_text(&key) { KeyPair::from_node_key_text(&key) } else { KeyPair::from_hex(&key) }.unwrap()
}

fn escrow_of(v: &Value) -> Option<Escrow> {
    v["escrow"].as_object().map(|e| {
        for k in e.keys() {
            assert!(["approver", "commission", "timeout", "instruction"].contains(&k.as_str()), "{}: an escrow field this suite does not know: {k}", s(v, "name"));
        }
        Escrow { approver: e["approver"].as_str().unwrap().into(), commission: e.get("commission").and_then(Value::as_i64).unwrap_or(0), timeout: e["timeout"].as_i64().unwrap(),
                 instruction: e.get("instruction").and_then(Value::as_str).unwrap_or("").into(), ..Default::default() }
    })
}

fn check_signed(v: &Value, body: Vec<u8>, built_recipient: Vec<u8>) {
    let name = s(v, "name");
    let e = &v["expected"];
    let def = command(&s(v, "command")).unwrap();
    let kp = sender_of(v);
    let mut recipient = built_recipient;
    if def.recipient == "required" {
        recipient = parse_account(&s(&v["params"], "recipient"), &s(v, "chain"), "").unwrap().bytes();
    } else if let Some(named) = def.recipient.strip_prefix("from:") {
        recipient = parse_account(&s(&v["params"], named), "", "").unwrap().bytes();
    }
    let mut message = v["message"].as_str().unwrap_or("").as_bytes().to_vec();
    if !v["node_registry"].is_null() {
        // claim-node: the registered owner, and the notice when the signer is someone else
        let text = s(&v["params"], "node_privkey");
        let node = if typed_node_layout(&def.command, &plain_params(v)) { node_arg(&text, false).unwrap().hash } else { KeyPair::from_hex(&text).unwrap().public_key };
        let (r, notice) = claim_notice(&v["node_registry"], &node, &kp.account_bytes(), NODE_CLAIM_DELAY_BLOCKS).unwrap_or_else(|e| panic!("{name}: {e}"));
        recipient = r;
        message = notice.into_bytes();
    }
    let tx = Unsigned { tx_type: v["type"].as_u64().unwrap() as u32, timestamp: v["timestamp"].as_i64().unwrap(), sender: kp.account_bytes(), recipient,
                        fee: v["fee"].as_i64().unwrap(), body, escrow: escrow_of(v), message, version: 1 };
    let signed = sign_transaction(&tx, &kp, &SigningContext::of(&s(v, "genesis")).unwrap()).unwrap();
    assert_eq!(hex::encode(&signed.unsigned), s(e, "unsigned_bytes"), "{name}");
    assert_eq!(hex::encode(signed.digest), s(e, "digest"), "{name}");
    assert_eq!(hex::encode(&signed.signature), s(e, "signature"), "{name}");
    assert_eq!(hex::encode(&signed.bytes), s(e, "transaction_bytes"), "{name}");
    assert_eq!(hex::encode(signed.hash), s(e, "transaction_hash"), "{name}");
    assert_eq!(serde_json::to_value(&signed.payload).unwrap(), e["payload"], "{name} payload");
}

#[test]
fn node_keys() {
    let d = load("node-keys.json");
    let unhex = |v: &Value| hex::decode(v.as_str().unwrap()).unwrap();
    let c = &d["context"];
    let (owner, locked) = (unhex(&c["owner_account"]), c["locked_balance"].as_i64().unwrap());
    let block = ReferenceBlock { hash: unhex(&c["block_hash"]), height: c["block_height"].as_u64().unwrap() as u32 };
    assert_eq!(hex::encode(ownership_message(&owner, &block)), s(c, "proof_message"));
    let keys = d["keys"].as_array().unwrap();
    for k in keys {
        let key = NodeKey::from_typed(&unhex(&k["typed_key"])).unwrap();
        assert_eq!((key.key_type() as u64, hex::encode(key.key()), hex::encode(key.typed())), (k["type"].as_u64().unwrap(), s(k, "key"), s(k, "typed_key")));
        assert_eq!((hex::encode(key.hash()), key.name(), key.id().to_string(), hex::encode(key.account_bytes())), (s(k, "key_hash"), s(k, "name"), s(k, "node_id"), s(k, "node_account")));
    }
    for (k, other) in [(&keys[0], &keys[1]), (&keys[1], &keys[0])] {
        let (key, new) = (NodeKey::from_typed(&unhex(&k["typed_key"])).unwrap(), NodeKey::from_typed(&unhex(&other["typed_key"])).unwrap());
        let (hash, proof, b) = (key.hash(), unhex(&k["proof_of_ownership"]), &k["bodies"]);
        assert_eq!(hex::encode(register_node_body(&key, &owner, locked, &proof)), s(b, "registration"));
        assert_eq!(hex::encode(update_node_body(&hash, locked, &proof, None)), s(b, "update_stake"));
        assert_eq!(hex::encode(update_node_body(&hash, locked, &unhex(&other["proof_of_ownership"]), Some(&new))), s(b, "update_key_change"));
        assert_eq!(hex::encode(remove_node_body(&hash)), s(b, "removal"));
        assert_eq!(hex::encode(claim_node_body(&hash, &proof)), s(b, "claim"));
    }
    let node = KeyPair::from_node_key_text(&s(&keys[0], "secret_text")).unwrap();
    assert_eq!(hex::encode(node.node_key().unwrap().typed()), s(&keys[0], "typed_key"));
    assert_eq!(hex::encode(typed_proof_of_ownership(&owner, &node, &block)), s(&keys[0], "proof_of_ownership"));
    assert_eq!(hex::encode(node.sign_digest(&unhex(&c["duty_digest"]))), s(&keys[0], "duty_signature"));
    let v = &d["signature"];
    let signer = KeyPair::from_node_key_text(&s(v, "secret_text")).unwrap();
    assert_eq!(hex::encode(node_sign(s(v, "domain").as_bytes(), &unhex(&v["message"]), &signer)), s(v, "typed_signature"));
    for n in d["invalid"]["typed_keys"].as_array().unwrap() {
        assert!(NodeKey::from_typed(&unhex(&n["typed_key"])).is_err(), "{}", s(n, "case"));
    }
    for n in d["invalid"]["secret_texts"].as_array().unwrap() {
        assert!(KeyPair::from_node_key_text(&s(n, "text")).is_err(), "{}", s(n, "case"));
    }
}

#[test]
fn node_proof_lines() {
    let d = load("node-keys.json");
    for g in d["proof_lines"].as_array().unwrap() {
        let p = read_node_proof(&s(g, "line")).unwrap();
        assert_eq!((hex::encode(p.key.typed()), hex::encode(&p.message), hex::encode(&p.signature), p.block_height as u64),
                   (s(g, "typed_key"), s(g, "message"), s(g, "signature"), g["block_height"].as_u64().unwrap()), "{}", s(g, "case"));
        assert_eq!(write_node_proof(&p.key, &p.proof()), s(g, "line"));
        assert_eq!(read_node_proof(&format!("  {}\n", s(g, "line"))).unwrap().proof(), p.proof(), "{}", s(g, "case"));
    }
    for n in d["invalid"]["proof_lines"].as_array().unwrap() {
        assert!(read_node_proof(&s(n, "line")).is_err(), "{}", s(n, "case"));
    }
    let checks = d["proof_checks"].as_array().unwrap();
    assert!(!checks.is_empty());
    for c in checks {
        for k in c.as_object().unwrap().keys() {
            assert!(["case", "line", "account", "tip_height", "exit_code", "proof_verified"].contains(&k.as_str()), "{}: a field this suite does not know: {k}", s(c, "case"));
        }
        let p = read_node_proof(&s(c, "line")).unwrap();
        let tip = match &c["tip_height"] {
            Value::Null => None,
            h => Some(h.as_u64().unwrap() as u32),
        };
        let r = check_node_proof(&p, &hex::decode(s(c, "account")).unwrap(), tip);
        let code = c["exit_code"].as_i64().unwrap();
        assert_eq!(r.as_ref().map_or_else(|e| e.code as i64, |_| 0), code, "{}", s(c, "case"));
        if code == 0 {
            assert_eq!(p.verified_here(), c["proof_verified"].as_bool().unwrap(), "{}", s(c, "case"));
        }
    }
    // a public key or an R of small order: refused, whatever the equation says (S = 0 and R = the identity fit the identity key)
    let listed: BTreeSet<String> = d["small_order_points"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect();
    assert_eq!(ED25519_SMALL_ORDER.iter().map(|p| p.to_string()).collect::<BTreeSet<_>>(), listed);
    let one = hex::decode(d["small_order_points"][0].as_str().unwrap()).unwrap();
    assert!(!ed25519_verify(b"any message", &[one.clone(), vec![0; 32]].concat(), &one));
}

/// signing.md 1a: the comparison leaves the top bit of the last byte out, so the list has ten encodings, two of them with
/// x = 0 and the sign bit set. A forged signature (R of small order, S = 0) under each is refused for two messages.
#[test]
fn a_point_of_small_order_is_refused_whatever_its_sign_bit() {
    let d = load("node-keys.json");
    let listed: BTreeSet<Vec<u8>> = d["small_order_points"].as_array().unwrap().iter().map(|p| hex::decode(p.as_str().unwrap()).unwrap()).collect();
    let mut ten: BTreeSet<Vec<u8>> = BTreeSet::new();
    for p in &listed {
        for bit in [0u8, 0x80] {
            let mut q = p.clone();
            q[31] = q[31] & 0x7f | bit;
            ten.insert(q);
        }
    }
    assert_eq!(ten.len(), 10);
    assert_eq!(listed, ten);
    let odd = [hex::decode(format!("01{}80", "00".repeat(30))).unwrap(), hex::decode(format!("ec{}", "ff".repeat(31))).unwrap()];
    assert!(odd.iter().all(|p| ten.contains(p)));
    let mut forged = 0;
    for key in &ten {
        for r in &ten {
            for message in [&b"pay me everything"[..], &b"pay me nothing"[..]] {
                forged += 1;
                assert!(!ed25519_verify(message, &[r.clone(), vec![0; 32]].concat(), key), "taken: key {} R {}", hex::encode(key), hex::encode(r));
            }
        }
    }
    assert_eq!(forged, 200);
    // a good key: an R of small order under it is refused too, and x = 0 with the sign bit set is no point this port takes
    let good = kp("11").public_key;
    for r in &ten {
        assert!(!ed25519_verify(b"pay me everything", &[r.clone(), vec![0; 32]].concat(), &good), "{}", hex::encode(r));
    }
    for p in &odd {
        assert!(zbc::keys::has_small_order(p), "{}", hex::encode(p));
        let signed = kp("11").sign(b"x");
        assert!(!ed25519_verify(b"x", &signed, p), "{}", hex::encode(p));
    }
    // and the function is no refusal of everything
    assert!(ed25519_verify(b"x", &kp("11").sign(b"x"), &good));
}

#[test]
fn registry_key_proofs() {
    let d = load("node-keys.json");
    let proofs = d["key_proofs"].as_array().unwrap();
    assert_eq!(proofs.len(), 2);
    for k in proofs {
        let def = command(&s(k, "command")).unwrap();
        let (_, tag) = registry_key_proof_kind(&def.command).unwrap();
        let h = |name: &str| hex::decode(s(k, name)).unwrap();
        let message = registry_key_proof_message(tag, &h("genesis"), &h("sender_account"), &h("body_without_proof"));
        assert_eq!((tag.to_string(), hex::encode(&message)), (s(k, "tag"), s(k, "message")));
        assert_eq!(hex::encode(KeyPair::from_hex(&s(k, "registered_seed")).unwrap().sign(&message)), s(k, "key_proof"));
        assert_eq!(def.body.last().unwrap().name, "key_proof");
    }
}

#[test]
fn chain_layout() {
    let d = load("node-keys.json");
    for c in d["chain_info"].as_array().unwrap() {
        assert_eq!(typed_node_keys(c["info"].as_object().unwrap(), Some(&c["fee_params"])), c["typed_node_keys"].as_bool(), "{}", s(c, "case"));
    }
    for c in d["layout_cases"].as_array().unwrap() {
        assert_eq!(is_node_command(&s(c, "command")), c["node_command"].as_bool().unwrap(), "{}", s(c, "case"));
        let r = check_layout(command(&s(c, "command")).unwrap(), &plain_params(c), c["typed_node_keys"].as_bool());
        assert_eq!(r.as_ref().err().map(|e| e.code), c["refused"].as_bool().unwrap().then_some(2), "{}", s(c, "case"));
    }
}

fn names_a_node(words: &str) -> bool {
    words.contains("a node's name") || words.contains("a node's own account")
}

#[test]
fn a_node_name_is_no_account() {
    let d = load("node-keys.json");
    for c in d["account_texts"].as_array().unwrap() {
        let (case, text, chain) = (s(c, "case"), s(c, "text"), s(c, "chain"));
        let r = parse_account(&text, &chain, "");
        if c["account"].as_bool().unwrap() {
            assert_eq!(r.unwrap(), parse_address(&text, &chain).unwrap(), "{case}");
            continue;
        }
        assert!(names_a_node(&r.err().unwrap()), "{case}");
        let escrow = Escrow { approver: text, timeout: 1, ..Default::default() };
        assert!(names_a_node(&escrow.to_bytes().unwrap_err()), "{case}, approver");
        assert!(names_a_node(&escrow.to_payload().err().unwrap()), "{case}, approver in the payload");
    }
    let sender = kp("11");
    let ctx = SigningContext::of(&s(&d["transactions"][0], "genesis")).unwrap();
    let cases = d["account_params"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let (case, params, def) = (s(c, "case"), plain_params(c), command(&s(c, "command")).unwrap());
        let p = def.params.iter().find(|p| p.name == s(c, "param")).unwrap();
        let e = validate_param(p, &params[&p.name]).unwrap_err();
        assert!(e.code == 2 && names_a_node(&e.message), "{case}: {}", e.message);
        let e = if matches!(def.custom.as_deref(), Some("multisig") | Some("settle")) {
            custom_body(&CustomInput { def, params: &params, sender: &sender, ctx: &ctx, timestamp: 1, block: None }).err().unwrap()
        } else {
            build_body(def, &params, &BodyContext { sender: Some(sender.clone()), ..Default::default() }).unwrap_err()
        };
        assert!(names_a_node(&e.message), "{case}, body: {}", e.message);
    }
}

/// The LIBRARY's signing function refuses a node's own account (type 17) as recipient and as escrow approver, and so does the
/// reader of a batch file: the command line refuses earlier, in the account reader.
#[test]
fn a_node_account_receives_and_approves_nothing() {
    let (sender, ctx, to) = (kp("11"), SigningContext::of(&"ab".repeat(32)).unwrap(), kp("22").account_bytes());
    let node = [vec![0x11, 0, 0, 0], vec![1; 32]].concat();
    let tx = |recipient: &[u8], escrow: Option<Escrow>| Unsigned { tx_type: zbc::transaction::SEND_ZBC, timestamp: 1, sender: sender.account_bytes(), recipient: recipient.to_vec(), fee: 1,
                                                                    body: send_zbc_body(1), escrow, message: Vec::new(), version: 1 };
    assert!(sign_transaction(&tx(&to, None), &sender, &ctx).is_ok());
    assert_eq!(sign_transaction(&tx(&node, None), &sender, &ctx).err().unwrap(), "a node's own account (type 17) receives nothing: name its owner's account");
    let held = Escrow { timeout: 1, approver_bytes: node.clone(), ..Default::default() };
    assert_eq!(sign_transaction(&tx(&to, Some(held)), &sender, &ctx).err().unwrap(), "a node's own account (type 17) approves no escrow");
    let name = KeyPair::from_node_key_text(&format!("ed25519:{}", "22".repeat(32))).unwrap().address();
    assert!(name.starts_with("ZNK_"));
    let e = zbc::commands::read_batch("send-zbc-batch", "f", format!("# x\n{name},5\n").as_bytes(), "").unwrap_err();
    assert!(e.message.contains("f line 2: a node's own account (type 17) receives nothing"), "{}", e.message);
}

#[test]
fn claim_notice_refusals() {
    let all = load("transactions-all.json");
    let v = all["vectors"].as_array().unwrap().iter().find(|v| v["name"] == "claim-node/other-claimer").expect("claim-node/other-claimer");
    let node = KeyPair::from_hex(&s(&v["params"], "node_privkey")).unwrap();
    let claimer = KeyPair::from_hex(&s(v, "key")).unwrap().account_bytes();
    let mut no_owner = v["node_registry"].clone();
    for n in no_owner["nodes"].as_array_mut().unwrap() {
        n["account_address"] = Value::from("");
    }
    for (registry, why) in [(json!({"nodes": []}), "not in the node's registry"), (no_owner, "no owner account")] {
        let err = claim_notice(&registry, &node.public_key, &claimer, NODE_CLAIM_DELAY_BLOCKS).unwrap_err();
        assert!(err.contains(why), "{err}");
    }
}

#[test]
fn core_transactions() {
    for v in recorded(&[("transactions.json", "vectors")]) {
        let p = plain_params(&v);
        let body = match s(&v, "command").as_str() {
            "send-zbc" => send_zbc_body(p["amount"].parse().unwrap()),
            "approve-escrow" => approval_escrow_body(p["approval"].parse().unwrap(), &hex::decode(&p["transaction_hash"]).unwrap()).unwrap(),
            other => panic!("transactions.json holds a command this test does not build: {other}"),
        };
        assert_eq!(hex::encode(&body), s(&v["expected"], "body"), "{}", s(&v, "name"));
        check_signed(&v, body, Vec::new());
    }
}

#[test]
fn all_transaction_types() {
    let mut compared = 0;
    let all = recorded(&[("transactions-all.json", "vectors"), ("node-keys.json", "transactions")]);
    for v in all.clone() {
        let (name, def) = (s(&v, "name"), command(&s(&v, "command")).unwrap());
        let (params, sender) = (params_of(&v), sender_of(&v));
        let ctx = SigningContext::of(&s(&v, "genesis")).unwrap();
        let custom = def.custom.as_deref().unwrap_or("");
        let mut recipient = Vec::new();
        let body = if zbc::commands::CUSTOM.contains(&custom) {
            let built = zbc::commands::build(def, &params, &sender, &ctx, &s(&v, "chain"), None, v["message"].as_str().unwrap_or("").len(), false, false).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(built.tx_type as u64, v["type"].as_u64().unwrap(), "{name}");
            recipient = built.recipient;
            built.body
        } else if custom == "multisig" || custom == "settle" {
            custom_body(&CustomInput { def, params: &params, sender: &sender, ctx: &ctx, timestamp: v["timestamp"].as_i64().unwrap(), block: None }).unwrap_or_else(|e| panic!("{name}: {e}")).0
        } else {
            let block = v["reference_block"].as_object().map(|b| ReferenceBlock { hash: hex::decode(b["block_hash"].as_str().unwrap()).unwrap(), height: b["height"].as_u64().unwrap() as u32 });
            let mut bc = BodyContext { sender: Some(sender.clone()), ..Default::default() };
            for (k, h) in v["files"].as_object().into_iter().flatten() {
                bc.files.insert(k.clone(), hex::decode(h.as_str().unwrap()).unwrap());
            }
            compute_fields(&CustomInput { def, params: &params, sender: &sender, ctx: &ctx, timestamp: v["timestamp"].as_i64().unwrap(), block: block.as_ref() }, &mut bc)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            build_body(def, &plain_params(&v), &bc).unwrap_or_else(|e| panic!("{name}: {e}"))
        };
        assert_eq!(hex::encode(&body), s(&v["expected"], "body"), "{name} body");
        compared += 1;
        if name == "claim-node/other-claimer" {
            // kept as committed (bare node keys, which the tools no longer build): its notice has the wording of the tools
            // before 0.7.2, so its body is compared and its envelope is not. node-keys.json has the claim with the notice of today.
            continue;
        }
        check_signed(&v, body, recipient);
    }
    assert_eq!(compared, all.len(), "a vector was passed over");
    assert!(compared >= 103, "{compared} vectors");
}

#[test]
fn every_command_has_a_vector() {
    let mut have: BTreeSet<String> = recorded(&[("transactions-all.json", "vectors"), ("node-keys.json", "transactions")]).iter().map(|v| s(v, "command")).collect();
    for c in load("commands.json")["vectors"].as_array().unwrap() {
        if c["expected"]["exit_code"] == 0 {
            have.insert(c["args"][0].as_str().unwrap().to_string());
        }
    }
    have.insert("voucher-create".into()); // its keys are random: scripts/check-commands-cli.py runs it
    let without: Vec<&str> = all_commands().iter().map(|c| c.command.as_str()).chain(all_helpers().iter().map(|h| h.command.as_str())).filter(|c| !have.contains(*c)).collect();
    assert_eq!(without, Vec::<&str>::new());
    assert_eq!((all_commands().len(), all_helpers().len()), (86, 10));
}

#[test]
fn the_list_names_every_command() {
    let (code, out, _) = cli(&["list"], "", &[]);
    assert_eq!(code, 0);
    // the lines of the groups: after the first "[group]", two spaces and the command
    let named: BTreeSet<&str> = out.lines().skip_while(|l| !l.starts_with('[')).filter(|l| l.starts_with("  ") && !l.starts_with("   ")).filter_map(|l| l.split_whitespace().next()).collect();
    let mut want: BTreeSet<&str> = all_commands().iter().map(|c| c.command.as_str()).chain(all_helpers().iter().map(|h| h.command.as_str())).collect();
    want.extend(["sign-message", "verify-message", "decrypt-message"]);
    assert_eq!(want.len(), 99);
    assert_eq!(want.difference(&named).collect::<Vec<_>>(), Vec::<&&str>::new());
    assert!(out.contains("99 commands"), "{}", out.lines().next().unwrap());
    assert_eq!(named.difference(&want).collect::<Vec<_>>(), Vec::<&&str>::new(), "a command the spec does not have");
}

#[test]
fn transaction_id_is_int64_le() {
    assert_eq!(zbc::transaction::transaction_id(&hex::decode("4ac2d11be8fe534bf2b2776fa7c1a3ece08e17f3b71e8d796545f5edde8b86fa").unwrap()), 5427962248764179018);
}

/// The command line of a recorded transaction: every parameter in its place, then what the vector states.
fn args_of(v: &Value, def: &TxDef, token_as_option: bool) -> Vec<String> {
    let params = plain_params(v);
    let mut args: Vec<String> = vec![def.command.clone(), s(v, "key")];
    for p in &def.params[1..] {
        if token_as_option && def.command == "liquid-payment" && p.name == "token_id" {
            continue;
        }
        args.push(params.get(&p.name).cloned().or_else(|| p.default.clone()).unwrap_or_default());
    }
    args.extend(["--fee".into(), v["fee"].to_string(), "--timestamp".into(), v["timestamp"].to_string(), "--genesis".into(), s(v, "genesis"), "--offline".into()]);
    args.extend(option_args(v, def));
    args
}

#[test]
fn cli_offline_reproduces_every_vector() {
    let (mut ran, mut need_a_node) = (0, Vec::new());
    for v in every_transaction() {
        let def = command(&s(&v, "command")).unwrap();
        if def.needs_node || def.params.iter().any(|p| p.kind == "file") {
            // what a node or a file must give: scripts/check-commands-cli.py and check-node-key-cli.py run these against a stand-in
            need_a_node.push(def.command.clone());
            continue;
        }
        let params = plain_params(&v);
        let mut args = args_of(&v, def, true);
        if let Some(m) = v["message"].as_str().filter(|m| !m.is_empty()) {
            args.extend(["--message".into(), m.into()]);
        }
        if let Some(e) = v["escrow"].as_object() {
            args.extend(["--escrow-approver".into(), e["approver"].as_str().unwrap().into(), "--escrow-commission".into(), e["commission"].to_string(), "--escrow-timeout".into(), e["timeout"].to_string()]);
            if let Some(i) = e.get("instruction").and_then(Value::as_str).filter(|i| !i.is_empty()) {
                args.extend(["--escrow-instruction".into(), i.into()]);
            }
        }
        if def.command == "liquid-payment" && params.get("token_id").is_some_and(|t| t != "0") {
            args.extend(["--token".into(), params["token_id"].clone()]);
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, out, err) = cli(&refs, "", &[]);
        assert_eq!(code, 0, "{}: {out}{err}", s(&v, "name"));
        let j = obj(&out);
        assert_eq!(j["transaction_hash"], v["expected"]["transaction_hash"], "{}", s(&v, "name"));
        assert_eq!(j["unsigned_bytes"], v["expected"]["unsigned_bytes"], "{}", s(&v, "name"));
        assert_eq!(j["payload"], v["expected"]["payload"], "{}", s(&v, "name"));
        ran += 1;
    }
    need_a_node.sort();
    need_a_node.dedup();
    // nothing else is left out: the commands that ask a node for a block or read a file
    for c in &need_a_node {
        let def = command(c).unwrap();
        assert!(def.needs_node || def.params.iter().any(|p| p.kind == "file"));
    }
    assert!(ran >= 100, "{ran} vectors through the command line");
}

#[test]
fn cli_exit_codes() {
    let (cases, typed) = (load("cli.json"), load("node-keys.json"));
    assert_eq!(cases["vectors"].as_array().unwrap().len(), 164);
    let mut ran = 0;
    for c in cases["vectors"].as_array().unwrap().iter().chain(typed["cli"].as_array().unwrap()) {
        let case = s(c, "case");
        for k in c.as_object().unwrap().keys() {
            assert!(["case", "args", "stdin", "env", "exit_code", "error_class", "success", "error_has", "output_has", "output_excludes", "stderr"].contains(&k.as_str()),
                    "{case}: a field this suite does not know: {k}");
        }
        let args: Vec<&str> = c["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
        let env: Vec<(&str, &str)> = c["env"].as_object().map_or(vec![], |m| m.iter().map(|(k, v)| (k.as_str(), v.as_str().unwrap())).collect());
        let (code, out, err) = cli(&args, c["stdin"].as_str().unwrap_or(""), &env);
        assert_eq!(code as i64, c["exit_code"].as_i64().unwrap(), "{case}: {out}{err}");
        if let Some(success) = c["success"].as_bool() {
            assert_eq!(obj(&out)["success"], success, "{case}");
        }
        if let Some(class) = c["error_class"].as_str().filter(|x| !x.is_empty()) {
            assert_eq!(obj(&out)["error_class"], class, "{case}");
        }
        for (k, x) in c["output_has"].as_object().into_iter().flatten() {
            assert_eq!(&obj(&out)[k], x, "{case}: {k}");
        }
        if let Some(words) = c["error_has"].as_str() {
            assert!(obj(&out)["error"].as_str().unwrap().contains(words), "{case}: {out}");
        }
        if let Some(want) = c["stderr"].as_str() {
            let said: String = err.split_inclusive('\n').filter(|l| !(l.starts_with("fee: ") && l.contains("assumed"))).collect();
            assert_eq!(said, want, "{case}");
        }
        for secret in c["output_excludes"].as_array().into_iter().flatten() {
            let secret = secret.as_str().unwrap();
            assert!(!out.contains(secret) && !err.contains(secret), "{case}: a private key is in the output");
        }
        ran += 1;
    }
    assert_eq!(ran, 164 + typed["cli"].as_array().unwrap().len());
}

/// A stake update with ZBC_NEW_NODE_KEY left in the environment is no key change: the new key has to be named.
#[test]
fn the_new_node_key_is_named() {
    let words = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only";
    let all = load("node-keys.json");
    let t = all["transactions"].as_array().unwrap().iter().find(|x| x["command"] == "update-node" && s(&x["params"], "new_node_privkey").starts_with("ZBCNODE1:")).unwrap();
    let (key, p, fee, ts, genesis) = (s(t, "key"), plain_params(t), t["fee"].to_string(), t["timestamp"].to_string(), s(t, "genesis"));
    let args = |new: &[&'static str]| -> Vec<String> {
        let mut a: Vec<String> = vec!["update-node".into(), key.clone(), p["node_privkey"].clone(), p["locked_balance"].clone()];
        a.extend(new.iter().map(|x| x.to_string()));
        a.extend(["--fee".into(), fee.clone(), "--timestamp".into(), ts.clone(), "--genesis".into(), genesis.clone(), "--offline".into()]);
        a
    };
    let env = [("ZBC_NEW_NODE_KEY", p["new_node_privkey"].as_str())];
    for a in [args(&[]), args(&[""])] {
        let (rc, out, _) = cli(&a.iter().map(String::as_str).collect::<Vec<_>>(), "", &env);
        assert_eq!((rc, obj(&out)["error"].as_str().unwrap()), (2, words));
    }
    let (rc, out, _) = cli(&args(&["@env"]).iter().map(String::as_str).collect::<Vec<_>>(), "", &env); // named: the key change of the vector
    assert_eq!((rc, &obj(&out)["transaction_hash"]), (0, &t["expected"]["transaction_hash"]));
    // a required key still reads its variable when its place is empty
    let required = [zbc::spec::ParamDef { name: "node_privkey".into(), kind: "privkey".into(), required: true, env: Some("ZBC_NODE_KEY".into()), ..Default::default() }];
    let node_key = format!("ed25519:{}", "22".repeat(32));
    let getenv = |k: &str| (k == "ZBC_NODE_KEY").then(|| node_key.clone());
    let (mut input, mut out, mut err) = (&b""[..], Vec::new(), Vec::new());
    let mut values = HashMap::new();
    zbc::cli::read_secrets(&required, &mut values, &mut Io { stdin: &mut input, stdout: &mut out, stderr: &mut err, env: &getenv, is_tty: false }).unwrap();
    assert_eq!(values["node_privkey"], node_key);

    // '-' at a terminal whose echo cannot be switched off: the key is not read in the open. (Here the terminal is claimed and
    // standard input is none; where the suite itself runs at a terminal there is nothing to refuse. zbc-cli/tests/terminal.rs
    // has the terminal that can be switched.)
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        let typed = format!("{node_key}\n");
        let (mut input, mut out, mut err) = (typed.as_bytes(), Vec::new(), Vec::new());
        let mut values = HashMap::from([("node_privkey".to_string(), "-".to_string())]);
        let e = zbc::cli::read_secrets(&required, &mut values, &mut Io { stdin: &mut input, stdout: &mut out, stderr: &mut err, env: &getenv, is_tty: true }).unwrap_err();
        assert_eq!(e.code, 2);
        assert!(e.message.contains("@env") && e.message.contains("ZBC_NODE_KEY") && !e.message.contains(&"22".repeat(32)), "{}", e.message);
        assert_eq!((values["node_privkey"].as_str(), input.len()), ("-", typed.len()), "nothing was read");
    }
}

/// The default fee is raised by what a node says only: a fee that was given stays, and so does a duty's 0.
#[test]
fn the_price_by_size_leaves_the_chains_own_figures() {
    let to = kp("22").address();
    let long = "x".repeat(250);
    let tail = ["--message", &long, "--genesis", &"ab".repeat(32), "--timestamp", "1700000000", "--offline"];
    let (rc, out, err) = cli(&[&["send-zbc", &"11".repeat(32), &to, "5", "--fee", "7"][..], &tail[..]].concat(), "", &[]);
    assert_eq!((rc, obj(&out)["fee"].as_i64(), err.as_str()), (0, Some(7), ""));
    let (rc, out, _) = cli(&[&["send-zbc", &"11".repeat(32), &to, "5", "--fee", "0"][..], &tail[..]].concat(), "", &[]);
    assert_eq!((rc, obj(&out)["fee"].as_i64()), (0, Some(0)));
    // no fee given, offline: the default stays, and standard error says that it is assumed for a long transaction
    let (rc, out, err) = cli(&[&["send-zbc", &"11".repeat(32), &to, "5"][..], &tail[..]].concat(), "", &[]);
    assert_eq!((rc, obj(&out)["fee"].as_i64()), (0, Some(5000000)));
    assert_eq!(err, "fee: no node is asked (--offline), so the default of 5000000 atomic units is assumed; this transaction can cost more: give --fee <n>\n");
}

#[test]
fn cli_messages() {
    let d = load("messages.json");
    // No node in the tests: --genesis gives the chain, and an unreachable --api stands in for "no genesis".
    let no_node = ["--api", "http://127.0.0.1:9", "--timeout", "2"];
    for v in d["vectors"].as_array().unwrap() {
        let hex_in = v["hex_input"].as_bool().unwrap();
        let msg = if hex_in { s(v, "message_hex") } else { s(v, "message") };
        let genesis = v["genesis_hash"].as_str().unwrap();
        let mut args = vec!["sign-message", v["seed"].as_str().unwrap(), &msg, "--genesis", genesis];
        if hex_in {
            args.push("--hex");
        }
        let (code, out, err) = cli(&args, "", &[]);
        let j: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}{err}"));
        assert_eq!((code, j["signature"].as_str().unwrap()), (0, v["signature"].as_str().unwrap()));
        assert_eq!((j["scheme"].as_str().unwrap(), j["genesis_hash"].as_str().unwrap(), j["digest"].as_str().unwrap()), (SCHEME, genesis, v["digest"].as_str().unwrap()));
        let mut args = vec!["verify-message", v["address"].as_str().unwrap(), &msg, v["signature"].as_str().unwrap(), "--genesis", genesis];
        if hex_in {
            args.push("--hex");
        }
        let (code, out, _) = cli(&args, "", &[]);
        let j: Value = serde_json::from_str(&out).unwrap();
        assert_eq!((code, j["valid"].as_bool().unwrap(), j["scheme"].as_str().unwrap(), j["digest"].as_str().unwrap()), (0, true, SCHEME, v["digest"].as_str().unwrap()));
        // a v2 signature without the chain's genesis does not verify
        let mut args = vec!["verify-message", v["address"].as_str().unwrap(), &msg, v["signature"].as_str().unwrap()];
        args.extend(no_node);
        if hex_in {
            args.push("--hex");
        }
        let (code, out, _) = cli(&args, "", &[]);
        let j: Value = serde_json::from_str(&out).unwrap();
        assert_eq!((code, j["valid"].as_bool().unwrap()), (10, false), "{}", s(v, "message"));
    }
    // sign-message always produces v2: no genesis is a usage error
    let seed = d["vectors"][0]["seed"].as_str().unwrap();
    let (code, _, _) = cli(&["sign-message", seed, "hello zoobc", "--genesis", "v1"], "", &[]);
    assert_eq!(code, 2);
    let (code, _, _) = cli(&["sign-message", seed, "hello zoobc", "--api", "http://127.0.0.1:9", "--timeout", "2"], "", &[]);
    assert_eq!(code, 3);
    // v1 signatures verify (on any chain, or with no genesis) until the sunset
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    for v in d["legacy_v1"].as_array().unwrap() {
        let hex_in = v["hex_input"].as_bool().unwrap();
        let msg = if hex_in { s(v, "message_hex") } else { s(v, "message") };
        let mut args = vec!["verify-message", v["address"].as_str().unwrap(), &msg, v["signature"].as_str().unwrap(), "--genesis", d["vectors"][0]["genesis_hash"].as_str().unwrap()];
        if hex_in {
            args.push("--hex");
        }
        let (code, out, _) = cli(&args, "", &[]);
        let j: Value = serde_json::from_str(&out).unwrap();
        let expect = if now < V1_SUNSET { (0, true, SCHEME_V1_ACCEPTED) } else { (10, false, SCHEME) };
        assert_eq!((code, j["valid"].as_bool().unwrap(), j["scheme"].as_str().unwrap()), expect, "{}", s(v, "message"));
        let mut args = vec!["verify-message", v["address"].as_str().unwrap(), &msg, v["signature"].as_str().unwrap()];
        args.extend(no_node);
        if hex_in {
            args.push("--hex");
        }
        let (code, _, _) = cli(&args, "", &[]);
        assert_eq!(code, expect.0, "{}", s(v, "message"));
    }
    for n in d["invalid"].as_array().unwrap() {
        let mut args = vec!["verify-message", n["address"].as_str().unwrap(), n["message"].as_str().unwrap(), n["signature"].as_str().unwrap()];
        match n["genesis_hash"].as_str() {
            Some(g) => args.extend(["--genesis", g]),
            None => args.extend(no_node),
        }
        let (code, out, _) = cli(&args, "", &[]);
        assert_eq!(code as i64, n["exit_code"].as_i64().unwrap(), "{}", s(n, "case"));
        if let Some(class) = n["error_class"].as_str() {
            let j: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(j["error_class"], class, "{}", s(n, "case"));
        }
    }
}

#[test]
fn cli_json_input_and_env_key() {
    let d = load("transactions.json");
    let v = &d["vectors"][0];
    let p = plain_params(v);
    let stdin = json!({"sender_privkey": s(v, "key"), "recipient": p["recipient"], "amount": p["amount"], "fee": v["fee"], "timestamp": v["timestamp"], "offline": true}).to_string();
    let (code, out, err) = cli(&["send-zbc", "--json-input", "--genesis", v["genesis"].as_str().unwrap()], &stdin, &[]);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["transaction_hash"], v["expected"]["transaction_hash"]);
    let ts = v["timestamp"].to_string();
    let key = s(v, "key");
    for args in [vec![p["recipient"].as_str(), p["amount"].as_str()], vec!["-", p["recipient"].as_str(), p["amount"].as_str()]] {
        let mut a = vec!["send-zbc"];
        a.extend(args);
        a.extend(["--timestamp", &ts, "--genesis", v["genesis"].as_str().unwrap(), "--offline"]);
        let (code, out, err) = cli(&a, "", &[("ZBC_KEY", &key)]);
        assert_eq!(code, 0, "{out}{err}");
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["transaction_hash"], v["expected"]["transaction_hash"]);
    }
}

#[test]
fn cli_unreachable_node() {
    let d = load("transactions.json");
    let v = &d["vectors"][0];
    let p = plain_params(v);
    let (code, out, _) = cli(&["send-zbc", v["key"].as_str().unwrap(), &p["recipient"], "1", "--api", "http://127.0.0.1:9", "--genesis", "v1", "--timeout", "2"], "", &[]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["error_class"], "node_unreachable");
}

#[test]
fn encryption() {
    let d = load("encryption.json");
    let unhex = |h: &str| hex::decode(h).unwrap();
    let key32 = |h: &str| -> [u8; 32] { unhex(h).try_into().unwrap() };
    for k in d["keys"].as_array().unwrap() {
        assert_eq!(hex::encode(ed25519_public_key_to_x25519(&unhex(&s(k, "public_key"))).unwrap()), s(k, "x25519_public_key"));
        assert_eq!(hex::encode(ed25519_seed_to_x25519(&unhex(&s(k, "seed")))), s(k, "x25519_secret_key"));
        assert_eq!(hex::encode(x25519_base(&key32(&s(k, "x25519_secret_key")))), s(k, "x25519_public_key"));
    }
    for v in d["sealed"].as_array().unwrap() {
        let f = seal(&unhex(&s(v, "plaintext_hex")), &unhex(&s(v, "recipient_public_key")), Some(&key32(&s(v, "ephemeral_secret_key")))).unwrap();
        assert_eq!(hex::encode(&f), s(v, "message_field"), "{}", s(v, "name"));
        assert_eq!(hex::encode(open_sealed(&f, &unhex(&s(v, "recipient_seed"))).unwrap()), s(v, "plaintext_hex"), "{}", s(v, "name"));
    }
    for v in d["samples"].as_array().unwrap() {
        assert_eq!(hex::encode(open_sealed(&unhex(&s(v, "message_field")), &unhex(&s(v, "recipient_seed"))).unwrap()), s(v, "plaintext_hex"), "{}", s(v, "name"));
    }
    for v in d["invalid"].as_array().unwrap() {
        if let Ok(f) = hex::decode(s(v, "message_field")) {
            assert!(open_sealed(&f, &unhex(&s(v, "recipient_seed"))).is_none(), "{}", s(v, "case"));
        }
    }
    let kp = KeyPair::from_hex(&s(&d["keys"][0], "seed")).unwrap();
    let f = seal(b"round trip", &kp.public_key, None).unwrap();
    assert_eq!(f.len(), 10 + SEALED_OVERHEAD);
    assert_eq!(open_sealed(&f, &kp.seed).unwrap(), b"round trip");
}

#[test]
fn cli_encrypt_and_decrypt() {
    let d = load("encryption.json");
    let seed = s(&d["keys"][0], "seed");
    let smp = &d["samples"][0];
    let (rc, out, err) = cli(&["send-zbc", &seed, &s(smp, "recipient_address"), "1", "--message", &s(smp, "plaintext"), "--encrypt", "--genesis", "v1", "--offline"], "", &[]);
    assert_eq!(rc, 0, "{out}{err}");
    let j: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(s(&j, "message"), s(smp, "plaintext"));
    let field = s(&j["payload"], "message_hex");
    assert!(field.starts_with("5a424531") && field.len() == 2 * (s(smp, "plaintext").len() + 52));
    let (rc, out, err) = cli(&["decrypt-message", &s(smp, "recipient_seed"), &field], "", &[]);
    assert_eq!(rc, 0, "{out}{err}");
    assert_eq!(s(&serde_json::from_str::<Value>(&out).unwrap(), "message"), s(smp, "plaintext"));
    for v in d["samples"].as_array().unwrap() {
        let (rc, out, _) = cli(&["decrypt-message", &s(v, "recipient_seed"), &s(v, "message_field")], "", &[]);
        assert_eq!(rc, 0, "{}", s(v, "name"));
        assert_eq!(s(&serde_json::from_str::<Value>(&out).unwrap(), "message_hex"), s(v, "plaintext_hex"), "{}", s(v, "name"));
    }
    for v in d["invalid"].as_array().unwrap() {
        let (rc, out, _) = cli(&["decrypt-message", &s(v, "recipient_seed"), &s(v, "message_field")], "", &[]);
        assert_eq!(rc, v["exit_code"].as_i64().unwrap() as i32, "{}: {out}", s(v, "case"));
        assert_eq!(s(&serde_json::from_str::<Value>(&out).unwrap(), "error_class"), s(v, "error_class"), "{}", s(v, "case"));
    }
    let (rc, _, _) = cli(&["send-zbc", &seed, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "1", "--message", "x", "--encrypt", "--genesis", "v1", "--offline"], "", &[]);
    assert_eq!(rc, 2);
}

// ---- what the two checks of scripts/ cannot see (each is a test of py/tests/test_vectors.py) ------------------------

const KEY: &str = "3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c3a7c"; // no key of the vectors
/// A key with 'O' for a digit in its middle: no 48 hex characters in a row.
fn slip() -> String {
    format!("{}1O{}", "11".repeat(15), "11".repeat(16))
}
fn run(args: &[String], stdin: &str, env: &[(&str, &str)]) -> (i32, String, String) {
    cli(&args.iter().map(String::as_str).collect::<Vec<_>>(), stdin, env)
}
fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| a.to_string()).collect()
}
/// `base` and then `more`.
fn with(base: &[String], more: &[&str]) -> Vec<String> {
    base.iter().cloned().chain(more.iter().map(|a| a.to_string())).collect()
}
fn ab() -> String {
    "ab".repeat(32)
}

/// cli-contract.md 4: a key in the place of every argument of every recorded command, as an argument and inside --json-input,
/// as typed and in capitals with 0x. Whatever the tool then says, it does not say the key.
#[test]
fn no_refusal_repeats_a_typed_key() {
    let (mut runs, mut refusals) = (0, 0);
    for v in every_transaction() {
        let def = command(&s(&v, "command")).unwrap();
        if def.needs_node || def.params.iter().any(|p| p.kind == "file") {
            continue;
        }
        let args = args_of(&v, def, false);
        for i in 2..args.len() {
            if args[i] == "--offline" || args[i] == "--genesis" || args[i - 1] == "--genesis" {
                continue; // a genesis hash of 64 hex is one, and chain_genesis names it
            }
            for typed in [KEY.to_string(), format!("0x{}", KEY.to_uppercase())] {
                let mut a = args.clone();
                a[i] = typed;
                let (rc, out, err) = run(&a, "", &[]);
                runs += 1;
                if rc != 0 {
                    refusals += 1;
                    assert!(!format!("{out}{err}").to_lowercase().contains(KEY), "{}, argument {i}: {out}{err}", s(&v, "name"));
                }
            }
        }
        let mut fields = serde_json::Map::new();
        for (p, value) in def.params.iter().zip(&args[1..]) {
            fields.insert(p.name.clone(), json!(value));
        }
        fields.insert("fee".into(), json!(v["fee"].to_string()));
        fields.insert("timestamp".into(), v["timestamp"].clone());
        let mut a = vec![def.command.clone(), "--json-input".into(), "--genesis".into(), s(&v, "genesis"), "--offline".into()];
        a.extend(option_args(&v, def));
        for k in fields.keys().skip(1) {
            let mut given = fields.clone();
            given.insert(k.clone(), json!(KEY));
            let (rc, out, err) = run(&a, &Value::Object(given).to_string(), &[]);
            runs += 1;
            if rc != 0 {
                refusals += 1;
                assert!(!format!("{out}{err}").to_lowercase().contains(KEY), "{}, field {k}: {out}{err}", s(&v, "name"));
            }
        }
    }
    assert!(refusals > 500, "{refusals} refusals in {runs} runs");
    // the rule itself: what was typed, what holds it and what it holds; a hash nobody typed stays
    use zbc::errors::{forget_typed, note_typed};
    forget_typed();
    for typed in ["send-zbc".to_string(), format!("0x{}", KEY.to_uppercase()), "ab".repeat(23)] {
        note_typed(&typed);
    }
    assert_eq!(without_typed_keys(&format!("got: {KEY}.")), "got: <64 hex characters, not repeated: they may be a key>.");
    assert_eq!(without_typed_keys(&format!("got: 00{KEY}ff")), "got: <68 hex characters, not repeated: they may be a key>");
    let stays = format!("hash {} and {}", "cd".repeat(32), "ab".repeat(23));
    assert_eq!(without_typed_keys(&stays), stays);
    note_typed(&"ef".repeat(40));
    assert_eq!(without_typed_keys(&format!("part {}", "ef".repeat(32))), "part <64 hex characters, not repeated: they may be a key>");
    forget_typed();
}

/// cli-contract.md 2: 48 or more hex characters as the host, with or without a scheme, 0x, a port or a path, are a key in the
/// wrong place. The URL is refused before anything is looked up, also with --offline, and the refusal does not repeat it.
#[test]
fn a_url_that_is_nothing_but_hex_names_no_machine() {
    use zbc::api::url_may_be_a_key;
    let cases = [(KEY.to_string(), 64), (format!("http://{KEY}:8080/api"), 64), (format!("HTTPS://0X{}", KEY.to_uppercase()), 66), (KEY[..48].to_string(), 48),
                 (format!("http://[{}]:80", &KEY[..48]), 48), (format!("0x{}", &KEY[..48]), 50)];
    for (url, n) in cases {
        assert_eq!(node_url(&url), Err(format!("the node URL is refused: it is nothing but {n} hex characters, which names no machine. They are not repeated: they may be a key given \
                                                in the wrong place. Nothing was asked of it")), "{url}");
        assert!(url_may_be_a_key(&url), "{url}");
        let e = Client::new(&url, 20).node_info().unwrap_err();
        assert_eq!((e.code, e.message.to_lowercase().contains(&KEY[..40])), (2, false), "{url}");
    }
    // a host like another, or refused for another reason
    for url in [KEY[..47].to_string(), format!("0x{}", &KEY[..47]), format!("{KEY}.example.org"), format!("http://node-{KEY}:8080"), format!("ftp://{KEY}"), format!("{KEY}g")] {
        assert!(!url_may_be_a_key(&url), "{url}");
    }
    assert_eq!(node_url(&KEY[..47]), Ok(format!("http://{}", &KEY[..47])));
    let pay = strings(&["send-zbc", &"11".repeat(32), &kp("22").address(), "1", "--genesis", &ab()]);
    let with_0x = format!("http://0x{KEY}:8080/x");
    for more in [vec!["--api", KEY], vec!["--api", KEY, "--offline"], vec!["1000", KEY], vec!["--api", &with_0x, "--offline"]] {
        let (rc, out, err) = run(&with(&pay, &more), "", &[]);
        assert_eq!((rc, obj(&out)["error_class"].as_str().unwrap(), format!("{out}{err}").contains(KEY)), (2, "usage", false), "{more:?}");
    }
    let (rc, out, err) = run(&with(&pay, &["--offline"]), "", &[("ZBC_API", KEY)]);
    assert_eq!((rc, format!("{out}{err}").contains(KEY)), (2, false));
    let stdin = json!({"sender_privkey": "11".repeat(32), "recipient": kp("22").address(), "amount": "1", "api_url": KEY}).to_string();
    let (rc, out, err) = run(&strings(&["send-zbc", "--json-input", "--genesis", &ab(), "--offline"]), &stdin, &[]);
    assert_eq!((rc, format!("{out}{err}").contains(KEY)), (2, false));
    let (rc, _, _) = run(&with(&pay, &["--offline", "--api", "ftp://nowhere"]), "", &[]); // --offline: nothing else of the URL is looked at
    assert_eq!(rc, 0);
    // the place of the hex test: after the scheme's and the characters', before the port's. A URL the tests before it refuse
    // is refused in their words when a node is asked, and is not looked at with --offline, a key in it or not
    assert!(url_may_be_a_key(&format!("{KEY}:99999")));
    for (url, words) in [(format!("ftp://{KEY}"), "is neither http:// nor https://"), (format!("{KEY}/a b"), "its path holds"), (format!("u@{KEY}"), "its host part holds"),
                         (format!("[{KEY}"), "does not close it")] {
        assert!(node_url(&url).unwrap_err().contains(words), "{url}");
        assert!(!url_may_be_a_key(&url), "{url}");
        let (rc, out, err) = run(&with(&pay, &["--api", &url]), "", &[]);
        assert_eq!((rc, obj(&out)["error"].as_str().unwrap().contains(words), format!("{out}{err}").contains(KEY)), (2, true, false), "{url}");
        let (rc, out, err) = run(&with(&pay, &["--api", &url, "--offline"]), "", &[]);
        assert_eq!((rc, format!("{out}{err}").contains(KEY)), (0, false), "{url}");
    }
}

/// api.md 3c: with no inner fee given and no price named, 10000000 is signed and standard error says that it is assumed,
/// offline too. The answer names inner_fee and inner_timestamp; a second signer who gives both again signs the same inner
/// transaction.
#[test]
fn a_multisig_names_what_the_second_signer_gives() {
    let (one, two) = (kp("11").address(), kp("22").address());
    let tail = ["--fee", "7000000", "--timestamp", "1700000123", "--genesis", &ab(), "--rule", "multisig_participant_tag=on", "--offline"];
    let both = format!("{one},{two}");
    let (rc, out, err) = run(&with(&strings(&["multisig", &"11".repeat(32), &both, "2", "0", &"11".repeat(32), &two, "1000"]), &tail), "", &[]);
    let first = obj(&out);
    assert_eq!((rc, first["inner_fee"].as_i64(), first["inner_timestamp"].as_i64()), (0, Some(10000000), Some(1700000123)), "{out}{err}");
    assert_eq!(err, "inner fee: none was given and no node is asked (--offline), so 10000000 atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: \
                     ask a node GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 and give it as inner_fee.\n");
    let (rc, out, err) = run(&with(&strings(&["multisig", &"22".repeat(32), &both, "2", "0", &"22".repeat(32), &two, "1000", &first["inner_fee"].to_string()]), &tail), "", &[]);
    let second = obj(&out);
    assert_eq!((rc, err.as_str()), (0, ""));
    for k in ["inner_tx_hash", "inner_fee", "inner_timestamp", "participant_digest"] {
        assert!(!first[k].is_null() && second[k] == first[k], "{k}");
    }
    assert_ne!(second["transaction_hash"], first["transaction_hash"]);
}

/// cli-contract.md 2: ZBC_TIMEOUT is the default of --timeout when it is digits only and from 1 to 86400; anything else is not
/// used and is no error; what is typed wins, a typed 20 too.
#[test]
fn the_time_out_of_the_environment() {
    for (value, want) in [("1", 1), ("86400", 86400), ("007", 7), ("abc", 20), ("12abc", 20), ("0", 20), ("86401", 20), ("-5", 20), (" 5", 20), ("+5", 20), ("+1", 20), ("5\n", 20), ("", 20),
                          ("\u{0665}", 20)] {
        let getenv = |k: &str| (k == "ZBC_TIMEOUT").then(|| value.to_string());
        let (mut input, mut out, mut err) = (&b""[..], Vec::new(), Vec::new());
        let io = Io { stdin: &mut input, stdout: &mut out, stderr: &mut err, env: &getenv, is_tty: false };
        let timeout = |args: &[&str]| zbc::cli::parse_args(&strings(args), &io).unwrap().1.timeout;
        assert_eq!(timeout(&[]), want, "{value:?}");
        assert_eq!(timeout(&["--timeout", "20"]), 20, "{value:?}");
        assert_eq!(timeout(&["--timeout-seconds", "3"]), 3, "{value:?}");
    }
}

/// cli-contract.md 4, the two limits: 48 hex characters in a row, and a whole value of 60 to 130 characters that is hex but
/// for one or two of them. What the environment gives the tool counts as typed.
#[test]
fn what_may_be_a_key() {
    use zbc::errors::{forget_typed, note_typed};
    let named = |n: usize| format!("<{n} hex characters, not repeated: they may be a key>");
    let whole = |n: usize| format!("<{n} characters, not repeated: they may be a key>");
    let (hex_run, slip) = ("3a7c".repeat(12), slip());
    let short = hex_run[..47].replace('3', "5");
    forget_typed();
    note_typed(&hex_run);
    note_typed(&short);
    assert_eq!(without_typed_keys(&format!("got: {}", hex_run.to_uppercase())), format!("got: {}", named(48)));
    assert_eq!(without_typed_keys(&format!("got: {short}")), format!("got: {short}")); // 47: shown
    forget_typed();
    let broken = format!("{}\n{}", &slip[..30], &slip[30..]);
    for (typed, said) in [(slip.clone(), slip.clone()), (format!("0x{slip}"), format!("0x{slip}")), (format!("--fee={slip}"), slip.clone()), (format!("{{\"amount\": \"{slip}\"}}"), slip.clone()),
                          (broken.clone(), broken.clone()), (format!("--{slip}"), slip.clone()), (slip[..60].to_string(), slip[..60].to_string()),
                          (format!("{slip}{}", "ab".repeat(33)), format!("{slip}{}", "ab".repeat(33)))] {
        note_typed(&typed);
        assert_eq!(without_typed_keys(&format!("got: {}.", said.to_uppercase())), format!("got: {}.", whole(said.chars().count())), "{typed}");
        forget_typed();
    }
    // no key with a slip: too short, too long, three characters that are no hex, or all of it hex (the run's limit then)
    for typed in [slip[..59].to_string(), ["1".repeat(43), "1".repeat(43), "1".repeat(43)].join("O"), format!("{}xyz{}", &slip[..20], &slip[23..]), format!("{}1", "11".repeat(23))] {
        note_typed(&typed);
        assert_eq!(without_typed_keys(&format!("got: {typed}.")), format!("got: {typed}."), "{typed}");
        forget_typed();
    }
    // a hash nobody typed stays, whatever was typed beside it
    note_typed(&slip);
    assert_eq!(without_typed_keys(&format!("hash {}", "cd".repeat(32))), format!("hash {}", "cd".repeat(32)));
    forget_typed();
    // the environment's values the tool reads: a refusal that quotes one does not repeat it
    let pay = strings(&["send-zbc", &"11".repeat(32), &kp("22").address(), "1", "--fee", "1000"]);
    for (name, value, more) in [("ZBC_API", format!("ftp://{KEY}"), ["--genesis", &ab()].to_vec()), ("ZBC_API", format!("http://{KEY}.example:99999"), ["--genesis", &ab()].to_vec()),
                                ("ZOOBC_GENESIS_HASH", format!("{KEY}zz"), vec!["--offline"]), ("ZOOBC_GENESIS_HASH", slip.clone(), vec!["--offline"])] {
        let (rc, out, err) = run(&with(&pay, &more), "", &[(name, &value)]);
        assert_eq!(rc, 2, "{name} {value}: {out}");
        assert!(!format!("{out}{err}").contains(KEY) && !format!("{out}{err}").contains(&slip), "{name}: {out}{err}");
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// commands.md 3: a line of the file counts as typed. A key in any column, whole, cut short or with a wrong character, is
/// named by its line and its place and not shown: by the command, and by the library's reader on its own.
#[test]
fn a_line_of_a_batch_file_repeats_no_key() {
    let (to, slip) = (kp("22").address(), slip());
    let dir = scratch("batch-lines");
    let path = dir.join("pay.csv");
    let mut runs = 0;
    for bad in [KEY.to_string(), KEY[..48].to_string(), slip, KEY.to_uppercase()] {
        for (command, line) in [("send-zbc-batch", format!("{bad},2")), ("send-zbc-batch", format!("{to},{bad}")), ("transfer-token-batch", format!("42,{bad},2")),
                                ("transfer-token-batch", format!("{bad},{to},2")), ("transfer-token-batch", format!("42,{to},{bad}"))] {
            let good = if command == "send-zbc-batch" { format!("{to},1\n") } else { format!("42,{to},1\n") };
            let text = format!("{good}{line}\n");
            std::fs::write(&path, &text).unwrap();
            let (rc, out, err) = run(&strings(&[command, &"11".repeat(32), path.to_str().unwrap(), "--genesis", &ab(), "--offline"]), "", &[]);
            assert_eq!(rc, 2, "{command}: {out}");
            assert!(out.contains("pay.csv line 2: "), "{out}");
            assert!(!format!("{out}{err}").to_lowercase().contains(&bad.to_lowercase()), "{command}: {out}{err}");
            zbc::errors::forget_typed();
            let refused = zbc::commands::read_batch(command, "pay.csv", text.as_bytes(), "").unwrap_err();
            assert!(!refused.message.to_lowercase().contains(&bad.to_lowercase()), "{command}: {}", refused.message);
            zbc::errors::forget_typed();
            runs += 1;
        }
    }
    assert_eq!(runs, 20);
    let _ = std::fs::remove_dir_all(dir);
}

/// commands.md 3, through the library's reader: a spreadsheet's file is read as it is, a key with a blank in it is not
/// repeated, and no good line is refused for its run of hex characters.
#[test]
fn a_batch_file_as_a_spreadsheet_writes_it() {
    let to = kp("22").address();
    let read = |command: &str, text: &[u8]| {
        zbc::errors::forget_typed();
        zbc::commands::read_batch(command, "pay.csv", text, "")
    };
    // the mark at the start of the file, before the comment test of line 1; quotes around every field; a carriage return
    let acts = read("send-zbc-batch", format!("\u{feff}# paid in May\r\n\"{to}\",\"250\"\r\n{to}\t7\r\n").as_bytes()).unwrap();
    assert_eq!(acts.iter().map(|a| (a.line, a.amount)).collect::<Vec<_>>(), [(2, 250), (3, 7)]);
    let acts = read("transfer-token-batch", format!("\u{feff}\"42\",\"{to}\",\"9\"\n").as_bytes()).unwrap();
    assert_eq!((acts[0].token, acts[0].amount), (42, 9));
    // only at the very start, and only one; a quote that is not a pair stays; "" is an empty field, still a field
    for bad in [format!("{to},1\n\u{feff}{to},2\n"), format!("\u{feff}\u{feff}{to},2\n"), format!("\"{to},2\n"), format!("{to},\"1,000\"\n"), format!("{to},\"\"\n"),
                format!("\"\",5\n"), format!("{to},\"\n")] {
        let e = read("send-zbc-batch", bad.as_bytes()).unwrap_err();
        assert_eq!(e.code, 2, "{bad}");
        assert!(e.message.starts_with("pay.csv line "), "{}", e.message);
    }
    assert!(read("send-zbc-batch", format!("{to},\"1,000\"\n").as_bytes()).unwrap_err().message.contains("(3 fields given)"));
    // a key with a blank or a tab in it, wherever it stands: the line's number and its form alone
    let words = "; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key";
    for (command, line) in [("send-zbc-batch", format!("{} {},5", &KEY[..30], &KEY[30..])), ("send-zbc-batch", format!("{to},{}\t{}", &KEY[..20], &KEY[20..])),
                            ("send-zbc-batch", format!("{} {}", &KEY[..32], &KEY[32..])), ("transfer-token-batch", format!("{} {},{to},5", &KEY[..40], &KEY[40..])),
                            ("send-zbc-batch", format!("\"{} {}\",5", &KEY[..30], &KEY[30..]))] {
        let e = read(command, format!("# a list\n{line}\n").as_bytes()).unwrap_err();
        let form = if command == "send-zbc-batch" { "expected recipient,amount" } else { "expected token_id,recipient,amount" };
        assert_eq!((e.code, e.message.as_str()), (2, format!("pay.csv line 2: {form}{words}").as_str()));
    }
    // an Ethereum address, a blank and an amount of nine digits: 49 hex characters in a row without the blank, and a good line
    let acts = read("send-zbc-batch", b"0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 123456789\n").unwrap();
    assert_eq!(acts[0].amount, 123456789);
    zbc::errors::forget_typed();
}

/// cli-contract.md 7: a port refuses a plus sign before a number and a space around it. The C++ tools take both, so these are
/// no cases of cli.json; a number that is no number in --json-input is a usage error, never an internal one.
#[test]
fn a_number_is_digits_only() {
    let off = ["--genesis", &ab(), "--timestamp", "1700000000", "--offline"];
    let (seed, to) = ("11".repeat(32), kp("22").address());
    let usage_error = |args: &[String], stdin: &str, what: &str| {
        let (rc, out, _) = run(&with(args, &off), stdin, &[]);
        assert_eq!((rc, obj(&out)["error_class"].as_str().unwrap().to_string()), (2, "usage".to_string()), "{what}: {out}");
    };
    let pay = |more: &[&str]| with(&strings(&["send-zbc", &seed, &to, "5"]), more);
    let held = |more: &[&str]| with(&pay(&["--escrow-approver", &to, "--escrow-timeout"]), more);
    for args in [pay(&["--fee", "+5"]), pay(&["--fee", " 5"]), pay(&["--fee", "5 "]), strings(&["send-zbc", &seed, &to, "+5"]), strings(&["send-zbc", &seed, &to, " 5 "]), pay(&["+7"]), pay(&[" 7"]),
                 strings(&["mint-token", &seed, "+7", "1"]), strings(&["mint-token", &seed, " -7", "1"]), held(&["+1800000000"]), held(&["1800000000", "--escrow-commission", " 1"])] {
        usage_error(&args, "", &args.join(" "));
    }
    let js = json!({"sender_privkey": seed, "recipient": to, "amount": "5"});
    let esc = json!({"approver": to, "timeout": 1800000000});
    let merged = |base: &Value, more: &Value| {
        let mut m = base.as_object().unwrap().clone();
        m.extend(more.as_object().unwrap().clone());
        Value::Object(m)
    };
    let json_input = strings(&["send-zbc", "--json-input"]);
    let float: Value = serde_json::from_str("{\"timeout\": 1e9}").unwrap();
    for more in [json!({"fee": "+5"}), json!({"fee": " 5"}), json!({"amount": " 5"}), json!({"amount": "+5"}), json!({"timestamp": "+1700000000"}),
                 json!({"escrow": merged(&esc, &json!({"timeout": "+1800000000"}))}), json!({"escrow": merged(&esc, &json!({"timeout": " 1800000000"}))}),
                 json!({"escrow": merged(&esc, &json!({"commission": "7 "}))}), json!({"escrow": merged(&esc, &json!({"commission": ""}))}), json!({"escrow": merged(&esc, &float)})] {
        usage_error(&json_input, &merged(&js, &more).to_string(), &more.to_string());
    }
    // The digits are 0 to 9 and a line end is a space like any other. The C++ tools refuse these forms (cases "a number in ..."
    // of cli.json have three of them).
    let mut refused = 0;
    for form in ["\u{0661}\u{0662}", "\u{ff11}\u{ff12}", "7\n", "\n7", "7\r"] {
        let split = format!("{to}={form}");
        for args in [strings(&["send-zbc", &seed, &to, form]), pay(&["--fee", form]), pay(&[form]), pay(&["--timeout", form]), held(&[form]), held(&["1800000000", "--escrow-commission", form]),
                     strings(&["mint-token", &seed, form, "1"]), strings(&["mint-token", &seed, "7", form]), strings(&["set-split-policy", &seed, &split])] {
            usage_error(&args, "", &format!("{} {form:?}", args[0]));
            refused += 1;
        }
        for more in [json!({"fee": form}), json!({"amount": form}), json!({"timestamp": form}), json!({"escrow": merged(&esc, &json!({"timeout": form}))}),
                     json!({"escrow": merged(&esc, &json!({"commission": form}))})] {
            usage_error(&json_input, &merged(&js, &more).to_string(), &format!("json {form:?}"));
            refused += 1;
        }
        let (rc, out, _) = run(&pay(&["--timestamp", form, "--genesis", &ab(), "--offline"]), "", &[]);
        assert_eq!((rc, obj(&out)["error_class"].as_str().unwrap().to_string()), (2, "usage".to_string()), "--timestamp {form:?}");
    }
    assert_eq!(refused, 70);
    for form in ["\u{0661}\u{0662}", "\u{ff11}\u{ff12}"] {
        // a line of a batch
        assert!(zbc::commands::read_batch("send-zbc-batch", "pay.csv", format!("{to},{form}\n").as_bytes(), "").is_err());
    }
    for bad in [format!("{}a\n", "ab".repeat(31)), format!("{}\na", "ab".repeat(31))] {
        // the same of a key: 63 hex characters and a line end are no 64
        usage_error(&strings(&["send-zbc", &bad, &to, "5"]), "", "a key that ends in a line end");
    }
    let whole = merged(&js, &json!({"fee": "7", "escrow": merged(&esc, &json!({"timeout": "1800000000", "commission": 0}))})).to_string();
    for (args, stdin) in [(pay(&["7"]), ""), (strings(&["mint-token", &seed, "-7", "1", "--fee", "0"]), ""), (json_input.clone(), whole.as_str())] {
        let (rc, out, _) = run(&with(&args, &off), stdin, &[]);
        assert_eq!(rc, 0, "{out}");
    }
}

// ---- a stand-in for a node, on 127.0.0.1 --------------------------------------------------------------------

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

struct Asked {
    method: String,
    /// The path with its query.
    path: String,
    body: Vec<u8>,
}
struct Answer {
    status: u16,
    body: Vec<u8>,
    /// Bytes the header names beyond the body: they never come.
    owed: usize,
    /// How a chunked answer goes: "" is an answer with a Content-Length.
    chunks: &'static str,
}
fn answer(status: u16, body: impl Into<Vec<u8>>) -> Answer {
    Answer { status, body: body.into(), owed: 0, chunks: "" }
}
/// The body as `Transfer-Encoding: chunked` sends it, in two chunks. "whole": all of it, with the last chunk of length 0;
/// "extension": the same, with an extension after a chunk's length, a trailer and no line after the last chunk; "no_end": the
/// two chunks and no last one; "inside": the second chunk's length names 10 bytes more than follow; "size": the second chunk's
/// length line is cut off before its end; "no_crlf": the line end after the second chunk's bytes is missing; "not_hex": a
/// length that is no hex number.
fn chunked(body: &[u8], how: &str) -> Vec<u8> {
    let (first, second) = body.split_at(body.len() / 2);
    let mut out = format!("{:x}{}\r\n", first.len(), if how == "extension" { ";name=value" } else { "" }).into_bytes();
    out.extend_from_slice(first);
    out.extend_from_slice(b"\r\n");
    match how {
        "inside" => out.extend_from_slice(format!("{:X}\r\n", second.len() + 10).as_bytes()),
        "size" => out.extend_from_slice(format!("{:x}", second.len()).as_bytes()),
        "not_hex" => out.extend_from_slice(b"zz\r\n"),
        _ => out.extend_from_slice(format!("{:x}\r\n", second.len()).as_bytes()),
    }
    if how == "size" {
        return out;
    }
    out.extend_from_slice(second);
    match how {
        "whole" => out.extend_from_slice(b"\r\n0\r\n\r\n"),
        "extension" => out.extend_from_slice(b"\r\n0\r\nX-Trailer: 1\r\n"),
        "no_end" => out.extend_from_slice(b"\r\n"),
        "no_crlf" => out.extend_from_slice(b"0\r\n\r\n"),
        _ => {}
    }
    out
}

/// Serve on a free port of 127.0.0.1 until the test process ends: http://127.0.0.1:<port>. One request a connection.
fn stand_in(handler: impl Fn(&Asked) -> Answer + Send + Sync + 'static) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let handler = handler.clone();
            std::thread::spawn(move || {
                let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).map_or(true, |n| n == 0) {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let mut first = head.lines().next().unwrap_or("").split(' ');
                let (method, path) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("").to_string());
                let length = head.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|n| n.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                let mut body = vec![0u8; length];
                if stream.read_exact(&mut body).is_err() {
                    return;
                }
                let a = handler(&Asked { method, path, body });
                let (framing, body) = match a.chunks {
                    "" => (format!("Content-Length: {}", a.body.len() + a.owed), a.body),
                    how => ("Transfer-Encoding: chunked".to_string(), chunked(&a.body, how)),
                };
                let head = format!("HTTP/1.1 {} Stand-In\r\nContent-Type: application/json\r\n{framing}\r\nConnection: close\r\n\r\n", a.status);
                // the reader may hang up before the end: after 4 MiB and a byte
                let _ = stream.write_all(head.as_bytes()).and_then(|_| stream.write_all(&body)).and_then(|_| stream.flush());
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let _ = stream.read(&mut [0u8; 64]);
            });
        }
    });
    url
}

/// The hash of the transaction a payload holds: what a node answers to a submission it takes.
fn hash_of(payload: &Value) -> String {
    let h = |k: &str| hex::decode(payload[k].as_str().unwrap()).unwrap();
    let tx = Unsigned { tx_type: payload["transaction_type"].as_u64().unwrap() as u32, timestamp: payload["timestamp"].as_i64().unwrap(), sender: h("sender_account_address"),
                        recipient: h("recipient_account_address"), fee: payload["fee"].as_i64().unwrap(), body: h("transaction_body_bytes"), escrow: None, message: Vec::new(),
                        version: payload["version"].as_u64().unwrap() as u8 };
    hex::encode(transaction_hash(&unsigned_bytes(&tx).unwrap(), &h("signature")))
}
fn route_of(path: &str) -> &str {
    path.split('?').next().unwrap()
}
fn info() -> String {
    json!({"signing_version": 2, "genesis_hash": ab()}).to_string()
}
fn price_query() -> [(&'static str, String); 3] {
    [("type", "1".to_string()), ("body_length", "8".to_string()), ("message_length", "0".to_string())]
}
fn pay_five() -> Vec<String> {
    strings(&["send-zbc", &"11".repeat(32), &kp("22").address(), "5"])
}
fn a_payload() -> Payload {
    let sender = kp("11");
    let tx = Unsigned { tx_type: zbc::transaction::SEND_ZBC, timestamp: 1, sender: sender.account_bytes(), recipient: kp("22").account_bytes(), fee: 1, body: send_zbc_body(1), escrow: None,
                        message: Vec::new(), version: 1 };
    sign_transaction(&tx, &sender, &SigningContext::of(&ab()).unwrap()).unwrap().payload
}

/// A batch whose second transaction the node prices above the ceiling: the first is sent, the second is not signed, and the
/// answer is still the summary.
#[test]
fn a_price_above_the_ceiling_in_the_middle_of_a_batch() {
    let posted: Arc<Mutex<Vec<Value>>> = Arc::default();
    let seen = posted.clone();
    // 25 lines at the ceiling are sent; the 6 lines after them (2 + 6 * 45 bytes) cost more than the ceiling
    let url = stand_in(move |asked| {
        if asked.method == "POST" && route_of(&asked.path) == "/api/v1/transactions" {
            let payload: Value = serde_json::from_slice(&asked.body).unwrap();
            let hash = hash_of(&payload);
            seen.lock().unwrap().push(payload);
            return answer(200, json!({"status": "staging", "transaction_hash": hash}).to_string());
        }
        match asked.path.as_str() {
            "/api/v1/blockchain/estimate-fee?type=257&body_length=1127&message_length=0&actions=25" => answer(200, "{\"minimum_fee\": 500000000}"),
            "/api/v1/blockchain/estimate-fee?type=257&body_length=272&message_length=0&actions=6" => answer(200, "{\"minimum_fee\": 500000001}"),
            _ => answer(404, "{\"error\": \"not found\"}"),
        }
    });
    let dir = scratch("batch-ceiling");
    let file = dir.join("p");
    std::fs::write(&file, format!("{},1\n", kp("22").address()).repeat(31)).unwrap();
    let (rc, out, _) = run(&strings(&["send-zbc-batch", &"11".repeat(32), file.to_str().unwrap(), "--genesis", &ab(), "--api", &url]), "", &[]);
    let j = obj(&out);
    let states: Vec<&str> = j["transactions"].as_array().unwrap().iter().map(|r| r["status"].as_str().unwrap()).collect();
    assert_eq!((rc, j["lines_sent"].as_i64(), states), (2, Some(25), vec!["submitted", "not sent"]), "{out}");
    let posted = posted.lock().unwrap();
    assert_eq!(posted.iter().map(|p| p["fee"].as_i64().unwrap()).collect::<Vec<_>>(), vec![500000000]);
    assert_eq!(j["transactions"][0]["transaction_hash"].as_str().unwrap(), hash_of(&posted[0]));
    assert!(j["transactions"][1]["error"].as_str().unwrap().contains("of 272 bytes, above the 5 ZBC"), "{out}");
    let _ = std::fs::remove_dir_all(dir);
}

/// api.md 1: a whole number of 2 or more that fits 64 bits. A number that is 2 only when cut to 32 bits is no 2, none below 0
/// is one, and one that fits no 64 bits is no whole number of a node.
#[test]
fn the_signing_version_is_read_at_its_full_width() {
    // the version as the node writes it, taken from the path: /<text>/api/v1/node/info
    let url = stand_in(|asked| {
        let version = asked.path.split('/').nth(1).unwrap_or("").replace("%22", "\"");
        answer(200, format!("{{\"signing_version\": {version}, \"genesis_hash\": \"{}\"}}", "ab".repeat(32)))
    });
    for version in ["2", "3", "4294967297", "4294967298", "9223372036854775808", "18446744073709551615"] {
        let ctx = Client::new(&format!("{url}/{version}"), 20).signing_rule().unwrap_or_else(|e| panic!("{version}: {e}"));
        assert_eq!(hex::encode(ctx.genesis_hash), ab(), "{version}");
    }
    for version in ["-1", "-4294967294", "0", "1", "18446744073709551616", "1180591620717411303424", "2.0", "1e1", "2.5", "%222%22", "true", "null", "[2]"] {
        let e = Client::new(&format!("{url}/{version}"), 20).signing_rule().err().unwrap_or_else(|| panic!("{version} was taken"));
        assert_eq!((e.code, e.message.contains("does not name a chain to sign for")), (3, true), "{version}: {}", e.message);
    }
    // and by the command: nothing is signed for such a node, and the legacy digest only after --genesis v1
    let (rc, out, _) = run(&with(&pay_five(), &["--fee", "1000", "--api", &format!("{url}/4294967298")]), "", &[]);
    assert_eq!(rc, 6, "{out}"); // signed for the chain; the stand-in's answer to the submission names no hash
    let (rc, out, _) = run(&with(&pay_five(), &["--fee", "1000", "--api", &format!("{url}/1")]), "", &[]);
    assert_eq!((rc, obj(&out)["error"].as_str().unwrap().contains("does not name a chain to sign for")), (3, true), "{out}");
}

/// commands.md 12.6: a 405 is a gateway's answer; the hint is in the JSON, and with --verbose on standard error.
#[test]
fn cancel_at_a_gateway_names_the_way_out() {
    let url = stand_in(|asked| if asked.method == "DELETE" { answer(405, "{\"error\": \"Method Not Allowed\"}") } else { answer(404, "{}") });
    let args = strings(&["cancel-pending", &"11".repeat(32), &ab(), "--genesis", &"cd".repeat(32), "--timestamp", "1700000000", "--api", &url]);
    let (rc, out, err) = run(&args, "", &[]);
    assert_eq!((rc, obj(&out)["http_code"].as_i64(), err.as_str()), (6, Some(405), ""), "{out}");
    assert!(obj(&out)["hint"].as_str().unwrap().starts_with("this address takes no cancel (a gateway passes only GET and POST): give the API of the node"));
    let (rc, _, err) = run(&with(&args, &["--verbose"]), "", &[]);
    assert_eq!(rc, 6);
    assert_eq!(err, "Hint: this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080\n");
}

/// api.md: an answer is read up to 4 MiB; a longer one is an error of its own, exit 3, whatever the route and the status.
#[test]
fn an_answer_of_a_node_is_read_up_to_4_mib() {
    use zbc::api::ANSWER_LIMIT;
    assert_eq!(ANSWER_LIMIT, 4 * 1024 * 1024);
    let url = stand_in(|asked| {
        let (status, size) = match route_of(&asked.path) {
            "/exact/api/v1/node/info" => (200, ANSWER_LIMIT),
            "/long/api/v1/node/info" | "/long/api/v1/blockchain/estimate-fee" => (200, ANSWER_LIMIT + 1),
            "/refusal/api/v1/node/info" => (500, ANSWER_LIMIT + 1),
            _ => return answer(404, "{}"),
        };
        let mut body = info().into_bytes();
        body.resize(size, b' ');
        answer(status, body)
    });
    assert_eq!(hex::encode(Client::new(&format!("{url}/exact"), 20).signing_rule().unwrap().genesis_hash), ab());
    for prefix in ["/long", "/refusal"] {
        let e = Client::new(&format!("{url}{prefix}"), 20).signing_rule().unwrap_err();
        assert_eq!(e.code, 3, "{prefix}");
        assert!(e.message.contains("longer than 4 MiB"), "{prefix}: {}", e.message);
    }
    assert_eq!(Client::new(&format!("{url}/long"), 20).estimate_fee(&price_query()), None); // no answer: the default fee
    let (rc, out, _) = run(&with(&pay_five(), &["--fee", "1000", "--api", &format!("{url}/long")]), "", &[]);
    let j = obj(&out);
    assert_eq!((rc, j["exit_code"].as_i64(), j["error_class"].as_str()), (3, Some(3), Some("node_unreachable")), "{out}");
    assert!(j["error"].as_str().unwrap().contains("longer than 4 MiB"), "{out}");
    // --timeout bounds each wait on the node, not the whole call: the help says so
    let (_, out, _) = run(&strings(&["send-zbc", "--help"]), "", &[]);
    assert!(out.contains("Bound for each wait on the node") && !out.contains("Bound for each HTTP call"));
}

/// api.md: an answer that ends before the length its header names was not received: exit 3, whatever part of it arrived and
/// whether that part can be read as JSON. For the chain: nothing is signed. For the price: no answer. For a submission: unknown.
#[test]
fn an_answer_cut_short_is_no_answer() {
    let posted: Arc<Mutex<Vec<Value>>> = Arc::default();
    let seen = posted.clone();
    let url = stand_in(move |asked| {
        let mut parts = route_of(&asked.path).splitn(3, '/');
        let (cut, route) = (parts.nth(1).unwrap_or(""), parts.next().unwrap_or(""));
        if asked.method == "POST" {
            seen.lock().unwrap().push(serde_json::from_slice(&asked.body).unwrap());
        }
        if cut == "empty204" {
            // an answer that has no body by its status: a length in its header names nothing that is owed
            return Answer { status: 204, body: Vec::new(), owed: 40, chunks: "" };
        }
        // a chunked answer: "<how>-<place>", the place being info, price, post or all
        let (how, place) = cut.split_once('-').unwrap_or(("", cut));
        let chunks = ["whole", "extension", "no_end", "inside", "size", "no_crlf", "not_hex"].into_iter().find(|h| *h == how).unwrap_or("");
        let here = |name: &str| if place == name || place == "all" { chunks } else { "" };
        let (status, data, short, chunks) = match route {
            "api/v1/node/info" => (200, info(), cut == "cutinfo", here("info")),
            "api/v1/blockchain/estimate-fee" => (200, "{\"minimum_fee\": 5200000}".to_string(), cut == "cutprice", here("price")),
            "api/v1/transactions" if asked.method == "POST" && !here("post").is_empty() => {
                let named = json!({"status": "staging", "transaction_hash": hash_of(seen.lock().unwrap().last().unwrap())}).to_string();
                (200, named, false, here("post"))
            }
            "api/v1/transactions" => (if cut == "cut500" { 500 } else { 200 }, "{\"status\": \"staging\"}".to_string(), cut == "cutpost" || cut == "cut500", ""),
            _ => (404, "{}".to_string(), false, ""),
        };
        Answer { status, body: data.into_bytes(), owed: if short { 40 } else { 0 }, chunks } // then the connection closes: 40 bytes never come
    });
    let client = |cut: &str| Client::new(&format!("{url}/{cut}"), 20);
    assert_eq!(hex::encode(client("whole").signing_rule().unwrap().genesis_hash), ab());
    assert_eq!(client("whole").estimate_fee(&price_query()), Some(5200000));
    assert_eq!(client("cutinfo").signing_rule().unwrap_err().code, 3);
    assert_eq!(client("cutprice").estimate_fee(&price_query()), None); // no answer: the default fee
    for cut in ["cutpost", "cut500"] {
        let e = client(cut).submit(&a_payload()).unwrap_err();
        assert_eq!((e.code, e.extra.get("outcome").and_then(Value::as_str).unwrap_or("unknown")), (3, "unknown"), "{cut}");
    }
    assert_eq!(client("empty204").submit(&a_payload()).unwrap(), (204, json!("")));
    posted.lock().unwrap().clear();
    let (rc, out, _) = run(&with(&pay_five(), &["--fee", "1000", "--api", &format!("{url}/cutinfo")]), "", &[]);
    assert_eq!((rc, obj(&out)["error_class"].as_str(), posted.lock().unwrap().len()), (3, Some("node_unreachable"), 0), "{out}");
    let (rc, out, err) = run(&with(&pay_five(), &["--api", &format!("{url}/cutprice"), "--genesis", &ab(), "--timestamp", "1700000000"]), "", &[]);
    // the default; this stand-in names no hash, so exit 6
    assert_eq!((rc, posted.lock().unwrap().last().map(|p| p["fee"].as_i64().unwrap())), (6, Some(5000000)), "{out}");
    assert!(!err.contains("the node names"));
    for cut in ["cutpost", "cut500"] {
        let (rc, out, _) = run(&with(&pay_five(), &["--fee", "1000", "--api", &format!("{url}/{cut}"), "--genesis", &ab()]), "", &[]);
        let j = obj(&out);
        assert_eq!((rc, j["error_class"].as_str(), j["outcome"].as_str()), (3, Some("node_unreachable"), Some("unknown")), "{cut}: {out}");
    }

    // The same for an answer in chunks. A whole one is read: its chunks joined, an extension after a length and a trailer
    // passed over. One that ends before its last chunk, inside a chunk, inside a length, without the line end after a chunk's
    // bytes, or with a length that is no hex number was not received, whatever part of it came.
    let sent = |posted: &Arc<Mutex<Vec<Value>>>| posted.lock().unwrap().len();
    for how in ["whole", "extension"] {
        assert_eq!(hex::encode(client(&format!("{how}-info")).signing_rule().unwrap().genesis_hash), ab(), "{how}");
        assert_eq!(client(&format!("{how}-price")).estimate_fee(&price_query()), Some(5200000), "{how}");
        let payload = a_payload();
        let (status, body) = client(&format!("{how}-post")).submit(&payload).unwrap();
        assert_eq!((status, body["transaction_hash"].as_str().map(str::to_string)), (200, Some(hash_of(&serde_json::to_value(&payload).unwrap()))), "{how}");
        posted.lock().unwrap().clear();
        let (rc, out, err) = run(&with(&pay_five(), &["--api", &format!("{url}/{how}-all"), "--timestamp", "1700000000"]), "", &[]);
        assert_eq!((rc, obj(&out)["success"].as_bool(), sent(&posted)), (0, Some(true), 1), "{how}: {out}");
        assert_eq!(posted.lock().unwrap()[0]["fee"].as_i64(), Some(5200000), "{how}: the price of a chunked answer is paid");
        assert!(err.contains("the node names"), "{how}: {err}");
    }
    for how in ["no_end", "inside", "size", "no_crlf", "not_hex"] {
        let e = client(&format!("{how}-info")).signing_rule().unwrap_err();
        assert!(e.code == 3 && e.message.starts_with("Connection failed"), "{how}: {}", e.message);
        assert_eq!(client(&format!("{how}-price")).estimate_fee(&price_query()), None, "{how}");
        let e = client(&format!("{how}-post")).submit(&a_payload()).unwrap_err();
        assert_eq!((e.code, e.extra.get("outcome").and_then(Value::as_str).unwrap_or("unknown")), (3, "unknown"), "{how}");
        assert!(e.message.starts_with("Connection failed"), "{how}: {}", e.message);
        // by the command line: no chain is learned from such a node/info, so nothing is signed and nothing posted
        posted.lock().unwrap().clear();
        let (rc, out, _) = run(&with(&pay_five(), &["--fee", "1000", "--api", &format!("{url}/{how}-info")]), "", &[]);
        assert_eq!((rc, obj(&out)["error_class"].as_str(), sent(&posted)), (3, Some("node_unreachable"), 0), "{how}: {out}");
        // such a price is no answer: the default is paid, and nothing says the node named it
        let (rc, _, err) = run(&with(&pay_five(), &["--api", &format!("{url}/{how}-price"), "--genesis", &ab(), "--timestamp", "1700000000"]), "", &[]);
        assert_eq!((rc, posted.lock().unwrap().last().map(|p| p["fee"].as_i64().unwrap())), (6, Some(5000000)), "{how}");
        assert!(!err.contains("the node names"), "{how}: {err}");
        // such an answer to a submission accepts nothing, though the part that came names the transaction
        let (rc, out, _) = run(&with(&pay_five(), &["--fee", "1000", "--api", &format!("{url}/{how}-post"), "--genesis", &ab()]), "", &[]);
        let j = obj(&out);
        assert_eq!((rc, j["error_class"].as_str(), j["outcome"].as_str(), j["success"].as_bool()), (3, Some("node_unreachable"), Some("unknown"), Some(false)), "{how}: {out}");
    }
}

/// api.md: NaN, Infinity and -Infinity are no JSON, and neither are bytes that are no UTF-8 or half of a surrogate pair. A body that holds one is read as a
/// body that is no JSON at all, whatever else stands in it: it names no chain and no price, refuses nothing and accepts nothing.
#[test]
fn an_answer_that_is_no_json_is_no_answer_of_a_node() {
    let posted: Arc<Mutex<Vec<Value>>> = Arc::default();
    let seen = posted.clone();
    let url = stand_in(move |asked| {
        let mut parts = route_of(&asked.path).splitn(4, '/');
        let (place, how, route) = (parts.nth(1).unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let (mut status, mut text) = match route {
            "api/v1/node/info" => (200, format!("{{\"signing_version\": 2, \"genesis_hash\": \"{}\"", "ab".repeat(32))),
            "api/v1/blockchain/estimate-fee" => (200, "{\"minimum_fee\": 5200000".to_string()),
            "api/v1/transactions" => (400, "{\"error\": \"insufficient balance\"".to_string()),
            _ => (404, "{\"error\": \"not found\"".to_string()),
        };
        let posting = asked.method == "POST";
        if posting {
            let payload: Value = serde_json::from_slice(&asked.body).unwrap();
            if place == "post200" {
                (status, text) = (200, format!("{{\"status\": \"staging\", \"transaction_hash\": \"{}\"", hash_of(&payload)));
            }
            seen.lock().unwrap().push(payload);
        }
        let mine = match route {
            "api/v1/node/info" => place == "info",
            "api/v1/blockchain/estimate-fee" => place == "price",
            _ => posting,
        };
        let odd: &[u8] = match if mine { how } else { "whole" } {
            "nan" => b"\"x\": NaN",
            "inf" => b"\"x\": Infinity",
            "ninf" => b"\"x\": -Infinity",
            "utf8" => b"\"x\": \"\xff\xfe\"",
            "half" => b"\"x\": \"\\ud800\"",
            "low" => b"\"x\": [\"a\\udc00b\"]",
            "name" => b"\"\\ud83d \": 1",
            _ => b"\"x\": 1",
        };
        answer(status, [text.as_bytes(), b", ", odd, b"}"].concat())
    });
    let pay = with(&pay_five(), &["--timestamp", "1700000000"]);
    let known = ["--genesis", &ab()];
    let at = |place: &str, how: &str| format!("{url}/{place}/{how}");
    let cli_at = |fee: bool, place: &str, how: &str, chain: bool| {
        let mut a = pay.clone();
        if fee {
            a.extend(strings(&["--fee", "1000"]));
        }
        a.extend(["--api".to_string(), at(place, how)]);
        if chain {
            a.extend(strings(&known));
        }
        run(&a, "", &[])
    };
    assert_eq!(hex::encode(Client::new(&at("info", "whole"), 20).signing_rule().unwrap().genesis_hash), ab());
    assert_eq!(Client::new(&at("price", "whole"), 20).estimate_fee(&price_query()), Some(5200000));
    assert_eq!(cli_at(true, "post200", "whole", true).0, 0);
    assert_eq!(cli_at(true, "post400", "whole", true).0, 4); // a node's refusal: insufficient balance
    let mut taken = 0;
    for how in ["nan", "inf", "ninf", "utf8", "half", "low", "name"] {
        posted.lock().unwrap().clear();
        assert_eq!(Client::new(&at("info", how), 20).signing_rule().unwrap_err().code, 3, "{how}"); // the chain: nothing is signed for it
        let (rc, out, _) = cli_at(true, "info", how, false);
        assert_eq!((rc, posted.lock().unwrap().len()), (3, 0), "{how}: {out}");
        assert_eq!(Client::new(&at("price", how), 20).estimate_fee(&price_query()), None, "{how}"); // the price: no answer
        let (_, out, err) = cli_at(false, "price", how, true);
        assert_eq!((posted.lock().unwrap().last().map(|p| p["fee"].as_i64().unwrap()), err.contains("the node names")), (Some(5000000), false), "{how}: {out}");
        let (rc, out, _) = cli_at(true, "post400", how, true); // a 400: in no node's words, so no refusal
        let j = obj(&out);
        assert_eq!((rc, j["error_class"].as_str(), j["outcome"].as_str()), (3, Some("node_unreachable"), Some("unknown")), "{how}: {out}");
        let (rc, out, _) = cli_at(true, "post200", how, true); // a 200 with the hash: names no transaction
        let j = obj(&out);
        assert_eq!((rc, j["error_class"].as_str(), j["outcome"].as_str()), (6, Some("rejected"), Some("unknown")), "{how}: {out}");
        taken += 1;
    }
    assert_eq!(taken, 7);
}

/// cli-contract.md 2: the node's URL is read by one rule, the C++ tools' own. Another scheme is refused before anything is
/// asked: a URL library that opens files would read a file behind file:// as a node's answer.
#[test]
fn the_node_url_is_http_or_https_and_nothing_else() {
    for (url, asked) in [("http://localhost:8080", "http://localhost:8080"), ("https://Node.Example.org/", "https://node.example.org"), ("HTTP://h:80/prefix/", "http://h:80/prefix"),
                         ("node.example.org:8080", "http://node.example.org:8080"), ("nonsense", "http://nonsense"), ("http://[::1]:8080/a", "http://[::1]:8080/a"),
                         ("http://h:00080", "http://h:80"), ("http://h/a/b//", "http://h/a/b")] {
        assert_eq!(node_url(url), Ok(asked.to_string()), "{url}");
    }
    for (url, why) in [("ftp://h", "is neither http:// nor https://"), ("file:///var/lib/node", "is neither http:// nor https://"), ("http://", "names no host"), ("", "names no host"),
                       ("//h", "names no host"), ("http://:80", "names no host"), ("http://h:0", "a port that is not a number"), ("http://h:65536", "a port that is not a number"),
                       ("http://h:", "a port that is not a number"), ("http://h:8o", "a port that is not a number"), ("http://h:\u{0668}\u{0660}", "a port that is not a number"),
                       ("http://u:p@h", "its host part holds"), ("http://h/a?b", "its path holds"), ("http://h/a#b", "its path holds"), ("http://h/a b", "its path holds"),
                       ("http://h\\x", "its host part holds"), ("http://h/a\n", "its path holds"), ("http://[::1", "does not close it"), ("http://[::1]x", "that is not a port"),
                       ("http://[::g]", "a malformed IPv6 address"), ("http://a:1:2", "more than one ':'")] {
        let refused = node_url(url).expect_err(url);
        assert!(refused.starts_with(&format!("the node URL {url} ")) && refused.contains(why), "{url}: {refused}");
        assert_eq!(Client::new(url, 20).node_info().unwrap_err().code, 2, "{url}"); // the library makes no request for it
    }
    // a folder that answers like a node, for a library that opens files
    let folder = scratch("file-url");
    std::fs::create_dir_all(folder.join("api/v1/node")).unwrap();
    std::fs::write(folder.join("api/v1/node/info"), info()).unwrap();
    let file_url = format!("file://{}", folder.to_str().unwrap());
    assert_eq!(Client::new(&file_url, 20).signing_rule().unwrap_err().code, 2);
    let (rc, out, _) = run(&with(&pay_five(), &["--fee", "1000", "--api", &file_url]), "", &[]);
    assert_eq!((rc, obj(&out)["error_class"].as_str()), (2, Some("usage")), "{out}");
    assert!(obj(&out)["error"].as_str().unwrap().contains("is neither http:// nor https://"));
    let _ = std::fs::remove_dir_all(folder);
    // a text without a scheme is a host, asked over http; the path is the API's prefix
    let url = stand_in(|asked| answer(200, if asked.path == "/prefix/api/v1/node/info" { info() } else { "{}".to_string() }));
    let host = url.strip_prefix("http://").unwrap();
    for given in [format!("{host}/prefix"), format!("HTTP://{host}/prefix/"), format!("http://{host}/prefix")] {
        assert_eq!(hex::encode(Client::new(&given, 20).signing_rule().unwrap_or_else(|e| panic!("{given}: {e}")).genesis_hash), ab(), "{given}");
    }
}

/// commands.md 7, escrow-approve-when: the arguments are read in their order, as the C++ tool reads them. Where two of them
/// are wrong, the first one's sentence is the refusal (commands.json has no such case).
#[test]
fn approve_when_names_the_first_fault() {
    let refusal = |fact: &[&str]| {
        let mut args = vec!["escrow-approve-when".to_string(), "11".repeat(32), ab(), "200".to_string()];
        args.extend(fact.iter().map(|a| a.to_string()));
        let (rc, out, _) = run(&with(&args, &["--genesis", &ab(), "--timestamp", "1700000000", "--offline"]), "", &[]);
        assert_eq!(rc, 2, "{fact:?}: {out}");
        obj(&out)["error"].as_str().unwrap().to_string()
    };
    let payee = kp("22").address();
    // one fault each
    assert_eq!(refusal(&["app", "abc"]), "app_id must be a whole number, got \"abc\"");
    assert!(refusal(&["app", "7", "nobody"]).starts_with("invalid winner"));
    assert_eq!(refusal(&["payment", "abc", "5", &payee, &payee]), "token_id must be a whole number, got \"abc\"");
    let least = refusal(&["payment", "0", "xyz", &payee, &payee]);
    assert!(least.starts_with("b must be"), "{least}");
    assert!(refusal(&["payment", "0", "5", "nobody", &payee]).starts_with("invalid payer"));
    // two: the id (a) is read before the winner, and before the least amount (b), which is read before the payer (c)
    assert_eq!(refusal(&["app", "abc", "nobody"]), "app_id must be a whole number, got \"abc\"");
    assert_eq!(refusal(&["payment", "abc", "xyz", &payee, &payee]), "token_id must be a whole number, got \"abc\"");
    assert_eq!(refusal(&["payment", "0", "xyz", "nobody", &payee]), least);
    assert!(refusal(&["payment", "0", "5", "nobody", "nobody"]).starts_with("invalid payer"));
}

/// commands.md 7: the answer of escrow-approve-when names the escrow, the height, the fact and the body, and repeats none of
/// the four free arguments. One the fact does not use stands in no byte of the body; were it a key typed in the wrong place,
/// the answer would show it, also the answer of a send that failed.
#[test]
fn approve_when_repeats_no_free_argument() {
    let stray = "33".repeat(32);
    let base = strings(&["escrow-approve-when", &"11".repeat(32), &ab(), "200", "height", "150", &stray, "--genesis", &ab(), "--timestamp", "1700000000"]);
    // offline, and sent to an address where nothing listens
    for (more, code) in [(vec!["--offline"], 0), (vec!["--api", "http://127.0.0.1:1", "--fee", "1000"], 3)] {
        let (rc, out, err) = run(&with(&base, &more), "", &[]);
        let j = obj(&out);
        assert_eq!((rc, j["fact"].as_str(), j["until_height"].as_i64(), j["escrow_hash"].as_str()), (code, Some("height"), Some(200), Some(ab().as_str())), "{out}");
        assert_eq!(j["body_hex"].as_str(), Some(format!("{}c80000000196000000", ab()).as_str()));
        for name in ["a", "b", "c", "d"] {
            assert!(j.get(name).is_none(), "the answer repeats the argument {name}: {out}");
        }
        assert!(!out.contains(&stray) && !err.contains(&stray), "an argument the fact does not use is repeated");
    }
}

/// The README and Cargo.toml name the oldest Rust that builds this workspace with the committed Cargo.lock (`--locked`): the
/// highest `rust-version` any locked crate of this platform declares. A lock whose crates ask for more makes the sentence untrue.
#[test]
fn the_named_rust_version_is_what_the_lock_needs() {
    let text_of = |program: &str, args: &[&str]| {
        let out = std::process::Command::new(program).args(args).current_dir(env!("CARGO_MANIFEST_DIR")).output().unwrap();
        assert!(out.status.success(), "{program}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let about = text_of(&rustc, &["-vV"]);
    let host = about.lines().find_map(|l| l.strip_prefix("host: ")).unwrap();
    let metadata: Value = serde_json::from_str(&text_of(env!("CARGO"), &["metadata", "--locked", "--offline", "--format-version", "1", "--filter-platform", host])).unwrap();
    let number = |v: &str| {
        let mut parts = v.split('.').map(|p| p.parse::<u32>().unwrap());
        (parts.next().unwrap(), parts.next().unwrap_or(0))
    };
    let (mut needed, mut named) = ((0, 0), Vec::new());
    for p in metadata["packages"].as_array().unwrap() {
        let version = p["rust_version"].as_str().map(number).unwrap_or((0, 0));
        if p["source"].is_null() {
            named.push(version); // a crate of this workspace
        } else {
            needed = needed.max(version);
        }
    }
    assert!(named.len() == 3 && named.iter().all(|v| *v == needed), "Cargo.toml names Rust {named:?}, the locked crates need {needed:?}");
    let readme = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../README.md")).unwrap();
    assert!(readme.contains(&format!("Rust {}.{} or newer", needed.0, needed.1)), "the README does not name Rust {}.{}", needed.0, needed.1);
}

/// commands.md, the preface: what a command signs from a node's answer is of its kind, or nothing is signed. Through the
/// library, which a program of its own may call: exit 1, never a usage error and never a value cut to fit.
#[test]
fn an_answer_of_another_kind_is_no_answer_through_the_library() {
    use zbc::commands::{answered_holder, build, named_fee, of_kinds, open_vouchers, whole_of, Kind};
    let map = |v: Value| v.as_object().unwrap().clone();
    // a whole number is a JSON integer of 64 bits: no text, no fraction, no exponent, no true, nothing above 2^63 - 1
    for (text, want) in [("5", Some(5)), ("-5", Some(-5)), ("0", Some(0)), ("9223372036854775807", Some(i64::MAX)), ("-9223372036854775808", Some(i64::MIN)),
                         ("9223372036854775808", None), ("18446744073709551615", None), ("1.5", None), ("5.0", None), ("1e3", None), ("\"5\"", None), ("true", None),
                         ("null", None), ("[5]", None), ("{}", None)] {
        assert_eq!(whole_of(&serde_json::from_str(text).unwrap()), want, "{text}");
    }
    let kinds = [("a", Kind::Text), ("n", Kind::Whole), ("b", Kind::TrueOrFalse)];
    assert!(of_kinds(&map(json!({})), &kinds) && of_kinds(&map(json!({"a": "", "n": -1, "b": false, "other": [1]})), &kinds));
    for bad in [json!({"a": 5}), json!({"a": null}), json!({"n": "5"}), json!({"n": 1.5}), json!({"n": true}), json!({"b": 1}), json!({"b": "true"})] {
        assert!(!of_kinds(&map(bad.clone()), &kinds), "{bad}");
    }
    // the fee a node names: the first member that is there, 0 to 2^63 - 1; no ceiling of 5 ZBC
    let fee = |v: Value| named_fee(&map(v), &["claim_declare_fee", "claim_allowance"], "voucher");
    assert_eq!(fee(json!({"claim_declare_fee": 0, "claim_allowance": 7})).unwrap(), 0);
    assert_eq!(fee(json!({"claim_allowance": 900000000000i64})).unwrap(), 900000000000);
    assert_eq!(fee(json!({"claim_declare_fee": i64::MAX})).unwrap(), i64::MAX);
    for bad in ["{}", r#"{"claim_declare_fee": "5", "claim_allowance": 7}"#, r#"{"claim_declare_fee": -1}"#, r#"{"claim_declare_fee": 1.5}"#, r#"{"claim_declare_fee": true}"#,
                r#"{"claim_declare_fee": [5]}"#, r#"{"claim_declare_fee": 9223372036854775808}"#, r#"{"claim_declare_fee": 18446744073709551615}"#, r#"{"claim_declare_fee": null}"#] {
        let e = fee(serde_json::from_str(bad).unwrap()).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (1, "the node's answer about the voucher is not the expected JSON"), "{bad}");
    }
    // the holder of a list
    assert_eq!(answered_holder(&map(json!({"holder": "00ff"})), "holder").unwrap(), [0, 255]);
    // its length is one byte in the entry's hash
    assert_eq!(answered_holder(&map(json!({"holder": "ab".repeat(255)})), "holder").unwrap().len(), 255);
    assert_eq!(answered_holder(&map(json!({"holder": "ab".repeat(256)})), "holder").unwrap_err().code, 1);
    for bad in [json!({}), json!({"holder": ""}), json!({"holder": "abc"}), json!({"holder": "zz"}), json!({"holder": 5}), json!({"holder": null})] {
        let e = answered_holder(&map(bad.clone()), "holder").unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (1, "the node's answer about the list is not the expected JSON"), "{bad}");
    }

    // a node that answers each route with what the test put there
    let answers: Arc<Mutex<HashMap<&'static str, String>>> = Arc::default();
    let served = answers.clone();
    let api = stand_in(move |asked| {
        let route = route_of(&asked.path).to_string();
        let found = served.lock().unwrap().iter().find(|(k, _)| route.starts_with(**k)).map(|(_, v)| v.clone());
        found.map_or(answer(404, "{}"), |body| answer(200, body))
    });
    let client = Client::new(&api, 5);
    let (me, ctx) = (kp("11"), SigningContext::of(&ab()).unwrap());
    let put = |route: &'static str, body: String| {
        answers.lock().unwrap().insert(route, body);
    };

    // vouchers: every voucher of the list is of its kind, also one that is not the one claimed
    let voucher = |change: &str| {
        let mut v = json!({"create_tx_id": "42", "status": "open", "claimable": true, "blocks_left": 9, "amount": 10000000, "claim_yield": 0, "claim_declare_fee": 0});
        if let Some((k, x)) = change.split_once('=') {
            v[k] = serde_json::from_str(x).unwrap();
        } else if !change.is_empty() {
            v.as_object_mut().unwrap().remove(change);
        }
        v
    };
    put("/api/v1/vouchers/", json!({"vouchers": [voucher("")]}).to_string());
    assert_eq!(open_vouchers(&client, &me.public_key, "").unwrap().len(), 1);
    for change in ["create_tx_id=42", "create_tx_id=\"abc\"", "create_tx_id=\"\"", "create_tx_id=\"9223372036854775808\"", "create_tx_id=\"4 2\"", "create_tx_id", "status=5",
                   "claimable=\"true\"", "claimable=1", "blocks_left=\"9\"", "blocks_left=1.5", "amount=\"5\"", "amount=18446744073709551615", "claim_yield=0.5", "why_not=5"] {
        for list in [json!([voucher(change)]), json!([voucher(""), voucher(change)]), json!([voucher(""), 5])] {
            put("/api/v1/vouchers/", json!({"vouchers": list}).to_string());
            let e = open_vouchers(&client, &me.public_key, "").unwrap_err();
            assert_eq!((e.code, e.message.as_str()), (1, "the node's answer about the voucher is not the expected JSON"), "{change}");
        }
    }

    // an allowance
    let reply = zbc::spec::command("allowance-reply").unwrap();
    let params: HashMap<String, String> = [("offer_tx_id".to_string(), "77".to_string())].into();
    let allowance = |change: &str| {
        let mut v = json!({"giver": hex::encode(kp("22").account_bytes()), "can_reply": true, "left": 3, "replies_left": 2, "reply_minimum_fee": 12345});
        if let Some((k, x)) = change.split_once('=') {
            v[k] = serde_json::from_str(x).unwrap();
        } else if !change.is_empty() {
            v.as_object_mut().unwrap().remove(change);
        }
        v.to_string()
    };
    let built = |fee_given: bool| build(reply, &params, &me, &ctx, "", Some(&client), 0, false, fee_given);
    put("/api/v1/allowances/", allowance(""));
    assert_eq!(built(false).unwrap().fee, Some(12345));
    put("/api/v1/allowances/", allowance("reply_minimum_fee=900000000000"));
    assert_eq!(built(false).unwrap().fee, Some(900000000000), "no ceiling: a block takes only the minimum");
    for change in ["giver=5", "giver=\"abc\"", "giver=\"\"", "giver", "can_reply=\"true\"", "can_reply=1", "left=\"3\"", "left=1.5", "replies_left=true", "why_not=5",
                   "reply_minimum_fee=\"5\"", "reply_minimum_fee=1.5", "reply_minimum_fee=-1", "reply_minimum_fee=true", "reply_minimum_fee=[5]",
                   "reply_minimum_fee=9223372036854775808", "reply_minimum_fee"] {
        put("/api/v1/allowances/", allowance(change));
        let e = built(false).unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (1, "the node's answer about the allowance is not the expected JSON"), "{change}");
        // a fee that was given stands: the node's is not looked at
        assert_eq!(built(true).map(|b| b.fee).map_err(|e| e.code), if change.starts_with("reply_minimum_fee") { Ok(None) } else { Err(1) }, "{change}");
    }
    put("/api/v1/allowances/", allowance("can_reply=false"));
    assert_eq!(built(false).unwrap_err().code, 6);

    // an escrow request
    let fund = zbc::spec::command("fund-escrow-request").unwrap();
    let params: HashMap<String, String> = [("request_id".to_string(), "9".to_string())].into();
    let request = |change: &str| {
        let mut v = json!({"id_str": "9", "status_name": "pending", "requester_address": hex::encode(kp("22").account_bytes()), "approver_address": hex::encode(kp("33").account_bytes()),
                           "proposed_amount": 500, "commission": 1, "timeout": 1900000000, "instruction_hex": hex::encode("deliver")});
        if let Some((k, x)) = change.split_once('=') {
            v[k] = serde_json::from_str(x).unwrap();
        } else if !change.is_empty() {
            v.as_object_mut().unwrap().remove(change);
        }
        json!({"escrow_requests": [v]}).to_string()
    };
    let built = || build(fund, &params, &me, &ctx, "", Some(&client), 0, false, false);
    put("/api/v1/escrow_requests", request(""));
    let good = built().unwrap();
    assert_eq!((good.body, good.escrow.as_ref().map(|e| (e.commission, e.timeout, e.instruction.as_str()))), (500u64.to_le_bytes().to_vec(), Some((1, 1900000000, "deliver"))));
    put("/api/v1/escrow_requests", request("commission"));
    assert_eq!(built().unwrap().escrow.unwrap().commission, 0, "not there: 0");
    for change in ["proposed_amount=\"500\"", "proposed_amount=1.5", "proposed_amount=0", "proposed_amount=-5", "proposed_amount=18446744073709551615", "proposed_amount=true",
                   "proposed_amount", "commission=-1", "commission=1.5", "commission=\"1\"", "timeout=-1", "timeout=\"x\"", "timeout=1.5", "instruction_hex=5", "instruction_hex=\"abc\"",
                   "instruction_hex=\"ff\"", "instruction=5", "requester_address=5", "requester_address=\"zz\"", "requester_address", "approver_address=\"\"", "status_name=5"] {
        put("/api/v1/escrow_requests", request(change));
        let e = built().unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (1, "the node's escrow request 9 is incomplete"), "{change}");
    }

    // the holder of the sender's list: a node without the member means the key's own account; a member of another kind stops
    let add = zbc::spec::command("sender-list-add").unwrap();
    let params: HashMap<String, String> = [("list".to_string(), "accept".to_string()), ("sender".to_string(), kp("22").address())].into();
    let built = || build(add, &params, &me, &ctx, "", Some(&client), 0, false, false);
    put("/api/v1/sender-list/entry", "{}".to_string());
    assert_eq!(built().unwrap().extra["holder"], json!(hex::encode(me.account_bytes())));
    put("/api/v1/sender-list/entry", json!({"list_holder": hex::encode(kp("33").account_bytes())}).to_string());
    assert_eq!(built().unwrap().extra["holder"], json!(hex::encode(kp("33").account_bytes())));
    for bad in ["5", "\"\"", "\"xyz\"", "\"abc\"", "null", "[]", "true"] {
        put("/api/v1/sender-list/entry", format!("{{\"list_holder\": {bad}}}"));
        let e = built().unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (1, "the node's answer about the list is not the expected JSON"), "{bad}");
    }
}

/// commands.md 1 and transactions/README.md: a length is never cut. A value of 65,536 bytes in every place that writes a
/// length: behind two bytes and behind one it is refused, behind four it is written whole; 65,535 bytes behind two are signed.
#[test]
fn a_value_of_65536_bytes_in_every_place_that_writes_a_length() {
    let (long, most) = ("x".repeat(65536), "x".repeat(65535));
    let mut seen: BTreeSet<String> = BTreeSet::new();
    // every field of every description that is written behind a length, through the generic serialiser
    for def in zbc::spec::commands() {
        for f in &def.body {
            let (text, hex_long): (bool, bool) = match f.encoding.as_str() {
                "str8" | "str16" | "str32" => (true, false),
                "hex16" => (false, true),
                _ => continue,
            };
            seen.insert(f.encoding.clone());
            let field = |value: &str| {
                let params: HashMap<String, String> = [(f.from.clone(), value.to_string())].into();
                zbc::body::encode_field(f, &params, &BodyContext::default())
            };
            let (value, fits) = if hex_long { ("ab".repeat(65536), "ab".repeat(65535)) } else { (long.clone(), most.clone()) };
            let _ = text;
            match f.encoding.as_str() {
                "str32" => {
                    let b = field(&value).unwrap();
                    assert_eq!((&b[..4], b.len()), (&65536u32.to_le_bytes()[..], 4 + 65536), "{}.{}", def.command, f.from);
                }
                "str8" => {
                    let e = field(&value).unwrap_err();
                    assert_eq!((e.code, e.message), (2, format!("{} is longer than 255 bytes", f.from)));
                    assert_eq!(field(&"x".repeat(256)).unwrap_err().code, 2);
                    assert_eq!(field(&"x".repeat(255)).unwrap()[0], 255);
                }
                _ => {
                    let e = field(&value).unwrap_err();
                    assert_eq!((e.code, e.message), (2, format!("{} is longer than 65535 bytes", f.from)), "{}", def.command);
                    let b = field(&fits).unwrap();
                    assert_eq!((&b[..2], b.len()), (&[0xff, 0xff][..], 2 + 65535), "{}.{}", def.command, f.from);
                }
            }
        }
    }
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["hex16", "str16", "str32", "str8"], "an encoding with a length that this test does not know");
    assert_eq!(zbc::body::length16("n", 65535).unwrap(), 65535);
    assert_eq!((zbc::body::length16("n", 65536).unwrap_err().code, zbc::body::length8("n", 256).unwrap_err().code, zbc::body::length8("n", 255).unwrap()), (2, 2, 255));

    // through the command line, where 65536 bytes fit: the JSON on standard input. Nothing is signed.
    let (key, to, genesis) = ("11".repeat(32), kp("22").address(), ab());
    let run_json = |command: &str, j: Value| cli(&[command, "--json-input", "--offline", "--genesis", &genesis, "--timestamp", "1700000100"], &j.to_string(), &[]);
    let hex_long = "ab".repeat(65536);
    for (command, j, name) in [("issue-token", json!({"sender_privkey": key, "symbol": long, "name": "n", "supply": "1", "decimals": "0"}), "symbol"),
                               ("issue-token", json!({"sender_privkey": key, "symbol": "S", "name": long, "supply": "1", "decimals": "0"}), "name"),
                               ("app-create", json!({"sender_privkey": key, "opponent": to, "params_hex": hex_long}), "params_hex"),
                               ("app-move", json!({"sender_privkey": key, "app_id": "1", "move_hex": hex_long}), "move_hex")] {
        let mut j = j;
        for p in &zbc::spec::command(command).unwrap().params {
            if p.required && j.get(&p.name).is_none() {
                j[&p.name] = json!("1");
            }
        }
        let (rc, out, _) = run_json(command, j.clone());
        assert_eq!((rc, obj(&out)["error"].as_str()), (2, Some(format!("{name} is longer than 65535 bytes").as_str())), "{command}");
        // one byte less is signed, and the body holds every byte of it
        j[name] = json!(if name.ends_with("_hex") { "ab".repeat(65535) } else { most.clone() });
        let (rc, out, _) = run_json(command, j);
        let body = obj(&out)["payload"]["transaction_body_bytes"].as_str().map(|b| b.len() / 2).unwrap_or(0);
        assert!(rc == 0 && body > 65535, "{command} {name}: {rc} {}", &out[..out.len().min(300)]);
    }
    // the other places a command writes a length of one or two bytes have a smaller bound of their own, and say so
    for (args, words) in [(vec!["decline-escrow-request", &key, "5", &long], "reason is longer than 512 bytes"),
                          (vec!["declare-source", &key, &long, "/a", "100", "0", "1", "number", "2"], "the URL is 1 to 256 bytes"),
                          (vec!["declare-source", &key, "https://example.com/a", &long, "100", "0", "1", "number", "2"], "the JSON pointer is at most 128 bytes"),
                          (vec!["escrow-approve-when", &key, &"cd".repeat(32), "500", "event", &long], "the event id is 1 to 128 bytes"),
                          (vec!["escrow-approve-when", &key, &"cd".repeat(32), "500", "event", "id", &long], "the value is at most 128 bytes")] {
        let all: Vec<&str> = args.iter().copied().chain(["--offline", "--genesis", &genesis, "--timestamp", "1700000100"]).collect();
        let (rc, out, _) = cli(&all, "", &[]);
        assert!(rc == 2 && obj(&out)["error"].as_str().unwrap().contains(words), "{}: {rc} {}", args[0], &out[..out.len().min(300)]);
    }
    // behind four bytes 65,536 bytes are written whole: a message, an escrow's instruction, a body
    let sender = kp("11");
    let escrow = Escrow { approver: to.clone(), commission: 0, timeout: 1900000000, instruction: long.clone(), ..Default::default() };
    let tx = Unsigned { tx_type: 1, timestamp: 1, sender: sender.account_bytes(), recipient: kp("22").account_bytes(), fee: 1, body: vec![7u8; 65536], escrow: Some(escrow.clone()),
                        message: long.clone().into_bytes(), version: 1 };
    let bytes = unsigned_bytes(&tx).unwrap();
    let at = |needle: &[u8]| bytes.windows(needle.len()).position(|w| w == needle).unwrap();
    let length = 65536u32.to_le_bytes();
    assert_eq!(&bytes[at(&[7u8; 16]) - 4..at(&[7u8; 16])], &length);
    let e = escrow.to_bytes().unwrap();
    assert_eq!(&e[36 + 16..36 + 20], &length);
    assert_eq!(&bytes[bytes.len() - 65536 - 4..bytes.len() - 65536], &length);
}

/// cli-contract.md 1, in-process: a member of the JSON is of its kind before anything becomes a text (true is no number, a
/// number keeps every digit up to 2^64 - 1), and what the JSON says counts as typed, in a name and in a text at any depth.
#[test]
fn the_json_is_read_as_it_was_parsed() {
    let (key, to, genesis) = ("11".repeat(32), kp("22").address(), ab());
    let run_json = |text: &str, more: &[&str]| {
        let args: Vec<&str> = ["send-zbc", "--json-input", "--offline", "--genesis", &genesis, "--timestamp", "1700000100"].iter().copied().chain(more.iter().copied()).collect();
        let (rc, out, err) = cli(&args, text, &[]);
        (rc, obj(&out), format!("{out}{err}"))
    };
    let with = |member: &str| format!("{{\"sender_privkey\": \"{key}\", \"recipient\": \"{to}\", \"amount\": 5, {member}}}");
    let (rc, good, _) = run_json(&with("\"fee\": 7"), &[]);
    assert_eq!((rc, &good["fee"]), (0, &json!(7)));
    // a number that is a parameter: every digit up to 2^64 - 1 (then refused for its range, with its digits), -0 is 0
    let amount = |x: &str| run_json(&format!("{{\"sender_privkey\": \"{key}\", \"recipient\": \"{to}\", \"amount\": {x}}}"), &[]);
    assert_eq!(amount("9223372036854775807").1["amount"], json!(9223372036854775807i64));
    for (x, words) in [("true", "amount must be a whole number or a text (in quotes), got: true"), ("null", "got: null"), ("[5]", "got: a list"), ("{}", "got: an object"),
                       ("1.5", "amount must be a whole number or a text (in quotes), got: "), ("1e2", "amount must be a whole number or a text"),
                       ("18446744073709551616", "amount must be a whole number or a text"), ("-9223372036854775809", "amount must be a whole number or a text")] {
        let (rc, j, _) = amount(x);
        assert!(rc == 2 && j["error"].as_str().unwrap().contains(words), "{x}: {j}");
    }
    for member in ["\"offline\": 1", "\"offline\": \"true\"", "\"hex\": 0", "\"verbose\": null", "\"api_url\": 5", "\"message\": 5", "\"message\": null", "\"escrow\": \"x\"",
                   "\"escrow\": []", "\"escrow\": null", "\"escrow\": {}", "\"escrow\": {\"aprover\": \"x\"}", "\"escrow\": {\"approver\": 5}", "\"escrow\": {\"instruction\": 5}",
                   "\"survival\": 5", "\"expiry\": 5", "\"encrypt\": true", "\"chain\": \"eth\"", "\"genesis\": \"v1\"", "\"no_such\": 1", "\"token_id\": 5"] {
        let (rc, j, _) = run_json(&with(member), &[]);
        assert!(rc == 2 && j.get("transaction_hash").is_none(), "{member}: {j}");
    }
    // a typed --offline stays whatever the JSON says (the stand-in for a node here is nobody: an online run could not end 0)
    assert_eq!(run_json(&with("\"offline\": false"), &[]).0, 0);
    // a key with one character written as an escape: as a member's name, as a text, inside the escrow, inside a list
    let escaped = format!("{}\\u00{:02x}{}", &KEY[..9], KEY.as_bytes()[9], &KEY[10..]);
    for text in [with(&format!("\"{escaped}\": 1")), with(&format!("\"message\": [\"{escaped}\"]")), with(&format!("\"escrow\": {{\"approver\": \"{escaped}\"}}")),
                 with(&format!("\"escrow\": {{\"{escaped}\": 1}}")), format!("{{\"sender_privkey\": \"{key}\", \"recipient\": \"{to}\", \"amount\": \"{escaped}\"}}"),
                 format!("{{\"sender_privkey\": \"{key}\", \"recipient\": \"{escaped}\", \"amount\": 5}}")] {
        let (rc, _, said) = run_json(&text, &[]);
        assert_eq!(rc, 2, "{text}");
        assert!(!said.to_lowercase().contains(KEY), "a key written with an escape is repeated: {said}");
    }
}

/// cli-contract.md 1 and commands.md 1: what --token says is the token_id of liquid-payment. A text that is no number is
/// refused (it was signed as a payment in ZBC), and a JSON and a command line that name two different tokens are refused.
#[test]
fn the_token_of_a_liquid_payment_is_said_once() {
    let (key, to, genesis) = ("11".repeat(32), kp("22").address(), ab());
    let pay = |more: &[&str], token_in_json: Option<&str>| {
        let mut j = json!({"sender_privkey": key, "recipient": to, "amount": "5", "complete_minutes": "10"});
        if let Some(t) = token_in_json {
            j["token_id"] = json!(t);
        }
        let args: Vec<&str> = ["liquid-payment", "--json-input", "--offline", "--genesis", &genesis, "--timestamp", "1700000100"].iter().copied().chain(more.iter().copied()).collect();
        let (rc, out, _) = cli(&args, &j.to_string(), &[]);
        (rc, obj(&out))
    };
    let body = |j: &Value| j["payload"]["transaction_body_bytes"].as_str().unwrap().to_string();
    let (zbc, seven) = (pay(&[], None), pay(&[], Some("7")));
    assert_eq!((zbc.0, seven.0), (0, 0));
    assert_ne!(body(&zbc.1), body(&seven.1));
    assert!(body(&seven.1).ends_with("0700000000000000"));
    // the option alone, and both saying the same
    for same in [pay(&["--token", "7"], None), pay(&["--token", "7"], Some("7")), pay(&["--token", "7"], Some("07"))] {
        assert_eq!((same.0, body(&same.1)), (0, body(&seven.1)));
    }
    assert_eq!(body(&pay(&["--token", "0"], None).1), body(&zbc.1));
    // two different ones
    for (typed, said) in [("9", "7"), ("7", "0"), ("0", "7"), ("-7", "7")] {
        let (rc, j) = pay(&["--token", typed], Some(said));
        assert_eq!((rc, j["error"].as_str()), (2, Some("token_id and --token disagree; give it once")), "--token {typed}, token_id {said}");
    }
    // the parameter as a word of the command line is held to the same; an empty one names no token, in the JSON as there
    let words = |said: &str, typed: &str| {
        let (rc, out, _) = cli(&["liquid-payment", &key, &to, "5", "10", said, "--token", typed, "--offline", "--genesis", &genesis, "--timestamp", "1700000100"], "", &[]);
        (rc, obj(&out))
    };
    for same in [words("7", "07"), words("07", "7"), words("", "7"), pay(&["--token", "7"], Some(""))] {
        assert_eq!((same.0, body(&same.1)), (0, body(&seven.1)));
    }
    for same in [words("0", "-0"), words("-0", "0"), words("", "0")] {
        assert_eq!((same.0, body(&same.1)), (0, body(&zbc.1)));
    }
    for (said, typed) in [("7", "9"), ("7", "0"), ("0", "7"), ("-0", "9")] {
        let (rc, j) = words(said, typed);
        assert_eq!((rc, j["error"].as_str()), (2, Some("token_id and --token disagree; give it once")), "token_id {said}, --token {typed}");
    }
    // no number: nothing is signed
    for bad in ["x", "", " 7", "7 ", "+7", "1.5", "0x7", "9223372036854775808"] {
        let (rc, j) = pay(&["--token", bad], None);
        assert!(rc == 2 && j.get("transaction_hash").is_none(), "--token {bad:?}: {j}");
    }
    // and on the command line of another command it applies to nothing
    let (rc, out, _) = cli(&["send-zbc", &key, &to, "5", "--token", "7", "--offline", "--genesis", &genesis], "", &[]);
    assert_eq!((rc, obj(&out)["error"].as_str()), (2, Some("--token applies to liquid-payment only")));
}

/// transactions/README.md: a number its field cannot hold is refused, never cut, also through the library, where no
/// parameter's own bounds stand before it; and so is the height of the block a proof of ownership names.
#[test]
fn a_number_its_field_cannot_hold_is_refused() {
    let written = |encoding: &str, value: &str| {
        let field: zbc::spec::FieldDef = serde_json::from_value(json!({"name": "n", "encoding": encoding, "from": "n"})).unwrap();
        encode_field(&field, &[("n".to_string(), value.to_string())].into(), &BodyContext::default()).map_err(|e| e.code)
    };
    assert_eq!((written("u8", "255"), written("u16le", "65535"), written("u32le", "4294967295")), (Ok(vec![255]), Ok(vec![255; 2]), Ok(vec![255; 4])));
    for (encoding, value) in [("u8", "256"), ("u16le", "65536"), ("u16le", "65537"), ("u16le", "4294967295"), ("u32le", "4294967296"), ("u16le", "-1")] {
        assert_eq!(written(encoding, value), Err(2), "{encoding} {value}");
    }
    for (height, want) in [("4294967295", Ok(u32::MAX)), ("4294967296", Err(1)), ("4294967301", Err(1)), ("-1", Err(1)), ("1.5", Err(1)), ("0", Ok(0))] {
        let api = stand_in(move |_| answer(200, format!("{{\"block_hash\": \"{}\", \"height\": {height}}}", ab())));
        assert_eq!(Client::new(&api, 5).latest_block().map(|b| b.height).map_err(|e| e.code), want, "height {height}");
    }
}

/// api.md 3: the hash and the height of the latest block are signed, so each is of its kind, or it is no answer: a height that
/// is not there is not 0, and nothing is signed or sent.
#[test]
fn the_latest_block_is_of_its_kind_or_nothing_is_signed() {
    let (h, other) = (ab(), "cd".repeat(32));
    let refused = [format!("{{\"block_hash\": \"{h}\"}}"), format!("{{\"block_hash\": 5, \"hash\": \"{h}\", \"height\": 7}}"), format!("{{\"block_hash\": [\"{h}\"], \"hash\": \"{h}\", \"height\": 7}}"),
                   format!("{{\"block_hash\": \"ab\", \"hash\": \"{h}\", \"height\": 7}}"), "{\"height\": 7}".to_string(), format!("[\"{h}\", 7]"), "7".to_string(), "null".to_string(), String::new(),
                   format!("{{\"block_hash\": \"{h}\", \"height\": 7, \"x\": \"\\ud800\"}}")]
        .into_iter().map(String::into_bytes)
        .chain(["null", "true", "false", "\"7\"", "\"\"", "7.0", "7e0", "[7]", "{}", "18446744073709551616"].iter().map(|height| format!("{{\"block_hash\": \"{h}\", \"height\": {height}}}").into_bytes()))
        .chain([[format!("{{\"block_hash\": \"{h}\", \"height\": 7, \"x\": \"").as_bytes(), b"\xff\"}"].concat()]);
    for body in refused {
        let posts = Arc::new(Mutex::new(0));
        let (posted, said) = (posts.clone(), String::from_utf8_lossy(&body).into_owned());
        let api = stand_in(move |asked| {
            *posted.lock().unwrap() += (asked.method == "POST") as i32;
            answer(200, if asked.path.contains("blocks/latest") { body.clone() } else { info().into_bytes() })
        });
        let (rc, out, _) = cli(&["register-node", &"11".repeat(32), &format!("ed25519:{}", "22".repeat(32)), "100000000000", "--fee", "5", "--genesis", &h, "--api", &api], "", &[]);
        let j = obj(&out);
        assert_eq!((rc, j["error"].as_str()), (1, Some(format!("Failed to fetch latest block from {api}").as_str())), "{said}");
        assert!(j.get("transaction_hash").is_none() && *posts.lock().unwrap() == 0, "{said}: {out}");
    }
    // a gateway's name for the hash, where the node's is not there or empty; -0 is the whole number 0
    for (body, hash, height) in [(format!("{{\"hash\": \"{h}\", \"height\": 7}}"), &h, 7), (format!("{{\"block_hash\": \"\", \"hash\": \"{h}\", \"height\": 7}}"), &h, 7),
                                 (format!("{{\"block_hash\": null, \"hash\": \"{h}\", \"height\": 7}}"), &h, 7), (format!("{{\"block_hash\": \"{other}\", \"hash\": \"{h}\", \"height\": -0}}"), &other, 0)] {
        let said = body.clone();
        let api = stand_in(move |_| answer(200, body.clone()));
        let b = Client::new(&api, 5).latest_block().unwrap();
        assert_eq!((hex::encode(b.hash), b.height), (hash.clone(), height), "{said}");
    }
}

/// commands.md 12.4: the rows of a list are objects whose members are texts, on every page, or the list could not be read:
/// nobody is told then that an address is on no list.
#[test]
fn the_rows_of_a_list_are_of_their_kind() {
    let who = kp("22");
    let file = scratch("rows").join("addresses.txt");
    std::fs::write(&file, who.address()).unwrap();
    let holder = hex::encode(who.account_bytes());
    let show = |command: &str, rows: &str, page: usize, tested: bool| {
        let member = if command == "sender-list-show" { "entries" } else { "lines" };
        let (last, first) = (format!("{{\"holder\": \"{holder}\", \"{member}\": {rows}}}"), format!("{{\"holder\": \"{holder}\", \"{member}\": [], \"next\": \"n\"}}"));
        let api = stand_in(move |asked| answer(200, if page == 1 || asked.path.contains("after=") { last.clone() } else { first.clone() }));
        let address = who.address();
        let genesis = ab();
        let mut args = vec![command, &address, "--genesis", &genesis, "--api", &api];
        if tested {
            args.extend(["--test", file.to_str().unwrap()]);
        }
        let (rc, out, _) = cli(&args, "", &[]);
        (rc, obj(&out))
    };
    for (command, names) in [("sender-list-show", &["list", "entry"][..]), ("block-show", &["action", "kind", "who"][..])] {
        let mut bad: Vec<String> = ["5", "true", "\"\"", "{}", "[5]", "[\"x\"]", "[null]", "[[]]", "[{}, 5]"].iter().map(|x| x.to_string()).collect();
        for name in names {
            bad.extend(["5", "null", "[]", "true"].iter().map(|x| format!("[{{\"{name}\": {x}}}]")));
        }
        for (page, tested) in [(1, false), (1, true), (2, false), (2, true)] {
            for rows in &bad {
                let (rc, j) = show(command, rows, page, tested);
                assert_eq!((rc, j["error"].as_str()), (1, Some("the node's answer about the list is not the expected JSON")), "{command} {rows}, page {page}");
                assert!(j.get("tested").is_none(), "{j}");
            }
            for rows in ["null", "[]", "[{}]"] {
                assert_eq!(show(command, rows, page, tested).0, 0, "{command} {rows}, page {page}");
            }
        }
    }
}

/// cli-contract.md 1: JSON is UTF-8. A byte that is none is no character put in its place and signed: the input is no JSON,
/// wherever the byte stands.
#[test]
fn a_json_that_is_no_utf8_is_no_json() {
    let (key, to, genesis) = ("11".repeat(32), kp("22").address(), ab());
    let send = ["send-zbc", "--json-input", "--offline", "--genesis", &genesis, "--timestamp", "1700000100"];
    let sign = ["sign-message", "--json-input", "--genesis", &genesis];
    let payment = format!("{{\"sender_privkey\": \"{key}\", \"recipient\": \"{to}\", \"amount\": 5, ");
    for bad in [&b"\xff"[..], b"\xed\xa0\x80", b"\xc3", b"\xc0\xaf"] {
        for (args, before, after) in [(&send[..], format!("{payment}\"message\": \"a"), "b\"}"), (&send[..], format!("{payment}\"mess"), "age\": \"a\"}"),
                                      (&send[..], format!("{payment}\"fee\": 7}}"), ""), (&sign[..], format!("{{\"sender_privkey\": \"{key}\", \"message\": \"a"), "b\"}")] {
            let input = [before.as_bytes(), bad, after.as_bytes()].concat();
            let (rc, out, err) = cli_bytes(args, &input, &[]);
            let j = obj(&out);
            assert_eq!((rc, j["error"].as_str()), (2, Some("Invalid JSON input")), "{bad:?} in {before}");
            assert!(!format!("{out}{err}").contains(&key) && j.get("signature").is_none() && j.get("transaction_hash").is_none(), "{out}");
        }
    }
    // half of a surrogate pair is an escape for no character: no JSON either, also in a member nobody reads
    for bad in ["\\ud800", "\\udc00", "\\ud800\\u0041", "\\udc00\\ud800"] {
        for text in [format!("{payment}\"message\": \"a{bad}\"}}"), format!("{payment}\"{bad}\": 1}}"), format!("{payment}\"nobody\": [\"{bad}\"]}}")] {
            let (rc, out, _) = cli(&send, &text, &[]);
            assert_eq!((rc, obj(&out)["error"].as_str()), (2, Some("Invalid JSON input")), "{text}");
        }
    }
    // the files: a saved request, a node's answer with a wallet's notice, and the notice in it
    let (dir, account) = (scratch("no_json"), hex::encode(kp("22").account_bytes()));
    let (request, saved) = (dir.join("request.json"), dir.join("answer.json"));
    let row = |more: &str| format!("{{\"id_str\": \"9\", \"status_name\": \"pending\", \"requester_address\": \"{account}\", \"approver_address\": \"{account}\", \"proposed_amount\": 5{more}").into_bytes();
    let publisher = kp("11");
    let sig = hex::encode(publisher.sign(format!("ZBC-UPDATE-NOTICE-v1|V1|{genesis}|https://wallet.example.org/w.html|1700000000").as_bytes()));
    let notice = |more: &str| format!("{{\"version\": \"V1\", \"sha256\": \"{genesis}\", \"url\": \"https://wallet.example.org/w.html\", \"published\": 1700000000, \"sig\": \"{sig}\"{more}}}");
    let answered = |value: &str, more: &str| {
        format!("{{\"found\": true, \"setter\": \"{0}\", \"recipient\": \"{0}\", \"property\": \"wallet.release\", \"height\": 5, \"value\": {1}{more}", hex::encode(publisher.account_bytes()), json!(value)).into_bytes()
    };
    let fund = || cli(&["fund-escrow-request", &key, "9", "--request", request.to_str().unwrap(), "--offline", "--genesis", &genesis], "", &[]);
    let verify = || cli(&["verify-wallet-notice", &publisher.address(), saved.to_str().unwrap()], "", &[]);
    std::fs::write(&request, [&row("")[..], b"}"].concat()).unwrap();
    std::fs::write(&saved, [&answered(&notice(""), "")[..], b"}"].concat()).unwrap();
    assert_eq!((fund().0, verify().0), (0, 0));
    for bad in [&b"\\ud800"[..], b"\\udc00", b"\xff", b"\xed\xa0\x80"] {
        std::fs::write(&request, [&row(", \"x\": \"")[..], bad, b"\"}"].concat()).unwrap();
        let (rc, out, _) = fund();
        assert!(rc == 2 && obj(&out).get("transaction_hash").is_none(), "{bad:?}: {out}");
        std::fs::write(&saved, [&answered(&notice(""), ", \"x\": \"")[..], bad, b"\"}"].concat()).unwrap();
        let (rc, out, _) = verify();
        assert_eq!((rc, obj(&out)["verdict"].as_str()), (10, Some("refused")), "{bad:?}: {out}");
    }
    std::fs::write(&saved, [&answered(&notice(", \"x\": \"\\ud800\""), "")[..], b"}"].concat()).unwrap();
    let (rc, out, _) = verify();
    assert_eq!((rc, obj(&out)["reason"].as_str()), (10, Some("the notice is not a JSON object")), "{out}");
    // the character U+FFFD itself is a text like any other
    let (rc, out, _) = cli(&send, &format!("{payment}\"message\": \"a\u{fffd}b\"}}"), &[]);
    assert!(rc == 0 && obj(&out)["unsigned_bytes"].as_str().unwrap().contains("61efbfbd62"), "{out}");
}

/// The JSON reader of this crate has a name of its own for a number, and makes a number of an object with that one member. An
/// object is no number: such a text is no JSON, in --json-input, in a file and in a node's answer. As a text it is a text.
#[test]
fn an_object_in_the_place_of_a_number_is_no_number() {
    let (key, to, genesis) = ("11".repeat(32), kp("22").address(), ab());
    let send = ["send-zbc", "--json-input", "--offline", "--genesis", &genesis, "--timestamp", "1700000100"];
    let name = "$serde_json::private::Number";
    let payment = |amount: &str, more: &str| format!("{{\"sender_privkey\": \"{key}\", \"recipient\": \"{to}\", \"amount\": {amount}{more}}}");
    for five in [format!("{{\"{name}\": \"5\"}}"), format!("{{\"{name}\"\n\t : \"5\"}}"), "{\"\\u0024serde_json::private::\\u004eumber\": \"5\"}".to_string()] {
        for text in [payment(&five, ""), payment("5", &format!(", \"fee\": {five}")), payment("5", &format!(", \"message\": \"a \\\" b\", \"timestamp\": {five}"))] {
            let (rc, out, _) = cli(&send, &text, &[]);
            assert!(rc == 2 && obj(&out).get("transaction_hash").is_none(), "{text}: {out}");
        }
        // a node's answer
        let allowance = format!("{{\"giver\": \"{}\", \"can_reply\": true, \"left\": {five}, \"replies_left\": 2, \"reply_minimum_fee\": 7}}", hex::encode(kp("22").account_bytes()));
        let posts = Arc::new(Mutex::new(0));
        let posted = posts.clone();
        let api = stand_in(move |asked| {
            *posted.lock().unwrap() += (asked.method == "POST") as i32;
            answer(200, allowance.clone())
        });
        let (rc, out, _) = cli(&["allowance-reply", &key, "77", "--genesis", &genesis, "--api", &api], "", &[]);
        assert_eq!((rc, obj(&out)["error"].as_str()), (1, Some("the node's answer about the allowance is not the expected JSON")), "{five}");
        assert_eq!(*posts.lock().unwrap(), 0, "{five}");
        // a file that holds one
        let file = scratch("no_number").join("row.json");
        std::fs::write(&file, format!("{{\"id_str\": \"9\", \"status_name\": \"pending\", \"requester_address\": \"{0}\", \"approver_address\": \"{0}\", \"proposed_amount\": {five}}}",
                                      hex::encode(kp("22").account_bytes()))).unwrap();
        let (rc, out, _) = cli(&["fund-escrow-request", &key, "9", "--request", file.to_str().unwrap(), "--offline", "--genesis", &genesis], "", &[]);
        assert!(rc == 2 && obj(&out).get("transaction_hash").is_none(), "{out}");
    }
    let (rc, out, _) = cli(&send, &payment("5", &format!(", \"message\": \"{name}\"")), &[]);
    assert!(rc == 0 && obj(&out)["unsigned_bytes"].as_str().unwrap().contains(&hex::encode(name)), "{out}");
}

/// cli-contract.md 4: a list or an object in the place of a whole number is named, not written out. Written out, a character
/// of it may be an escape that was not typed so, and a key with that character in it was shown.
#[test]
fn a_list_in_the_place_of_a_number_is_not_repeated() {
    let (key, to, genesis) = ("11".repeat(32), kp("22").address(), ab());
    let (half, end) = (&KEY[..30], &KEY[34..]);
    for between in ["\\u000a", "\\n", "\\u0009", "\u{e9}", "\\u00e9"] {
        let slip = format!("\"{half}{between}{end}\"");
        for (value, kind) in [(format!("[{slip}]"), "a list"), (format!("{{{slip}: 1}}"), "an object"), (format!("[[{{\"a\": {slip}}}]]"), "a list")] {
            for (field, member) in [("fee", format!("\"fee\": {value}")), ("timeout_seconds", format!("\"timeout_seconds\": {value}")), ("timestamp", format!("\"timestamp\": {value}")),
                                    ("escrow.commission", format!("\"escrow\": {{\"approver\": \"{to}\", \"commission\": {value}}}")),
                                    ("escrow.timeout", format!("\"escrow\": {{\"approver\": \"{to}\", \"timeout\": {value}}}"))] {
                let text = format!("{{\"sender_privkey\": \"{key}\", \"recipient\": \"{to}\", \"amount\": 5, {member}}}");
                let (rc, out, err) = cli(&["send-zbc", "--json-input", "--offline", "--genesis", &genesis], &text, &[]);
                assert_eq!((rc, obj(&out)["error"].as_str()), (2, Some(format!("{field} must be a whole number (a JSON integer or a text of digits), got: {kind}").as_str())));
                assert!(!format!("{out}{err}").contains(half) && !format!("{out}{err}").contains(end), "{out}");
            }
        }
    }
}

/// commands.md 12.7: a row of a wallet's notice counts when its height is a whole number from 0 to 2^63 - 1; another one is not
/// cut to fit, it is as if the row were not there.
#[test]
fn a_notice_counts_when_its_height_is_a_whole_number() {
    let publisher = kp("11");
    let (sha256, url) = (ab(), "https://wallet.example.org/w.html");
    let row = |version: &str, height: &str| {
        let sig = hex::encode(publisher.sign(format!("ZBC-UPDATE-NOTICE-v1|{version}|{sha256}|{url}|1700000000").as_bytes()));
        let value = json!({"version": version, "sha256": sha256, "url": url, "published": 1700000000, "sig": sig}).to_string();
        format!("{{\"setter\": \"{0}\", \"recipient\": \"{0}\", \"property\": \"wallet.release\", \"value\": {1}, \"height\": {height}}}", hex::encode(publisher.account_bytes()), json!(value))
    };
    let file = scratch("notice").join("answer.json");
    let verify = |rows: &[String]| {
        std::fs::write(&file, format!("{{\"datasets\": [{}]}}", rows.join(", "))).unwrap();
        let (rc, out, _) = cli(&["verify-wallet-notice", &publisher.address(), file.to_str().unwrap()], "", &[]);
        (rc, obj(&out))
    };
    for height in ["9", "9223372036854775807"] {
        let (rc, j) = verify(&[row("V1", "5"), row("V2", height)]);
        assert_eq!((rc, j["version"].as_str(), j["height"].to_string().as_str()), (0, Some("V2"), height), "{j}");
    }
    for height in ["9223372036854775808", "18446744073709551621", "340282366920938463463374607431768211456", "-1", "9.0", "9e3", "true", "null", "\"9\""] {
        let (rc, j) = verify(&[row("V1", "5"), row("V2", height)]);
        assert_eq!((rc, j["version"].as_str(), j["height"].as_i64()), (0, Some("V1"), Some(5)), "{height}: {j}");
        let (rc, j) = verify(&[row("V2", height)]);
        assert_eq!((rc, j["verdict"].as_str()), (7, Some("none")), "{height}: {j}");
    }
}
