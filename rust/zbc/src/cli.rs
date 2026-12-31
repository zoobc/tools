// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! zbc-cli: every transaction as a subcommand, the helpers of spec/helpers.json, and sign-message, verify-message and
//! decrypt-message (spec/cli-contract.md). `run` is the combined command; `run_tool` runs one command as its own program.
//! Both write to the process's stdout/stderr and return the exit code; `run_with` takes explicit streams for tests.

use crate::address::{encode_zbc_address, is_node_account_error, parse_account};
use crate::api::{judge_post, node_url, read_json, url_may_be_a_key, Client};
use crate::body::{build_body, digits_only, parse_integer, shown, validate_param, BodyContext, Params};
use crate::commands::{self, Built};
use crate::custom::{claim_notice, compute_fields, custom_body, CustomInput, NODE_CLAIM_DELAY_BLOCKS};
use crate::encoding::is_hex;
use crate::encryption::{is_sealed, open_sealed, seal, SEALED_OVERHEAD};
use crate::errors::*;
use crate::helpers;
use crate::keys::KeyPair;
use crate::message::{public_key_of_address, sign_message, verify_message_at};
use crate::node_key::{check_layout, check_node_args, is_node_command, is_node_key_text, needs_reference_block, node_arg, typed_node_keys, typed_node_layout,
                      DUTY_COMMANDS, PAID_BY_THE_NODE};
use crate::spec::{command, commands as all_commands, helper, helpers as all_helpers, HelperDef, ParamDef, TxDef};
use crate::transaction::{sign_transaction, transaction_id, Escrow, Signed, SigningContext, Unsigned};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

/// ZBC_KEY with one positional short and a 64-hex first positional: a typed key with a later argument missing would
/// shift into the recipient (or the body) and be published on chain, so the tool refuses (cli-contract.md section 1).
const KEY_GIVEN_TWICE: &str = "ZBC_KEY is set and the first argument looks like a private key: give the key one way";

const DEFAULT_FEE: i64 = 5_000_000;

fn category(cmd: &str) -> &'static str {
    match cmd {
        "send-zbc" | "liquid-payment" | "liquid-payment-stop" | "send-zbc-batch" | "send-message" | "voucher-create" | "voucher-claim" | "voucher-extend" | "allowance-offer"
        | "allowance-reply" => "value",
        "transfer-token" | "issue-token" | "mint-token" | "burn-token" | "finance-token" | "transfer-token-batch" => "tokens",
        "swap-create" | "swap-accept" | "swap-cancel" | "market-create" | "order-place" | "order-cancel" | "place-stop-order" => "exchange",
        "app-create" | "app-join" | "app-move" | "app-resign" | "app-claim" | "app-settle" => "apps",
        "store-file" | "add-prepaid-storage" | "dfs-create-file" | "dfs-update-file" | "dfs-delete-file" | "fund-stored-file" => "storage",
        "register-node" | "update-node" | "remove-node" | "claim-node" | "governance-vote" | "queue-attendance" | "storage-duty" => "node",
        "register-gateway" | "unregister-gateway" | "gateway-heartbeat" | "archival-register" | "archival-unregister" | "register-relay" | "relay-unregister"
        | "registration-proof" => "gateway",
        "register-release" | "revoke-release" | "release-authority-propose" | "release-authority-accept" => "governance",
        "sign-message" | "verify-message" | "decrypt-message" => "keys",
        "link-account" | "unlink-account" | "transfer-group-control" | "set-member-permissions" | "set-transact-policy" | "set-split-policy" | "sender-list-mode"
        | "sender-list-add" | "sender-list-remove" | "sender-list-show" | "sender-list-check" | "sender-list-entry" | "block-set" | "block-remove" | "block-show"
        | "block-check" | "block-entry" => "account",
        _ => "other",
    }
}

fn message_commands() -> Vec<(&'static str, &'static str, Vec<ParamDef>)> {
    let p = |name: &str, kind: &str, help: &str| ParamDef { name: name.into(), kind: kind.into(), required: true, help: help.into(), ..Default::default() };
    vec![
        ("sign-message", "Sign a message with a private key (ZBC-MSG-v2: bound to one chain, needs --genesis <hex> or a node)",
         vec![p("sender_privkey", "privkey", "Sender private key (64 hex)"), p("message", "string", "text to sign (hex bytes with --hex)")]),
        ("verify-message", "Verify a message signature against a ZBC_ address (ZBC-MSG-v2 with the chain genesis; v1 accepted until 2026-12-01)",
         vec![p("address", "string", "signer's ZBC_ address (or 64-hex public key)"), p("message", "string", "the signed text (hex bytes with --hex)"),
              p("signature", "string", "64-byte Ed25519 signature, 128 hex")]),
        ("decrypt-message", "Decrypt a transaction message sealed with --encrypt, with the recipient's private key (off-chain)",
         vec![p("sender_privkey", "privkey", "the recipient's private key (64 hex); '-' or omitted = ZBC_KEY"),
              p("message_hex", "string", "the transaction's message field as hex: ZBE1 then the sealed box")]),
    ]
}

fn command_of(cmd: &str) -> Option<(String, Vec<ParamDef>, u32)> {
    for (name, desc, params) in message_commands() {
        if name == cmd {
            return Some((desc.to_string(), params, 0));
        }
    }
    if let Some(h) = helper(cmd) {
        return Some((h.description.clone(), h.params.clone(), 0));
    }
    command(cmd).map(|d| (d.description.clone(), d.params.clone(), d.tx_type))
}

/// Where the command reads its input and writes its output.
pub struct Io<'a> {
    pub stdin: &'a mut dyn Read,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
    pub env: &'a dyn Fn(&str) -> Option<String>,
    pub is_tty: bool,
}

impl Io<'_> {
    /// A variable of the environment; "" when it is not set.
    fn var(&self, name: &str) -> String {
        (self.env)(name).unwrap_or_default()
    }
    /// One line of standard input, without its line end: the value of the parameter `name`. A line that is no UTF-8 is refused,
    /// never read with another character in the place of a byte: it would be signed so.
    fn read_line(&mut self, name: &str) -> Result<String, ToolError> {
        let (mut line, mut buf) = (Vec::new(), [0u8; 1]);
        while self.stdin.read(&mut buf).map_or(false, |n| n == 1) && buf[0] != b'\n' {
            line.push(buf[0]);
        }
        let line = String::from_utf8(line).map_err(|_| usage(format!("what was given for {name} on standard input is not UTF-8: nothing of it is read, and nothing was signed")))?;
        Ok(line.trim().to_string())
    }
}

// Options that belong to single commands: a description lists the ones it takes in `options`, any other command refuses them.
const COMMAND_FLAGS: [&str; 1] = ["--private"];
const COMMAND_OPTIONS: [&str; 7] = ["--allow", "--holder", "--request", "--qr-file", "--create-tx-id", "--test", "--node"];
const VOUCHER_ON_THE_COMMAND_LINE: &str = "voucher_qr is a private key: it is never given on the command line, where the process list and the shell history show it; set \
ZBC_VOUCHER (and give @env, or nothing, in its place), pass - to read it from stdin, or give it in --json-input";
/// The environment's values this tool reads count as typed (cli-contract.md 4). ZBC_KEY and the other variables that are the
/// place FOR a secret are not among them: nothing prints those.
pub const TYPED_VARIABLES: [&str; 3] = ["ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH"];
/// --timeout bounds each wait on the node, and no wait is longer than a day (cli-contract.md 2).
pub const TIMEOUT_MOST: u64 = 86400;
const PROOF_NOT_CHECKED: &str = "the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending";
const OFFLINE_NEEDS_GENESIS: &str = "--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node";

/// What the command line, the environment and --json-input said besides the command's own parameters.
#[derive(Default, Debug, Clone)]
pub struct Options {
    pub api: String,
    pub api_given: bool,
    pub fee_given: bool,
    /// None = not given: the default fee, or 0 when a node's own account sends.
    pub fee: Option<i64>,
    pub timeout: u64,
    pub genesis: String,
    pub json_input: bool,
    pub verbose: bool,
    pub message: Option<String>,
    pub encrypt: bool,
    pub chain: String,
    pub escrow: Option<Escrow>,
    pub hex: bool,
    pub offline: bool,
    pub timestamp: Option<i64>,
    pub token: Option<String>,
    /// The parameter `token_id` was given as well, in the JSON or as an argument, and is not empty.
    pub token_named: bool,
    pub help: bool,
    /// --rule <name>=on|off, as given.
    pub rules: Vec<(String, bool)>,
    /// A command's own options (--private, --allow ...), under their names with the two dashes: the description names them.
    pub opts: Vec<(String, String)>,
}

/// The time-out a ZBC_TIMEOUT gives: digits only and from 1 to 86400; anything else is not used, without a word.
pub fn timeout_of_environment(value: &str) -> Option<u64> {
    if !digits_only(value, false) {
        return None;
    }
    value.parse::<u64>().ok().filter(|n| (1..=TIMEOUT_MOST).contains(n))
}

fn out(io: &mut Io, v: &Value) {
    let _ = writeln!(io.stdout, "{}", serde_json::to_string_pretty(v).unwrap());
}

/// Every error leaves through here, so no sentence that quotes what it refuses need know of typed keys.
fn emit_error(io: &mut Io, e: &ToolError, verbose: bool) -> i32 {
    if verbose {
        let _ = writeln!(io.stderr, "Error: {}", without_typed_keys(&e.message));
    } else {
        let mut j = e.to_json();
        for k in ["error", "hint"] {
            if let Some(Value::String(s)) = j.get(k) {
                j[k] = json!(without_typed_keys(s));
            }
        }
        out(io, &j);
    }
    e.code
}

/// Refuse a command option the command does not take, and a rule stated as off (cli-contract.md 9).
fn check_command_options(def: &TxDef, o: &Options) -> Result<(), ToolError> {
    for (name, _) in &o.opts {
        if !def.options.iter().any(|x| x == &name[2..]) {
            return Err(usage(format!("{name} does not apply to {}", def.command)));
        }
    }
    if o.message.as_deref().is_some_and(|m| !m.is_empty()) && !def.options.iter().any(|x| x == "message") {
        return Err(usage(format!("{} carries no message", def.command)));
    }
    for (name, on) in &o.rules {
        if !on && def.rules.iter().any(|r| r == name) {
            return Err(usage(format!("this tool builds the form of rule {name} in force (the chains of 0.7.2): --rule {name}=off asks for the form before it, \
                                      which it does not build; nothing was signed")));
        }
    }
    Ok(())
}

/// The escrow terms as they were given, before they are checked.
#[derive(Default)]
struct EscrowGiven {
    seen: bool,
    approver: Option<String>,
    commission: Option<i64>,
    timeout: Option<i64>,
    instruction: Option<String>,
}

fn check_escrow(e: EscrowGiven) -> Result<Escrow, ToolError> {
    let approver = e.approver.unwrap_or_default();
    if approver.is_empty() {
        return Err(usage("Escrow requires --escrow-approver"));
    }
    parse_account(&approver, "", "approver").map_err(|x| if is_node_account_error(&x) { usage(x) } else { usage(format!("invalid escrow approver: {x}")) })?;
    let timeout = e.timeout.unwrap_or(0);
    if timeout <= 0 {
        return Err(usage("Escrow requires --escrow-timeout > 0"));
    }
    let commission = e.commission.unwrap_or(0);
    if commission < 0 {
        return Err(usage("Escrow commission cannot be negative"));
    }
    Ok(Escrow { approver, commission, timeout, instruction: e.instruction.unwrap_or_default(), ..Default::default() })
}

pub fn parse_args(argv: &[String], io: &Io) -> Result<(Vec<String>, Options), ToolError> {
    let api = io.var("ZBC_API");
    let mut o = Options { api: if api.is_empty() { "http://localhost:8080".into() } else { api }, timeout: 20, ..Default::default() };
    if let Some(t) = timeout_of_environment(&io.var("ZBC_TIMEOUT")) {
        o.timeout = t;
    }
    let mut positional = Vec::new();
    let mut escrow = EscrowGiven::default();
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        let mut need = |what: &str| -> Result<String, ToolError> {
            if i + 1 >= argv.len() {
                return Err(usage(format!("{a} requires a value{what}")));
            }
            i += 1;
            Ok(argv[i].clone())
        };
        // no number is negative (cli-contract.md 1)
        let integer = |s: &str, what: &str, name: &str| -> Result<i64, ToolError> {
            let n = if digits_only(s, true) { s.parse::<i64>().ok() } else { None };
            let n = n.ok_or_else(|| usage(what))?;
            if s.starts_with('-') {
                return Err(usage(format!("{name} must not be negative, got: {s}")));
            }
            Ok(n)
        };
        match a {
            "-v" | "--verbose" => o.verbose = true,
            "--json" => o.verbose = false,
            "--json-input" => o.json_input = true,
            "--encrypt" => o.encrypt = true,
            "--hex" => o.hex = true,
            "--offline" => o.offline = true,
            "-h" | "--help" => o.help = true,
            "--message" => o.message = Some(need("")?),
            "--fee" => o.fee = Some(integer(&need("")?, "--fee must be a whole number of atomic units", a)?),
            "--api" => {
                o.api = need("")?;
                o.api_given = true;
            }
            "--timeout" | "--timeout-seconds" => {
                let v = need(" (seconds)")?;
                if !digits_only(&v, false) {
                    return Err(usage(format!("{a} must be a whole number of seconds")));
                }
                let n = v.parse::<u64>().unwrap_or(u64::MAX);
                if n > TIMEOUT_MOST {
                    return Err(usage(format!("{a} (seconds) is out of range (at most {TIMEOUT_MOST}), got: {v}")));
                }
                if n == 0 {
                    return Err(usage(format!("{a} must be > 0")));
                }
                o.timeout = n;
            }
            "--genesis" => o.genesis = need("")?,
            "--chain" => o.chain = need("")?,
            "--token" => o.token = Some(need("")?),
            "--rule" => {
                let v = need(" (<name>=on|off)")?;
                let (name, state) = v.split_once('=').unwrap_or((&v, ""));
                if name.is_empty() || !matches!(state, "on" | "off") {
                    return Err(usage("--rule takes <name>=on or <name>=off"));
                }
                if o.rules.iter().any(|(n, _)| n == name) {
                    return Err(usage(format!("--rule {name} is given twice")));
                }
                o.rules.push((name.to_string(), state == "on"));
            }
            _ if COMMAND_FLAGS.contains(&a) => set_opt(&mut o.opts, a, String::new()),
            _ if COMMAND_OPTIONS.contains(&a) => {
                let v = need("")?;
                set_opt(&mut o.opts, a, v);
            }
            "--timestamp" => {
                let n = integer(&need(" (Unix seconds)")?, "--timestamp must be a whole number of Unix seconds", "--timestamp (Unix seconds)")?;
                if n <= 0 {
                    return Err(usage("--timestamp must be > 0"));
                }
                o.timestamp = Some(n);
            }
            "--escrow-approver" => {
                escrow.approver = Some(need("")?);
                escrow.seen = true;
            }
            "--escrow-commission" => {
                escrow.commission = Some(integer(&need("")?, "--escrow-commission must be a whole number of atomic units", a)?);
                escrow.seen = true;
            }
            "--escrow-timeout" => {
                escrow.timeout = Some(integer(&need("")?, "--escrow-timeout must be a Unix timestamp in seconds", "--escrow-timeout (a Unix timestamp in seconds)")?);
                escrow.seen = true;
            }
            "--escrow-instruction" => {
                escrow.instruction = Some(need("")?);
                escrow.seen = true;
            }
            _ => {
                let mut c = a.chars();
                if let (Some('-'), Some(second)) = (c.next(), c.next()) {
                    if !(second.is_numeric() || second == '.') {
                        return Err(usage(format!("Unknown option: {a}")));
                    }
                }
                positional.push(a.to_string());
            }
        }
        i += 1;
    }
    if o.offline && o.genesis.is_empty() && io.var("ZOOBC_GENESIS_HASH").is_empty() {
        return Err(usage(OFFLINE_NEEDS_GENESIS));
    }
    if escrow.seen {
        o.escrow = Some(check_escrow(escrow)?);
    }
    Ok((positional, o))
}

fn set_opt(opts: &mut Vec<(String, String)>, name: &str, value: String) {
    match opts.iter_mut().find(|(n, _)| n == name) {
        Some(slot) => slot.1 = value,
        None => opts.push((name.to_string(), value)),
    }
}

/// What stands in the JSON in the place of another kind, for a sentence: a text, a list and an object are named, not written out
/// (a key in them would be written with other characters than it was typed with, and be shown).
fn kind_or_value(x: &Value) -> String {
    match x {
        Value::Object(_) => "an object".to_string(),
        Value::Array(_) => "a list".to_string(),
        Value::String(_) => "a text".to_string(),
        other => dumps(other),
    }
}

/// A whole number of --json-input: a JSON integer, or a text of digits only. Never negative (cli-contract.md 7); no sign, no
/// space, no fraction, no exponent, and no true or null read as a number.
fn whole(value: &Value, field: &str) -> Result<i64, ToolError> {
    let no_number = |got: String| usage(format!("{field} must be a whole number (a JSON integer or a text of digits), got: {got}"));
    let s = match value {
        Value::Number(n) if digits_only(&n.to_string(), true) => n.to_string(),
        Value::String(s) => s.clone(),
        other => return Err(no_number(kind_or_value(other))),
    };
    if s.starts_with('-') && digits_only(&s[1..], false) {
        return Err(usage(format!("{field} must not be negative, got: {s}")));
    }
    if !digits_only(&s, false) {
        return Err(no_number(shown(&s)));
    }
    s.parse::<i64>().map_err(|_| no_number(shown(&s)))
}

/// A parameter given as a JSON number: a whole number from -2^63 to 2^64 - 1, with every digit as it was written.
fn whole_number_of_64_bits(n: &serde_json::Number) -> Option<i128> {
    let text = n.to_string();
    if !digits_only(&text, true) {
        return None; // a fraction or an exponent
    }
    text.parse::<i128>().ok().filter(|n| (i64::MIN as i128..=u64::MAX as i128).contains(n))
}

/// Every member of the object of --json-input is read or refused, never passed over (cli-contract.md 1): a payment whose
/// "escrow" is a text must not go out without its escrow, nor what says "offline": "true" to a node. The kinds are checked on
/// the parsed JSON itself, before anything becomes a text.
fn check_json(j: &Map<String, Value>, params: &[ParamDef]) -> Result<(), ToolError> {
    let fault = |name: &str, what: &str, x: &Value| usage(format!("{name} must be {what}, got: {}", kind_or_value(x)));
    for (name, x) in j {
        if params.iter().any(|p| &p.name == name) {
            let fits = match x {
                Value::String(_) => true,
                Value::Number(n) => whole_number_of_64_bits(n).is_some(),
                _ => false,
            };
            if !fits {
                return Err(fault(name, "a whole number or a text (in quotes)", x));
            }
            continue;
        }
        match name.as_str() {
            "offline" | "hex" | "verbose" if !x.is_boolean() => return Err(fault(name, "true or false", x)),
            "api_url" | "message" if !x.is_string() => return Err(fault(name, "a text (in quotes)", x)),
            "escrow" => {
                let Value::Object(parts) = x else {
                    return Err(fault(name, "an object with approver, commission, timeout and instruction", x));
                };
                for (part, y) in parts {
                    match part.as_str() {
                        "approver" | "instruction" if !y.is_string() => return Err(fault(&format!("escrow.{part}"), "a text (in quotes)", y)),
                        "approver" | "instruction" | "commission" | "timeout" => {}
                        _ => return Err(usage(format!("unknown field in the JSON: escrow.{part}"))),
                    }
                }
            }
            "offline" | "hex" | "verbose" | "api_url" | "message" | "fee" | "timeout_seconds" | "timestamp" => {}
            _ => return Err(usage(format!("unknown field in the JSON: {name} (an option such as --encrypt, --chain or --genesis is typed on the command line)"))),
        }
    }
    Ok(())
}

/// What the JSON says counts as typed, not only how it is written (cli-contract.md 4): "\u0063" in the middle of a key is the
/// character c. Every name and every text of what was read.
fn note_said(x: &Value) {
    match x {
        Value::String(s) => note_typed(s),
        Value::Array(a) => a.iter().for_each(note_said),
        Value::Object(m) => {
            for (name, y) in m {
                note_typed(name);
                note_said(y);
            }
        }
        _ => {}
    }
}

fn is_placeholder(s: &str) -> bool {
    s == "-" || s == "@env" || s == "env:ZBC_KEY"
}

const NEW_KEY_NOT_NAMED: &str = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, \
or unset the variable to change the stake only";

/// The echo of what is typed at the terminal of standard input, switched with the C library's own termios calls (it is linked
/// already; this crate has no terminal library, and no program of the system is run for it).
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd",
          target_os = "dragonfly"))]
#[cfg(not(any(target_arch = "mips", target_arch = "mips64", target_arch = "sparc", target_arch = "sparc64")))]
mod terminal {
    use std::ffi::c_int;
    use std::ptr::{addr_of, addr_of_mut};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    type Flag = std::ffi::c_ulong;
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    type Flag = std::ffi::c_uint;

    /// `struct termios` as far as it is read here: its four flag words (input, output, control, local) stand first on each of
    /// these systems; `rest` is room for what follows them, more than any of them has.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Termios {
        flags: [Flag; 4],
        rest: [u8; 512],
    }
    const LOCAL: usize = 3;
    const ECHO: Flag = 0o10;
    const TCSANOW: c_int = 0;
    const SIGNALS: [c_int; 2] = [2, 15]; // SIGINT, SIGTERM
    const SIG_DFL: usize = 0;

    extern "C" {
        fn tcgetattr(fd: c_int, termios: *mut Termios) -> c_int;
        fn tcsetattr(fd: c_int, actions: c_int, termios: *const Termios) -> c_int;
        fn signal(signal: c_int, handler: usize) -> usize;
        fn raise(signal: c_int) -> c_int;
    }

    static mut AS_IT_WAS: Termios = Termios { flags: [0; 4], rest: [0; 512] };
    static HIDDEN: AtomicBool = AtomicBool::new(false);

    /// An interrupt while a key is asked: the terminal gets its echo back, then the signal does what it does by default.
    extern "C" fn give_back_and_end(sig: c_int) {
        unsafe {
            if HIDDEN.swap(false, Ordering::SeqCst) {
                tcsetattr(0, TCSANOW, addr_of!(AS_IT_WAS));
            }
            signal(sig, SIG_DFL);
            raise(sig);
        }
    }

    /// While this lives, what is typed is not shown. Dropped, the terminal is as it was.
    pub struct Hidden {
        handlers: [usize; 2],
    }

    /// Switch the echo off; None where standard input is no terminal whose echo can be switched off.
    pub fn hide() -> Option<Hidden> {
        unsafe {
            if tcgetattr(0, addr_of_mut!(AS_IT_WAS)) != 0 {
                return None;
            }
            let mut silent = *addr_of!(AS_IT_WAS);
            silent.flags[LOCAL] &= !ECHO;
            // the handlers first: no interrupt may find the echo off and nobody to switch it on again
            HIDDEN.store(true, Ordering::SeqCst);
            let hidden = Hidden { handlers: SIGNALS.map(|s| signal(s, give_back_and_end as extern "C" fn(c_int) as usize)) };
            if tcsetattr(0, TCSANOW, &silent) != 0 {
                return None; // (dropping `hidden` puts everything back)
            }
            Some(hidden)
        }
    }

    impl Drop for Hidden {
        fn drop(&mut self) {
            unsafe {
                if HIDDEN.swap(false, Ordering::SeqCst) {
                    tcsetattr(0, TCSANOW, addr_of!(AS_IT_WAS));
                }
                for (s, handler) in SIGNALS.iter().zip(self.handlers) {
                    signal(*s, handler);
                }
            }
        }
    }
}

/// A system whose terminal this crate cannot switch: no key is read at a terminal there.
#[cfg(not(all(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd",
                  target_os = "dragonfly"),
              not(any(target_arch = "mips", target_arch = "mips64", target_arch = "sparc", target_arch = "sparc64")))))]
mod terminal {
    pub struct Hidden;
    pub fn hide() -> Option<Hidden> {
        None
    }
}

fn has_default(p: &ParamDef) -> Option<&str> {
    p.default.as_deref().filter(|d| !d.is_empty())
}

/// An empty text in the place of a parameter that has a default is the default (cli-contract.md 1), typed or in the JSON. One
/// with `min_bytes` is never read so: a multisig's empty nonce would be the nonce 0, another account's.
fn or_default(p: &ParamDef, value: String) -> String {
    match has_default(p) {
        Some(d) if value.is_empty() && p.min_bytes.is_none() => d.to_string(),
        _ => value,
    }
}

/// The private keys besides the sender's: '-' is one line of standard input, '@env' or nothing the variable the description
/// names (cli-contract.md 1), but for update-node's new key, which has to be named. So no key has to stand on the command
/// line, where every user of the machine can read it.
pub fn read_secrets(params: &[ParamDef], values: &mut Params, io: &mut Io) -> Result<(), ToolError> {
    for p in params {
        if p.name == "sender_privkey" || (p.kind != "privkey" && p.env.is_none()) {
            continue;
        }
        let (name, var) = (p.name.as_str(), p.env.as_deref().unwrap_or(""));
        let mut v = values.get(name).cloned().unwrap_or_default();
        if v == "-" {
            if io.is_tty {
                // at a terminal: what is typed is not shown, or it is not read at all; then it is asked for by name
                let Some(hidden) = terminal::hide() else {
                    let other = if var.is_empty() { "give it on standard input from a file or a pipe".to_string() } else { format!("give @env and set {var}, or give it on standard input from a file or a pipe") };
                    return Err(usage(format!("{name} is '-' at a terminal whose echo cannot be switched off, where the key would be shown as it is typed: {other}")));
                };
                let _ = write!(io.stderr, "{}: ", p.help);
                let _ = io.stderr.flush();
                let line = io.read_line(name);
                drop(hidden);
                let _ = writeln!(io.stderr);
                v = line?;
            } else {
                v = io.read_line(name)?;
            }
            if v.is_empty() {
                return Err(usage(format!("{name} is '-' but nothing was read from standard input")));
            }
        } else if v == "@env" {
            v = if var.is_empty() { String::new() } else { io.var(var) };
            if v.is_empty() {
                return Err(usage(format!("{name} is @env but {}", if var.is_empty() { "no variable holds it: pass - and give it on standard input".to_string() } else { format!("{var} is not set") })));
            }
        } else if v.is_empty() && name == "new_node_privkey" {
            // a variable left in the environment must not make a stake update a key change
            if !var.is_empty() && !io.var(var).is_empty() {
                return Err(usage(NEW_KEY_NOT_NAMED));
            }
        } else if v.is_empty() && !var.is_empty() {
            v = io.var(var);
            if v.is_empty() && p.required {
                return Err(usage(format!("{name} is required: set {var}, pass - to give it on standard input, or use --json-input")));
            }
        }
        values.insert(name.to_string(), v);
    }
    Ok(())
}

fn resolve_params(params: &[ParamDef], positional: &[String], o: &mut Options, io: &mut Io) -> Result<Params, ToolError> {
    let mut values: Params = HashMap::new();
    let key_is_first = params.first().is_some_and(|p| p.name == "sender_privkey");
    let env_key = if key_is_first { io.var("ZBC_KEY") } else { String::new() };
    if o.json_input {
        let mut raw = Vec::new();
        let _ = io.stdin.read_to_end(&mut raw);
        let text = String::from_utf8(raw).map_err(|e| {
            note_typed(&String::from_utf8_lossy(e.as_bytes()));
            usage("Invalid JSON input") // JSON is UTF-8: no other character is signed in the place of a byte
        })?;
        let text = text.trim();
        note_typed(text);
        if text.is_empty() {
            return Err(usage("No JSON input received on stdin"));
        }
        let j: Value = read_json(text).ok_or_else(|| usage("Invalid JSON input"))?;
        let j = j.as_object().ok_or_else(|| usage("Invalid JSON input"))?;
        note_said(&Value::Object(j.clone())); // before the first refusal
        check_json(j, params)?;
        o.token_named = j.get("token_id").is_some_and(|t| t.as_str() != Some("")) && params.iter().any(|p| p.name == "token_id");
        for p in params {
            let v = match j.get(&p.name) {
                Some(Value::String(s)) => or_default(p, s.clone()),
                // a whole number of 64 bits (check_json), as its digits: -0 is 0
                Some(Value::Number(n)) => whole_number_of_64_bits(n).map_or_else(|| n.to_string(), |n| n.to_string()),
                Some(v) => dumps(v),
                None => match has_default(p) {
                    Some(d) => d.to_string(),
                    None if p.name == "sender_privkey" && !env_key.is_empty() => env_key.clone(),
                    None if p.required && !p.env.as_deref().is_some_and(|var| !io.var(var).is_empty()) => return Err(usage(format!("Missing required field: {}", p.name))),
                    None => String::new(),
                },
            };
            let v = if key_is_first && p.name == "sender_privkey" && is_placeholder(&v) {
                if env_key.is_empty() {
                    return Err(usage("sender_privkey is '-' but ZBC_KEY is not set"));
                }
                env_key.clone()
            } else {
                v
            };
            values.insert(p.name.clone(), v);
        }
        let num = |k: &str| -> Result<Option<i64>, ToolError> { j.get(k).map(|x| whole(x, k)).transpose() };
        if let Some(n) = num("fee")? {
            o.fee = Some(n);
        }
        if let Some(n) = num("timeout_seconds")? {
            if n <= 0 || n as u64 > TIMEOUT_MOST {
                return Err(usage(format!("timeout_seconds must be 1 .. {TIMEOUT_MOST}")));
            }
            o.timeout = n as u64;
        }
        if let Some(n) = num("timestamp")? {
            if n <= 0 {
                return Err(usage("timestamp must be > 0"));
            }
            o.timestamp = Some(n);
        }
        // a typed --offline, --hex or --verbose stays, whatever the JSON says
        let said = |k: &str| j.get(k) == Some(&Value::Bool(true));
        (o.offline, o.hex, o.verbose) = (o.offline || said("offline"), o.hex || said("hex"), o.verbose || said("verbose"));
        if let Some(Value::String(s)) = j.get("api_url") {
            o.api = s.clone();
        }
        // a parameter of the same name is that parameter: sign-message's message
        if let (Some(Value::String(s)), false) = (j.get("message"), params.iter().any(|p| p.name == "message")) {
            o.message = Some(s.clone());
        }
        if let Some(Value::Object(em)) = j.get("escrow") {
            let mut e = EscrowGiven { seen: true, ..Default::default() };
            if let Some(x) = em.get("commission") {
                e.commission = Some(whole(x, "escrow.commission")?);
            }
            if let Some(x) = em.get("timeout") {
                e.timeout = Some(whole(x, "escrow.timeout")?);
            }
            let text = |k: &str| em.get(k).and_then(Value::as_str).map(String::from);
            (e.approver, e.instruction) = (text("approver"), text("instruction"));
            o.escrow = Some(check_escrow(e)?); // without an approver, {} included: refused there
        }
        if o.offline && o.genesis.is_empty() && io.var("ZOOBC_GENESIS_HASH").is_empty() {
            return Err(usage(OFFLINE_NEEDS_GENESIS));
        }
        read_secrets(params, &mut values, io)?;
        return Ok(values);
    }
    if positional.is_empty() && io.is_tty && o.verbose {
        for p in params {
            let def = has_default(p).map(|d| format!(" [{d}]")).unwrap_or_default();
            // a private key and a voucher's QR text are not shown while they are typed, or they are not read at all
            let hidden = if matches!(p.kind.as_str(), "privkey" | "voucher") {
                Some(terminal::hide().ok_or_else(|| usage(format!("{} is asked at a terminal whose echo cannot be switched off, where it would be shown as it is typed: \
                                                                   give it on standard input from a file or a pipe, or in the environment", p.name)))?)
            } else {
                None
            };
            let _ = write!(io.stdout, "  {}{}: ", p.help, def);
            let _ = io.stdout.flush();
            let line = io.read_line(&p.name);
            if hidden.is_some() {
                drop(hidden);
                let _ = writeln!(io.stdout); // the line end that was typed was not shown either
            }
            let mut v = line?;
            if v.is_empty() {
                v = p.default.clone().unwrap_or_default();
            }
            if p.name == "sender_privkey" && (v.is_empty() || is_placeholder(&v)) {
                v = env_key.clone();
            }
            if p.required && v.is_empty() {
                return Err(usage(format!("Missing required argument: {}", p.name)));
            }
            values.insert(p.name.clone(), v);
        }
        return Ok(values);
    }
    let mut pos: Vec<String> = positional.to_vec();
    if key_is_first {
        let required = params.iter().filter(|p| p.required && has_default(p).is_none()).count();
        if pos.first().is_some_and(|s| is_placeholder(s)) {
            if env_key.is_empty() {
                return Err(usage("key argument is '-' but ZBC_KEY is not set"));
            }
            pos[0] = env_key.clone();
        } else if !env_key.is_empty() && pos.len() + 1 == required {
            if pos.first().is_some_and(|s| is_hex(s, 64) || is_node_key_text(s)) {
                return Err(usage(KEY_GIVEN_TWICE));
            }
            pos.insert(0, env_key.clone());
        }
    }
    for (i, p) in params.iter().enumerate() {
        let v = if i < pos.len() {
            if p.kind == "voucher" && !matches!(pos[i].as_str(), "" | "-" | "@env") {
                return Err(usage(VOUCHER_ON_THE_COMMAND_LINE));
            }
            o.token_named |= p.name == "token_id" && !pos[i].is_empty();
            or_default(p, pos[i].clone())
        } else if let Some(d) = has_default(p) {
            d.to_string()
        } else if p.required {
            let hint = if i == 0 && key_is_first { " (pass it, or set ZBC_KEY)" } else { "" };
            return Err(usage(format!("Missing required argument: {}{hint}", p.name)));
        } else {
            String::new()
        };
        values.insert(p.name.clone(), v);
    }
    let extra: &[String] = if pos.len() > params.len() { &pos[params.len()..] } else { &[] };
    if extra.len() > 2 {
        return Err(usage(format!("Unexpected extra argument {}: this command takes {} arguments, then optionally [fee] [api_url]", shown(&extra[2]), params.len())));
    }
    if !extra.is_empty() && o.fee.is_some() {
        return Err(usage(format!("The fee is given twice (--fee and the positional {}); give it once. If that value was meant as another field, this command \
                                  does not take it.", shown(&extra[0]))));
    }
    if extra.len() > 1 && o.api_given {
        return Err(usage(format!("The node URL is given twice (--api and the positional {}); give it once.", shown(&extra[1]))));
    }
    if let Some(fee) = extra.first() {
        // a negative one too
        let n = if digits_only(fee, false) { fee.parse::<i64>().ok() } else { None };
        o.fee = Some(n.ok_or_else(|| usage(format!("Fee must be a whole number of atomic units, got {}. The API endpoint is passed with --api URL, not as a positional argument.", shown(fee))))?);
    }
    if extra.len() > 1 {
        o.api = extra[1].clone();
    }
    read_secrets(params, &mut values, io)?;
    Ok(values)
}

fn print_list(io: &mut Io) {
    let mut all: Vec<(String, String)> = all_commands().iter().map(|c| (c.command.clone(), c.description.clone())).collect();
    all.extend(message_commands().into_iter().map(|(n, d, _)| (n.to_string(), d.to_string())));
    all.extend(all_helpers().iter().map(|h| (h.command.clone(), h.description.clone())));
    all.sort();
    let mut groups: HashMap<&str, Vec<String>> = HashMap::new();
    for (cmd, desc) in &all {
        groups.entry(category(cmd)).or_default().push(format!("  {cmd:<26}{desc}"));
    }
    let _ = write!(io.stdout, "ZooBC unified transaction CLI — {} commands.\n  Default: JSON in, JSON out.   --verbose: prompt each field + text output.\n  echo '{{...}}' | zbc-cli <cmd> --json-input     zbc-cli help <cmd>  (fields for one tx)\n\n", all.len());
    for g in ["value", "tokens", "exchange", "apps", "storage", "account", "node", "gateway", "governance", "keys", "other"] {
        if let Some(lines) = groups.get(g) {
            let _ = write!(io.stdout, "[{g}]\n{}\n\n", lines.join("\n"));
        }
    }
    let _ = write!(io.stdout, "First param is the sender private key (or set ZBC_KEY and omit it / pass '-'); verify-message takes an address.\n`zbc-cli help <cmd>` shows a command's JSON fields; `zbc-cli <cmd> --help` the options, env vars and exit codes.\n");
}

fn unknown_command(cmd: &str, io: &mut Io) -> i32 {
    let _ = writeln!(io.stderr, "Unknown command: {} (try `zbc-cli list`)", without_typed_keys(cmd));
    USAGE
}

fn print_help(cmd: &str, io: &mut Io) -> i32 {
    let Some((desc, params, tx_type)) = command_of(cmd) else {
        return unknown_command(cmd, io);
    };
    let _ = writeln!(io.stdout, "{cmd} — {desc}  (tx type {tx_type})\nJSON fields (default: JSON in/out; --json-input reads them on stdin; positional order matches):");
    let mut sample = Map::new();
    for p in &params {
        let req = if p.required { "(required) " } else { "(optional) " };
        let def = has_default(p).map(|d| format!("  [default: {d}]")).unwrap_or_default();
        let _ = writeln!(io.stdout, "  {:<18}{req}{}{def}", p.name, p.help);
        sample.insert(p.name.clone(), json!(has_default(p).unwrap_or("...")));
    }
    let _ = writeln!(io.stdout, "Sample: {}\nRun with --verbose to be prompted for each field and get human-readable output.", dumps(&Value::Object(sample)));
    0
}

const USAGE_TEXT: &str = "Options:
  -v, --verbose         Verbose output (default is JSON)
  --json-input          Read parameters from JSON on stdin
  --chain <name>        Read the recipient as this chain: zbc, btc, eth, sol, dot, ada, xrp, trx, xtz
  --message <text>      Optional transaction message
  --encrypt             Encrypt --message to the recipient (ZBC only)
  --genesis <hex|v1>    Sign for this chain (its genesis block hash) without asking the node; 'v1' = legacy unbound digest (transactions only: sign-message needs the hash). Default: ask --api.
  --escrow-approver <addr>   Escrow approver address
  --escrow-commission <n>    Escrow commission (atomic units)
  --escrow-timeout <n>       Escrow timeout as a FUTURE Unix timestamp (seconds)
  --escrow-instruction <s>   Escrow instruction
  --fee <n>             Transaction fee (default: 5000000 = 0.05 ZBC, or what the node says a long transaction costs; 0 for a node's typed key)
  --api <url>           API endpoint (default: $ZBC_API, else http://localhost:8080)
  --timeout <s>         Bound for each wait on the node, seconds: to connect, to send, for the next part of
                        its answer, 1 to 86400 (default: $ZBC_TIMEOUT, else 20; also --timeout-seconds). It is no bound for
                        the whole command, which makes several calls: the chain's identity, the price when no
                        --fee is given, the transaction itself. An answer is read up to 4 MiB.
  --rule <name>=on|off  State a chain rule the bytes depend on; this tool builds the form with the rule in force
  --hex                 sign-message/verify-message: the message is hex bytes, not text
  --offline             Build, sign and hash, print unsigned_bytes, digest, signature, transaction_bytes and transaction_hash, exit 0 without submitting. Needs --genesis.
  --timestamp <n>       Transaction timestamp, Unix seconds (default: now)

Environment:
  ZBC_KEY               Sender private key (64 hex), used when the key argument is omitted or '-'
  ZBC_NODE_KEY          A node's private key, for a node_privkey given as '@env' (ZBC_NEW_NODE_KEY: new_node_privkey, only as '@env')
  ZBC_REGISTERED_KEY    The gateway's or relay's private key, for a gateway_privkey or relay_privkey given as '@env' or left out
                        ('-' reads any private key but the sender's from standard input, one line each)
  ZBC_VOUCHER           A voucher's QR text, for voucher-claim ('@env' or nothing in its place; '-' reads it from standard input)
  ZBC_API, ZBC_TIMEOUT  Defaults for --api and --timeout
  ZOOBC_GENESIS_HASH    Default for --genesis

Exit codes:
  0 ok  1 internal  2 usage  3 node unreachable  4 insufficient balance  5 fee too low
  6 rejected by node  7 not found  8 timeout  9 node busy (5xx)  10 signature invalid
  JSON errors carry the same code as \"exit_code\" and its name as \"error_class\".
";

fn print_usage(cmd: &str, params: &[ParamDef], io: &mut Io) {
    let args: String = params.iter().map(|p| if p.required { format!(" <{}>", p.name) } else { format!(" [{}]", p.name) }).collect();
    let list: Vec<String> = params.iter().map(|p| format!("  {:<22}{}", p.name, p.help)).collect();
    let _ = write!(io.stdout, "zbc-cli {cmd}\n\nUsage:\n  zbc-cli {cmd} [options]{args} [fee] [api_url]\n\n{USAGE_TEXT}\nParameters:\n{}\n", list.join("\n"));
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn message_bytes(text: &str, hex_in: bool) -> Result<Vec<u8>, ToolError> {
    if !hex_in {
        return Ok(text.as_bytes().to_vec());
    }
    if !is_hex(text, 0) {
        return Err(usage("--hex message is not valid hex"));
    }
    Ok(hex::decode(text).unwrap())
}

fn run_sign_message(v: &Params, o: &Options, io: &mut Io) -> Result<i32, ToolError> {
    let kp = KeyPair::from_hex(&v["sender_privkey"]).map_err(|_| usage("Private key must be 64 hex characters (32 bytes)"))?;
    let msg = message_bytes(&v["message"], o.hex)?;
    // ZBC-MSG-v2 binds the signature to one chain: the genesis comes from a node or --genesis, as for transactions.
    let ctx = signing_context(o, &Client::new(&o.api, o.timeout), io)?;
    if ctx.genesis_hash.len() != 32 {
        return Err(usage("ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis (a node, or --genesis <hex>)"));
    }
    let s = sign_message(&kp, &msg, &ctx.genesis_hash);
    if o.verbose {
        let _ = write!(io.stdout, "Address:   {}\nDigest:    {}\nSignature: {}\n", s.address, s.digest, s.signature);
        return Ok(0);
    }
    let mut m = Map::new();
    m.insert("success".into(), json!(true));
    m.insert("scheme".into(), json!(s.scheme));
    m.insert("genesis_hash".into(), json!(s.genesis_hash));
    m.insert("address".into(), json!(s.address));
    m.insert("public_key".into(), json!(s.public_key));
    m.insert("message_hex".into(), json!(s.message_hex));
    m.insert("digest".into(), json!(s.digest));
    m.insert("signature".into(), json!(s.signature));
    if !o.hex {
        m.insert("message".into(), json!(v["message"]));
    }
    out(io, &Value::Object(m));
    Ok(0)
}

fn run_verify_message(v: &Params, o: &Options, io: &mut Io) -> Result<i32, ToolError> {
    let pub_key = public_key_of_address(&v["address"]).ok_or_else(|| usage("address must be a ZBC_ account (Ed25519) address"))?;
    let msg = message_bytes(&v["message"], o.hex)?;
    if !is_hex(&v["signature"], 0) {
        return Err(usage("signature must be hex"));
    }
    if v["signature"].len() != 128 {
        return Err(usage("signature must be 64 bytes (128 hex characters)"));
    }
    // v2 first (needs the chain genesis: a node, or --genesis <hex>); v1 only until its sunset. No genesis known: only the v1
    // fallback can verify.
    let genesis = signing_context(o, &Client::new(&o.api, o.timeout), io).ok().map(|c| c.genesis_hash).filter(|g| g.len() == 32);
    let r = verify_message_at(&v["address"], &msg, &hex::decode(&v["signature"]).unwrap(), genesis.as_deref(), now());
    let address = encode_zbc_address(&pub_key, "ZBC").unwrap();
    let code = if r.valid { OK } else { VERIFY_FAILED };
    if o.verbose {
        let _ = writeln!(io.stdout, "{} signature for {address}", if r.valid { "VALID" } else { "INVALID" });
        return Ok(code);
    }
    out(io, &json!({"success": true, "valid": r.valid, "scheme": r.scheme, "address": address, "digest": hex::encode(r.digest),
                    "exit_code": code, "error_class": if r.valid { "ok" } else { "verify_failed" }}));
    Ok(code)
}

fn run_decrypt_message(v: &Params, o: &Options, io: &mut Io) -> Result<i32, ToolError> {
    let kp = KeyPair::from_hex(&v["sender_privkey"]).map_err(|_| usage("Private key must be 64 hex characters (32 bytes)"))?;
    if !is_hex(&v["message_hex"], 0) {
        return Err(usage("message_hex must be hex"));
    }
    let field = hex::decode(&v["message_hex"]).unwrap();
    if !is_sealed(&field) {
        return Err(usage("message is not encrypted (no ZBE1 prefix)"));
    }
    let plaintext = open_sealed(&field, &kp.seed)
        .ok_or_else(|| ToolError::new(VERIFY_FAILED, "decryption failed: the key does not open this message, or it is corrupted"))?;
    let text = String::from_utf8_lossy(&plaintext).into_owned();
    if o.verbose {
        let _ = writeln!(io.stdout, "{text}");
        return Ok(0);
    }
    out(io, &json!({"success": true, "recipient": kp.address(), "message": text, "message_hex": hex::encode(&plaintext)}));
    Ok(0)
}

fn signing_context(o: &Options, client: &Client, io: &Io) -> Result<SigningContext, ToolError> {
    let g = if o.genesis.is_empty() { io.var("ZOOBC_GENESIS_HASH") } else { o.genesis.clone() };
    if !g.is_empty() {
        return SigningContext::of(&g).map_err(usage);
    }
    client.signing_rule().map_err(|e| {
        // it answered, and is no node of a chain: the words are its own; an answer's status is named in its own words too
        if e.kind.is_empty() && (e.code == NODE_UNREACHABLE || e.code == TIMEOUT) && !e.extra.contains_key("http_code") {
            let verb = if e.code == TIMEOUT { "timed out reading" } else { "cannot read" };
            return ToolError::new(e.code, format!("{verb} /api/v1/node/info from {} to learn which chain to sign for; pass --genesis <hex> to sign for a known chain", o.api));
        }
        e
    })
}

/// Refuse what is wrong for the kind of node keys the chain has; a command that signs for a node asks, unless --genesis or
/// --offline says not to. ZOOBC_GENESIS_HASH alone names the chain to sign for and does not stop the question (node-keys.md 7).
fn check_chain(def: &TxDef, v: &Params, o: &Options, client: &Client, ctx: &SigningContext, io: &Io) -> Result<(), ToolError> {
    if !o.genesis.is_empty() || o.offline || !is_node_command(&def.command) {
        return Ok(());
    }
    let mut known = ctx.typed_node_keys;
    if !io.var("ZOOBC_GENESIS_HASH").is_empty() {
        // the chain to sign for came from the environment: node/info was not read yet
        let info = client.node_info()?;
        known = typed_node_keys(info.as_object().unwrap_or(&Map::new()), None);
    }
    let typed = known.or_else(|| typed_node_keys(&Map::new(), client.fee_params().as_ref()));
    if typed.is_none() {
        return Err(ToolError::new(NODE_UNREACHABLE, format!("cannot read /api/v1/blockchain/fee-params from {} to learn how this chain names a node's key; pass --genesis <hex> to sign for a known chain", o.api)));
    }
    check_layout(def, v, typed)
}

/// The signing key pair; a typed node key makes it the node's own account, which pays no fee and takes no escrow.
fn sender_of(def: &TxDef, v: &Params, o: &mut Options) -> Result<KeyPair, ToolError> {
    let text = &v[&def.sender_key];
    o.fee_given = o.fee.is_some();
    if !DUTY_COMMANDS.contains(&def.command.as_str()) || !is_node_key_text(text) {
        o.fee = Some(o.fee.unwrap_or(DEFAULT_FEE));
        return KeyPair::from_hex(text).map_err(usage);
    }
    let sender = KeyPair::from_node_key_text(text).map_err(|e| usage(format!("{}: {e}", def.sender_key)))?;
    if o.escrow.is_some() {
        return Err(usage("a node's own account cannot send an escrow"));
    }
    if PAID_BY_THE_NODE.contains(&def.command.as_str()) {
        o.fee = Some(o.fee.unwrap_or(DEFAULT_FEE));
        return Ok(sender);
    }
    if o.fee.unwrap_or(0) != 0 {
        return Err(usage("a node's own account pays nothing: leave the fee out (0)"));
    }
    o.fee = Some(0);
    Ok(sender)
}

// The question what a transaction costs (api.md 3c).
const FEE_DOUBT_BYTES: usize = 256; // body, message and escrow part above this may well cost more than the default fee
const FEE_CEILING: u64 = 500_000_000; // 5 ZBC: the most that is paid because a node says so
const SEND_ZBC: u32 = 1;
const ATTEST_EVENT: u32 = 17;
const SCHEDULED_TRANSFER: u32 = 29;
const TRANSACTION_EXPIRATION_SECONDS: i64 = 3600; // a block can carry a transaction for an hour after its timestamp

/// The default fee, raised to what the node says the transaction costs at least (api.md 3c). A fee the caller gave, and a
/// duty's 0, are never changed. Without an answer the default stays, and standard error says so where it may well be too
/// little: a long transaction, a schedule of several fires, a node's own that pays. An error above the ceiling, before
/// anything is signed.
#[allow(clippy::too_many_arguments)]
fn fee_of_size(o: &Options, client: &Client, sender: &KeyPair, built: &Built, message: &[u8], timestamp: i64, fee: i64, actions: usize, io: &mut Io) -> Result<i64, ToolError> {
    if o.fee_given || fee <= 0 {
        return Ok(fee);
    }
    let (tx_type, body, escrow) = (built.tx_type, &built.body, built.escrow.as_ref());
    let of_node = sender.node_key().is_some();
    // after three 8-byte fields
    let fires = if tx_type == SCHEDULED_TRANSFER && body.len() >= 28 { u32::from_le_bytes(body[24..28].try_into().unwrap()) } else { 0 };
    let escrow_bytes = match escrow {
        Some(e) => e.to_bytes().map_err(escrow_error)?.len(),
        None => 0,
    };
    let size = body.len() + message.len() + escrow_bytes;
    let doubtful = size > FEE_DOUBT_BYTES || fires > 1 || of_node;
    let mut query: Vec<(&str, String)> = vec![("type", tx_type.to_string()), ("body_length", body.len().to_string()), ("message_length", message.len().to_string())];
    if tx_type == ATTEST_EVENT || of_node {
        query.push(("sender", hex::encode(sender.account_bytes()))); // who sends decides whether it pays
    }
    if fires > 0 {
        query.push(("fires", fires.to_string())); // the node prices a schedule once per fire
    }
    if tx_type == commands::SET_BLOCK_LINES {
        query.push(("body", hex::encode(body))); // its price is that of its lines
    }
    if actions > 0 {
        query.push(("actions", actions.to_string()));
    }
    if let Some(e) = escrow {
        query.push(("escrow", "1".into()));
        query.push(("escrow_instruction_length", e.instruction.len().to_string()));
        query.push(("escrow_lock_seconds", (e.timeout - timestamp).max(0).to_string()));
        query.push(("escrow_approver_length", e.approver_account().map_err(escrow_error)?.len().to_string()));
        query.push(("escrow_kind", if e.escrow_request_id != 0 { "request" } else { "single" }.into()));
    }
    let Some(asked) = (if o.offline { None } else { client.estimate_fee(&query) }) else {
        if doubtful {
            let why = if o.offline { "no node is asked (--offline)" } else { "the node did not name one" };
            let _ = writeln!(io.stderr, "fee: {why}, so the default of {fee} atomic units is assumed; this transaction can cost more: give --fee <n>");
        }
        return Ok(fee);
    };
    if asked <= fee as u64 {
        return Ok(fee);
    }
    if asked > FEE_CEILING {
        return Err(usage(format!("the node at {} names a fee of {asked} atomic units for this transaction of {size} bytes, above the 5 ZBC this tool pays without being told: \
                                  ask another node, or give --fee if it is meant; nothing was signed", o.api)));
    }
    let _ = writeln!(io.stderr, "fee: {asked} atomic units, the minimum the node names for this transaction (the default, {fee}, is below it)");
    Ok(asked as i64)
}

const INNER_FEE: u64 = 10_000_000; // 0.1 ZBC: the least a multisig's inner payment is signed with when its fee is left empty

/// The fee of the SendZBC inside a multisig when none was typed (api.md 3c): the node's price for it, at least INNER_FEE.
/// Every participant signs it, so nobody can raise it afterwards: too little where the voted fee scale is high, and the inner
/// payment stays pending for ever. --offline, or no answer: INNER_FEE, and standard error says that it is assumed. An error
/// above the ceiling, before anything is signed.
fn inner_fee(o: &Options, client: &Client, io: &mut Io) -> Result<u64, ToolError> {
    let query = [("type", SEND_ZBC.to_string()), ("body_length", "8".to_string()), ("message_length", "0".to_string())]; // the outer escrow is not its
    let Some(asked) = (if o.offline { None } else { client.estimate_fee(&query) }) else {
        let why = if o.offline { "no node is asked (--offline)".to_string() } else { format!("the node at {} did not name one", without_typed_keys(&o.api)) };
        let _ = writeln!(io.stderr, "inner fee: none was given and {why}, so {INNER_FEE} atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: ask a node \
                                     GET /api/v1/blockchain/estimate-fee?type={SEND_ZBC}&body_length=8&message_length=0 and give it as inner_fee.");
        return Ok(INNER_FEE);
    };
    if asked <= INNER_FEE {
        return Ok(INNER_FEE);
    }
    if asked > FEE_CEILING {
        return Err(usage(format!("the node at {} names a fee of {asked} atomic units for this transaction of 8 bytes, above the 5 ZBC this tool pays without being told: \
                                  ask another node, or give the inner fee if it is meant; nothing was signed", o.api)));
    }
    let _ = writeln!(io.stderr, "the inner fee: {asked} atomic units, the minimum the node names for this transaction (the default, {INNER_FEE}, is below it)");
    Ok(asked)
}

fn escrow_error(e: String) -> ToolError {
    // a node's account that came from a node's answer or a file is refused in the node's own words
    if is_node_account_error(&e) { usage(e) } else { usage(format!("Invalid escrow approver: {e}")) }
}

/// The bytes of --message; with --encrypt sealed to the recipient's key (signing.md 8).
fn message_of(o: &Options, recipient: &[u8]) -> Result<Vec<u8>, ToolError> {
    let message = o.message.clone().unwrap_or_default().into_bytes();
    if o.encrypt && !message.is_empty() {
        if recipient.len() != 36 || recipient[..4].iter().any(|&b| b != 0) {
            return Err(usage("--encrypt is only supported for ZBC recipients"));
        }
        return seal(&message, &recipient[4..], None).map_err(|e| ToolError::new(INTERNAL, e));
    }
    Ok(message)
}

/// What a caller of `send` is told first: the outcome (offline, accepted, refused, not_sent, unknown) and the signed
/// transaction. It may add fields to the answer.
type Held<'a> = &'a mut dyn FnMut(&str, &Signed, &mut Io) -> Map<String, Value>;

struct Run<'a> {
    o: &'a Options,
    client: &'a Client,
    ctx: &'a SigningContext,
    sender: &'a KeyPair,
    timestamp: i64,
}

/// Sign one transaction and, unless --offline, send it: (exit code, the answer). `own_fee`: the fee is the chain's own figure
/// for this command (a voucher's, an allowance's) and no price by size replaces it.
fn send(run: &Run, built: &Built, common: Map<String, Value>, fee: i64, actions: usize, held: Option<Held>, own_fee: bool, io: &mut Io) -> Result<(i32, Map<String, Value>), ToolError> {
    let (o, timestamp) = (run.o, run.timestamp);
    let message = message_of(o, &built.recipient)?;
    let fee = if own_fee { fee } else { fee_of_size(o, run.client, run.sender, built, &message, timestamp, fee, actions, io)? };
    let tx = Unsigned { tx_type: built.tx_type, timestamp, sender: run.sender.account_bytes(), recipient: built.recipient.clone(), fee, body: built.body.clone(),
                        escrow: built.escrow.clone(), message, version: 1 };
    let signed = sign_transaction(&tx, run.sender, run.ctx).map_err(escrow_error)?;
    let (hash, bytes) = (hex::encode(signed.hash), hex::encode(&signed.bytes));
    let mut fields = Map::new();
    fields.insert("transaction_hash".into(), json!(hash));
    fields.insert("transaction_type".into(), json!(built.tx_type));
    fields.insert("sender_account_address".into(), json!(signed.payload.sender_account_address));
    fields.insert("recipient_account_address".into(), json!(signed.payload.recipient_account_address));
    fields.insert("fee".into(), json!(fee));
    fields.insert("timestamp".into(), json!(timestamp));
    let mut more = Map::new();
    if let Some(m) = o.message.as_deref().filter(|m| !m.is_empty()) {
        more.insert("message".into(), json!(m));
    }
    if let Some(e) = &signed.payload.escrow {
        more.insert("escrow".into(), serde_json::to_value(e).unwrap());
    }
    more.extend(common.clone());
    let mut held = held;
    let mut tell = |outcome: &str, io: &mut Io| match held.as_mut() {
        Some(h) => h(outcome, &signed, io),
        None => Map::new(),
    };
    if o.offline {
        let mut m = Map::new();
        m.insert("success".into(), json!(true));
        m.insert("offline".into(), json!(true));
        m.extend(fields);
        m.insert("signing_version".into(), json!(signed.signing_version));
        if !signed.genesis_hash.is_empty() {
            m.insert("genesis_hash".into(), json!(hex::encode(&signed.genesis_hash)));
        }
        m.insert("unsigned_bytes".into(), json!(hex::encode(&signed.unsigned)));
        m.insert("digest".into(), json!(hex::encode(signed.digest)));
        m.insert("signature".into(), json!(hex::encode(&signed.signature)));
        m.insert("transaction_bytes".into(), json!(bytes));
        m.insert("payload".into(), serde_json::to_value(&signed.payload).unwrap());
        m.extend(more);
        m.extend(tell("offline", io));
        return Ok((OK, m));
    }
    let failed = |mut e: ToolError, outcome: &str, told: Map<String, Value>| {
        e.extra.insert("outcome".into(), json!(outcome));
        e.extra.insert("transaction_hash".into(), json!(hash));
        e.extra.insert("transaction_bytes".into(), json!(bytes));
        e.extra.extend(common.clone());
        e.extra.extend(told);
        let Value::Object(j) = e.to_json() else { unreachable!() };
        (e.code, j)
    };
    let (status, answer) = match run.client.submit(&signed.payload) {
        Ok(x) => x,
        Err(mut e) => {
            let outcome = e.extra.get("outcome").and_then(Value::as_str).unwrap_or("unknown").to_string();
            e.message = without_typed_keys(&e.message); // this error leaves in the answer, not through emit_error: it names --api, which was typed
            let told = tell(&outcome, io);
            return Ok(failed(e, &outcome, told));
        }
    };
    let (outcome, code, words) = judge_post(status, &answer, &hash, &o.api, &run.client.location());
    if outcome != "accepted" {
        let e = ToolError::new(code, without_typed_keys(&words)).with("http_code", json!(status)).with("api_response", answer);
        let told = tell(outcome, io);
        return Ok(failed(e, outcome, told));
    }
    let mut m = Map::new();
    m.insert("success".into(), json!(true));
    m.extend(fields);
    m.insert("api_response".into(), answer);
    m.extend(more);
    m.extend(tell("accepted", io));
    Ok((OK, m))
}

fn text_of(m: &Map<String, Value>, k: &str) -> String {
    match m.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn print_answer(command: &str, o: &Options, code: i32, answer: Map<String, Value>, io: &mut Io) -> i32 {
    if !o.verbose {
        out(io, &Value::Object(answer));
    } else if code != OK {
        let http = answer.get("http_code").filter(|c| c.as_u64().is_some_and(|c| c != 0)).map(|c| format!("HTTP {c}\n")).unwrap_or_default();
        let _ = write!(io.stderr, "FAILED: {} ({})\n{http}Transaction hash:  {}\nTransaction bytes: {}\n", text_of(&answer, "error"), error_class(code),
                       text_of(&answer, "transaction_hash"), text_of(&answer, "transaction_bytes"));
    } else if answer.get("offline") == Some(&Value::Bool(true)) {
        let genesis = answer.get("genesis_hash").and_then(Value::as_str).map(|g| format!(" (genesis {g})")).unwrap_or_default();
        let _ = write!(io.stdout, "OFFLINE: transaction built and signed, not submitted\n\nTransaction hash:  {}\nSigning version:   {}{genesis}\nTimestamp:         {}\n\
                                   Unsigned bytes:    {}\nDigest:            {}\nSignature:         {}\nTransaction bytes: {}\nPayload:           {}\n",
                       text_of(&answer, "transaction_hash"), text_of(&answer, "signing_version"), text_of(&answer, "timestamp"), text_of(&answer, "unsigned_bytes"),
                       text_of(&answer, "digest"), text_of(&answer, "signature"), text_of(&answer, "transaction_bytes"), dumps(answer.get("payload").unwrap_or(&Value::Null)));
    } else {
        let _ = write!(io.stdout, "SUCCESS: {command} submitted!\n\nTransaction Hash: {}\n", text_of(&answer, "transaction_hash"));
    }
    code
}

/// A whole number as a JSON number, at any width.
fn number(n: i128) -> Value {
    serde_json::from_str(&n.to_string()).unwrap_or(Value::Null)
}

fn run_transaction(def: &TxDef, v: &mut Params, o: &mut Options, io: &mut Io) -> Result<i32, ToolError> {
    let command = def.command.as_str();
    let custom = def.custom.as_deref().unwrap_or("");
    let get = |v: &Params, k: &str| v.get(k).cloned().unwrap_or_default();
    let mut typed_keys: Vec<String> = Vec::new();
    if DUTY_COMMANDS.contains(&command) && is_node_key_text(&get(v, &def.sender_key)) {
        typed_keys.push(def.sender_key.clone());
    }
    if typed_node_layout(command, v) {
        // read as a node's key, proof line or name below
        typed_keys.push("node_privkey".into());
        typed_keys.push("new_node_privkey".into());
    }
    if command == "queue-attendance" && typed_keys.is_empty() {
        return Err(usage("node_privkey: a queue attendance is signed by the node's typed key: ed25519:<64 hex characters>"));
    }
    for p in &def.params {
        if (p.name == "recipient" && def.recipient == "required") || p.name == "receiver" {
            continue; // the envelope's recipient is read below, with --chain
        }
        if typed_keys.contains(&p.name) {
            continue; // read as a node's typed key below
        }
        let cur = get(v, &p.name);
        if !cur.is_empty() || p.required || p.min_bytes.is_some() {
            v.insert(p.name.clone(), validate_param(p, &cur)?);
        }
    }
    check_command_options(def, o)?;
    for (name, value) in &o.opts {
        v.insert(name.clone(), value.clone()); // a command's own options, under their names with the two dashes
    }
    let timestamp = o.timestamp.unwrap_or_else(now);
    commands::check_values(command, v, timestamp)?;
    if custom == "voucher_claim" {
        return run_voucher_claim(def, v, o, timestamp, io);
    }
    let sender = sender_of(def, v, o)?;
    check_node_args(def, v, &sender)?;
    let mut recipient = Vec::new();
    let mut extra = Map::new();
    if def.recipient == "required" || def.recipient.starts_with("from:") {
        // before anything is asked of the node. The envelope's recipient: the parameter `recipient`, read with --chain; or
        // another parameter, read without it
        let named = def.recipient.strip_prefix("from:").unwrap_or("recipient");
        let r = parse_account(&get(v, named), if named == "recipient" { &o.chain } else { "" }, named)
            .map_err(|e| if is_node_account_error(&e) { usage(e) } else { usage(format!("invalid {named} address: {e}")) })?;
        recipient = r.bytes();
        if named == "recipient" {
            extra.insert("recipient".into(), json!(r.display));
            extra.insert("recipient_type".into(), json!(r.type_name()));
        }
    }
    let mut files = HashMap::new();
    for p in &def.params {
        if p.kind == "file" {
            let b = std::fs::read(&v[&p.name]).map_err(|_| usage(format!("cannot read the file {}", v[&p.name])))?;
            files.insert(p.name.clone(), b);
        }
    }
    let actions = if custom == "batch" { commands::read_batch(command, &v["file"], &files["file"], &o.chain)? } else { Vec::new() };
    // the fee is paid per line, and what is signed is their sum: refused before a node is asked
    let fullest = actions.len().min(commands::batch_max(command));
    if let Some(fee) = o.fee.filter(|fee| *fee as i128 * fullest as i128 > i64::MAX as i128) {
        return Err(usage(format!("--fee {fee} for each of the {fullest} lines of a transaction is more than {}, the most a fee can be: nothing was signed", i64::MAX)));
    }
    if let Some(t) = &o.token {
        if command != "liquid-payment" {
            return Err(usage("--token applies to liquid-payment only"));
        }
        // what --token says is the parameter token_id, and is read as that: a text that is no number was no token, and the
        // payment went out in ZBC
        let token = parse_integer(t, "int64", "--token")?;
        // both given: one token, compared as numbers, or nothing is signed (cli-contract.md 1)
        if o.token_named && parse_integer(&get(v, "token_id"), "int64", "token_id")? != token {
            return Err(usage("token_id and --token disagree; give it once"));
        }
        v.insert("token_id".into(), token.to_string());
    }
    let client = Client::new(&o.api, o.timeout);
    if custom == "allowance_reply" && o.offline {
        return Err(usage("allowance-reply asks the node for the allowance; it does not run --offline"));
    }
    let ctx = signing_context(o, &client, io)?;
    check_chain(def, v, o, &client, &ctx, io)?;
    if custom == "batch" {
        return run_batch(def, &actions, o, &client, &ctx, &sender, timestamp, io);
    }
    if custom == "voucher_create" {
        return run_voucher_create(def, v, o, &client, &ctx, &sender, timestamp, io);
    }
    let escrow = o.escrow.clone();
    let mut built = Built::new(def.tx_type, recipient, Vec::new());
    built.escrow = escrow.clone();
    if commands::CUSTOM.contains(&custom) {
        let size = o.message.as_deref().unwrap_or("").len();
        let sealed = if o.encrypt && size > 0 { SEALED_OVERHEAD } else { 0 };
        built = commands::build(def, v, &sender, &ctx, &o.chain, if o.offline { None } else { Some(&client) }, size + sealed, o.escrow.is_some(), o.fee_given)?;
        if built.escrow.is_none() {
            built.escrow = escrow;
        }
        extra.extend(built.extra.clone());
    } else if custom == "multisig" || custom == "settle" {
        if custom == "multisig" && get(v, "inner_fee").is_empty() {
            // after the chain is known: nothing is asked for a chain that is not signed for
            v.insert("inner_fee".into(), inner_fee(o, &client, io)?.to_string());
        }
        let (body, more) = custom_body(&CustomInput { def, params: v, sender: &sender, ctx: &ctx, timestamp, block: None })?;
        built.body = body;
        extra.extend(more);
    } else {
        // a proof line names its own block: offline nothing is asked then; online the latest block says whether the line is too old
        let block = if needs_reference_block(def, v) || (def.needs_node && !o.offline) { Some(client.latest_block()?) } else { None };
        let mut bc = BodyContext { sender: Some(sender.clone()), files, computed: HashMap::new() };
        extra.extend(compute_fields(&CustomInput { def, params: v, sender: &sender, ctx: &ctx, timestamp, block: block.as_ref() }, &mut bc)?);
        built.body = build_body(def, v, &bc)?;
    }
    if command == "claim-node" {
        let text = get(v, "node_privkey");
        let name = if typed_keys.iter().any(|k| k == "node_privkey") { node_arg(&text, false).map_err(usage)?.hash } else { KeyPair::from_hex(&text).map_err(usage)?.public_key };
        // the node's owner is the recipient; another claimer's claim carries the notice as its message (it replaces --message)
        let registry = client.nodes()?;
        let (mut owner, mut notice) = claim_notice(&registry, &name, &sender.account_bytes(), NODE_CLAIM_DELAY_BLOCKS).map_err(|e| ToolError::new(INTERNAL, e))?;
        if !notice.is_empty() {
            // someone else's claim: the notice states the chain's own wait, asked of the node only now
            let delay = client.fee_params().and_then(|p| p.get("node_claim_delay_blocks").and_then(crate::api::whole_u64)).filter(|d| *d > 0);
            if let Some(delay) = delay {
                (owner, notice) = claim_notice(&registry, &name, &sender.account_bytes(), delay).map_err(|e| ToolError::new(INTERNAL, e))?;
            }
        }
        built.recipient = owner;
        o.message = Some(notice);
    }
    for p in &def.params {
        // never a private key: kind privkey, and by name too, should a description ever mis-declare one
        if matches!(p.kind.as_str(), "privkey" | "voucher" | "file") || p.name.ends_with("privkey") || p.name.ends_with("privkeys") || extra.contains_key(&p.name) || p.name == "recipient" {
            continue;
        }
        // the four free arguments of escrow-approve-when: the fields of the fact are the answer (commands.md 7); one the fact
        // does not use is in no byte of the body and is not repeated
        if custom == "escrow_fact" && matches!(p.name.as_str(), "a" | "b" | "c" | "d") {
            continue;
        }
        let val = get(v, &p.name);
        let whole_number = matches!(p.kind.as_str(), "int64" | "uint64" | "uint32" | "uint8") && digits_only(&val, true);
        extra.insert(p.name.clone(), match val.parse::<i128>() {
            Ok(n) if whole_number => number(n),
            _ => json!(val),
        });
    }
    if command == "block-set" || command == "block-remove" {
        extra.insert("lines".into(), built.extra.get("lines").cloned().unwrap_or(Value::Null));
    }
    if command == "approve-escrow" {
        let hash = get(v, "transaction_hash");
        extra.insert("transaction_id".into(), json!(transaction_id(&hex::decode(&hash).map_err(|_| usage("transaction_hash must be 64 hex characters (32 bytes)"))?)));
        extra.insert("escrowed_transaction_hash".into(), json!(hash));
        extra.remove("transaction_hash");
    }
    extra.insert("sender".into(), json!(if custom == "sender_list" { get(v, "sender") } else { sender.address() }));
    if extra.get("proof_verified") == Some(&Value::Bool(false)) {
        let _ = writeln!(io.stderr, "{PROOF_NOT_CHECKED}");
    }
    let mut fee = match built.fee {
        Some(own) if !o.fee_given => own,
        _ => o.fee.unwrap_or(DEFAULT_FEE),
    };
    if !o.fee_given {
        fee = fee.saturating_mul(built.fee_times);
    }
    let run = Run { o, client: &client, ctx: &ctx, sender: &sender, timestamp };
    let (code, answer) = send(&run, &built, extra, fee, 0, None, built.fee.is_some(), io)?;
    Ok(print_answer(command, o, code, answer, io))
}

/// commands.md 3: one transaction after the other; the first that is not taken stops the run. One answer for all of them.
#[allow(clippy::too_many_arguments)]
fn run_batch(def: &TxDef, actions: &[commands::BatchAction], o: &Options, client: &Client, ctx: &SigningContext, sender: &KeyPair, timestamp: i64, io: &mut Io) -> Result<i32, ToolError> {
    let (command, per) = (def.command.as_str(), commands::batch_max(&def.command));
    let unit = o.fee.unwrap_or(DEFAULT_FEE);
    let (mut rows, mut code, mut sent): (Vec<Map<String, Value>>, i32, usize) = (Vec::new(), OK, 0);
    let run = Run { o, client, ctx, sender, timestamp };
    for part in actions.chunks(per) {
        let mut row = Map::new();
        row.insert("index".into(), json!(rows.len() + 1));
        row.insert("first_line".into(), json!(part[0].line));
        row.insert("last_line".into(), json!(part[part.len() - 1].line));
        row.insert("actions".into(), json!(part.len()));
        // a sum that 64 bits do not hold is said by its absence, the same in every tool: each line pays what it says
        let total: i128 = part.iter().map(|a| a.amount as i128).sum();
        if total <= i64::MAX as i128 {
            row.insert("total_amount".into(), number(total));
        }
        if code != OK {
            row.insert("status".into(), json!("not sent"));
            rows.push(row);
            continue;
        }
        let mut built = Built::new(def.tx_type, Vec::new(), commands::batch_body(command, part));
        built.escrow = o.escrow.clone();
        let fee = unit.saturating_mul(part.len() as i64);
        // stopped before anything was signed: the rows before it stand, so the answer is still the summary
        let (rc, answer) = send(&run, &built, Map::new(), fee, part.len(), None, false, io).unwrap_or_else(|e| {
            let Value::Object(mut j) = e.to_json() else { unreachable!() };
            j.insert("error".into(), json!(without_typed_keys(&e.message)));
            j.insert("outcome".into(), json!("not_sent"));
            (e.code, j)
        });
        row.insert("fee".into(), answer.get("fee").cloned().unwrap_or(json!(fee)));
        if let Some(h) = answer.get("transaction_hash") {
            row.insert("transaction_hash".into(), h.clone());
        }
        if rc == OK {
            row.insert("status".into(), json!(if o.offline { "signed (offline)" } else { "submitted" }));
            sent += part.len();
            if o.offline {
                row.insert("transaction_bytes".into(), answer["transaction_bytes"].clone());
            }
            rows.push(row);
            continue;
        }
        code = rc;
        let outcome = text_of(&answer, "outcome");
        row.insert("status".into(), json!(match outcome.as_str() {
            "unknown" => "unknown (check /status)",
            "refused" => "refused",
            _ => "not sent",
        }));
        row.insert("exit_code".into(), json!(rc));
        row.insert("error_class".into(), json!(error_class(rc)));
        row.insert("error".into(), answer.get("error").cloned().unwrap_or(json!("")));
        if outcome == "unknown" {
            row.insert("transaction_bytes".into(), answer.get("transaction_bytes").cloned().unwrap_or(json!("")));
        }
        rows.push(row);
    }
    if !o.verbose {
        let mut m = Map::new();
        m.insert("success".into(), json!(code == OK));
        m.insert("command".into(), json!(command));
        m.insert("lines".into(), json!(actions.len()));
        m.insert("lines_sent".into(), json!(sent));
        m.insert("transactions".into(), Value::Array(rows.into_iter().map(Value::Object).collect()));
        if code != OK {
            m.insert("exit_code".into(), json!(code));
            m.insert("error_class".into(), json!(error_class(code)));
        }
        out(io, &Value::Object(m));
        return Ok(code);
    }
    let _ = write!(io.stdout, "{command}: {} lines, {} transaction(s)\n\n  #  lines        actions  total amount        fee         status            transaction hash\n", actions.len(), rows.len());
    for r in &rows {
        let lines = format!("{}-{}", text_of(r, "first_line"), text_of(r, "last_line"));
        let fee = if r.contains_key("fee") { text_of(r, "fee") } else { "0".into() };
        let hash = if r.contains_key("transaction_hash") { text_of(r, "transaction_hash") } else { "-".into() };
        let _ = writeln!(io.stdout, "{:>3}  {:<11}  {:>7}  {:>18}  {:>10}  {:<16}  {}", text_of(r, "index"), lines, text_of(r, "actions"), if r.contains_key("total_amount") { text_of(r, "total_amount") } else { "-".into() }, fee, text_of(r, "status"), hash);
        if r.contains_key("error") {
            let _ = writeln!(io.stdout, "     {}", text_of(r, "error"));
        }
    }
    let stopped = if code == OK { String::new() } else { format!("; stopped: {}", error_class(code)) };
    let _ = writeln!(io.stdout, "\n{sent} of {} lines {}{stopped}", actions.len(), if o.offline { "signed" } else { "submitted" });
    Ok(code)
}

/// A Unix time as (year, month, day, hour, minute, second), UTC.
fn utc(t: i64) -> (i64, i64, i64, i64, i64, i64) {
    let (days, s) = (t.div_euclid(86400), t.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    (yoe + era * 400 + i64::from(m <= 2), m, d, s / 3600, s % 3600 / 60, s % 60)
}

/// commands.md 4.1: the QR texts, written before anything is signed, owner-only, as <path>.unconfirmed; the node's answer names it.
struct VoucherFile {
    last: String,
    path: String,
}

impl VoucherFile {
    fn new(path: &str, lines: &str) -> Result<VoucherFile, ToolError> {
        let kept = VoucherFile { last: path.to_string(), path: format!("{path}.unconfirmed") };
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(usage(format!("cannot write the vouchers' QR texts: {path} is there already (never overwritten): nothing was signed; name another place with --qr-file")));
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let refused = || usage(format!("cannot write the vouchers' QR texts to {} (a new file, owner-only): nothing was signed; name another place with --qr-file", kept.path));
        let mut file = options.open(&kept.path).map_err(|_| refused())?;
        let written = file.write_all(lines.as_bytes()).and_then(|_| file.sync_all()).and_then(|_| kept.sync_folder());
        if written.is_err() {
            let _ = std::fs::remove_file(&kept.path);
            return Err(refused());
        }
        Ok(kept)
    }

    /// The name too, not only the bytes, has to be on the disk.
    fn sync_folder(&self) -> std::io::Result<()> {
        if !cfg!(unix) {
            return Ok(());
        }
        let folder = std::path::Path::new(&self.last).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        std::fs::File::open(folder)?.sync_all()
    }

    /// Link and unlink, never rename: a rename would replace a file that is there.
    fn name(&mut self, to: String) -> bool {
        if std::fs::hard_link(&self.path, &to).and_then(|_| std::fs::remove_file(&self.path)).and_then(|_| self.sync_folder()).is_err() {
            return false;
        }
        self.path = to;
        true
    }

    fn settle(&mut self, outcome: &str) -> Map<String, Value> {
        let state = match outcome {
            "accepted" => {
                if self.name(self.last.clone()) { "accepted" } else { "accepted, not renamed" }
            }
            "refused" => {
                self.name(format!("{}.refused", self.last));
                "refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again"
            }
            _ => "unconfirmed",
        };
        let mut m = Map::new();
        m.insert("qr_file".into(), json!(self.path));
        m.insert("qr_file_state".into(), json!(state));
        m
    }
}

#[allow(clippy::too_many_arguments)]
fn run_voucher_create(def: &TxDef, v: &Params, o: &Options, client: &Client, ctx: &SigningContext, sender: &KeyPair, timestamp: i64, io: &mut Io) -> Result<i32, ToolError> {
    let int = |k: &str| v.get(k).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
    let (count, amount, life, token_id) = (int("count"), int("amount"), int("lifetime_blocks"), int("token_id"));
    commands::check_voucher_amount(amount, token_id)?;
    if ctx.version != 2 || ctx.genesis_hash.len() != 32 {
        return Err(usage("a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)"));
    }
    let mut pairs = Vec::new();
    for _ in 0..count {
        let mut seed = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
        pairs.push(KeyPair::from_seed(&seed).map_err(internal)?);
    }
    let first = hex::encode(pairs[0].public_key);
    let (y, mo, d, h, mi, s) = utc(now());
    let path = v.get("--qr-file").filter(|p| !p.is_empty()).cloned().unwrap_or_else(|| format!("vouchers-{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}-{}.txt", &first[..8]));
    // Before anything is signed: a creation never reaches a chain under keys nobody holds.
    let lines: String = pairs.iter().map(|k| format!("{}\t{amount}\t{}\n", commands::voucher_qr(&ctx.genesis_hash, &k.seed), hex::encode(k.public_key))).collect();
    let mut kept = VoucherFile::new(&path, &lines)?;
    let unconfirmed = kept.path.clone();
    let mut held = |outcome: &str, _signed: &Signed, io: &mut Io| {
        let mut fields = kept.settle(outcome);
        if outcome == "refused" {
            // a --timestamp no calendar holds (its year does not fit 32 bits): the answer goes without the date
            if let Some((y, mo, d, h, mi, s)) = timestamp.checked_add(TRANSACTION_EXPIRATION_SECONDS).map(utc).filter(|t| t.0 <= i32::MAX as i64) {
                fields.insert("qr_file_expires".into(), json!(format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")));
            }
        }
        let _ = writeln!(io.stderr, "{}: the QR texts are in {} (readable by you only). Each is its voucher's money: keep the file secret.",
                         fields["qr_file_state"].as_str().unwrap_or(""), fields["qr_file"].as_str().unwrap_or(""));
        fields
    };
    let entries: Vec<(Vec<u8>, i64)> = pairs.iter().map(|k| (k.public_key.to_vec(), amount)).collect();
    let mut built = Built::new(def.tx_type, Vec::new(), commands::voucher_create_body(life as u32, token_id, &entries));
    built.escrow = o.escrow.clone();
    let mut extra = Map::new();
    extra.insert("lifetime_blocks".into(), json!(life));
    extra.insert("token_id".into(), json!(token_id.to_string()));
    extra.insert("vouchers".into(), Value::Array(pairs.iter().map(|k| json!({"claim_key": hex::encode(k.public_key), "amount": amount})).collect()));
    let unit = o.fee.unwrap_or(DEFAULT_FEE);
    let run = Run { o, client, ctx, sender, timestamp };
    match send(&run, &built, extra, if o.fee_given { unit } else { unit.saturating_mul(count) }, 0, Some(&mut held), false, io) {
        Ok((code, answer)) => Ok(print_answer(&def.command, o, code, answer, io)),
        Err(e) => {
            // raised before anything was signed (a failed submission is returned): no creation can use these keys
            let _ = std::fs::remove_file(unconfirmed);
            Err(e)
        }
    }
}

fn run_voucher_claim(def: &TxDef, v: &Params, o: &mut Options, timestamp: i64, io: &mut Io) -> Result<i32, ToolError> {
    let (prefix, seed) = commands::parse_voucher_qr(v.get("voucher_qr").map(String::as_str).unwrap_or(""))?;
    let sender = KeyPair::from_seed(&seed).map_err(usage)?;
    if o.offline {
        return Err(usage("voucher-claim asks the node for the voucher; it does not run --offline"));
    }
    let receiver_text = v.get("receiver").cloned().unwrap_or_default();
    let receiver = parse_account(&receiver_text, &o.chain, "receiver")
        .map_err(|e| if is_node_account_error(&e) { usage(e) } else { usage(format!("invalid receiver address: {e}")) })?
        .bytes();
    let client = Client::new(&o.api, o.timeout);
    let ctx = signing_context(o, &client, io)?;
    if ctx.genesis_hash.len() != 32 || hex::encode(&ctx.genesis_hash[..4]) != prefix {
        return Err(usage(format!("this voucher is for another network (its chain's genesis begins {prefix})")));
    }
    let found = commands::open_vouchers(&client, &sender.public_key, v.get("--create-tx-id").map(String::as_str).unwrap_or(""))?;
    let mut tried: Vec<Value> = Vec::new();
    o.fee_given = o.fee.is_some();
    let run = Run { o, client: &client, ctx: &ctx, sender: &sender, timestamp };
    let (mut code, mut answer, mut at) = (OK, Map::new(), 0);
    for (i, voucher) in found.iter().enumerate() {
        at = i;
        // open_vouchers has seen that it is a whole number of 64 bits
        let create_tx_id: i64 = text_of(voucher, "create_tx_id").parse().map_err(|_| ToolError::new(INTERNAL, "the node's answer about the voucher is not the expected JSON"))?;
        // the node's figure is not looked at when a fee was given
        let fee = if o.fee_given { o.fee.unwrap_or(0) } else { commands::named_fee(voucher, &["claim_declare_fee", "claim_allowance"], "voucher")? };
        let mut extra = Map::new();
        extra.insert("claim_key".into(), json!(hex::encode(sender.public_key)));
        extra.insert("create_tx_id".into(), json!(create_tx_id.to_string()));
        extra.insert("amount".into(), voucher.get("amount").cloned().unwrap_or(json!(0)));
        extra.insert("yield".into(), voucher.get("claim_yield").cloned().unwrap_or(json!(0)));
        extra.insert("receiver".into(), json!(receiver_text));
        extra.insert("open_vouchers".into(), json!(found.len()));
        extra.insert("tried".into(), Value::Array(tried.clone()));
        let mut built = Built::new(def.tx_type, receiver.clone(), create_tx_id.to_le_bytes().to_vec());
        built.escrow = o.escrow.clone();
        (code, answer) = send(&run, &built, extra, fee, 0, None, true, io)?;
        // only a refusal moves on to the next open voucher
        if code == OK || answer.get("outcome").and_then(Value::as_str) != Some("refused") || i + 1 == found.len() {
            break;
        }
        tried.push(json!({"create_tx_id": create_tx_id.to_string(), "transaction_hash": answer["transaction_hash"], "refused": answer["error"]}));
    }
    if code == OK && at + 1 < found.len() {
        let _ = writeln!(io.stderr, "{} more open voucher(s) under this key, yours too: run voucher-claim again for the next", found.len() - at - 1);
    }
    Ok(print_answer(&def.command, o, code, answer, io))
}

/// A command of spec/helpers.json: nothing is sent to the chain (cancel-pending asks one node to forget a transaction).
fn run_helper(def: &HelperDef, v: &mut Params, o: &Options, io: &mut Io) -> Result<i32, ToolError> {
    for (name, _) in &o.opts {
        if !def.options.iter().any(|x| x == &name[2..]) {
            return Err(usage(format!("{name} does not apply to {}", def.command)));
        }
    }
    for (name, value) in &o.opts {
        v.insert(name.clone(), value.clone());
    }
    let client = Client::new(&o.api, o.timeout);
    let clock = now();
    let timestamp = o.timestamp.unwrap_or(clock);
    let io_ref: &Io = io;
    let context = || signing_context(o, &client, io_ref);
    let (code, answer, text) = helpers::run(&def.command, v, &client, &context, o.offline, &o.chain, timestamp, clock)?;
    if o.verbose {
        let _ = write!(io.stdout, "{text}");
        if let Some(Value::String(hint)) = answer.get("hint") {
            let _ = writeln!(io.stderr, "Hint: {hint}");
        }
    } else {
        out(io, &answer);
    }
    Ok(code)
}

fn run_command(cmd: &str, args: &[String], io: &mut Io) -> i32 {
    let Some((_, params, _)) = command_of(cmd) else {
        return unknown_command(cmd, io);
    };
    let mut verbose = false;
    let result = (|| -> Result<i32, ToolError> {
        let (positional, mut o) = parse_args(args, io)?;
        verbose = o.verbose;
        if o.help {
            print_usage(cmd, &params, io);
            return Ok(0);
        }
        let values = resolve_params(&params, &positional, &mut o, io);
        verbose = o.verbose; // --json-input may have said so, also where it then failed
        let mut values = values?;
        // The node's URL is read once, before anything is asked (cli-contract.md 2). With --offline it is not looked at, but for
        // the one refusal that holds there too: a URL that is nothing but hex characters is a key in the wrong place.
        if !o.offline && o.api.contains('\u{fffd}') && o.api == io.var("ZBC_API") {
            return Err(usage("ZBC_API is not UTF-8: it names no node, and nothing was signed"));
        }
        if let Err(refused) = node_url(&o.api) {
            if !o.offline || url_may_be_a_key(&o.api) {
                return Err(usage(format!("--api: {refused}")));
            }
        }
        match cmd {
            "sign-message" => run_sign_message(&values, &o, io),
            "verify-message" => run_verify_message(&values, &o, io),
            "decrypt-message" => run_decrypt_message(&values, &o, io),
            _ => match helper(cmd) {
                Some(h) => run_helper(h, &mut values, &o, io),
                None => run_transaction(command(cmd).unwrap(), &mut values, &mut o, io),
            },
        }
    })();
    match result {
        Ok(code) => code,
        Err(e) => emit_error(io, &e, verbose),
    }
}

/// What was typed: the arguments, and the values of the environment this tool reads (cli-contract.md 4).
fn note_what_was_typed(args: &[String], io: &Io) {
    forget_typed();
    for a in args {
        note_typed(a);
    }
    for name in TYPED_VARIABLES {
        note_typed(&io.var(name));
    }
}

/// The combined command with explicit streams (tests): args are everything after the program name.
pub fn run_with(args: &[String], io: &mut Io) -> i32 {
    note_what_was_typed(args, io);
    let Some(cmd) = args.first() else {
        let _ = write!(io.stdout, "ZooBC unified transaction CLI\nUsage: zbc-cli <command> <params...> [--api URL] [--fee N] [--timeout S] [--verbose] [--json-input]\n       zbc-cli list   (show all commands)      zbc-cli <command> --help  (options, env vars, exit codes)\n");
        return USAGE;
    };
    if cmd == "help" && args.len() >= 2 {
        return print_help(&args[1], io);
    }
    if matches!(cmd.as_str(), "list" | "--help" | "-h" | "help") {
        print_list(io);
        return 0;
    }
    run_command(cmd, &args[1..], io)
}

/// One command as its own program (the zbc-<command> binaries).
pub fn run_tool_with(cmd: &str, args: &[String], io: &mut Io) -> i32 {
    note_what_was_typed(args, io);
    run_command(cmd, args, io)
}

fn process_io<R>(f: impl FnOnce(&mut Io) -> R) -> R {
    use std::io::IsTerminal;
    let (mut stdin, mut stdout, mut stderr) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
    let is_tty = stdin.is_terminal();
    // a variable that is set and is no UTF-8 is not one that is not set: with U+FFFD in it a genesis hash and a key are malformed
    // and refused as that, and a ZBC_API is refused where a node would be asked
    let env = |name: &str| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned());
    f(&mut Io { stdin: &mut stdin, stdout: &mut stdout, stderr: &mut stderr, env: &env, is_tty })
}

/// The arguments of the process after the program's name. One that is no UTF-8 cannot be read as a text: a usage error
/// that repeats nothing of it (it may be a key with a wrong byte), and nothing is signed.
fn arguments_of_the_process() -> Result<Vec<String>, i32> {
    let mut args = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(text) => args.push(text),
            Err(_) => {
                return Err(process_io(|io| emit_error(io, &usage(format!("argument {} is not UTF-8: nothing of it is read, and nothing was signed", args.len() + 1)), false)));
            }
        }
    }
    Ok(args)
}

/// The combined command with the process's own arguments: what `zbc-cli` runs. Returns the exit code.
pub fn main() -> i32 {
    arguments_of_the_process().map_or_else(|code| code, |args| run(&args))
}

/// One command as its own program with the process's own arguments: what a `zbc-<command>` program runs.
pub fn main_tool(cmd: &str) -> i32 {
    arguments_of_the_process().map_or_else(|code| code, |args| run_tool(cmd, &args))
}

/// The combined command on the process's own streams and environment.
pub fn run(args: &[String]) -> i32 {
    process_io(|io| run_with(args, io))
}

/// One command as its own program, on the process's own streams and environment.
pub fn run_tool(cmd: &str, args: &[String]) -> i32 {
    process_io(|io| run_tool_with(cmd, args, io))
}
