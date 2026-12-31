// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! Parameter validation and the generic body serialiser driven by spec/transactions (encodings of index.json).

use crate::address::{is_node_account_error, is_node_name, parse_account, parse_key32, NODE_NAME};
use crate::encoding::is_hex;
use crate::errors::{may_be_a_key, usage, ToolError};
use crate::keys::KeyPair;
use crate::spec::{FieldDef, ParamDef, TxDef};
use crate::transaction::Writer;
use std::collections::HashMap;

pub type Params = HashMap<String, String>;

/// A refused value as an error text repeats it: never one that may be a private key given in the wrong place.
pub fn shown(value: &str) -> String {
    if may_be_a_key(value) {
        return "a text that may be a private key (not repeated here)".into();
    }
    format!("\"{value}\"")
}

/// A whole number as it is written (cli-contract.md 7): the digits 0 to 9 and nothing else, `minus`: with a minus in front or
/// without. No plus sign, no space or line end before or after, no digit of another script.
pub fn digits_only(text: &str, minus: bool) -> bool {
    let d = if minus { text.strip_prefix('-').unwrap_or(text) } else { text };
    !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())
}

fn account_error(what: &str, e: String) -> ToolError {
    if is_node_account_error(&e) { usage(e) } else { usage(format!("invalid {what}: {e}")) }
}

/// The value of a whole number of `kind` (int64, uint64, uint32, uint8), at its full width.
pub fn parse_whole(value: &str, kind: &str, name: &str) -> Result<i128, ToolError> {
    if !digits_only(value, true) {
        return Err(usage(format!("{name} must be a whole number, got {}", shown(value))));
    }
    // the minus, not the value: -0 too; before the range, which would say less
    if value.starts_with('-') && matches!(kind, "uint64" | "uint32" | "uint8") {
        return Err(usage(format!("{name} must not be negative, got: {value}")));
    }
    let (lo, hi): (i128, i128) = match kind {
        "uint64" => (0, u64::MAX as i128),
        "uint32" => (0, u32::MAX as i128),
        "uint8" => (0, 255),
        _ => (i64::MIN as i128, i64::MAX as i128),
    };
    match value.parse::<i128>() {
        Ok(n) if n >= lo && n <= hi => Ok(n),
        _ => Err(usage(format!("{name} is out of range for {kind}"))),
    }
}

/// A whole number of `kind` as the 64 bits that are written (an unsigned value above 2^63 keeps its bits).
pub fn parse_integer(value: &str, kind: &str, name: &str) -> Result<i64, ToolError> {
    Ok(parse_whole(value, kind, name)? as u64 as i64)
}

// Split policy (type 54): shares are basis points, 1 = 0.01%. Integer arithmetic only — never a
// float — so 29.5 is exactly 2950 here, in every other port, and in the C++ reference.
pub const SPLIT_POLICY_MAX_RECIPIENTS: usize = 10;
pub const SPLIT_POLICY_SCALE: u16 = 10000;

pub fn percent_to_basis_points(pct: &str, src: &str) -> Result<u16, ToolError> {
    let (int_part, frac) = match pct.find('.') {
        Some(dot) => (&pct[..dot], &pct[dot + 1..]),
        None => (pct, ""),
    };
    if frac.chars().count() > 2 {
        return Err(usage(format!("{src}: share {} takes at most two decimals", shown(pct))));
    }
    let mut digits = String::from(if int_part.is_empty() { "0" } else { int_part });
    digits.push_str(frac);
    for _ in frac.chars().count()..2 {
        digits.push('0');
    }
    if !digits_only(&digits, false) {
        return Err(usage(format!("{src}: share {} is not a number", shown(pct))));
    }
    let n: u32 = digits.parse().unwrap_or(u32::MAX);
    if n < 1 || n > SPLIT_POLICY_SCALE as u32 {
        return Err(usage(format!("{src}: share {} must be between 0.01 and 100", shown(pct))));
    }
    Ok(n as u16)
}

fn strip(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// The entries of a comma list, without the spaces and tabs around each. A line end is no space of a list: the entry is refused with it.
pub fn split_list(s: &str) -> Vec<String> {
    s.split(',').map(strip).filter(|x| !x.is_empty()).map(String::from).collect()
}

/// Check one value against its parameter's kind and the bounds its description holds (`min`, `max`, `min_bytes`, `max_bytes`,
/// `not_zero`, `zbc_only`: transactions/README.md); returns the value to keep. The one place where they are checked.
pub fn validate_param(p: &ParamDef, value: &str) -> Result<String, ToolError> {
    let size = value.len();
    if let Some(least) = p.min_bytes.filter(|least| size < *least) {
        return Err(usage(if size == 0 { format!("{} must not be empty", p.name) } else { format!("{} must be at least {least} bytes long", p.name) }));
    }
    if let Some(most) = p.max_bytes.filter(|most| size > *most) {
        return Err(usage(format!("{} must be at most {most} bytes long, got {size}", p.name)));
    }
    match p.kind.as_str() {
        "privkey" => {
            let keys = if p.list { split_list(value) } else { vec![value.to_string()] };
            if keys.is_empty() || !keys.iter().all(|k| is_hex(k, 64)) {
                let what = if p.list { "must be private keys of 64 hex characters, comma separated" } else { "must be 64 hex characters (a 32-byte private key)" };
                return Err(usage(format!("{} {what}", p.name)));
            }
        }
        "address" => {
            let account = parse_account(value, "", &p.name).map_err(|e| account_error(&p.name, e))?.bytes();
            if p.zbc_only && !account.starts_with(&[0u8; 4]) {
                return Err(usage(format!("invalid {}: a ZooBC account (ZBC_...) is needed here", p.name)));
            }
        }
        "address_list" => {
            for a in split_list(value) {
                parse_account(&a, "", "").map_err(|e| usage(format!("invalid {} entry {a}: {e}", p.name)))?;
            }
        }
        "split_list" => {
            // the shares are read when the body is built; a node's name is refused here
            if let Some(it) = split_list(value).iter().find(|it| is_node_name(it)) {
                return Err(usage(format!("invalid {} entry {it}: {NODE_NAME}", p.name)));
            }
        }
        "key" | "key32" => {
            parse_key32(value).map_err(|e| usage(format!("invalid {}: {e}", p.name)))?;
        }
        "int64" | "uint64" | "uint32" | "uint8" => {
            let n = parse_whole(value, &p.kind, &p.name)?;
            // No number is negative (cli-contract.md 7): the minus is refused, so -0 too. An id may have one: 8 bytes of a hash read
            // with a sign, kind int64 and no `min`.
            if value.starts_with('-') && (p.kind != "int64" || p.min.unwrap_or(-1) >= 0) {
                return Err(usage(format!("{} must not be negative, got: {value}", p.name)));
            }
            if p.min.is_some_and(|m| n < m as i128) || p.max.is_some_and(|m| n > m as i128) {
                return Err(usage(match p.max {
                    None => format!("{} must be at least {}", p.name, p.min.unwrap_or(0)),
                    Some(max) => format!("{} must be between {} and {max}", p.name, p.min.unwrap_or(0)),
                }));
            }
            if p.not_zero && n == 0 {
                return Err(usage(format!("{} must not be 0", p.name)));
            }
        }
        "hex32" => {
            if !is_hex(value, 64) {
                return Err(usage(format!("{} must be 64 hex characters (32 bytes)", p.name)));
            }
        }
        "hexbytes" => {
            if !is_hex(value, 0) {
                return Err(usage(format!("{} must be hex", p.name)));
            }
        }
        _ => {}
    }
    Ok(value.to_string())
}

/// What the generic serialiser cannot read from the parameters.
#[derive(Default)]
pub struct BodyContext {
    pub sender: Option<KeyPair>,
    pub files: HashMap<String, Vec<u8>>,
    pub computed: HashMap<String, Vec<u8>>,
}

fn condition_holds(when: &str, params: &Params) -> Result<bool, ToolError> {
    let (name, rest) = when.split_once(" != ").ok_or_else(|| ToolError::new(1, format!("unsupported condition {when}")))?;
    let v = params.get(name).cloned().unwrap_or_default();
    Ok(match rest {
        "0" => !v.is_empty() && v.parse::<i64>().map_or(false, |n| n != 0),
        "''" => !v.is_empty(),
        _ => return Err(ToolError::new(1, format!("unsupported condition {when}"))),
    })
}

/// A length that is written in two bytes: more than 65535 is refused, never cut to its last bytes (65536 bytes were a length
/// of 0, with the bytes behind the body).
pub fn length16(name: &str, n: usize) -> Result<u16, ToolError> {
    u16::try_from(n).map_err(|_| usage(format!("{name} is longer than 65535 bytes")))
}

/// A length that is written in one byte.
pub fn length8(name: &str, n: usize) -> Result<u8, ToolError> {
    u8::try_from(n).map_err(|_| usage(format!("{name} is longer than 255 bytes")))
}

/// Serialise one body field.
pub fn encode_field(f: &FieldDef, params: &Params, ctx: &BodyContext) -> Result<Vec<u8>, ToolError> {
    if let Some(v) = ctx.computed.get(&f.name) {
        return Ok(v.clone());
    }
    let mut value = params.get(&f.from).cloned().unwrap_or_default();
    if let Some(wz) = &f.when_zero {
        if value.is_empty() || value.parse::<i64>().map_or(false, |n| n <= 0) {
            value = params.get(wz).cloned().unwrap_or_else(|| "0".into());
        }
    }
    let w = Writer::new();
    Ok(match f.encoding.as_str() {
        "u8" => w.u8(parse_integer(&value, "uint8", &f.name)? as u8).finish(),
        "u16le" => {
            let n = parse_integer(&value, "uint32", &f.name)?;
            // refused, never cut
            w.u16(u16::try_from(n).map_err(|_| usage(format!("{} must be between 0 and 65535", f.name)))?).finish()
        }
        "u32le" => w.u32(parse_integer(&value, "uint32", &f.name)? as u32).finish(),
        "u64le" => w.i64(parse_integer(&value, "int64", &f.name)?).finish(),
        "hex" => {
            let b = hex::decode(&value).map_err(|_| usage(format!("{} must be hex", f.from)))?;
            if let Some(size) = f.size {
                if b.len() != size {
                    return Err(usage(format!("{} must be {size} bytes ({} hex)", f.from, 2 * size)));
                }
            }
            b
        }
        "hex16" => {
            let b = hex::decode(&value).map_err(|_| usage(format!("{} must be hex", f.from)))?;
            w.u16(length16(&f.from, b.len())?).bytes(&b).finish()
        }
        "bytes32" => {
            let b = match ctx.files.get(&f.from) {
                Some(b) => b.clone(),
                None => hex::decode(&value).map_err(|_| usage(format!("{} must be hex", f.from)))?,
            };
            w.u32(b.len() as u32).bytes(&b).finish()
        }
        "str8" => {
            if value.len() > 255 {
                return Err(usage(format!("{} is longer than 255 bytes", f.from)));
            }
            w.u8(value.len() as u8).bytes(value.as_bytes()).finish()
        }
        "str16" => w.u16(length16(&f.from, value.len())?).bytes(value.as_bytes()).finish(),
        "str32" => w.u32(value.len() as u32).bytes(value.as_bytes()).finish(),
        "address" => parse_account(&value, "", &f.from).map_err(|e| account_error(&f.from, e))?.bytes(),
        "address32" => {
            let a = parse_account(&value, "", &f.from).map_err(|e| account_error(&f.from, e))?.bytes();
            w.u32(a.len() as u32).bytes(&a).finish()
        }
        "address8" => {
            let a = parse_account(&value, "", &f.from).map_err(|e| account_error(&f.from, e))?.bytes();
            w.u8(length8(&f.from, a.len())?).bytes(&a).finish()
        }
        "address_list" | "address_list8" => {
            let items = split_list(&value);
            let mut w = w;
            if f.encoding == "address_list8" {
                if items.len() > 255 {
                    return Err(usage(format!("{}: at most 255 entries", f.from)));
                }
                w = w.u8(items.len() as u8);
            }
            for a in items {
                w = w.bytes(&parse_account(&a, "", "").map_err(|e| usage(format!("invalid {} entry {a}: {e}", f.from)))?.bytes());
            }
            w.finish()
        }
        "split_list8" => {
            let mut items = split_list(&value);
            if items.len() == 1 && (items[0] == "clear" || items[0] == "none") {
                items.clear();
            }
            if items.len() > SPLIT_POLICY_MAX_RECIPIENTS {
                return Err(usage(format!("{}: at most {} recipients", f.from, SPLIT_POLICY_MAX_RECIPIENTS)));
            }
            let mut w = w.u8(items.len() as u8);
            let mut total: u32 = 0;
            for it in items {
                let eq = it.find('=').ok_or_else(|| usage(format!("{}: {} is not ADDRESS=PERCENT", f.from, shown(&it))))?;
                let bp = percent_to_basis_points(strip(&it[eq + 1..]), &f.from)?;
                total += bp as u32;
                let a = parse_account(strip(&it[..eq]), "", "")
                    .map_err(|e| usage(format!("invalid {} entry {}: {e}", f.from, shown(strip(&it[..eq])))))?
                    .bytes();
                w = w.u8(length8(&f.from, a.len())?).bytes(&a).u16(bp);
            }
            if total > SPLIT_POLICY_SCALE as u32 {
                return Err(usage(format!("{}: shares add up to more than 100%", f.from)));
            }
            w.finish()
        }
        "sender_address" => ctx.sender.as_ref().ok_or_else(|| ToolError::new(1, "no sender"))?.account_bytes(),
        "pubkey_of_key" => KeyPair::from_hex(&value).map_err(|_| usage(format!("{} must be 64 hex characters (a 32-byte private key)", f.from)))?.public_key.to_vec(),
        "key32" => parse_key32(&value).map_err(|e| usage(format!("invalid {}: {e}", f.from)))?,
        "literal" => hex::decode(f.value.clone().unwrap_or_default()).unwrap_or_default(),
        "custom" => return Err(ToolError::new(1, format!("field {} needs a custom hook", f.name))),
        other => return Err(ToolError::new(1, format!("unknown encoding {other}"))),
    })
}

/// The whole body of a non-custom transaction.
pub fn build_body(def: &TxDef, params: &Params, ctx: &BodyContext) -> Result<Vec<u8>, ToolError> {
    let mut out = Vec::new();
    for f in &def.body {
        if let Some(when) = &f.when {
            if !condition_holds(when, params)? {
                continue;
            }
        }
        out.extend(encode_field(f, params, ctx)?);
    }
    Ok(out)
}
