// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! Exit codes and error classes of spec/cli-contract.md section 5.

use serde_json::{json, Map, Value};
use std::fmt;

pub const OK: i32 = 0;
pub const INTERNAL: i32 = 1;
pub const USAGE: i32 = 2;
pub const NODE_UNREACHABLE: i32 = 3;
pub const INSUFFICIENT_BALANCE: i32 = 4;
pub const FEE_TOO_LOW: i32 = 5;
pub const REJECTED: i32 = 6;
pub const NOT_FOUND: i32 = 7;
pub const TIMEOUT: i32 = 8;
pub const NODE_BUSY: i32 = 9;
pub const VERIFY_FAILED: i32 = 10;

/// The contract's name of an exit code.
pub fn error_class(code: i32) -> &'static str {
    match code {
        0 => "ok",
        2 => "usage",
        3 => "node_unreachable",
        4 => "insufficient_balance",
        5 => "fee_too_low",
        6 => "rejected",
        7 => "not_found",
        8 => "timeout",
        9 => "node_busy",
        10 => "verify_failed",
        _ => "internal",
    }
}

/// An error that carries its exit code; `extra` is merged into the JSON error object.
#[derive(Debug, Clone)]
pub struct ToolError {
    pub code: i32,
    pub message: String,
    pub extra: Map<String, Value>,
    /// What kind of error it is, where a caller has to know more than the exit code: `NO_CHAIN_NAMED`, `ANSWER_TOO_LONG`, or "".
    pub kind: &'static str,
}

/// The API answered node/info and named no chain to sign for.
pub const NO_CHAIN_NAMED: &str = "no_chain_named";
/// The API's answer is longer than the limit: it was not read to its end.
pub const ANSWER_TOO_LONG: &str = "answer_too_long";

impl ToolError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        ToolError { code, message: message.into(), extra: Map::new(), kind: "" }
    }
    pub fn with(mut self, key: &str, value: Value) -> Self {
        self.extra.insert(key.to_string(), value);
        self
    }
    pub fn of_kind(mut self, kind: &'static str) -> Self {
        self.kind = kind;
        self
    }
    /// The JSON error object of the contract (section 4).
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("success".into(), json!(false));
        m.insert("error".into(), json!(self.message));
        m.insert("exit_code".into(), json!(self.code));
        m.insert("error_class".into(), json!(error_class(self.code)));
        for (k, v) in &self.extra {
            m.insert(k.clone(), v.clone());
        }
        Value::Object(m)
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ToolError {}

/// A usage error (exit 2).
pub fn usage(message: impl Into<String>) -> ToolError {
    ToolError::new(USAGE, message)
}

/// An internal error (exit 1).
pub fn internal(message: impl Into<String>) -> ToolError {
    ToolError::new(INTERNAL, message)
}

/// Classify a node's rejection into an exit code (spec/api.md section 2).
pub fn classify_node_error(http_code: u16, text: &str) -> i32 {
    if http_code == 0 {
        return NODE_UNREACHABLE;
    }
    if http_code >= 500 {
        return NODE_BUSY;
    }
    let t = text.to_lowercase();
    if t.contains("fee too low") {
        FEE_TOO_LOW
    } else if t.contains("insufficient balance") || t.contains("insufficient spendable") || t.contains("account does not exist") {
        INSUFFICIENT_BALANCE
    } else if t.contains("not found") || t.contains("unknown token") || t.contains("unknown or expired token") || t.contains("unknown app") {
        NOT_FOUND
    } else {
        REJECTED
    }
}

// What was typed for this run (the command line, the text of --json-input, the values of the environment the tool reads, the lines of a
// batch file) and may be a key (cli-contract.md 4): 48 or more hex characters in a row, wherever they stand; or a whole value of 60 to
// 130 bytes that is hex but for one or two of them, a key with a slip or with its 0x. No error and no progress line repeats such a
// value: it may be a key given one place too far, and whoever runs a tool as a child process logs its error. A hash the tool or a node
// names stays as it is. The lists are kept per thread: a run is one thread.

/// The shortest run of hex characters that may be a key.
pub const HEX_RUN: usize = 48;
const MARKS: &str = "\"'=:,;/@?&()[]{}<>|"; // what an option or a JSON text puts around a value

#[derive(Default)]
struct Typed {
    runs: Vec<String>,  // runs of hex characters, lower case
    whole: Vec<String>, // whole values that are hex but for one or two characters, lower case
}

thread_local! {
    static TYPED: std::cell::RefCell<Typed> = std::cell::RefCell::new(Typed::default());
}

/// Every run of `HEX_RUN` or more hex characters of `text`, as (start, end) byte offsets.
fn hex_runs(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        if b[i].is_ascii_hexdigit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - start >= HEX_RUN {
                out.push((start, i));
            }
        } else {
            i += 1;
        }
    }
    out
}

/// The length of the longest run of `HEX_RUN` or more hex characters in `text`; 0 when it holds none.
pub fn longest_hex_run(text: &str) -> usize {
    hex_runs(text).into_iter().map(|(a, b)| b - a).max().unwrap_or(0)
}

/// A whole value of 60 to 130 bytes of which one or two are no hex character.
pub fn hex_but_for_two(value: &str) -> bool {
    let chars = value.chars().count();
    let other = value.chars().filter(|c| !c.is_ascii_hexdigit()).count() + (value.len() - chars);
    (60..=130).contains(&value.len()) && (1..=2).contains(&other)
}

/// One of the two limits holds for this value.
pub fn may_be_a_key(value: &str) -> bool {
    !hex_runs(value).is_empty() || hex_but_for_two(value)
}

fn note_whole(t: &mut Typed, part: &str) {
    if hex_but_for_two(part) {
        t.whole.push(part.to_lowercase());
    }
}

/// Remember what was typed for this run, so that `without_typed_keys` can name it instead of showing it.
pub fn note_typed(text: &str) {
    TYPED.with(|cell| {
        let t = &mut *cell.borrow_mut();
        for (a, b) in hex_runs(text) {
            t.runs.push(text[a..b].to_lowercase());
        }
        // the value as a whole, without the dashes of an option's name, and each part of it between the marks: once with white space
        // as a mark too, once without (a key pasted as a wrapped line is one part)
        note_whole(t, text);
        let bare = text.trim_start_matches('-');
        if text.starts_with('-') && !bare.is_empty() {
            note_whole(t, bare);
        }
        for with_space in [true, false] {
            let is_mark = |c: char| MARKS.contains(c) || (with_space && matches!(c, ' ' | '\t' | '\r' | '\n'));
            let parts: Vec<&str> = text.split(is_mark).collect();
            if parts.len() > 1 {
                for part in parts {
                    note_whole(t, part);
                }
            }
        }
    });
}

/// Forget what was typed: the start of a run.
pub fn forget_typed() {
    TYPED.with(|cell| *cell.borrow_mut() = Typed::default());
}

/// `text` with every occurrence of `whole` (lower case), in any letter case, replaced.
fn replace_any_case(text: &str, whole: &str, with: &str) -> String {
    let hay: Vec<char> = text.chars().collect();
    let needle: Vec<char> = whole.chars().collect();
    if needle.is_empty() || hay.len() < needle.len() {
        return text.to_string();
    }
    let same = |a: char, b: char| a == b || a.to_lowercase().eq(std::iter::once(b));
    let (mut out, mut i) = (String::new(), 0);
    while i < hay.len() {
        if i + needle.len() <= hay.len() && (0..needle.len()).all(|k| same(hay[i + k], needle[k])) {
            out.push_str(with);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

/// `text` with every typed value that may be a key named, not shown: a whole value that is hex but for one or two characters, and
/// every run of 48 or more hex characters that was typed (or holds, or is held by, one that was).
pub fn without_typed_keys(text: &str) -> String {
    TYPED.with(|cell| {
        let t = cell.borrow();
        if t.runs.is_empty() && t.whole.is_empty() {
            return text.to_string();
        }
        let mut text = text.to_string();
        for whole in &t.whole {
            text = replace_any_case(&text, whole, &format!("<{} characters, not repeated: they may be a key>", whole.chars().count()));
        }
        let (mut out, mut last) = (String::new(), 0);
        for (a, b) in hex_runs(&text) {
            let run = text[a..b].to_lowercase();
            out.push_str(&text[last..a]);
            if t.runs.iter().any(|typed| typed.contains(&run) || run.contains(typed.as_str())) {
                out.push_str(&format!("<{} hex characters, not repeated: they may be a key>", run.len()));
            } else {
                out.push_str(&text[a..b]);
            }
            last = b;
        }
        out.push_str(&text[last..]);
        out
    })
}

/// A JSON value as Python's json.dumps writes it on one line (", " and ": " between the parts, everything outside ASCII escaped):
/// the form the C++ tools' and Python's words repeat a value in.
pub fn dumps(v: &Value) -> String {
    fn text(s: &str, out: &mut String) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                    let mut units = [0u16; 2];
                    for u in c.encode_utf16(&mut units) {
                        out.push_str(&format!("\\u{:04x}", u));
                    }
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }
    fn go(v: &Value, out: &mut String) {
        match v {
            Value::String(s) => text(s, out),
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    go(x, out);
                }
                out.push(']');
            }
            Value::Object(m) => {
                out.push('{');
                for (i, (k, x)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    text(k, out);
                    out.push_str(": ");
                    go(x, out);
                }
                out.push('}');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    go(v, &mut out);
    out
}
