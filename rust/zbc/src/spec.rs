// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! The transaction descriptions of spec/transactions and the commands of spec/helpers.json, embedded by `gen` into commands_gen.rs.

use serde::Deserialize;
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ParamDef {
    pub name: String,
    pub kind: String,
    pub required: bool,
    #[serde(default)]
    pub default: Option<String>,
    pub help: String,
    #[serde(default)]
    pub min: Option<i64>,
    #[serde(default)]
    pub max: Option<i64>,
    /// The bounds of a text's length in UTF-8 bytes. `min_bytes` also: an empty text is no way to ask for the default.
    #[serde(default)]
    pub min_bytes: Option<usize>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    /// 0 is refused.
    #[serde(default)]
    pub not_zero: bool,
    /// Only a `ZBC_` account is taken.
    #[serde(default)]
    pub zbc_only: bool,
    /// A comma-separated list of values of `kind`.
    #[serde(default)]
    pub list: bool,
    /// The variable that holds a private key (or a voucher's QR text) when it is not on the command line.
    #[serde(default)]
    pub env: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FieldDef {
    pub name: String,
    pub encoding: String,
    pub from: String,
    #[serde(default)]
    pub size: Option<usize>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub when: Option<String>,
    #[serde(default)]
    pub computed: Option<String>,
    #[serde(default)]
    pub default_from: Option<String>,
    #[serde(default)]
    pub when_zero: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TxDef {
    pub name: String,
    #[serde(rename = "type")]
    pub tx_type: u32,
    pub command: String,
    #[serde(default)]
    pub binary: Option<String>,
    pub description: String,
    pub sender_key: String,
    pub recipient: String,
    #[serde(default)]
    pub options: Vec<String>,
    pub needs_node: bool,
    #[serde(default)]
    pub custom: Option<String>,
    pub params: Vec<ParamDef>,
    pub body: Vec<FieldDef>,
    #[serde(default)]
    pub example: HashMap<String, String>,
    #[serde(default)]
    pub notes: Vec<String>,
    /// The chain rules the bytes depend on; the description is the form with each of them in force.
    #[serde(default)]
    pub rules: Vec<String>,
}

/// A command that sends no transaction (spec/helpers.json).
#[derive(Debug, Clone, Deserialize)]
pub struct HelperDef {
    pub command: String,
    pub description: String,
    pub params: Vec<ParamDef>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub section: String,
}

/// Every transaction description, in command order.
pub fn commands() -> &'static [TxDef] {
    static CELL: OnceLock<Vec<TxDef>> = OnceLock::new();
    CELL.get_or_init(|| serde_json::from_str(crate::commands_gen::COMMANDS_JSON).expect("commands_gen.rs"))
}

/// One description by command name.
pub fn command(name: &str) -> Option<&'static TxDef> {
    commands().iter().find(|c| c.command == name)
}

/// Every command that sends no transaction, in the order of spec/helpers.json.
pub fn helpers() -> &'static [HelperDef] {
    static CELL: OnceLock<Vec<HelperDef>> = OnceLock::new();
    CELL.get_or_init(|| serde_json::from_str(crate::commands_gen::HELPERS_JSON).expect("commands_gen.rs"))
}

/// One of them by name.
pub fn helper(name: &str) -> Option<&'static HelperDef> {
    helpers().iter().find(|c| c.command == name)
}
