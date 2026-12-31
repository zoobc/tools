// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//! ZooBC tools: keys, addresses, message signing, transactions, the node client and the zbc-cli
//! command line. Every byte layout follows `spec/` of github.com/zoobc/tools and is checked
//! against `spec/vectors` in the tests.

pub mod address;
pub mod api;
pub mod bip39_words;
pub mod body;
pub mod cli;
pub mod commands;
mod commands_gen;
pub mod custom;
pub mod encryption;
pub mod encoding;
pub mod errors;
pub mod helpers;
pub mod keys;
pub mod message;
pub mod node_key;
pub mod spec;
pub mod transaction;

pub use address::{account_type_name, decode_zbc_address, encode_zbc_address, is_node_account, keccak256, parse_account, parse_address, parse_key32, typed_address, ParsedAddress};
pub use api::{judge_post, node_url, Client};
pub use body::{build_body, encode_field, parse_integer, validate_param};
pub use commands::{group_consent_digest, sender_entry, voucher_qr};
pub use custom::{claim_notice, multisig_address, multisig_participant_digest, proof_of_ownership, registry_key_proof_kind, registry_key_proof_message, stored_file_manifest_root,
                 stored_file_owner_root, ReferenceBlock, NODE_CLAIM_DELAY_BLOCKS};
pub use encryption::{ed25519_public_key_to_x25519, ed25519_seed_to_x25519, is_sealed, open_sealed, seal, x25519_base, SEALED_MAGIC, SEALED_OVERHEAD};
pub use errors::{classify_node_error, error_class, usage, without_typed_keys, ToolError};
pub use helpers::{cancel_pending_digest, check_wallet_notice};
pub use keys::{ed25519_verify, mnemonic_to_seed, slip10_derive, validate_mnemonic, wallet_account, KeyPair, SMALL_ORDER as ED25519_SMALL_ORDER};
pub use message::{message_digest, public_key_of_address, sign_message, verify_message};
pub use node_key::{check_layout, check_node_args, check_node_proof, claim_node_body, is_node_command, is_node_key_text, is_node_proof_text, is_typed_node_text, needs_reference_block, node_arg,
                   node_sign, ownership_message, read_node_proof, register_node_body, remove_node_body, typed_node_keys, typed_node_layout, typed_proof_of_ownership, update_node_body,
                   write_node_proof, NodeArg, NodeKey, NodeProof, KEY_CHANGE_NOTE, NODE_PROOF_LIFE_BLOCKS, NODE_PROOF_WORD};
pub use spec::{command, commands as all_commands, helper, helpers as all_helpers, HelperDef, TxDef};
pub use transaction::{approval_escrow_body, send_zbc_body, sign_transaction, signing_digest, transaction_hash, transaction_id, unsigned_bytes, Escrow, Payload, Signed, SigningContext, Unsigned};
