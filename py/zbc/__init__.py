# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""ZooBC tools: keys, addresses, message signing, transactions and the node client. No dependencies."""
from .address import (ParsedAddress, account_type_name, decode_zbc_address, encode_zbc_address, is_hex, parse_account,
                      parse_address, parse_key32, typed_address)
from .api import Client, judge_post
from .body import build_body, encode_field, parse_integer, validate_param
from .ed25519 import SMALL_ORDER as ED25519_SMALL_ORDER, sign as ed25519_sign, verify as ed25519_verify
from .custom import (NODE_CLAIM_DELAY_BLOCKS, REGISTRY_KEY_PROOF, check_node_args, claim_notice, compute_fields, custom_body, multisig_address, multisig_participant_digest, needs_reference_block,
                     proof_of_ownership, registry_key_proof_message, stored_file_manifest_root, stored_file_owner_root, typed_node_layout)
from .encryption import (SEALED_MAGIC, SEALED_OVERHEAD, ed25519_pk_to_x25519, ed25519_seed_to_x25519, is_sealed, open_sealed, seal,
                         x25519, x25519_base)
from .errors import ToolError, classify_node_error, error_class, usage
from .keys import (KeyPair, WalletAccount, generate_mnemonic, key_pair, mnemonic_from_entropy, mnemonic_to_seed,
                   random_seed, slip10_derive, validate_mnemonic, wallet_account)
from .message import (SCHEME as MESSAGE_SIGNING_SCHEME, SCHEME_V1 as MESSAGE_SIGNING_SCHEME_V1, V1_SUNSET as MESSAGE_SIGNING_V1_SUNSET,
                      message_digest, message_digest_v1, public_key_of_address, sign_message, verify_message, verify_message_scheme)
from .node_key import (NODE_DUTY_DOMAIN, NODE_KEY_ED25519, NODE_KEY_ML_DSA_44, NODE_OWNER_DOMAIN, NODE_PROOF_LIFE_BLOCKS, NodeArg, NodeKey, NodeKeyPair,
                       NodeProof, check_layout, check_node_proof, claim_node_body, is_node_key_text, is_node_name_text, is_node_proof_text, node_arg,
                       node_key_pair, node_sign, ownership_message, read_node_proof, register_node_body, remove_node_body, typed_node_keys,
                       is_node_command, typed_proof_of_ownership, update_node_body, write_node_proof)
from .transaction import (APPROVAL_ESCROW, APPROVE, EXPIRE, REJECT, SEND_ZBC, Escrow, SignedTransaction, SigningContext,
                          approval_escrow_body, send_zbc_body, sign_transaction, signing_digest, transaction_hash,
                          transaction_id, unsigned_bytes)
from .encoding import keccak256
from ._commands import COMMANDS, COMMAND_BY_NAME, HELPERS
from . import commands, helpers

__version__ = "0.3.0"
__all__ = [n for n in dir() if not n.startswith("_")]
