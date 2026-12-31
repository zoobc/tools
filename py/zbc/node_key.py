# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Typed node keys: the layout of a chain that has them (spec/node-keys.md).

A chain with bare node keys names a node by its Ed25519 public key; everything outside this module keeps that layout.
ML-DSA-44 keys are data here: their type, length, hash, name and account, and the bodies built from a typed key and a
proof made elsewhere. This package does not sign with them."""
import base64
import hashlib
import re
import struct
from dataclasses import dataclass
from typing import Any, Dict, Optional, Union

from . import ed25519
from .address import NODE, encode_zbc_address, is_hex, parse_key32, typed_address, zbc_significant
from .errors import VERIFY_FAILED, ToolError, usage
from .keys import KeyPair

NODE_KEY_ED25519, NODE_KEY_ML_DSA_44 = 1, 2
NODE_KEY_HASH_TAG = b"ZBC-NODE-KEY-V1"
NODE_OWNER_DOMAIN, NODE_DUTY_DOMAIN = b"ZBC-NODE-OWNER-V1", b"ZBC-DUTY-V1"
_KEY_LENGTH = {NODE_KEY_ED25519: 32, NODE_KEY_ML_DSA_44: 1312}
_TYPE_WORD = {NODE_KEY_ED25519: "ed25519", NODE_KEY_ML_DSA_44: "ml-dsa-44"}
_SIGNATURE_LENGTH = {NODE_KEY_ED25519: 65, NODE_KEY_ML_DSA_44: 2421}   # the typed signature, its type byte included
NODE_PROOF_WORD = "ZBCNODE1:"
NODE_PROOF_LIFE_BLOCKS = 720   # how many blocks a proof of ownership stays good after the block it names
# The commands a node's own account may send, and those of them an ordinary account may not send on a chain with typed node keys.
DUTY_COMMANDS = ("fee-vote-commit", "fee-vote-reveal", "governance-vote", "queue-attendance", "attest-event")
NODE_ONLY_COMMANDS = DUTY_COMMANDS[:4]
PAID_BY_THE_NODE = ("queue-attendance",)   # the one a node's own account pays a fee for (a queued node's comes from its stake)
NODE_KEY_COMMANDS = ("register-node", "update-node", "remove-node", "claim-node")


@dataclass(frozen=True)
class NodeKey:
    """A node's public key with its type; `typed` is what a registration carries."""
    type: int
    key: bytes

    def __post_init__(self):
        if self.type not in _KEY_LENGTH:
            raise ValueError("unknown node key type %d" % self.type)
        if len(self.key) != _KEY_LENGTH[self.type]:
            raise ValueError("a node key of type %s has %d bytes, got %d" % (_TYPE_WORD[self.type], _KEY_LENGTH[self.type], len(self.key)))

    @classmethod
    def from_typed(cls, typed: Union[str, bytes]) -> "NodeKey":
        """From type byte || key, as bytes or hex."""
        if isinstance(typed, str):
            if not is_hex(typed):
                raise ValueError("a typed node key must be hex")
            typed = bytes.fromhex(typed)
        if not typed:
            raise ValueError("empty node key")
        return cls(typed[0], typed[1:])

    @property
    def type_name(self) -> str:
        return _TYPE_WORD[self.type]

    @property
    def typed(self) -> bytes:
        return bytes([self.type]) + self.key

    @property
    def hash(self) -> bytes:
        """SHA3-256('ZBC-NODE-KEY-V1' || typed key): what names the node on the chain."""
        return hashlib.sha3_256(NODE_KEY_HASH_TAG + self.typed).digest()

    @property
    def name(self) -> str:
        """The node's ZNK_ text, over the key hash."""
        return encode_zbc_address(self.hash, "ZNK")

    @property
    def account_bytes(self) -> bytes:
        """The node's own account: type 17 || key hash (36 bytes). It sends duties and receives nothing."""
        return typed_address(NODE, self.hash)

    @property
    def id(self) -> int:
        return struct.unpack("<Q", self.hash[:8])[0] & 0x7FFFFFFFFFFFFFFF


def node_sign(domain: bytes, message: bytes, seed: bytes) -> bytes:
    """A typed Ed25519 signature: 01 || Ed25519(seed, domain || 00 || message)."""
    return bytes([NODE_KEY_ED25519]) + ed25519.sign(domain + b"\x00" + message, seed)


@dataclass
class NodeKeyPair(KeyPair):
    """A node's Ed25519 key pair on a chain with typed node keys; as the sender of a transaction it is the node's own account."""

    @property
    def node_key(self) -> NodeKey:
        return NodeKey(NODE_KEY_ED25519, self.public_key)

    @property
    def address(self) -> str:
        return self.node_key.name

    @property
    def node_address(self) -> str:
        return self.node_key.name

    @property
    def account_bytes(self) -> bytes:
        return self.node_key.account_bytes

    def sign_digest(self, digest: bytes) -> bytes:
        return node_sign(NODE_DUTY_DOMAIN, digest, self.seed)


def is_node_key_text(text: str) -> bool:
    """Whether a key text is meant as a typed node key, well written or not: it begins with a type word and a colon."""
    return text.lower().startswith(("ed25519:", "ml-dsa-44:"))


def node_key_pair(text: str) -> NodeKeyPair:
    """From 'ed25519:<64 hex>'. The text is a secret: no error repeats it."""
    if text.startswith("ml-dsa-44:"):
        raise ValueError("ML-DSA-44 node keys are data only here: this tool does not sign with them")
    if not text.startswith("ed25519:") or not is_hex(text[8:], 64):
        raise ValueError("a node's key must be written ed25519:<64 hex characters>")
    seed = bytes.fromhex(text[8:])
    if not any(seed):
        raise ValueError("a node's key cannot be zero")
    return NodeKeyPair(seed, ed25519.public_key(seed))


def ownership_message(owner_account: bytes, block_hash: bytes, height: int) -> bytes:
    """What a node's key signs, under ZBC-NODE-OWNER-V1, to be owned by an account."""
    if len(block_hash) != 32:
        raise ValueError("block hash must be 32 bytes")
    return owner_account + block_hash + struct.pack("<I", height)


def typed_proof_of_ownership(owner_account: bytes, node: NodeKeyPair, block_hash: bytes, height: int) -> bytes:
    msg = ownership_message(owner_account, block_hash, height)
    return msg + node_sign(NODE_OWNER_DOMAIN, msg, node.seed)


def register_node_body(node: NodeKey, owner_account: bytes, locked_balance: int, proof: bytes) -> bytes:
    return node.typed + owner_account + struct.pack("<q", locked_balance) + proof


def update_node_body(current_key_hash: bytes, locked_balance: int, proof: bytes, new_key: Optional[NodeKey] = None) -> bytes:
    """`new_key` changes the node's key; the proof is then the new key's."""
    return _hash32(current_key_hash) + struct.pack("<q", locked_balance) + (new_key.typed if new_key else b"\x00") + proof


def remove_node_body(key_hash: bytes) -> bytes:
    return _hash32(key_hash)


def claim_node_body(key_hash: bytes, proof: bytes) -> bytes:
    return _hash32(key_hash) + proof


def _hash32(h: bytes) -> bytes:
    if len(h) != 32:
        raise ValueError("a node's key hash must be 32 bytes")
    return h


@dataclass(frozen=True)
class NodeProof:
    """A proof line read (spec/node-keys.md 8): the node's typed key and the proof of ownership it made. Nothing secret."""
    key: NodeKey
    message: bytes
    signature: bytes   # typed: its type byte first

    @property
    def proof(self) -> bytes:
        """What a body carries: message || typed signature."""
        return self.message + self.signature

    @property
    def verified_here(self) -> bool:
        """Whether check_node_proof verifies the signature: an Ed25519 one. An ML-DSA-44 one is for the C++ tools and the chain."""
        return self.key.type == NODE_KEY_ED25519

    @property
    def block_height(self) -> int:
        return struct.unpack("<I", self.message[-4:])[0]


def is_node_proof_text(text: str) -> bool:
    return text.strip().startswith(NODE_PROOF_WORD)


def write_node_proof(key: NodeKey, proof: bytes) -> str:
    """The proof line of a typed key and its proof of ownership (message || typed signature)."""
    b = key.typed + proof
    return NODE_PROOF_WORD + base64.b64encode(b + hashlib.sha3_256(b).digest()[:4]).decode()


def read_node_proof(text: str) -> NodeProof:
    """Read a proof line. The signature inside is not checked here: check_node_proof does that."""
    damaged = "the node's proof is damaged: copy the whole line again"
    text = text.strip()
    if not text.startswith(NODE_PROOF_WORD):
        raise ValueError("this is not a node's proof: it begins with " + NODE_PROOF_WORD)
    body = text[len(NODE_PROOF_WORD):]
    if len(body) % 4 or not re.match(r"^[A-Za-z0-9+/]*={0,2}$", body):
        raise ValueError(damaged)
    b = base64.b64decode(body)
    if base64.b64encode(b).decode() != body:   # bits left over in the last character
        raise ValueError(damaged)
    if len(b) < 5 or hashlib.sha3_256(b[:-4]).digest()[:4] != b[-4:]:
        raise ValueError(damaged)
    b = b[:-4]
    if b[0] not in _KEY_LENGTH:
        raise ValueError("the node's proof names a key type this program does not know")
    key_size, sig_size = 1 + _KEY_LENGTH[b[0]], _SIGNATURE_LENGTH[b[0]]
    if len(b) <= key_size + sig_size:
        raise ValueError("the node's proof is too short for its key type")
    return NodeProof(NodeKey.from_typed(b[:key_size]), b[key_size:-sig_size], b[-sig_size:])


def check_node_proof(p: NodeProof, account: bytes, tip_height: Optional[int] = None) -> None:
    """Refuse a proof that is not good for the typed account that signs the transaction.

    Usage error: made for another account, or too old for a chain at tip_height (None = not asked). Exit 10: the signature
    is not the key's. An ML-DSA-44 signature is not verified here (this package does not hold that algorithm: p.verified_here is
    False): the caller says so, and the chain judges it."""
    if len(p.message) != len(account) + 36 or p.message[:len(account)] != account:
        raise usage("this proof was made for another account than the one that signs here: make it again on the node for this account")
    good = p.signature[0] == p.key.type
    if good and p.key.type == NODE_KEY_ED25519:
        good = ed25519.verify(NODE_OWNER_DOMAIN + b"\x00" + p.message, p.signature[1:], p.key.key)
    if not good:
        raise ToolError(VERIFY_FAILED, "the proof's signature is not the node key's: make it again on the node")
    if tip_height is not None and tip_height + 1 > p.block_height + NODE_PROOF_LIFE_BLOCKS:
        raise usage("this proof names block %d and the chain is at %d: it is too old (%d blocks at most); make it again on the node"
                    % (p.block_height, tip_height, NODE_PROOF_LIFE_BLOCKS))


def is_node_name_text(text: str) -> bool:
    """Whether a text is meant as a node's ZNK_ name."""
    return zbc_significant(text).startswith("ZNK")


@dataclass(frozen=True)
class NodeArg:
    """What stands in a node's place on the command line: its key (pair), its proof line (proof) or its name alone."""
    hash: bytes
    pair: Optional[NodeKeyPair] = None
    proof: Optional[NodeProof] = None

    @property
    def key(self) -> Optional[NodeKey]:
        return self.pair.node_key if self.pair else self.proof.key if self.proof else None

    @property
    def name(self) -> str:
        return encode_zbc_address(self.hash, "ZNK")


def node_arg(text: str, name_will_do: bool = False) -> NodeArg:
    """Read ed25519:<64 hex>, a proof line, or (where nothing has to be proven) a ZNK_ name. No error repeats the text."""
    if is_node_proof_text(text):
        p = read_node_proof(text)
        return NodeArg(p.key.hash, proof=p)
    if is_node_name_text(text):
        if not name_will_do:
            raise ValueError("a node's name proves nothing: give the node's proof line or its key")
        try:
            return NodeArg(parse_key32(text))
        except ValueError:
            raise ValueError("not a valid ZNK_ name")
    pair = node_key_pair(text)
    return NodeArg(pair.node_key.hash, pair=pair)


def is_typed_node_text(text: str) -> bool:
    """Whether a node argument asks for the layout with typed node keys: a typed key or a proof line."""
    return is_node_key_text(text) or is_node_proof_text(text)


def typed_node_keys(info: Dict[str, Any], fee_params: Any = None) -> Optional[bool]:
    """Which node keys a chain has (spec/node-keys.md 6): True = typed, False = bare, None = not known.

    `info` is the node/info reply, `fee_params` the fee-params reply (None = not read). No version number decides."""
    kind = info.get("node_key_type")
    if isinstance(kind, str) and kind:
        return True
    return "node_key_change_delay_blocks" in fee_params if isinstance(fee_params, dict) else None


def is_node_command(command: str) -> bool:
    """Whether a command signs for a node or names it in its body, so that it has to learn which node keys the chain has."""
    return command in NODE_KEY_COMMANDS + DUTY_COMMANDS


def check_layout(spec: dict, params: Dict[str, str], typed: Optional[bool]) -> None:
    """Refuse (usage error) parameters that cannot be right for a chain whose layout is known (spec/node-keys.md 7)."""
    if typed is None:
        return
    keys = [params.get(p["name"], "") for p in spec["params"] if p["kind"] == "privkey" and not p.get("list")]
    cmd, node = spec["command"], params.get("node_privkey", "")
    if not typed:
        if any(is_typed_node_text(k) for k in keys):
            raise usage("this chain has bare node keys: give the node's key as 64 hex characters, without a type word")
        if cmd == "update-node" and params.get("new_node_privkey", ""):
            raise usage("this chain has bare node keys: a node's key cannot be changed there")
        return
    if (cmd in NODE_KEY_COMMANDS and not (is_typed_node_text(node) or is_node_name_text(node))) or (
            cmd in NODE_ONLY_COMMANDS and not is_node_key_text(params.get(spec["sender_key"], ""))):
        raise usage("this chain has typed node keys: give the node's key as ed25519:<64 hex characters>")
