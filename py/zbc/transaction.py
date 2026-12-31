# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""The transaction envelope, escrow block, chain-bound digest, signature, hash and submit payload (spec/signing.md)."""
import hashlib
import struct
from dataclasses import dataclass, field
from typing import Optional, Union

from .address import EMPTY, NODE_APPROVES_NO_ESCROW, NODE_RECEIVES_NOTHING, NodeAccountError, is_hex, is_node_account, parse_account
from .keys import KeyPair, key_pair

TX_SIGNING_TAG = b"ZBC-TX"
EMPTY_ACCOUNT = struct.pack("<i", EMPTY)
SEND_ZBC, APPROVAL_ESCROW = 1, 4
APPROVE, REJECT, EXPIRE = 0, 1, 2


def u64(v: int) -> bytes:
    """int64 or uint64 as 8 little-endian bytes (two's complement for negatives)."""
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


@dataclass
class Escrow:
    approver: str
    commission: int = 0
    timeout: int = 0
    instruction: str = ""
    approver_bytes: bytes = b""      # the approver as typed bytes, instead of `approver`
    escrow_request_id: int = 0       # the EscrowRequest this escrow funds (signing.md 3); 0 = none

    def approver_account(self) -> bytes:
        return self.approver_bytes or parse_account(self.approver, role="approver").bytes

    def to_bytes(self) -> bytes:
        ins = self.instruction.encode()
        request = b"\x01" + struct.pack("<I", 0) + u64(self.escrow_request_id) if self.escrow_request_id else b"\x00"
        return self.approver_account() + u64(self.commission) + u64(self.timeout) + struct.pack("<I", len(ins)) + ins + request

    def to_payload(self) -> dict:
        d = {"approver_address": self.approver_account().hex(), "commission": self.commission, "timeout": self.timeout}
        if self.instruction:
            d["instruction"] = self.instruction
        if self.escrow_request_id:
            d.update(multi_party=True, escrow_request_id=str(self.escrow_request_id))
        return d


@dataclass
class SigningContext:
    version: int
    genesis_hash: bytes = b""
    typed_node_keys: Optional[bool] = None   # what node/info said of the chain's node keys (node_key.typed_node_keys); None = nothing

    @classmethod
    def of(cls, genesis: Union[str, bytes]) -> "SigningContext":
        if isinstance(genesis, bytes):
            if len(genesis) != 32:
                raise ValueError("genesis hash must be 32 bytes")
            return cls(2, genesis)
        if genesis in ("v1", "legacy"):
            return cls(1)
        if not is_hex(genesis, 64):
            raise ValueError("--genesis must be the 64-hex genesis block hash (or 'v1' for the legacy digest)")
        return cls(2, bytes.fromhex(genesis))


def unsigned_bytes(tx_type: int, timestamp: int, sender: bytes, recipient: bytes, fee: int, body: bytes,
                   escrow: Optional[Escrow] = None, message: bytes = b"", version: int = 1) -> bytes:
    """Fields 1-11 of the envelope: the bytes the digest covers."""
    out = struct.pack("<I", tx_type) + bytes([version & 0xFF]) + u64(timestamp) + sender
    out += EMPTY_ACCOUNT if (not recipient or not any(recipient)) else recipient
    out += u64(fee) + struct.pack("<I", len(body)) + body
    out += escrow.to_bytes() if escrow else EMPTY_ACCOUNT
    return out + struct.pack("<I", len(message)) + message


def signing_digest(unsigned: bytes, ctx: SigningContext) -> bytes:
    """SHA3-256('ZBC-TX' || genesis || unsigned) for version 2; SHA3-256(unsigned) for version 1."""
    return hashlib.sha3_256((TX_SIGNING_TAG + ctx.genesis_hash + unsigned) if ctx.version == 2 else unsigned).digest()


def transaction_hash(unsigned: bytes, signature: bytes) -> bytes:
    return hashlib.sha3_256(unsigned + signature).digest()


def transaction_id(tx_hash: bytes) -> int:
    """The int64 id: the first 8 bytes of the hash, little-endian, signed."""
    return struct.unpack("<q", tx_hash[:8])[0]


@dataclass
class SignedTransaction:
    unsigned: bytes
    digest: bytes
    signature: bytes
    bytes: bytes
    hash: bytes
    payload: dict
    signing_version: int
    genesis_hash: bytes = b""


def sign_transaction(tx_type: int, timestamp: int, sender: KeyPair, recipient: bytes, fee: int, body: bytes,
                     ctx: SigningContext, escrow: Optional[Escrow] = None, message: bytes = b"", version: int = 1) -> SignedTransaction:
    """Build, sign and hash a transaction for the chain of `ctx`; `recipient` is typed bytes or b''.
    NodeAccountError, before anything is signed, when the recipient or the escrow approver is a node's own account."""
    if is_node_account(recipient):
        raise NodeAccountError(NODE_RECEIVES_NOTHING)
    if escrow and is_node_account(escrow.approver_account()):
        raise NodeAccountError(NODE_APPROVES_NO_ESCROW)
    unsigned = unsigned_bytes(tx_type, timestamp, sender.account_bytes, recipient, fee, body, escrow, message, version)
    digest = signing_digest(unsigned, ctx)
    signature = sender.sign_digest(digest)
    full = unsigned + signature
    # 0.6.0 (rule typed_accounts_only): sender and recipient go typed, as signed (the node refuses a bare 32-byte key).
    recipient_json = recipient.hex() if recipient else ""
    payload = {"version": version, "timestamp": timestamp, "sender_account_address": sender.account_bytes.hex(),
               "recipient_account_address": recipient_json, "transaction_type": tx_type, "fee": fee,
               "transaction_body_bytes": body.hex(), "signature": signature.hex()}
    if message:
        payload["message_hex"] = message.hex()
    if escrow:
        payload["escrow"] = escrow.to_payload()
    return SignedTransaction(unsigned, digest, signature, full, hashlib.sha3_256(full).digest(), payload, ctx.version, ctx.genesis_hash)


def send_zbc_body(amount: int) -> bytes:
    return u64(amount)


def approval_escrow_body(approval: int, escrowed_transaction_hash: bytes) -> bytes:
    if len(escrowed_transaction_hash) != 32:
        raise ValueError("Transaction hash must be 64 hex characters (the escrowed transaction's SHA3-256 hash)")
    return struct.pack("<I", approval) + escrowed_transaction_hash
