# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Account addresses: the ZBC_/ZBQ_/ZNK_/ZBS_ text form and every recipient form of spec/addresses.md."""
import hashlib
import re
import struct
from dataclasses import dataclass
from typing import Optional, Tuple

from .encoding import (RIPPLE_ALPHABET, base32_decode, base32_encode, base58_decode, base58check_decode,
                       bech32_decode_plain, bech32_encode_plain, keccak256, segwit_decode, ss58_decode)

ZOOBC, BITCOIN, EMPTY, ESTONIA_EID, ETHEREUM = 0, 1, 2, 3, 4
BITCOIN_P2PKH, BITCOIN_P2SH, BITCOIN_P2WPKH, BITCOIN_P2WSH, BITCOIN_TAPROOT = 5, 6, 7, 8, 9
DATASET, SOLANA, POLKADOT, CARDANO, RIPPLE, TRON, TEZOS = 10, 11, 12, 13, 14, 15, 16
NODE = 17   # a node's own account on a chain with typed node keys (node_key.py)
QUANTUM = 18   # an account that signs with Ed25519 and ML-DSA-44 (addresses.md 2a); these tools pay it, and do not sign for it

TYPE_NAMES = {0: "ZooBC", 1: "Bitcoin", 3: "Estonia eID", 4: "Ethereum", 5: "Bitcoin P2PKH", 6: "Bitcoin P2SH",
              7: "Bitcoin P2WPKH", 8: "Bitcoin P2WSH", 9: "Bitcoin Taproot", 10: "DataSet", 11: "Solana",
              12: "Polkadot", 13: "Cardano", 14: "Ripple", 15: "Tron", 16: "Tezos", 17: "Node",
              18: "Quantum"}
CHAINS = {"zbc": "zbc", "zoobc": "zbc", "btc": "btc", "bitcoin": "btc", "eth": "eth", "ethereum": "eth", "evm": "eth",
          "sol": "sol", "solana": "sol", "dot": "dot", "polkadot": "dot", "substrate": "dot", "ada": "ada", "cardano": "ada",
          "xrp": "xrp", "ripple": "xrp", "trx": "trx", "tron": "trx", "xtz": "xtz", "tezos": "xtz", "zbs": "zbs", "dataset": "zbs"}
_HEX = re.compile(r"[0-9a-fA-F]*\Z")   # \Z, not $: 63 characters and a line end are no 64 hex


def is_hex(s: str, length: Optional[int] = None) -> bool:
    return bool(_HEX.match(s)) and len(s) % 2 == 0 and (length is None or len(s) == length)


def account_type_name(t: int) -> str:
    return TYPE_NAMES.get(t, "type %d" % t)


def payload_length(t: int) -> int:
    """Payload length by account type, as the node parses an envelope."""
    if t in (1, 4, 5, 6, 7, 14, 15, 16):
        return 20
    return 28 if t == 13 else 32


def typed_address(t: int, payload: bytes) -> bytes:
    return struct.pack("<i", t) + payload


def _checksum(payload: bytes, prefix: str) -> bytes:
    """SHA3-256(payload || prefix)[:3]; of a ZBQ_ text the four type bytes 12000000 come first (addresses.md 2a)."""
    return hashlib.sha3_256((typed_address(QUANTUM, payload) if prefix == "ZBQ" else payload) + prefix.encode()).digest()[:3]


def encode_zbc_address(payload: bytes, prefix: str = "ZBC") -> str:
    """PREFIX_ + base32(payload || checksum) in seven groups of eight."""
    if len(payload) != 32 or len(prefix) != 3:
        raise ValueError("address payload must be 32 bytes and the prefix 3 characters")
    b32 = base32_encode(payload + _checksum(payload, prefix))
    return prefix + "".join("_" + b32[8 * i:8 * i + 8] for i in range(7))


def zbc_significant(text: str) -> str:
    """The 59 significant characters of a ZooBC address: separators (_ -) and whitespace dropped, upper case (addresses.md 2)."""
    return "".join(c for c in text if c not in "_-" and not c.isspace()).upper()


def decode_zbc_address(text: str) -> Optional[Tuple[str, bytes]]:
    """(upper-case prefix, 32-byte payload) of a ZooBC address in any spelling, or None."""
    norm = zbc_significant(text)
    if len(norm) < 3:
        return None
    prefix, body = norm[:3], norm[3:]
    if len(body) != 56:
        return None
    try:
        raw = base32_decode(body)
    except (ValueError, TypeError):
        return None
    if len(raw) != 35:
        return None
    payload = raw[:32]
    if _checksum(payload, prefix) != raw[32:]:
        return None
    return prefix, payload


# The chain each account type is written in: a --chain btc/ada/xrp/trx/xtz reading must agree with it.
CHAIN_OF_TYPE = {0: "zbc", 18: "zbc", 10: "zbs", 1: "btc", 5: "btc", 6: "btc", 7: "btc", 8: "btc", 9: "btc", 4: "eth", 11: "sol", 12: "dot",
                 13: "ada", 14: "xrp", 15: "trx", 16: "xtz"}
CHAIN_NAMES = {"btc": "Bitcoin", "ada": "Cardano", "xrp": "Ripple", "trx": "Tron", "xtz": "Tezos"}


@dataclass
class ParsedAddress:
    type: int
    payload: bytes
    display: str
    note: str = ""   # how the text was read, when that is not obvious (a Cardano base address)

    @property
    def bytes(self) -> bytes:
        return typed_address(self.type, self.payload)

    @property
    def type_name(self) -> str:
        """The recipient_type the tools print: the account type's name."""
        return account_type_name(self.type)


def _zbc_form(a: str) -> ParsedAddress:
    d = decode_zbc_address(a)
    if d is None:
        raise ValueError("invalid ZooBC address checksum")
    return ParsedAddress({"ZBS": DATASET, "ZBQ": QUANTUM}.get(d[0], ZOOBC), d[1], a)


def _hex_n(s: str, n: int) -> bool:
    return len(s) == n and bool(_HEX.match(s))


def _hinted(a: str, hint: Optional[str]) -> ParsedAddress:
    """addresses.md 3, step 6: the reading the chain named asks for, or detection."""
    if not a:
        raise ValueError("empty address")
    if hint == "eth":
        h = a[2:] if len(a) > 2 and a[:2] in ("0x", "0X") else a
        if not _hex_n(h, 40):
            raise ValueError("not a 20-byte Ethereum address")
        return ParsedAddress(ETHEREUM, bytes.fromhex(h), a)
    if hint == "sol":
        d = base58_decode(a)
        if d is None or len(d) != 32:
            raise ValueError("not a 32-byte Solana address")
        return ParsedAddress(SOLANA, d, a)
    if hint == "dot":
        ss = ss58_decode(a)
        if ss is None:
            raise ValueError("not a valid SS58 address")
        return ParsedAddress(POLKADOT, ss[1], a)
    if hint in ("zbc", "zbs"):
        return _zbc_form(a)
    # btc, ada, xrp, trx, xtz: detection reads the address; the hint is a check, never a reading
    p = _auto(a)
    if hint and CHAIN_OF_TYPE.get(p.type) != hint:
        raise ValueError("not a %s address: it reads as %s" % (CHAIN_NAMES[hint], account_type_name(p.type)))
    return p


_B32 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


def _looks_zbc(a: str) -> bool:
    """Shape only: PREFIX then a separator, or the bare form: 59 significant characters, ZBC/ZBQ/ZBS prefix, base32 body."""
    if len(a) > 4 and a[3] in "_-":
        return True
    n = zbc_significant(a)
    return len(n) == 59 and n[:3] in ("ZBC", "ZBQ", "ZBS") and all(c in _B32 for c in n[3:])


def _bech32_bitcoin(a: str) -> ParsedAddress:
    d = segwit_decode(a)
    if d is None:
        raise ValueError("invalid Bitcoin bech32 address")
    _, version, prog = d
    if version == 0 and len(prog) == 20:
        return ParsedAddress(BITCOIN_P2WPKH, prog, a)
    if version == 0 and len(prog) == 32:
        return ParsedAddress(BITCOIN_P2WSH, prog, a)
    if version == 1 and len(prog) == 32:
        return ParsedAddress(BITCOIN_TAPROOT, prog, a)
    raise ValueError("unsupported Bitcoin witness program")


def _base58_bitcoin(a: str) -> Optional[ParsedAddress]:
    raw = base58_decode(a)
    if raw is not None and len(raw) == 25:
        body = base58check_decode(a)
        if body is not None and len(body) == 21:
            if body[0] == 0x00:
                return ParsedAddress(BITCOIN_P2PKH, body[1:], a)
            if body[0] == 0x05:
                return ParsedAddress(BITCOIN_P2SH, body[1:], a)
    return None


def cardano_enterprise(key_hash: bytes) -> str:
    """The main network's enterprise address (addr1v...) of a 28-byte payment key hash."""
    return bech32_encode_plain("addr", b"\x61" + key_hash)


def _cardano(a: str) -> ParsedAddress:
    d = bech32_decode_plain(a)
    if d is None or d[0] != "addr" or not d[1]:
        raise ValueError("invalid Cardano address (a typo or a wrong checksum)")
    raw = d[1]
    kind, network = raw[0] >> 4, raw[0] & 0x0F
    if network != 1:
        raise ValueError("a Cardano address of another network than the main network (network id %d)" % network)
    if kind == 6 and len(raw) == 29:
        return ParsedAddress(CARDANO, raw[1:29], a)
    if kind in (0, 2) and len(raw) == 57:
        # a base address (payment key + stake part) is the account of its payment key, written as its enterprise address
        shown = cardano_enterprise(raw[1:29])
        return ParsedAddress(CARDANO, raw[1:29], shown, "%s is read as the account %s (the enterprise address of its payment key)" % (a, shown))
    if kind in (1, 3):
        raise ValueError("a Cardano base address whose payment part is a script: no key signs for it")
    if kind == 4:
        raise ValueError("a Cardano pointer address: give the base (addr1q…) or enterprise (addr1v…) address of the payment key")
    if kind == 5:
        raise ValueError("a Cardano pointer address of a script: no key signs for it")
    if kind == 7:
        raise ValueError("a Cardano enterprise address of a script: no key signs for it")
    if kind in (14, 15):
        raise ValueError("a Cardano reward (stake) address: it holds no payment key, so it names no account")
    raise ValueError("invalid Cardano address (a header or a length no Cardano address has)")


ONE_CASE = ("read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and lower case letters, "
            "and this text is in one case (but for at most one letter), as a mistyped Bitcoin bech32 address is")


def _auto(a: str) -> ParsedAddress:
    """Detection (addresses.md 3, step 7). A text that begins like one form's address and is refused as it goes on to the
    forms below that carry a checksum; the forms without one (Solana, 64 hex) are never tried for such a text."""
    refusal = []
    if len(a) == 42 and a[:2] in ("0x", "0X") and _hex_n(a[2:], 40):
        return ParsedAddress(ETHEREUM, bytes.fromhex(a[2:]), a)
    if _looks_zbc(a):
        return _zbc_form(a)
    if a[:5].lower().startswith(("bc1", "tb1", "bcrt1")):
        try:
            return _bech32_bitcoin(a)
        except ValueError as e:
            refusal.append(str(e))
    if a[0] in "13" and 26 <= len(a) <= 35:
        p = _base58_bitcoin(a)
        if p is not None:
            return p
    low = a[:11].lower()
    decided = len(a) > 5 and a[:5] in ("addr1", "ADDR1")
    cardano_note = ""
    if low.startswith("addr_test1"):
        cardano_note = "a Cardano testnet address: the account is the main network's addr1… address of the same key"
    elif low.startswith(("stake1", "stake_test1")):
        cardano_note = "a Cardano reward (stake) address: it holds no payment key, so it names no account"
    elif not decided and len(a) > 5 and low.startswith("addr1"):
        cardano_note = "invalid Cardano address (a typo or a wrong checksum)"
    if decided:
        try:
            return _cardano(a)
        except ValueError as e:
            refusal.append(str(e))
    if a[0] == "T" and len(a) == 34:
        body = base58check_decode(a)
        if body is not None and len(body) == 21 and body[0] == 0x41:
            return ParsedAddress(TRON, body[1:], a)
        refusal.append("invalid Tron address")
    if a[0] == "r" and 25 <= len(a) <= 35:
        body = base58check_decode(a, RIPPLE_ALPHABET)
        if body is not None and len(body) == 21 and body[0] == 0x00:
            return ParsedAddress(RIPPLE, body[1:], a)
        refusal.append("invalid Ripple address")
    if a.startswith("tz1"):
        body = base58check_decode(a)
        if body is not None and len(body) == 23 and body[:3] == b"\x06\xa1\x9f":
            return ParsedAddress(TEZOS, body[3:], a)
        refusal.append("invalid Tezos address")
    ss = ss58_decode(a)
    if ss is not None and len(ss[1]) == 32:
        return ParsedAddress(POLKADOT, ss[1], a)
    if not refusal and 32 <= len(a) <= 44:
        d = base58_decode(a)
        if d is not None and len(d) == 32:
            lower = sum(1 for c in a if "a" <= c <= "z")
            upper = sum(1 for c in a if "A" <= c <= "Z")
            if min(lower, upper) > 1:
                return ParsedAddress(SOLANA, d, a)
            refusal.append(ONE_CASE)
    if not refusal and _hex_n(a, 64):
        return ParsedAddress(ZOOBC, bytes.fromhex(a), a)
    if refusal:
        raise ValueError("; ".join(refusal))
    raw = base58_decode(a)
    if raw is not None and len(raw) > 40 and raw[:3] == b"\x82\xd8\x18":
        raise ValueError("a Cardano Byron (legacy) address: give the Shelley address (addr1…) of the account")
    if cardano_note:
        raise ValueError(cardano_note)
    raise ValueError("unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos. "
                     "Use --chain to force one.")


def eip55_fails(digits: str) -> bool:
    """Whether 40 hex digits are in mixed case and their EIP-55 checksum does not match. One case only carries no checksum."""
    if not (any("a" <= c <= "f" for c in digits) and any("A" <= c <= "F" for c in digits)):
        return False
    h = keccak256(digits.lower().encode()).hex()
    return any(c.isalpha() and (int(h[i], 16) >= 8) != ("A" <= c <= "F") for i, c in enumerate(digits))


def parse_address(text: str, chain: str = "") -> ParsedAddress:
    """Read an address as spec/addresses.md section 3 says; `chain` names the chain (--chain). A node's name (ZNK_) reads as the
    node's own account, type 17: `parse_account` refuses it. What is refused is refused: there is no second reading."""
    a = text.strip(" \t\r\n")
    hint = CHAINS.get(chain.lower()) if chain else None   # a name that is no chain's is no hint
    zoobc_hint = hint in ("zbc", "zbs")
    if (hint is None or zoobc_hint) and _looks_zbc(a):
        prefix = zbc_significant(a)[:3]
        if prefix == "ZTX":
            raise ValueError("ZTX_ is a transaction id, not an account")
        if prefix == "ZBG":
            raise ValueError("ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address")
        if prefix == "ZBR":
            raise ValueError("ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address")
        if prefix not in ("ZBC", "ZBQ", "ZBS", "ZNK"):
            raise ValueError("the prefix %s_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)" % prefix)
        if prefix == "ZNK":
            p = _hinted(a, hint)
            return ParsedAddress(NODE, p.payload, a) if p.type == ZOOBC else p
    if _hex_n(a, 64):
        if hint == "zbc":
            return ParsedAddress(ZOOBC, bytes.fromhex(a), a)
        if hint is None:
            raise ValueError("64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain is ZooBC "
                             "to pay the account of that key")
    if hint in (None, "eth") and len(a) == 42 and a[:2] in ("0x", "0X") and _hex_n(a[2:], 40) and eip55_fails(a[2:]):
        raise ValueError("the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does not match: "
                         "a character is wrong")
    return _hinted(a, hint)


NODE_NAME = "this is a node's name, not an account: name its owner's ZBC_ account"


# The node's own words for the two places of an envelope where a node's account may not stand (addresses.md 3).
NODE_RECEIVES_NOTHING = "a node's own account (type 17) receives nothing: name its owner's account"
NODE_APPROVES_NO_ESCROW = "a node's own account (type 17) approves no escrow"
_ROLES = {"recipient": NODE_RECEIVES_NOTHING, "new_recipient": NODE_RECEIVES_NOTHING, "receiver": NODE_RECEIVES_NOTHING,
          "proposed_sender": NODE_RECEIVES_NOTHING, "approver": NODE_APPROVES_NO_ESCROW}


class NodeAccountError(ValueError):
    """A node's name, or its account, where another account is asked. The text is shown as it is, without anything before it."""


def is_node_account(account: bytes) -> bool:
    """Whether typed account bytes are a node's own account (type 17)."""
    return account[:4] == struct.pack("<i", NODE)


def parse_account(text: str, chain: str = "", role: str = "") -> ParsedAddress:
    """`parse_address` for text that names an account to pay, to approve or to write into a body: refuses a node's name (ZNK_).

    parse_address reads such a name as the node's own account (type 17), which receives nothing: the chain refuses a
    transfer to it (spec/node-keys.md 5, addresses.md 3). `role`: the parameter it is for; a recipient and an escrow
    approver are refused in the node's own words. NodeAccountError for a node, ValueError for any other text that is no account."""
    if zbc_significant(text).startswith("ZNK"):
        raise NodeAccountError(_ROLES.get(role, NODE_NAME))
    p = parse_address(text, chain)
    if p.type == NODE:
        raise NodeAccountError(_ROLES.get(role, NODE_NAME))
    return p


def parse_key32(text: str) -> bytes:
    """A registry key parameter: 64 hex (optionally 0x) or a ZNK_/ZBG_/ZBR_ text address; 32 bytes. An account's address is none."""
    if len(text) == 66 and text[3] == "_":
        if text[:3].upper() not in ("ZNK", "ZBG", "ZBR"):
            raise ValueError("a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a %s_ address" % text[:3].upper())
        d = decode_zbc_address(text)
        if d is None:
            raise ValueError("invalid address checksum")
        return d[1]
    h = text[2:] if text[:2] in ("0x", "0X") else text
    if not is_hex(h, 64):
        raise ValueError("key must be a 64-hex string or a ZNK_/ZBG_/ZBR_ address")
    return bytes.fromhex(h)
