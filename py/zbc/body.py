# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Parameter validation and the generic body serialiser driven by spec/transactions (encodings of index.json)."""
import re
import struct
from typing import Dict, List, Optional

from .address import NODE_NAME, NodeAccountError, is_hex, parse_account, parse_key32, zbc_significant
from .errors import may_be_a_key, usage
from .keys import KeyPair, key_pair
from .transaction import u64

_LIMITS = {"int64": (-(1 << 63), (1 << 63) - 1), "uint64": (0, (1 << 64) - 1), "uint32": (0, (1 << 32) - 1), "uint8": (0, 255)}


def shown(value: str) -> str:
    """A refused value as an error text repeats it: never one that may be a private key given in the wrong place."""
    if may_be_a_key(value):
        return "a text that may be a private key (not repeated here)"
    return '"%s"' % value


def digits_only(text: str, minus: bool = False) -> bool:
    """A whole number as it is written (cli-contract.md 7): the digits 0 to 9 and nothing else, `minus`: with a minus in front or without.
    No plus sign, no space or line end before or after, no digit of another script: a pattern's \\d takes those digits and its $ stands
    before a last line end too, and int() reads both."""
    return re.fullmatch(r"-?[0-9]+" if minus else r"[0-9]+", text) is not None


def parse_integer(value: str, kind: str, name: str) -> int:
    if not digits_only(value, minus=True):
        raise usage("%s must be a whole number, got %s" % (name, shown(value)))
    v = int(value)
    if value.startswith("-") and kind in ("uint64", "uint32", "uint8"):   # the minus, not the value: -0 too; before the range, which would say less
        raise usage("%s must not be negative, got: %s" % (name, value))
    lo, hi = _LIMITS.get(kind, _LIMITS["int64"])
    if v < lo or v > hi:
        raise usage("%s is out of range for %s" % (name, kind))
    return v


# Split policy (type 54): shares are basis points, 1 = 0.01%. Converted with integer arithmetic —
# never a float — so 29.5 is exactly 2950 here, in every other port, and in the C++ reference.
SPLIT_POLICY_MAX_RECIPIENTS = 10
SPLIT_POLICY_SCALE = 10000


def percent_to_basis_points(pct: str, src: str = "share") -> int:
    int_part, _, frac_part = pct.partition(".")
    if len(frac_part) > 2:
        raise usage("%s: share %s takes at most two decimals" % (src, shown(pct)))
    digits = (int_part or "0") + frac_part.ljust(2, "0")
    if not digits_only(digits):
        raise usage("%s: share %s is not a number" % (src, shown(pct)))
    n = int(digits)
    if n < 1 or n > SPLIT_POLICY_SCALE:
        raise usage("%s: share %s must be between 0.01 and 100" % (src, shown(pct)))
    return n


def split_list(s: str) -> List[str]:
    return [x.strip(" \t") for x in s.split(",") if x.strip(" \t")]   # a line end is no space of a list: the entry is refused with it


def validate_param(p: dict, value: str) -> str:
    kind, name = p["kind"], p["name"]
    size, most = len(value.encode("utf-8", "surrogateescape")), p.get("max_bytes")
    if size < p.get("min_bytes", 0):
        raise usage("%s must not be empty" % name if not size else "%s must be at least %d bytes long" % (name, p["min_bytes"]))
    if most is not None and size > most:
        raise usage("%s must be at most %d bytes long, got %d" % (name, most, size))
    if kind == "privkey":
        keys = split_list(value) if p.get("list") else [value]
        if not keys or not all(is_hex(k, 64) for k in keys):
            raise usage("%s %s" % (name, "must be private keys of 64 hex characters, comma separated" if p.get("list") else "must be 64 hex characters (a 32-byte private key)"))
    elif kind == "address":
        try:
            account = parse_account(value, role=name)
        except NodeAccountError as e:
            raise usage(str(e))
        except ValueError as e:
            raise usage("invalid %s: %s" % (name, e))
        if p.get("zbc_only") and account.bytes[:4] != bytes(4):
            raise usage("invalid %s: a ZooBC account (ZBC_...) is needed here" % name)
    elif kind == "address_list":
        for a in split_list(value):
            try:
                parse_account(a)
            except ValueError as e:
                raise usage("invalid %s entry %s: %s" % (name, a, e))
    elif kind == "split_list":
        for it in split_list(value):   # the shares are read when the body is built; a node's name is refused here
            if zbc_significant(it).startswith("ZNK"):
                raise usage("invalid %s entry %s: %s" % (name, it, NODE_NAME))
    elif kind == "key":
        try:
            parse_key32(value)
        except ValueError as e:
            raise usage("invalid %s: %s" % (name, e))
    elif kind in _LIMITS:
        n = parse_integer(value, kind, name)
        # No number is negative (cli-contract.md 7): the minus is refused, so -0 too. An id may have one: 8 bytes of a hash read with a
        # sign, kind int64 and no `min`.
        if value.startswith("-") and (kind != "int64" or p.get("min", -1) >= 0):
            raise usage("%s must not be negative, got: %s" % (name, value))
        if ("min" in p and n < p["min"]) or ("max" in p and n > p["max"]):
            raise usage("%s must be at least %s" % (name, p["min"]) if "max" not in p else "%s must be between %s and %s" % (name, p.get("min", 0), p["max"]))
        if p.get("not_zero") and n == 0:
            raise usage("%s must not be 0" % name)
        return value
    elif kind == "hex32":
        if not is_hex(value, 64):
            raise usage("%s must be 64 hex characters (32 bytes)" % name)
    elif kind == "hexbytes":
        if not is_hex(value):
            raise usage("%s must be hex" % name)
    return value


def _holds(when: str, params: Dict[str, str]) -> bool:
    m = re.match(r"^(\w+) != (0|'')$", when)
    if not m:
        raise ValueError("unsupported condition " + when)
    v = params.get(m.group(1), "")
    return int(v or "0") != 0 if m.group(2) == "0" else v != ""


def encode_field(f: dict, params: Dict[str, str], sender: KeyPair, files: Optional[Dict[str, bytes]] = None,
                 computed: Optional[Dict[str, bytes]] = None) -> bytes:
    if computed and f["name"] in computed:
        return computed[f["name"]]
    enc, src = f["encoding"], f["from"]
    value = params.get(src, "")
    if f.get("when_zero") and (value == "" or int(value) <= 0):
        value = params.get(f["when_zero"], "0")
    if enc == "u8":
        return bytes([parse_integer(value, "uint8", f["name"])])
    if enc == "u16le":
        n = parse_integer(value, "uint32", f["name"])
        if n > 65535:   # refused, never cut
            raise usage("%s must be between 0 and 65535" % f["name"])
        return struct.pack("<H", n)
    if enc == "u32le":
        return struct.pack("<I", parse_integer(value, "uint32", f["name"]))
    if enc == "u64le":
        return u64(parse_integer(value, "int64", f["name"]))
    if enc == "hex":
        b = bytes.fromhex(value)
        if "size" in f and len(b) != f["size"]:
            raise usage("%s must be %d bytes (%d hex)" % (src, f["size"], 2 * f["size"]))
        return b
    if enc in ("hex16", "str16"):
        b = bytes.fromhex(value) if enc == "hex16" else value.encode()
        if len(b) > 65535:   # refused, never cut
            raise usage("%s is longer than 65535 bytes" % src)
        return struct.pack("<H", len(b)) + b
    if enc == "bytes32":
        b = files[src] if files and src in files else bytes.fromhex(value)
        return struct.pack("<I", len(b)) + b
    if enc == "str8":
        b = value.encode()
        if len(b) > 255:
            raise usage("%s is longer than 255 bytes" % src)
        return bytes([len(b)]) + b
    if enc == "str32":
        b = value.encode()
        return struct.pack("<I", len(b)) + b
    if enc == "address":
        return parse_account(value, role=src).bytes
    if enc == "address32":
        a = parse_account(value, role=src).bytes
        return struct.pack("<I", len(a)) + a
    if enc == "address8":
        a = parse_account(value, role=src).bytes
        return bytes([len(a)]) + a
    if enc == "address_list":
        return b"".join(parse_account(a).bytes for a in split_list(value))
    if enc == "address_list8":
        items = split_list(value)
        if len(items) > 255:
            raise usage("%s: at most 255 entries" % src)
        return bytes([len(items)]) + b"".join(parse_account(a).bytes for a in items)
    if enc == "split_list8":
        items = split_list(value)
        if len(items) == 1 and items[0] in ("clear", "none"):
            items = []
        if len(items) > SPLIT_POLICY_MAX_RECIPIENTS:
            raise usage("%s: at most %d recipients" % (src, SPLIT_POLICY_MAX_RECIPIENTS))
        out = bytes([len(items)])
        total = 0
        for it in items:
            if "=" not in it:
                raise usage("%s: %s is not ADDRESS=PERCENT" % (src, shown(it)))
            addr, pct = it.split("=", 1)
            bp = percent_to_basis_points(pct.strip(" \t"), src)
            total += bp
            a = parse_account(addr.strip(" \t")).bytes
            out += bytes([len(a)]) + a + struct.pack("<H", bp)
        if total > SPLIT_POLICY_SCALE:
            raise usage("%s: shares add up to more than 100%%" % src)
        return out
    if enc == "sender_address":
        return sender.account_bytes
    if enc == "pubkey_of_key":
        if not is_hex(value, 64):
            raise usage("%s must be 64 hex characters (a 32-byte private key)" % src)
        return key_pair(value).public_key
    if enc == "key32":
        return parse_key32(value)
    if enc == "literal":
        return bytes.fromhex(f.get("value", ""))
    if enc == "custom":
        raise ValueError("field %s needs a custom hook" % f["name"])
    raise ValueError("unknown encoding " + enc)


def build_body(spec: dict, params: Dict[str, str], sender: KeyPair, files: Optional[Dict[str, bytes]] = None,
               computed: Optional[Dict[str, bytes]] = None) -> bytes:
    """The whole body of a non-custom transaction; `computed` carries what custom hooks produced."""
    out = b""
    for f in spec["body"]:
        if f.get("when") and not _holds(f["when"], params):
            continue
        out += encode_field(f, params, sender, files, computed)
    return out
