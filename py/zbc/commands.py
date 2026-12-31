# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""The commands of spec/commands.md whose body, recipient or answer a table row cannot say.

`build` makes one transaction's parts; what a node has to say first is asked through the Client given, and offline (no
Client) nothing is asked. The refusals are those of the C++ tools, with their words."""
import hashlib
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import ed25519
from .address import NodeAccountError, is_hex, parse_account
from .api import Client
from .body import parse_integer, shown
from .encoding import read_json
from .errors import INTERNAL, NODE_BUSY, NOT_FOUND, REJECTED, ToolError, longest_hex_run, note_typed, usage, without_typed_keys
from .keys import KeyPair, key_pair
from .transaction import SEND_ZBC, Escrow, SigningContext, u64

SETUP_ACCOUNT_DATASET, REMOVE_ACCOUNT_DATASET = 3, 259


@dataclass
class Built:
    """One transaction's parts. `fee`: what is paid when the caller gave no fee; None = the default fee."""
    type: int
    recipient: bytes
    body: bytes
    extra: Dict[str, Any] = field(default_factory=dict)
    escrow: Optional[Escrow] = None
    fee: Optional[int] = None
    fee_times: int = 1      # the default fee is paid so many times (one per line, payment or voucher)


# ---- what several commands share -------------------------------------------------------------------

def _account(text: str, chain: str, refusal: str, role: str = "") -> bytes:
    """The typed account of an address in any form; a node's name and anything else are a usage error."""
    try:
        return parse_account(text, chain, role).bytes
    except NodeAccountError as e:
        raise usage(str(e))
    except ValueError:
        raise usage(refusal)


def _whole(text: str, name: str, least: int = 0, most: int = (1 << 63) - 1) -> int:
    n = parse_integer(text, "int64", name)
    if text.startswith("-") and least >= 0:   # the minus, not the value: -0 too (cli-contract.md 7)
        raise usage("%s must not be negative, got: %s" % (name, text))
    if n < least or n > most:
        raise usage("%s must be between %d and %d" % (name, least, most))
    return n


def _str8(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def _str16(b: bytes) -> bytes:
    return struct.pack("<H", len(b)) + b


def _str32(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def _printable(s: str) -> bool:
    return all(0x20 <= ord(c) <= 0x7e for c in s)


def _need_genesis(ctx: SigningContext, words: str) -> bytes:
    if ctx.version != 2 or len(ctx.genesis_hash) != 32:
        raise usage(words)
    return ctx.genesis_hash


# ---- small checks of generic commands (spec/commands.md 1) -----------------------------------------

def check_values(command: str, params: Dict[str, str], timestamp: int) -> None:
    """What a row does not say: an order's expiry lies ahead, an on-chain path begins with /, a spending limit has its window."""
    if command in ("swap-create", "order-place", "place-stop-order"):
        expiry = int(params.get("expiry") or "0")
        market = command == "order-place" and int(params.get("flags") or "0") & 1   # a market order never rests: its expiry does nothing
        if expiry != 0 and expiry <= timestamp and not market:
            raise usage("expiry %d is not after the transaction's time %d: it is a Unix time in seconds (for example now + 3600), 0 = until cancelled" % (expiry, timestamp))
    if command in ("dfs-create-file", "dfs-update-file", "dfs-delete-file") and not params["path"].startswith("/"):
        raise usage("path must start with /")
    if command == "set-member-permissions" and int(params.get("spend_limit") or "0") > 0 and int(params.get("period_blocks") or "0") == 0:
        raise usage("period_blocks is required with a spend_limit")


def named_fee(answer: dict, members: Sequence[str], about: str) -> int:
    """The fee a node names for a claim (4.2) or a reply (5): the first of `members` its answer holds, a whole number a fee can be.
    Anything else is no answer, and nothing is signed with it."""
    fee = next((answer[m] for m in members if m in answer), None)
    if not isinstance(fee, int) or isinstance(fee, bool) or not 0 <= fee < 1 << 63:
        raise _no_answer(about)
    return fee


def of_kinds(row: Any, **kinds: type) -> bool:
    """Whether the members of a node's answer are of the kinds the node writes: a text, a whole number of 64 bits, true or false. A member
    that is not there says nothing. What a command signs is read from an answer only when this holds (1)."""
    def fits(x: Any, kind: type) -> bool:
        return type(x) is int and -(1 << 63) <= x < 1 << 63 if kind is int else isinstance(x, kind)
    return isinstance(row, dict) and all(name not in row or fits(row[name], kind) for name, kind in kinds.items())


def _no_answer(about: str) -> ToolError:
    return ToolError(INTERNAL, "the node's answer about the %s is not the expected JSON" % about)


# ---- batches from a file (3) -----------------------------------------------------------------------

BATCH_MAX = {"send-zbc-batch": 25, "transfer-token-batch": 32}
BATCH_MAX_LINES = 10000


@dataclass
class BatchAction:
    line: int
    token: int
    recipient: bytes
    amount: int


def _unquoted(field: str) -> str:
    """A spreadsheet puts double quotes around a field."""
    return field[1:-1] if len(field) > 1 and field[0] == field[-1] == '"' else field


def _blank_breaks_a_key(line: str) -> bool:
    """A blank parts two fields: a private key with a blank in it (pasted from a wrapped line) is two of them, each too short to be known
    as one. True when the line holds a run of 48 or more hex characters that only its blanks and tabs break."""
    return longest_hex_run(re.sub(r"[ \t]", "", line)) > longest_hex_run(line)


def read_batch(command: str, name: str, content: bytes, chain: str = "") -> List[BatchAction]:
    """Every line of the file, checked: a bad line is a usage error that names it, and nothing is sent. A line counts as typed: what may be
    a key in it, in whatever column, is not repeated."""
    tokens = command == "transfer-token-batch"
    form = "expected " + ("token_id,recipient,amount" if tokens else "recipient,amount")
    acts: List[BatchAction] = []
    if content.startswith(b"\xef\xbb\xbf"):   # a spreadsheet's byte-order mark
        content = content[3:]
    for n, raw in enumerate(content.decode("utf-8", "replace").split("\n"), 1):
        line = raw[:-1] if raw.endswith("\r") else raw
        line = line.lstrip(" \t")
        if not line or line[0] == "#":
            continue
        note_typed(line)
        f = [_unquoted(x) for x in re.split(r"[,\t ]", line) if x]
        try:
            if len(f) != (3 if tokens else 2):
                raise usage("%s (%d fields given)" % (form, len(f)))
            token = parse_integer(f[0], "int64", "token_id") if tokens else 0
            if tokens and token == 0:
                raise usage("token_id 0 is ZBC: use send-zbc-batch")
            to = f[1] if tokens else f[0]
            recipient = _account(to, chain, "invalid recipient " + to, "recipient")
            amount = _whole(f[-1], "amount")
            if amount <= 0:
                raise usage("amount must be > 0")
        except ToolError as e:
            why = without_typed_keys(e.message)
            if _blank_breaks_a_key(line):
                why = form + ("; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, "
                              "which may be a private key")
            raise usage("%s line %d: %s" % (name, n, why))
        acts.append(BatchAction(n, token, recipient, amount))
        if len(acts) > BATCH_MAX_LINES:
            raise usage("%s: more than %d lines; split the file" % (name, BATCH_MAX_LINES))
    if not acts:
        raise usage("%s: no %s in the file" % (name, "transfers" if tokens else "payments"))
    return acts


def batch_body(command: str, acts: List[BatchAction]) -> bytes:
    out = struct.pack("<H", len(acts))
    for a in acts:
        out += (u64(a.token) if command == "transfer-token-batch" else b"") + _str8(a.recipient) + u64(a.amount)
    return out


# ---- vouchers (4) ---------------------------------------------------------------------------------

VOUCHER_MIN_AMOUNT = 10000000
VOUCHER_CREATE, VOUCHER_CLAIM = 63, 64


def voucher_qr(genesis_hash: bytes, seed: bytes) -> str:
    """A voucher's QR text. Whoever holds it can claim the voucher: it is a private key."""
    return ("ZBCV1:%s:%s" % (genesis_hash[:4].hex(), seed.hex())).upper()


def parse_voucher_qr(text: str) -> Tuple[str, bytes]:
    """(the first 8 hex digits of the voucher's chain, the claim key's seed); a usage error that repeats nothing of the text."""
    m = re.fullmatch(r"zbcv1:([0-9a-f]{8}):([0-9a-f]{64})", text.lower())
    if not m:
        raise usage("not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)")
    return m.group(1), bytes.fromhex(m.group(2))


def voucher_create_body(lifetime_blocks: int, token_id: int, entries: List[Tuple[bytes, int]]) -> bytes:
    """`entries`: each voucher's claim key (32 bytes, public) and amount."""
    out = struct.pack("<IH", lifetime_blocks, len(entries)) + (u64(token_id) if token_id else b"")
    return out + b"".join(key + u64(amount) for key, amount in entries)


def check_voucher_amount(amount: int, token_id: int) -> None:
    if token_id != 0 and amount <= 0:
        raise usage("amount: a token voucher holds at least one step of its token")
    if token_id == 0 and amount < VOUCHER_MIN_AMOUNT:
        raise usage("amount: a voucher holds at least %d units (0.1 ZBC)" % VOUCHER_MIN_AMOUNT)


def open_vouchers(client: Client, claim_key: bytes, create_tx_id: str = "") -> List[dict]:
    """The vouchers under a claim key a claim can be sent for now, in the node's order (open ones come first)."""
    found: List[dict] = []
    why, listed, cursor = "", 0, ""
    for _ in range(100):
        status, j = client.get_json("/api/v1/vouchers/%s?limit=1000%s" % (claim_key.hex(), "&cursor=" + cursor if cursor else ""))
        if status == 404:
            raise ToolError(NOT_FOUND, "no voucher is held under this claim key (never made, or finished and forgotten)")
        if status != 200:
            raise ToolError(NODE_BUSY if status >= 500 else REJECTED, "the node answered HTTP %d for the voucher" % status)
        if not isinstance(j, dict) or not isinstance(j.get("vouchers"), list):
            raise _no_answer("voucher")
        past_open = False
        for c in j["vouchers"]:
            if not of_kinds(c, create_tx_id=str, status=str, why_not=str, claimable=bool, blocks_left=int, amount=int, claim_yield=int):
                raise _no_answer("voucher")
            try:
                parse_integer(c.get("create_tx_id", ""), "int64", "create_tx_id")
            except ToolError:
                raise _no_answer("voucher")
            listed += 1
            if not (c.get("status") == "open" and c.get("blocks_left", 0) > 0):
                past_open = True
            if create_tx_id and c["create_tx_id"] != create_tx_id:
                continue
            if c.get("claimable"):
                found.append(c)
            elif not why:
                why = c.get("why_not") or c.get("status") or "not claimable"
        if not isinstance(j.get("next_cursor"), str) or (found if create_tx_id else past_open):
            break
        cursor = j["next_cursor"]
        if not re.fullmatch(r"[0-9a-f.\-]*", cursor):
            raise ToolError(INTERNAL, "the node's page cursor is not the expected text")
    if not found:
        if create_tx_id:
            raise ToolError(REJECTED, "the voucher cannot be claimed now: " + (why or "no voucher of that creation under this key"))
        raise ToolError(REJECTED, "no voucher under this claim key can be claimed now (%d listed%s)" % (listed, "; the first: " + why if why else ""))
    return found


# ---- sender lists and blocking lines (10, 11) ------------------------------------------------------

def sender_entry(genesis_hash: bytes, holder: bytes, sender: bytes) -> bytes:
    """The hash that stands for `sender` on the lists of `holder`, on one chain only."""
    return hashlib.sha3_256(b"ZBC-SENDERS-1" + genesis_hash + _str8(holder) + _str8(sender)).digest()


ENTRY_NEEDS_CHAIN = "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)"
_ENTRY = re.compile(r"[0-9a-f]{64}")


def answered_rows(page: Any, name: str, **kinds: type) -> List[dict]:
    """The rows of one page of a list: objects whose members are of these kinds (null, or not there: no rows)."""
    rows = page.get(name) if isinstance(page, dict) else 0
    rows = [] if rows is None else rows
    if not isinstance(rows, list) or not all(of_kinds(row, **kinds) for row in rows):
        raise _no_answer("list")
    return rows


def answered_holder(answer: dict, name: str) -> bytes:
    """The account a node's answer names as the holder of a list, in hex. An entry made for another holder does nothing and looks as if it did."""
    holder = answer.get(name)
    if not isinstance(holder, str) or not holder or not is_hex(holder) or len(holder) > 510:   # its length is one byte in the entry's hash
        raise _no_answer("list")
    return bytes.fromhex(holder)


def list_holder(v: Dict[str, str], sender: KeyPair, chain: str, client: Optional[Client]) -> bytes:
    """Whose list the key writes: --holder, else the node's answer for the key's account (its group for a member), else its own."""
    if "--holder" in v:
        return _account(v["--holder"], chain, "--holder is not an address")
    if client is None:
        return sender.account_bytes
    me = sender.account_bytes.hex()
    answer = client.get_or_raise("/api/v1/sender-list/entry?holder=%s&sender=%s" % (me, me))
    return answered_holder(answer, "list_holder") if "list_holder" in answer else sender.account_bytes


def _sender_list(command: str, v: Dict[str, str], sender: KeyPair, ctx: SigningContext, chain: str, client: Optional[Client]) -> Built:
    if command == "sender-list-mode":
        mode = v["mode"]
        if mode not in ("accept", "refuse", "off"):
            raise usage("the mode is accept, refuse or off")
        off = mode == "off"
        body = _str32(b"senders:mode") + _str32(b"" if off else mode.encode())
        return Built(REMOVE_ACCOUNT_DATASET if off else SETUP_ACCOUNT_DATASET, b"", body, {"property": "senders:mode", "mode": mode})
    which, who = v["list"], v["sender"]
    if which not in ("accept", "refuse"):
        raise usage("the list is accept or refuse")
    extra: Dict[str, Any] = {"list": which}
    if command == "sender-list-remove" and _ENTRY.fullmatch(who):
        entry = who
    else:
        account = _account(who, chain, "not an address (any format the chain holds), nor a 64-hex entry: " + who)
        holder = list_holder(v, sender, chain, client)
        entry = sender_entry(_need_genesis(ctx, ENTRY_NEEDS_CHAIN), holder, account).hex()
        extra["holder"] = holder.hex()
    prop = "senders:%s:%s" % (which, entry)
    extra.update(entry=entry, property=prop)
    return Built(SETUP_ACCOUNT_DATASET if command == "sender-list-add" else REMOVE_ACCOUNT_DATASET, b"", _str32(prop.encode()) + _str32(b""), extra)


BLOCK_KINDS = ("everything", "funds", "tokens", "messages", "games", "trading", "records", "escrows", "requests", "nodes", "bridge", "governance")
BLOCK_MAX_LINES = 32
SET_BLOCK_LINES = 66


def _block_lines(command: str, v: Dict[str, str], sender: KeyPair, ctx: SigningContext, chain: str, client: Optional[Client]) -> Built:
    setting, holder = command == "block-set", None
    lines: List[Tuple[int, int, int, bytes]] = []
    about = []
    for part in v["lines"].split(","):
        w = part.split()
        if not w:
            continue
        if setting:
            if len(w) != 3 or w[0] not in ("block", "allow"):
                raise usage('a line is "block|allow <kind|everything> <everybody|me|address>": ' + part)
            op, op_name = (1 if w[0] == "block" else 2), w[0]
            w = w[1:]
        else:
            if len(w) != 2:
                raise usage('a removal is "<kind|everything> <everybody|me|address|64-hex entry>": ' + part)
            op, op_name = 0, "remove"
        kind_name, who = w
        if kind_name not in BLOCK_KINDS:
            raise usage("the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: " + kind_name)
        code, entry, text = 2, b"", ""
        if who == "everybody":
            code, text = 0, "*"
        elif who == "me":
            code, text = 1, "me"
        elif not setting and _ENTRY.fullmatch(who):
            entry = bytes.fromhex(who)
        else:
            account = _account(who, chain, "not everybody, me, an address (any format the chain holds)%s: %s" % ("" if setting else " nor a 64-hex entry", who))
            holder = holder if holder is not None else list_holder(v, sender, chain, client)
            entry = sender_entry(_need_genesis(ctx, ENTRY_NEEDS_CHAIN), holder, account)
        about.append({"op": op_name, "kind": kind_name, "property": "block:%s:%s" % (kind_name, text or entry.hex())})
        lines.append((op, BLOCK_KINDS.index(kind_name), code, entry))

    def refuse(why: str) -> ToolError:
        return usage("SetBlockLines: %s (rule block_lines)" % why)
    if not 1 <= len(lines) <= BLOCK_MAX_LINES:
        raise refuse("a body carries 1 to %d lines, not %d" % (BLOCK_MAX_LINES, len(lines)))
    for i, (op, kind, code, entry) in enumerate(lines):
        if code == 1 and kind == 0:
            raise refuse("line %d: an account cannot block itself from sending everything" % i)
        if code == 1 and op == 2:
            raise refuse("line %d: a line about the account's own sending only blocks" % i)
        if (kind, code, entry) in [x[1:] for x in lines[:i]]:
            raise refuse("line %d: the body already names this line" % i)
    body = bytes([len(lines)]) + b"".join(bytes([op, kind, code]) + entry for op, kind, code, entry in lines)
    return Built(SET_BLOCK_LINES, b"", body, {"lines": about}, fee_times=len(lines))


# ---- escrow requests (6) ---------------------------------------------------------------------------

DECLINE_REASON_MAX = 512


def _typed(who: bytes) -> bytes:
    return bytes(4) + who if len(who) == 32 else who   # a bare legacy key is the ZBC account with that key


def _hex(value: Any) -> bytes:
    return bytes.fromhex(value) if isinstance(value, str) and is_hex(value) else b""


def _counterparty(client: Client, target_id: int, target: str, me: bytes) -> bytes:
    """The other side of a decline, read from the node: an open request's row, else the sender of the transaction named."""
    ask = ("name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)" if target == "escrow" else
           "name the counterparty as the 5th argument: the requester's address, the account that sent escrow request %d (its requester_address on "
           "/api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told" % target_id)
    if target == "request":
        status, j = client.get_json("/api/v1/escrow_requests?address=" + me.hex(), quiet=True)
        for row in (j.get("escrow_requests") if status == 200 and isinstance(j, dict) and isinstance(j.get("escrow_requests"), list) else []):
            if isinstance(row, dict) and row.get("id_str") == str(target_id) and len(_typed(_hex(row.get("requester_address")))) == 36:
                return _typed(_hex(row["requester_address"]))
    status, j = client.get_json("/api/v1/transactions/%d" % target_id, quiet=True)
    if status == 0:
        raise usage("cannot reach the node at %s to read %s %d (who to tell): %s" % (client.api, target, target_id, ask))
    if status != 200:
        raise usage("the node lists no open escrow request %d of yours and answered HTTP %d for its transaction (a node keeps a transaction for about a day): %s" % (target_id, status, ask))
    if not isinstance(j, dict) or "sender_account_address" not in j or (target == "request" and j.get("transaction_type") != 260):
        raise usage("transaction %d on the node is not %s: %s" % (target_id, "an escrowed transaction" if target == "escrow" else "an escrow request", ask))
    who = _typed(_hex(j["sender_account_address"]))
    if len(who) != 36:
        raise usage("the node's transaction %d names no sender: %s" % (target_id, ask))
    return who


def _refuses_escrow(client: Client, who: bytes) -> bool:
    status, j = client.get_json("/api/v1/accounts/" + who.hex(), quiet=True)
    policy = j.get("transact_policy") if status == 200 and isinstance(j, dict) else 0
    return isinstance(policy, int) and not isinstance(policy, bool) and policy >> 5 & 1 == 1


def _decline(v: Dict[str, str], sender: KeyPair, chain: str, client: Optional[Client]) -> Built:
    target_id = parse_integer(v["target_id"], "int64", "target_id")
    reason, target, who = v.get("reason", "").encode(), v.get("target") or "request", v.get("counterparty", "")
    if target not in ("request", "escrow"):
        raise usage("target must be 'request' or 'escrow'")
    if len(reason) > DECLINE_REASON_MAX:
        raise usage("reason is longer than %d bytes" % DECLINE_REASON_MAX)
    body = u64(target_id) + _str16(reason) + (b"\x01" if target == "escrow" else b"")
    recipient, note = b"", ""
    if who == "-":
        note = "left empty on purpose: the other side is not told"
    elif who:
        recipient = _account(who, chain, "invalid counterparty address", "recipient")
    elif client is None:
        note = "--offline: the other side is not told; name it as the counterparty to tell it"
    else:
        recipient = _counterparty(client, target_id, target, sender.account_bytes)
        if _refuses_escrow(client, recipient):
            recipient, note = b"", ("left empty: %s refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused" % recipient.hex())
    extra: Dict[str, Any] = {"target_id": str(target_id), "target": target, "recipient": recipient.hex()}
    if note:
        extra["recipient_note"] = note
    return Built(516, recipient, body, extra)


def _fund_request(v: Dict[str, str], sender: KeyPair, client: Optional[Client], escrow_given: bool) -> Built:
    request_id, me = parse_integer(v["request_id"], "int64", "request_id"), sender.address
    if escrow_given:
        raise usage("--escrow-* options are not used: the request fixes the escrow terms")
    route = "/api/v1/escrow_requests?address=" + me
    if "--request" in v:   # the node's answer, or one row of it, saved to a file
        name = v["--request"]
        try:
            with open(name, "rb") as fh:
                j = read_json(fh.read().decode("utf-8"))
        except OSError:
            raise usage("--request: cannot read " + name)
        except ValueError:
            j = None
        if isinstance(j, dict) and "escrow_requests" not in j:
            j = {"escrow_requests": [j]}
        elif isinstance(j, list):
            j = {"escrow_requests": j}
        if not isinstance(j, dict) or not isinstance(j.get("escrow_requests"), list):
            raise usage("--request: %s holds no escrow request (GET %s)" % (name, route))
    elif client is None:
        raise usage("fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET %s (or run it without --offline)" % route)
    else:
        status, j = client.get_json(route)
        if status != 200:
            raise ToolError(NODE_BUSY if status >= 500 else REJECTED, "the node answered HTTP %d for the escrow requests" % status)
        if not isinstance(j, dict) or not isinstance(j.get("escrow_requests"), list):
            raise ToolError(INTERNAL, "unexpected escrow_requests answer from the node")
    row = next((r for r in j["escrow_requests"] if isinstance(r, dict) and r.get("id_str") == str(request_id)), None)
    if row is None:
        raise ToolError(NOT_FOUND, "no escrow request %d names %s as the payer" % (request_id, me))
    incomplete = ToolError(INTERNAL, "the node's escrow request %d is incomplete" % request_id)
    if not of_kinds(row, status_name=str, requester_address=str, approver_address=str, proposed_amount=int, commission=int, timeout=int, instruction_hex=str, instruction=str):
        raise incomplete
    if row.get("status_name") != "pending":
        raise ToolError(REJECTED, "escrow request %d is %s, not pending" % (request_id, row.get("status_name") or ""))
    requester, approver = _typed(_hex(row.get("requester_address"))), _hex(row.get("approver_address"))
    amount, commission, timeout, sealed = row.get("proposed_amount", 0), row.get("commission", 0), row.get("timeout", 0), row.get("instruction_hex", "")
    if not requester or not approver or amount <= 0 or commission < 0 or timeout < 0 or (sealed and not is_hex(sealed)):
        raise incomplete
    try:
        instruction = bytes.fromhex(sealed).decode("utf-8") if sealed else row.get("instruction", "")
    except UnicodeDecodeError:   # a payload cannot carry it
        raise incomplete
    escrow = Escrow("", commission, timeout, instruction, approver_bytes=approver, escrow_request_id=request_id)
    return Built(SEND_ZBC, requester, u64(amount), {"escrow_request_id": str(request_id), "amount": amount, "requester": row["requester_address"]}, escrow)


# ---- an escrow approved by a fact (7) ----------------------------------------------------------------

def _escrow_fact(v: Dict[str, str], chain: str) -> Built:
    def refuse(why: str) -> ToolError:
        return usage("ApproveEscrowWhen: " + why)
    escrow_hash, until = bytes.fromhex(v["escrow_hash"]), parse_integer(v["until_height"], "uint32", "until_height")
    fact, a, b, c, d = v["fact"], v["a"], v.get("b", ""), v.get("c", ""), v.get("d", "")
    if fact == "height":
        code, height = 1, _whole(a, "height", most=(1 << 32) - 1)
        fields = struct.pack("<I", height)
    elif fact == "event":
        code, fields = 2, b""
    elif fact == "app":
        code, fields = 3, u64(parse_integer(a, "int64", "app_id")) + _str8(_account(b, chain, "invalid winner") if b else b"")
    elif fact == "payment":
        code, token = 4, parse_integer(a, "int64", "token_id")
        least = _whole(b, "b")
        fields = u64(token) + u64(least) + _str8(_account(c, chain, "invalid payer")) + _str8(_account(d, chain, "invalid payee"))
    elif fact == "escrow":
        code = 5
        if not is_hex(a, 64):
            raise usage("the other escrow's hash must be 64 hex characters")
        fields = bytes.fromhex(a)
    else:
        raise usage("fact must be height, event, app, payment or escrow")
    if until == 0:
        raise refuse("until_height is the last block the trigger waits in, above 0")
    if fact == "height" and height == 0:
        raise refuse("fact 1 names a height above 0")
    if fact == "event":
        event_id, value = a.encode(), b.encode()
        if not 1 <= len(event_id) <= 128:
            raise refuse("fact 2: the event id is 1 to 128 bytes")
        if len(value) > 128:
            raise refuse("fact 2: the value is at most 128 bytes")
        if not (_printable(a) and _printable(b)):
            raise refuse("fact 2: the event id and the value are printable ASCII (0x20-0x7e)")
        fields = _str8(event_id) + _str8(value)
    if fact == "payment" and least == 0:
        raise refuse("fact 4: the payment's least amount is above 0")
    if fact == "escrow" and fields == escrow_hash:
        raise refuse("fact 5 names another escrow, not this one")
    body = escrow_hash + struct.pack("<I", until) + bytes([code]) + fields
    return Built(68, b"", body, {"escrow_hash": v["escrow_hash"], "until_height": until, "fact": fact, "body_hex": body.hex()})


# ---- an outside source (8) -------------------------------------------------------------------------

_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def source_host(url: str) -> str:
    """The host a source's URL names, or '' when the URL is not one the chain takes."""
    if not url.startswith("https://"):
        return ""
    host, slash, path = url[8:].partition("/")
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels) or re.fullmatch(r"[0-9]+", labels[-1]):
        return ""
    return "" if any(not 0x20 < ord(c) <= 0x7e or c in "#\\" for c in path) else host


def _outside_source(v: Dict[str, str]) -> Built:
    def refuse(why: str) -> ToolError:
        return usage("DeclareSource: " + why)
    url, pointer = v["url"], v["pointer"]
    first, interval, rounds = (parse_integer(v[k], "uint32", k) for k in ("first_height", "interval", "rounds"))
    if rounds > 65535:
        raise usage("rounds must be between 1 and 1000")
    decimals = parse_integer(v.get("decimals") or "0", "uint8", "decimals")
    if v["form"] not in ("number", "text"):
        raise usage("form must be number or text")
    if not 1 <= len(url.encode()) <= 256:
        raise refuse("the URL is 1 to 256 bytes")
    if not source_host(url):
        raise refuse("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, "
                     "no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'")
    if len(pointer.encode()) > 128:
        raise refuse("the JSON pointer is at most 128 bytes")
    if not _printable(pointer) or (pointer and pointer[0] != "/"):
        raise refuse("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII")
    if not 1 <= rounds <= 1000:
        raise refuse("rounds is 1 to 1000")
    if first == 0:
        raise refuse("the first round's height is above 0")
    if rounds == 1 and interval != 0:
        raise refuse("one round has interval 0")
    if rounds > 1 and interval < 4:
        raise refuse("the rounds are at least 4 blocks apart")
    if first + interval * (rounds - 1) > 0xFFFFFFFF:
        raise refuse("the last round's height does not fit 4 bytes")
    if v["form"] == "number" and decimals > 18:
        raise refuse("a number is rounded to 0 to 18 decimals")
    if v["form"] == "text" and decimals != 0:
        raise refuse("a text source has decimals 0")
    body = (_str16(url.encode()) + _str8(pointer.encode()) + struct.pack("<IIH", first, interval, rounds) + bytes([0 if v["form"] == "number" else 1, decimals]))
    return Built(69, b"", body, {"url": url, "pointer": pointer, "first_height": first, "interval": interval, "rounds": rounds, "form": v["form"],
                                 "decimals": decimals, "body_hex": body.hex()})


# ---- account groups (9) ----------------------------------------------------------------------------

GROUP_CONSENT = {"link-account": ("member", b"ZBC-GROUP-LINK", 55), "transfer-group-control": ("new_controller", b"ZBC-GROUP-CONTROL", 58)}


def group_consent_digest(tag: bytes, genesis_hash: bytes, controller: bytes, second: bytes, valid_until_height: int, link_seq: int) -> bytes:
    """What the address that joins a group, or takes its control, signs."""
    return hashlib.sha3_256(tag + genesis_hash + _str8(controller) + _str8(second) + struct.pack("<II", valid_until_height, link_seq)).digest()


def _group_consent(command: str, v: Dict[str, str], sender: KeyPair, ctx: SigningContext) -> Built:
    who, tag, tx_type = GROUP_CONSENT[command]
    other = key_pair(v[who + "_privkey"])
    until, seq = parse_integer(v["valid_until_height"], "uint32", "valid_until_height"), parse_integer(v.get("link_seq") or "0", "uint32", "link_seq")
    genesis = _need_genesis(ctx, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
    signature = ed25519.sign(group_consent_digest(tag, genesis, sender.account_bytes, other.account_bytes, until, seq), other.seed)
    body = b"\x01" + _str8(other.account_bytes) + struct.pack("<II", until, seq) + b"\x00" + _str16(signature)
    return Built(tx_type, b"", body, {who: other.address, "valid_until_height": until, "link_seq": seq})


# ---- the rest --------------------------------------------------------------------------------------

POLICY_CATEGORIES = ("payments", "apps", "tokens", "exchange", "data", "escrow", "node", "bridge", "governance")


def _transact_policy(v: Dict[str, str]) -> Built:
    mask, refused = 0, []
    for c in (x.strip(" \t") for x in v["categories"].split(",")):
        if c in ("", "none", "0"):
            continue
        if c not in POLICY_CATEGORIES:
            raise usage("unknown category '%s' (%s)" % (c, ",".join(POLICY_CATEGORIES)))
        mask |= 1 << POLICY_CATEGORIES.index(c)
        refused.append(c)
    return Built(50, b"", struct.pack("<H", mask), {"mask": mask, "refused": refused})


def _allowance_reply(v: Dict[str, str], client: Optional[Client], message_bytes: int, fee_given: bool) -> Built:
    offer = parse_integer(v["offer_tx_id"], "int64", "offer_tx_id")
    if client is None:
        raise usage("allowance-reply asks the node for the allowance; it does not run --offline")
    status, a = client.get_json("/api/v1/allowances/%d?message_bytes=%d" % (offer, message_bytes))
    if status == 404:
        raise ToolError(NOT_FOUND, "no reply allowance of this offer (never offered, or finished and forgotten)")
    if status != 200:
        raise ToolError(NODE_BUSY if status >= 500 else REJECTED, "the node answered HTTP %d for the allowance" % status)
    if not of_kinds(a, giver=str, can_reply=bool, why_not=str, left=int, replies_left=int) or not _hex(a.get("giver")):
        raise _no_answer("allowance")
    if not a.get("can_reply"):
        raise ToolError(REJECTED, "the allowance cannot pay a reply now: %s" % (a.get("why_not") or "unknown"))
    return Built(71, _hex(a["giver"]), u64(offer), {"offer_tx_id": str(offer), "left": a.get("left", 0), "replies_left": a.get("replies_left", 0)},
                 fee=None if fee_given else named_fee(a, ("reply_minimum_fee",), "allowance"))   # a fee the caller gave stands: the node's is not looked at


# The labels of `custom` this module builds; a port's list. batch, voucher_create and voucher_claim have their own run (cli.py).
CUSTOM = ("send_message", "sender_list", "block_lines", "transact_policy", "decline", "fund_escrow_request", "escrow_fact", "outside_source", "group_consent", "allowance_reply")


def build(spec: dict, v: Dict[str, str], sender: KeyPair, ctx: SigningContext, chain: str = "", client: Optional[Client] = None,
          message_bytes: int = 0, escrow_given: bool = False, fee_given: bool = False) -> Built:
    """The parts of one transaction whose description has a `custom` label of CUSTOM. `client` None: nothing is asked of a node."""
    label, command = spec["custom"], spec["command"]
    if label == "send_message":
        if message_bytes == 0:
            raise usage("send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)")
        return Built(0, _account(v["recipient"], chain, "invalid recipient address: " + shown(v["recipient"]), "recipient"), b"")
    if label == "sender_list":
        return _sender_list(command, v, sender, ctx, chain, client)
    if label == "block_lines":
        return _block_lines(command, v, sender, ctx, chain, client)
    if label == "transact_policy":
        return _transact_policy(v)
    if label == "decline":
        return _decline(v, sender, chain, client)
    if label == "fund_escrow_request":
        return _fund_request(v, sender, client, escrow_given)
    if label == "escrow_fact":
        return _escrow_fact(v, chain)
    if label == "outside_source":
        return _outside_source(v)
    if label == "group_consent":
        return _group_consent(command, v, sender, ctx)
    if label == "allowance_reply":
        return _allowance_reply(v, client, message_bytes, fee_given)
    raise ValueError("no builder for " + command)
