# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""The commands that send no transaction (spec/helpers.json; what each does: spec/commands.md 12)."""
import hashlib
import json
import re
import time
from typing import Any, Callable, Dict, List, Tuple

from . import ed25519
from .address import is_hex, parse_account, parse_key32
from .api import Client
from .body import encode_field
from .commands import ENTRY_NEEDS_CHAIN, _account, _need_genesis, answered_holder, answered_rows, sender_entry
from ._commands import COMMAND_BY_NAME
from .custom import REGISTRY_KEY_PROOF, registry_key_proof_message
from .encoding import read_json
from .errors import NODE_BUSY, NOT_FOUND, OK, REJECTED, VERIFY_FAILED, error_class, usage
from .keys import key_pair
from .message import public_key_of_address
from .transaction import SigningContext, u64

Answer = Tuple[int, dict, str]      # exit code, the JSON answer, the text of --verbose


def _two(v: Dict[str, str], a: str, b: str, chain: str) -> Tuple[bytes, bytes]:
    return _account(v[a], chain, "not an address: " + v[a]), _account(v[b], chain, "not an address: " + v[b])


def _entry(command: str, v: Dict[str, str], ctx: SigningContext, chain: str, holder: bytes, sender: bytes) -> Answer:
    genesis = _need_genesis(ctx, ENTRY_NEEDS_CHAIN)
    entry = sender_entry(genesis, holder, sender).hex()
    out = {"holder": holder.hex(), "sender": sender.hex(), "genesis_hash": genesis.hex(), "entry": entry}
    if command == "block-entry":
        out["property"] = "block:funds:" + entry
        return OK, out, "Entry:    %s\nProperty: block:<kind>:%s\n" % (entry, entry)
    out.update(accept_property="senders:accept:" + entry, refuse_property="senders:refuse:" + entry)
    return OK, out, "Entry:   %s\nAccept:  %s\nRefuse:  %s\n" % (entry, out["accept_property"], out["refuse_property"])


def _check(command: str, v: Dict[str, str], client: Client, chain: str) -> Answer:
    recipient, sender = _two(v, "recipient", "sender", chain)
    if command == "sender-list-check":
        j = client.get_or_raise("/api/v1/accounts/%s/sender-list/check?sender=%s" % (recipient.hex(), sender.hex()))
        ok = j.get("accepted") is True
        return OK if ok else REJECTED, j, "%s (%s): %s\n" % ("ACCEPTED" if ok else "REFUSED", j.get("mode", ""), j.get("reason", ""))
    kind = v.get("type") or "1"
    if not re.fullmatch(r"[0-9]+", kind):
        raise usage("the type is a transaction type number")
    j = client.get_or_raise("/api/v1/accounts/%s/block-lines/check?sender=%s&type=%s" % (recipient.hex(), sender.hex(), kind))
    blocked = j.get("blocked") is True
    return REJECTED if blocked else OK, j, "%s%s\n" % ("BLOCKED: " if blocked else "ARRIVES: ", j.get("reason", ""))


def _show(command: str, v: Dict[str, str], client: Client, context: Callable[[], SigningContext], chain: str) -> Answer:
    lists = command == "sender-list-show"
    account = _account(v["account"], chain, "not an address: " + v["account"])
    route, member = ("sender-list?limit=2001", "entries") if lists else ("block-lines?limit=2000", "lines")
    kinds = {"list": str, "entry": str} if lists else {"action": str, "kind": str, "who": str}
    rows: List[dict] = []
    out: Dict[str, Any] = {}
    after = ""
    for _ in range(10):
        page = client.get_or_raise("/api/v1/accounts/%s/%s%s" % (account.hex(), route, "&after=" + after if after else ""))
        rows += answered_rows(page, member, **kinds)
        out = out or dict(page)
        if not isinstance(page.get("next"), str):
            break
        after = page["next"]
    out[member] = rows
    out.pop("next", None)
    if "--test" in v:
        genesis = _need_genesis(context(), ENTRY_NEEDS_CHAIN)
        try:
            with open(v["--test"], "rb") as fh:
                addresses = [x.strip(" \t\r") for x in fh.read().decode("utf-8", "replace").split("\n")]
        except OSError:
            raise usage("--test: cannot read " + v["--test"])
        holder = answered_holder(out, "holder")
        out["tested"] = []
        for text in (a for a in addresses if a and a[0] != "#"):
            try:
                entry = sender_entry(genesis, holder, parse_account(text, chain).bytes).hex()
            except ValueError:
                out["tested"].append({"address": text, "error": "not an address"})
                continue
            row: Dict[str, Any] = {"address": text, "entry": entry}
            if lists:
                on = [r.get("list") for r in rows if r.get("entry") == entry]
                row.update(on_accept_list="accept" in on, on_refuse_list=any(x != "accept" for x in on))
            else:
                row["lines"] = ["%s %s" % (r.get("action", ""), r.get("kind", "")) for r in rows if r.get("who") == entry]
            out["tested"].append(row)
    return OK, out, json.dumps(out, indent=2, ensure_ascii=False) + "\n"


def _storage_duty(v: Dict[str, str], client: Client) -> Answer:
    node = v.get("node", "")
    if "--node" in v:
        if node and node != v["--node"]:
            raise usage("the node is named twice (an argument and --node)")
        node = v["--node"]
    if node.startswith("ZNK_"):
        try:
            node = parse_key32(node).hex()
        except ValueError as e:
            raise usage("--node: %s" % e)
    if node and not re.fullmatch(r"[0-9]+", node) and not is_hex(node, 64):
        raise usage("--node must be a node id, its ZNK_ name or its key hash (64 hex): " + node)
    j = client.get_or_raise("/api/v1/storage/duty" + ("?node=" + node if node else ""))
    return OK, j, json.dumps(j, indent=2, ensure_ascii=False) + "\n"


CANCEL_AT_A_GATEWAY = "this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080"


def cancel_pending_digest(genesis_hash: bytes, transaction_hash: bytes, timestamp: int) -> bytes:
    """What the sender of a pending transaction signs to have one node drop it."""
    return hashlib.sha3_256(b"ZBC-CANCEL-v2" + genesis_hash + transaction_hash + u64(timestamp)).digest()


def _cancel_pending(v: Dict[str, str], client: Client, context: Callable[[], SigningContext], offline: bool, timestamp: int) -> Answer:
    if not is_hex(v["sender_privkey"], 64):
        raise usage("sender_privkey must be 64 hex characters (a 32-byte private key)")
    kp = key_pair(v["sender_privkey"])
    if not is_hex(v["transaction_hash"], 64):
        raise usage("transaction hash must be 64 hex characters")
    if offline:
        raise usage("cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction")
    genesis = _need_genesis(context(), "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
    tx_hash = v["transaction_hash"].lower()
    digest = cancel_pending_digest(genesis, bytes.fromhex(tx_hash), timestamp)
    signature = ed25519.sign(digest, kp.seed)
    status, answer = client.cancel_pending(tx_hash, signature, timestamp)
    code = OK if status == 200 else NOT_FOUND if status == 404 else VERIFY_FAILED if status == 403 else NODE_BUSY if status >= 500 else REJECTED
    out = dict(answer) if isinstance(answer, dict) else {"raw": answer}
    out.update(http_code=status, timestamp=timestamp, digest=digest.hex(), signature=signature.hex())
    if status == 405:   # a gateway: the way out is named, in the answer and for a person on standard error
        out["hint"] = CANCEL_AT_A_GATEWAY
    return code, out, "Signed at: %d\nDigest:    %s\n%s\n" % (timestamp, digest.hex(), json.dumps(answer))


def _registration_proof(v: Dict[str, str], context: Callable[[], SigningContext]) -> Answer:
    kind = v["kind"]
    if kind not in ("gateway", "relay"):
        raise usage('kind must be gateway or relay, got "%s"' % kind)
    try:
        owner = parse_account(v["owner"])
    except ValueError as e:
        raise usage("owner: %s" % e)
    domain, url, gateway = v["domain"], v["url"], v.get("gateway_key", "")
    if not 1 <= len(domain.encode()) <= 256:
        raise usage("domain length must be 1-256")
    if not 1 <= len(url.encode()) <= 1024:
        raise usage("url length must be 1-1024")
    if kind == "gateway" and gateway:
        raise usage("a gateway's registration names no gateway key: leave gateway_key empty")
    if kind == "relay" and not gateway:
        raise usage("a relay's registration names the gateway it serves: give gateway_key")
    if kind == "relay":
        try:
            gateway = parse_key32(gateway).hex()
        except ValueError as e:
            raise usage("gateway_key: %s" % e)
    if not v.get("registered_privkey"):
        raise usage("the %s key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin" % kind)
    if not is_hex(v["registered_privkey"], 64):
        raise usage("registered_privkey: Private key must be 64 hex characters (32 bytes)")
    kp = key_pair(v["registered_privkey"])
    genesis = _need_genesis(context(), "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1")
    registration = {"%s_key" % kind: kp.public_key.hex()}
    if kind == "relay":
        registration["gateway_key"] = gateway
    registration.update(domain=domain, url=url)
    spec = COMMAND_BY_NAME["register-" + kind]
    tag = REGISTRY_KEY_PROOF[spec["command"]][1]
    body = b"".join(encode_field(f, registration, kp) for f in spec["body"] if f["name"] != "key_proof")
    message = registry_key_proof_message(tag, genesis, owner.bytes, body)
    proof = ed25519.sign(message, kp.seed).hex()
    registration["key_proof"] = proof
    out = {"success": True, "kind": kind, "tag": tag.decode(), "genesis_hash": genesis.hex(), "owner": owner.display, "owner_account_hex": owner.bytes.hex(),
           "registered_key": kp.public_key.hex(), "signed_message_bytes": len(message), "proof": proof, "registration": registration}
    return OK, out, "Key proof:    %s\nRegistration: %s\n(the owner adds sender_privkey and sends it: zbc-cli register-%s --json-input)\n" % (proof, json.dumps(registration), kind)


# ---- the wallet's update notice --------------------------------------------------------------------

NOTICE_FUTURE_SLACK, MILLISECONDS_FROM = 600, 100000000000


def _publisher_key(text: Any) -> str:
    """An account as its 64-hex key, from ZBC_..., 64 hex or 72 hex; '' when it is none of those."""
    if not isinstance(text, str):
        return ""
    if text.startswith("ZBC_"):
        key = public_key_of_address(text)
        return key.hex() if key else ""
    h = text.lower()
    h = h[8:] if len(h) == 72 and h.startswith("00000000") else h
    return h if is_hex(h, 64) else ""


def _https_address(u: str) -> bool:
    if len(u) > 512 or not u.startswith("https://") or not all(0x20 < ord(c) < 0x7f and c not in "\"'\\<>`" for c in u):
        return False
    rest = u[8:]
    host = re.split(r"[/?#]", rest, maxsplit=1)[0]
    return rest[:1] not in ("", "/", ":", "@") and host != "" and "@" not in host


def check_wallet_notice(answer: Any, publisher: str, now: int) -> Tuple[str, dict]:
    """("ok", the notice's fields), ("none", why) or ("refused", why): the newest wallet.release the publisher set on itself."""
    def refused(why: str) -> Tuple[str, dict]:
        return "refused", {"reason": why}

    def whole(x: Any) -> bool:
        return isinstance(x, int) and not isinstance(x, bool)
    key = _publisher_key(publisher)
    if not key:
        return refused("the publisher is not an account address")
    if isinstance(answer, dict) and "found" in answer and "datasets" not in answer:
        if not isinstance(answer["found"], bool):
            return refused("the node's answer is not one row")
        if answer["found"] and not (_publisher_key(answer.get("setter")) == key == _publisher_key(answer.get("recipient"))):
            return refused("the node answered a row the publisher did not set on itself (setter %s…): not the publisher's notice" % str(answer.get("setter") or "")[:16])
        answer = {"datasets": [answer] if answer["found"] else []}
    if not isinstance(answer, dict) or not isinstance(answer.get("datasets"), list):
        return refused("the node's answer holds no datasets list")
    newest, tie, others = None, False, 0
    for row in answer["datasets"]:
        if not isinstance(row, dict) or row.get("property") != "wallet.release":
            continue
        if _publisher_key(row.get("setter")) != key:
            others += 1
            continue
        height = row.get("height")
        if not whole(height) or not 0 <= height < 1 << 63:
            continue
        if newest is None or height > newest["height"]:
            newest, tie = row, False
        elif height == newest["height"] and row.get("value", "") != newest.get("value", ""):
            tie = True
    if newest is None:
        return "none", {"reason": "no wallet.release set by the publisher" + (" (%d row(s) set by other accounts ignored)" % others if others else "")}
    if tie:
        return refused("two different notices set at one height")
    try:
        n = read_json(newest.get("value", ""))
    except (ValueError, TypeError):
        n = None
    if not isinstance(n, dict):
        return refused("the notice is not a JSON object")
    version, sha256, url, sig = (n[k] if isinstance(n.get(k), str) else "\x01" for k in ("version", "sha256", "url", "sig"))
    published = n.get("published")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}", version):
        return refused("the notice's version is not a version")
    if not is_hex(sha256, 64):
        return refused("the notice's sha256 is not 64 hex")
    if not _https_address(url):
        return refused("the notice's url is not an https address")
    if not whole(published) or published <= 0:
        return refused("the notice's published is not a time")
    if published >= MILLISECONDS_FROM:
        return refused("the notice's published time reads as milliseconds, not seconds")
    if published > now + NOTICE_FUTURE_SLACK:
        return refused("the notice is published %d s after this box's clock (more than 10 minutes ahead)" % (published - now))
    if not is_hex(sig, 128):
        return refused("the notice carries no signature")
    text = "ZBC-UPDATE-NOTICE-v1|%s|%s|%s|%d" % (version, sha256.lower(), url, published)
    if not ed25519.verify(text.encode(), bytes.fromhex(sig), bytes.fromhex(key)):
        return refused("the notice's signature is not the publisher's")
    return "ok", {"version": version, "sha256": sha256.lower(), "url": url, "published": published, "height": newest["height"]}


def _verify_wallet_notice(v: Dict[str, str]) -> Answer:
    name = v["answer_file"]
    try:
        with open(name, "rb") as fh:
            text = fh.read()
    except OSError:
        raise usage("cannot read the answer file " + name)
    if len(text) > 16 * 1024 * 1024:
        raise usage("the answer file is larger than 16 MiB")
    try:
        answer = read_json(text.decode("utf-8"))
    except ValueError:
        answer = None
    verdict, fields = check_wallet_notice(answer, v["publisher"], int(time.time()))
    code = {"ok": OK, "none": NOT_FOUND, "refused": VERIFY_FAILED}[verdict]
    out = {"success": verdict == "ok", "verdict": verdict, "exit_code": code, "error_class": error_class(code), **fields}
    line = "ok {version} {sha256} {published} {height} {url}".format(**fields) if verdict == "ok" else verdict + " " + fields["reason"]
    return code, out, line + "\n"


def run(command: str, v: Dict[str, str], client: Client, context: Callable[[], SigningContext], offline: bool, chain: str, timestamp: int) -> Answer:
    if command in ("sender-list-entry", "block-entry"):
        holder, sender = _two(v, "holder", "sender", chain)
        return _entry(command, v, context(), chain, holder, sender)
    if command == "registration-proof":
        return _registration_proof(v, context)
    if command == "verify-wallet-notice":
        return _verify_wallet_notice(v)
    if command == "cancel-pending":
        return _cancel_pending(v, client, context, offline, timestamp)
    if offline:
        raise usage(command + " reads the node; it does not run --offline")
    if command in ("sender-list-check", "block-check"):
        return _check(command, v, client, chain)
    if command in ("sender-list-show", "block-show"):
        return _show(command, v, client, context, chain)
    if command == "storage-duty":
        return _storage_duty(v, client)
    raise ValueError("no such helper: " + command)
