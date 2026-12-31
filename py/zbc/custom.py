# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""The hand-written parts the descriptions mark computed or custom (spec/transactions/README.md)."""
import hashlib
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

from . import ed25519
from .address import encode_zbc_address, is_hex, parse_account
from .body import encode_field, parse_integer, split_list
from .errors import VERIFY_FAILED, ToolError, usage
from .keys import KeyPair, key_pair
from .node_key import (NODE_KEY_COMMANDS, NodeArg, NodeKeyPair, check_node_proof, is_node_name_text, is_node_proof_text, is_typed_node_text,
                       node_arg, typed_proof_of_ownership)
from .transaction import SEND_ZBC, SigningContext, signing_digest, u64, unsigned_bytes


def proof_of_ownership(owner: KeyPair, node: KeyPair, block_hash: bytes, height: int) -> bytes:
    """owner address (36) || block hash (32) || height u32le, then the NODE key's signature over those 72 bytes.

    The node consents to being owned by that account; the chain verifies with the node's public key
    (spec/signing.md 6, rule poown_required). Until 2026-10-19 this signed with the owner key."""
    msg = owner.account_bytes + block_hash + struct.pack("<I", height)
    return msg + ed25519.sign(msg, node.seed)


NODE_CLAIM_DELAY_BLOCKS = 40320


def claim_notice(registry: Any, node_public_key: bytes, claimer: bytes, delay_blocks: int = NODE_CLAIM_DELAY_BLOCKS) -> Tuple[bytes, str]:
    """(recipient, message) of a claim-node transaction: the node's registered owner and the notice it is sent.

    `registry` is the reply of GET /api/v1/nodes, `claimer` the claiming account (36 typed bytes), `delay_blocks` the
    chain's wait (node_claim_delay_blocks of GET /api/v1/blockchain/fee-params; 40320 when the node does not say). The recipient is the owner account the registry lists for the node key. When the claimer
    is someone else, the message is "Claim on your node <node key hex>. It executes D blocks after the block that carries this
    claim, unless you remove the node with your owner key." with D written 40,320; the owner's own claim carries none. On a chain with typed node keys pass the node's key hash as `node_public_key`. ValueError when the node key is not in the registry, has no owner, or the reply cannot be read."""
    if not isinstance(registry, dict):
        raise ValueError("Cannot read the registered node owner: the reply is not a JSON object")
    nodes = registry.get("nodes") or []
    if not isinstance(nodes, list):
        raise ValueError("Cannot read the registered node owner: nodes is not a list")
    wanted = node_public_key.hex()
    for node in nodes:
        if not isinstance(node, dict):
            raise ValueError("Cannot read the registered node owner: a node is not a JSON object")
        if node.get("node_public_key", "") != wanted:
            continue
        owner = node.get("account_address", "")
        if not isinstance(owner, str) or not is_hex(owner):
            raise ValueError("Cannot read the registered node owner: account_address is not hex")
        recipient = bytes.fromhex(owner)
        if recipient == claimer:
            return recipient, ""
        if not recipient:
            raise ValueError("The registered node has no owner account")
        return recipient, ("Claim on your node %s. It executes %s blocks after the block that carries this claim, unless you remove "
                           "the node with your owner key." % (wanted, format(delay_blocks, ",")))
    raise ValueError("The node key is not in the node's registry")


REGISTRY_KEY_PROOF = {"register-gateway": ("gateway", b"ZBC-REGISTER-GATEWAY"), "register-relay": ("relay", b"ZBC-REGISTER-RELAY")}


def registry_key_proof_message(tag: bytes, genesis_hash: bytes, sender_account: bytes, body: bytes) -> bytes:
    """What the registered key signs in a RegisterGateway or RegisterRelay (rule registry_key_proof_of_possession)."""
    if len(genesis_hash) != 32:
        raise ValueError("the key proof binds the chain's genesis hash (32 bytes)")
    return tag + genesis_hash + sender_account + body


def _registry_key_proof(spec: dict, params: Dict[str, str], sender: KeyPair, ctx: Optional[SigningContext]) -> bytes:
    """The 64 bytes a RegisterGateway or RegisterRelay body ends with: signed here by the registered key, or given and checked."""
    what, tag = REGISTRY_KEY_PROOF[spec["command"]]
    key_text, given = params.get(what + "_privkey", ""), params.get("key_proof", "")
    if bool(key_text) == bool(given):
        raise usage("the %s key signs its registration (rule registry_key_proof_of_possession): give %s_privkey or the key_proof it made, one of the two" % (what, what))
    if ctx is None or len(ctx.genesis_hash) != 32:
        raise usage("the %s key's proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1" % what)
    fields = [f for f in spec["body"] if f["name"] != "key_proof"]
    body = b"".join(encode_field(f, params, sender) for f in fields)
    message = registry_key_proof_message(tag, ctx.genesis_hash, sender.account_bytes, body)
    registered = body[:32]
    if key_text:
        if not is_hex(key_text, 64):
            raise usage("%s_privkey must be 64 hex characters (a 32-byte private key)" % what)
        kp = key_pair(key_text)
        if kp.public_key != registered:
            raise usage("%s_privkey is not the private key of the %s key named; nothing was signed" % (what, what))
        return ed25519.sign(message, kp.seed)
    if not is_hex(given, 128):
        raise usage("key_proof must be the 64-byte proof as 128 hex characters")
    proof = bytes.fromhex(given)
    if not ed25519.verify(message, proof, registered):
        raise ToolError(VERIFY_FAILED, "the key proof was not made by the %s key for this registration (this sender, this chain, this key, domain and url); nothing was signed" % what)
    return proof


def typed_node_layout(cmd: str, params: Dict[str, str]) -> bool:
    """Whether the parameters of a registration command ask for the layout with typed node keys (spec/node-keys.md 7)."""
    if cmd not in NODE_KEY_COMMANDS:
        return False
    node = params.get("node_privkey", "")
    return is_typed_node_text(node) or is_node_name_text(node) or (cmd == "update-node" and params.get("new_node_privkey", "") != "")


def needs_reference_block(spec: dict, params: Dict[str, str]) -> bool:
    """Whether a proof of ownership is made here, from the latest block. A proof line names its own block."""
    cmd = spec["command"]
    if not spec["needs_node"] or not typed_node_layout(cmd, params):
        return bool(spec["needs_node"])
    if cmd == "claim-node":
        return True   # the proof of ownership is made at the latest block
    proving = params.get("new_node_privkey", "") if cmd == "update-node" and params.get("new_node_privkey", "") else params.get("node_privkey", "")
    return not is_node_proof_text(proving)


def compute_fields(spec: dict, params: Dict[str, str], sender: KeyPair, computed: Dict[str, bytes],
                   reference_block: Optional[Tuple[bytes, int]] = None, ctx: Optional[SigningContext] = None) -> dict:
    """Fill `computed` for the fields the generic serialiser cannot produce; returns extra output fields.

    `ctx` is the chain signed for: the key proof of register-gateway and register-relay binds its genesis hash."""
    cmd, extra = spec["command"], {}
    if typed_node_layout(cmd, params):
        return _typed_node_fields(cmd, params, sender, computed, reference_block)
    if cmd in REGISTRY_KEY_PROOF:
        computed["key_proof"] = _registry_key_proof(spec, params, sender, ctx)
        extra["key_proof"] = computed["key_proof"].hex()
        return extra
    if cmd == "store-file":
        return _store_file(params, sender, computed)
    if cmd == "escrow-request":
        expiry = parse_integer(params.get("expiry") or "0", "uint64", "expiry")
        if expiry == 0:   # a number of blocks, from the real clock: the request closes at its own block's height + expiry
            left = max(0, parse_integer(params["timeout"], "int64", "timeout") - int(time.time()))
            expiry = max(1, (left + SMITHING_PERIOD - 1) // SMITHING_PERIOD)
        computed["expiry"] = u64(expiry)
        return {"expiry_blocks": expiry}
    if cmd in ("register-node", "update-node", "claim-node"):
        if reference_block is None:
            raise ValueError("proof of ownership needs the latest block")
        if not is_hex(params.get("node_privkey", ""), 64):
            raise usage("node_privkey must be 64 hex characters (32 bytes)")
        node = key_pair(params["node_privkey"])
        computed["proof_of_ownership"] = proof_of_ownership(sender, node, reference_block[0], reference_block[1])
        extra["node_znk"] = node.node_address
        extra["owner_zbc"] = sender.address
    elif cmd == "fee-vote-reveal" and isinstance(sender, NodeKeyPair):
        computed["voter_signature"] = b""   # a chain with typed node keys: the envelope's signature is the voter's
    elif cmd == "fee-vote-reveal":
        info = (bytes.fromhex(params["recent_block_hash"]) + struct.pack("<I", parse_integer(params["recent_block_height"], "uint32", "recent_block_height"))
                + u64(parse_integer(params["fee_vote"], "int64", "fee_vote")))
        sig = ed25519.sign(info, sender.seed)
        computed["voter_signature"] = struct.pack("<I", len(sig)) + sig
    elif cmd == "gateway-heartbeat":
        if not is_hex(params["gateway_privkey"], 64):
            raise usage("gateway_privkey is not a valid key")
        gw = key_pair(params["gateway_privkey"])
        h = parse_integer(params["reference_height"], "uint32", "reference_height")
        block_hash = bytes.fromhex(params["reference_block_hash"])
        if len(block_hash) != 32:
            raise usage("reference_block_hash must be 32 bytes (64 hex)")
        computed["signature"] = ed25519.sign(gw.public_key + struct.pack("<I", h) + block_hash, gw.seed)
        extra.update(gateway_key=gw.public_key.hex(), reference_height=h, reference_block_hash=params["reference_block_hash"])
    return extra


def _node_arg(text: str, field: str, name_will_do: bool) -> NodeArg:
    try:
        return node_arg(text, name_will_do)
    except ValueError as e:
        raise usage("%s: %s" % (field, e))


def _node_args(cmd: str, params: Dict[str, str]) -> Tuple[NodeArg, Optional[NodeArg]]:
    """The node a registration command names and, in a key change, its new key."""
    new_text = params.get("new_node_privkey", "") if cmd == "update-node" else ""
    node = _node_arg(params.get("node_privkey", ""), "node_privkey", cmd == "remove-node" or new_text != "")
    if not new_text:
        return node, None
    new = _node_arg(new_text, "new_node_privkey", False)
    if new.hash == node.hash:
        raise usage("new_node_privkey is the node's present key: nothing to change")
    return node, new


def check_node_args(spec: dict, params: Dict[str, str], sender: KeyPair) -> None:
    """Before anything is asked of a node: refuse node arguments that cannot be right, and a proof line that is not this sender's."""
    cmd = spec["command"]
    if not typed_node_layout(cmd, params):
        return
    node, new = _node_args(cmd, params)
    proving = new or node
    if cmd != "remove-node" and proving.proof:
        check_node_proof(proving.proof, sender.account_bytes)


def _ownership_proof(a: NodeArg, sender: KeyPair, reference_block: Optional[Tuple[bytes, int]]) -> bytes:
    """message || typed signature: made here with the node's key at the latest block, or the one of its proof line, checked."""
    if a.proof:
        check_node_proof(a.proof, sender.account_bytes, reference_block[1] if reference_block else None)
        return a.proof.proof
    if reference_block is None:
        raise ValueError("proof of ownership needs the latest block")
    return typed_proof_of_ownership(sender.account_bytes, a.pair, reference_block[0], reference_block[1])


def _typed_node_fields(cmd: str, params: Dict[str, str], sender: KeyPair, computed: Dict[str, bytes], reference_block: Optional[Tuple[bytes, int]]) -> dict:
    """The fields of the registration bodies on a chain with typed node keys (spec/node-keys.md 4 and 8)."""
    node, new = _node_args(cmd, params)
    key = node.key
    computed["node_public_key"] = key.typed if cmd == "register-node" else node.hash
    extra = {"node_znk": node.name}
    if key:
        extra.update(node_key_type=key.type_name, node_key_hash=node.hash.hex())
    if cmd == "remove-node":
        return extra
    extra["owner_zbc"] = sender.address
    if new:   # a key change: the new key proves itself, the present one is only named
        computed["proof_of_ownership"] = new.key.typed + _ownership_proof(new, sender, reference_block)
        extra.update(new_node_znk=new.name, new_node_key_type=new.key.type_name, new_node_key_hash=new.hash.hex(), key_change=KEY_CHANGE_NOTE)
        if new.proof:
            extra["proof_verified"] = new.proof.verified_here
        return extra
    proof = _ownership_proof(node, sender, reference_block)
    # an update says before the proof whether it changes the key: 00 = it does not
    computed["proof_of_ownership"] = b"\x00" + proof if cmd == "update-node" else proof
    if node.proof:
        extra["proof_verified"] = node.proof.verified_here
    return extra


SMITHING_PERIOD = 15            # seconds a block
STORED_PIECE_SIZE = 1 << 20     # rule stored_file_size_bound: every piece of a stored file is 1 MiB, the last may be shorter
STORE_FILE_MAX_PIECES = 100000
STORE_FILE_MAX_ALLOW = 16


def stored_file_manifest_root(piece_size: int, total_size: int, piece_ids: bytes) -> bytes:
    """What the upload route returns for a file: SHA3-256(piece_size u32le || total_size u64le || the piece ids)."""
    return hashlib.sha3_256(struct.pack("<I", piece_size) + u64(total_size) + piece_ids).digest()


def stored_file_owner_root(manifest_root: bytes, owner: bytes, access: bytes) -> bytes:
    """The root a StoreFile body carries (rule stored_file_owner_root): the manifest root bound to its owner and its access block."""
    return hashlib.sha3_256(b"ZBC-STORED-FILE" + manifest_root + bytes([len(owner)]) + owner + access).digest()


def _store_file(params: Dict[str, str], sender: KeyPair, computed: Dict[str, bytes]) -> dict:
    pieces = bytes.fromhex(params.get("piece_ids", ""))
    if not pieces or len(pieces) % 32:
        raise usage("piece_ids must be a nonzero multiple of 32 bytes")
    count = len(pieces) // 32
    piece_size = parse_integer(params["piece_size"], "uint32", "piece_size")
    total = parse_integer(params["total_size"], "int64", "total_size")
    if piece_size != STORED_PIECE_SIZE:
        raise usage("piece_size must be %d (1 MiB): the chain refuses another piece size (rule stored_file_size_bound)" % STORED_PIECE_SIZE)
    if count > STORE_FILE_MAX_PIECES:
        raise usage("too many pieces: at most %d" % STORE_FILE_MAX_PIECES)
    if not (count - 1) * STORED_PIECE_SIZE < total <= count * STORED_PIECE_SIZE:
        raise usage("total_size does not fit %d pieces of 1 MiB: it must be above %d and at most %d bytes (rule stored_file_size_bound)"
                    % (count, (count - 1) * STORED_PIECE_SIZE, count * STORED_PIECE_SIZE))
    private, allow_text = "--private" in params, params.get("--allow")
    access, allow = b"", []
    if private or allow_text is not None:
        allow = split_list(allow_text or "")
        if allow_text is not None and not allow:
            raise usage("--allow needs at least one account")
        if len(allow) > STORE_FILE_MAX_ALLOW:
            raise usage("--allow takes at most %d accounts" % STORE_FILE_MAX_ALLOW)
        access = bytes([(1 if private else 0) | (2 if allow else 0)])
        if allow:
            access += bytes([len(allow)])
            for a in allow:
                try:
                    b = parse_account(a).bytes
                except ValueError as e:
                    raise usage("--allow: %s" % e)
                access += bytes([len(b)]) + b
    manifest = stored_file_manifest_root(piece_size, total, pieces)
    given = params["file_root"]
    if given not in ("auto", "AUTO"):
        if not is_hex(given, 64):
            raise usage("file_root must be 'auto' or the manifest root as 64 hex characters")
        if bytes.fromhex(given) != manifest:
            raise usage("file_root is not the manifest root of these pieces (%s): nothing was signed" % manifest.hex())
    root = stored_file_owner_root(manifest, sender.account_bytes, access)
    computed.update(file_root=root, piece_count=struct.pack("<I", count), access=access)
    extra = {"file_root": root.hex(), "manifest_root": manifest.hex(), "root_form": "owner-bound (rule stored_file_owner_root)", "piece_count": count}
    if private:
        extra["access"] = "private"
    if allow:
        extra["allow"] = allow
    return extra


KEY_CHANGE_NOTE = ("The change takes effect node_key_change_delay_blocks after its block (GET /api/v1/blockchain/fee-params); until then the node "
                   "works with its old key. The replaced key can never be used again.")


def multisig_participant_digest(genesis_hash: bytes, multisig_address: bytes, inner: bytes) -> bytes:
    """What a participant of a multisig signs (rule multisig_participant_tag): bound to the chain and to the multisig account."""
    if len(genesis_hash) != 32:
        raise ValueError("a participant's signature binds the chain's genesis hash (32 bytes)")
    return hashlib.sha3_256(b"ZBC-MSIG" + genesis_hash + multisig_address + inner).digest()


def multisig_address(participants: List[bytes], nonce: int, min_signatures: int) -> bytes:
    """SHA3-256(min u32le || nonce u64le || count u32le || sorted participant addresses)."""
    s = sorted(participants)
    return hashlib.sha3_256(struct.pack("<I", min_signatures) + u64(nonce) + struct.pack("<I", len(s)) + b"".join(s)).digest()


def custom_body(spec: dict, params: Dict[str, str], sender: KeyPair, ctx: SigningContext, timestamp: int) -> Tuple[bytes, dict]:
    if spec["command"] == "multisig":
        return _multisig(params, ctx, timestamp)
    if spec["command"] == "app-settle":
        return _settle(params)
    raise ValueError("no custom body for " + spec["command"])


def _multisig(p: Dict[str, str], ctx: SigningContext, timestamp: int) -> Tuple[bytes, dict]:
    if len(ctx.genesis_hash) != 32:
        raise usage("a multisig participant signature is bound to one chain (rule multisig_participant_tag): name the chain "
                    "(--genesis <hex>, or a node), not v1")
    participants = [parse_account(a).bytes for a in split_list(p["participants"])]
    if not participants:
        raise usage("Need at least one participant")
    min_sigs = parse_integer(p["min_signatures"], "uint32", "min_signatures")
    nonce = parse_integer(p.get("nonce") or "0", "int64", "nonce")
    signers = split_list(p["signer_privkeys"])
    if not signers:
        raise usage("Need at least one signer key")
    recipient = parse_account(p["recipient"], role="recipient")
    amount = parse_integer(p["amount"], "int64", "amount")
    inner_fee = parse_integer(p.get("inner_fee") or "10000000", "int64", "inner_fee")
    ms_addr = multisig_address(participants, nonce, min_sigs)
    inner = unsigned_bytes(SEND_ZBC, timestamp, struct.pack("<i", 0) + ms_addr, recipient.bytes, inner_fee, u64(amount))
    inner_hash = hashlib.sha3_256(inner).digest()
    inner_digest = multisig_participant_digest(ctx.genesis_hash, ms_addr, inner)
    sigs = []
    for sk in signers:
        if not is_hex(sk, 64):
            raise usage("Invalid signer key")
        kp = key_pair(sk)
        sigs.append((kp.account_bytes.hex(), ed25519.sign(inner_digest, kp.seed)))
    sigs.sort()   # the node keeps them in a map ordered by address hex
    body = struct.pack("<I", 1) + struct.pack("<I", min_sigs) + u64(nonce) + struct.pack("<I", len(participants)) + b"".join(participants)
    body += struct.pack("<I", len(inner)) + inner + struct.pack("<I", 1) + inner_hash + struct.pack("<I", len(sigs))
    for addr_hex, sig in sigs:
        body += bytes.fromhex(addr_hex) + struct.pack("<I", len(sig)) + sig
    extra = {"multisig_address": ms_addr.hex(), "multisig_zbc_address": encode_zbc_address(ms_addr), "min_signatures": min_sigs,
             "inner_tx_hash": inner_hash.hex(), "inner_fee": inner_fee, "inner_timestamp": timestamp, "digest_form": "participant", "participant_digest": inner_digest.hex(), "fund_hint": "send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool"}
    return body, extra


def _settle(p: Dict[str, str]) -> Tuple[bytes, dict]:
    app_id = parse_integer(p["app_id"], "int64", "app_id")
    if not (is_hex(p["p0_privkey"], 64) and is_hex(p["p1_privkey"], 64)):
        raise usage("seat keys must be 64 hex")
    seats = [key_pair(p["p0_privkey"]), key_pair(p["p1_privkey"])]
    turn = parse_integer(p.get("opening_turn") or "0", "uint8", "opening_turn")
    if turn not in (0, 1):
        raise usage("opening_turn must be 0 or 1")
    cells = [parse_integer(c, "uint8", "move") for c in split_list(p["moves"])]
    if not cells:
        raise usage("no moves given")
    state = bytearray(9)
    entries = b""
    for k, cell in enumerate(cells):
        seat = (turn + k) % 2
        if cell > 8 or state[cell] != 0:
            raise usage("illegal move at seq %d" % (k + 1))
        move = bytes([cell])
        digest = hashlib.sha3_256(u64(app_id) + struct.pack("<I", k + 1) + hashlib.sha3_256(bytes(state)).digest() + move).digest()
        entries += bytes([seat]) + struct.pack("<H", len(move)) + move + ed25519.sign(digest, seats[seat].seed)
        state[cell] = seat + 1
    body = u64(app_id) + struct.pack("<I", len(cells)) + struct.pack("<I", len(cells)) + entries
    return body, {"app_id": app_id, "opening_turn": turn, "final_seq": len(cells)}
