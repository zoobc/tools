#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Generate spec/vectors/node-keys.json: the typed node keys.

Written from spec/node-keys.md with the Python standard library and libsodium, not from any port, so a port's
mistake cannot hide in its own vectors. The library here signs no ML-DSA-44: the ML-DSA key and its signatures are
published test values of the protocol specification (`--from` reads them there and checks that everything else this
script computes is what the specification printed); without `--from` they are taken from the committed file.
One more ML-DSA-44 signature, the proof of ownership for the vector account at the reference block, is made by the
C++ tools (`--tools cpp/build`, which sign with ML-DSA-44) and kept in the committed file afterwards.

    python3 scripts/make-node-key-vectors.py --check                       compare with the committed file
    python3 scripts/make-node-key-vectors.py [--from <directory>] [--tools <cpp build directory>]          write it
"""
import argparse, base64, ctypes, ctypes.util, hashlib, json, pathlib, struct, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILE = ROOT / "spec" / "vectors" / "node-keys.json"
LICENSE = "MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci"
GENESIS = "cf30b4a8c165da3bc004b3a397b18c68986271b0395f9df0e984552fb455cf1d"
SEED_V = "51bae95d58f32304a5c9d894819989a4fb04da6115d9a43612a026e7a5dd5d96"
SEED_1, SEED_2 = "11" * 32, "22" * 32
NODE_SECRET = "11" * 31 + "a5"
NODE_TEXT = "ed25519:" + NODE_SECRET
ML_TEXT = "ml-dsa-44:" + "22" * 31 + "a5"
T0, FEE = 1700000000, 5000000
REF_BLOCK = {"block_hash": "5a" * 32, "height": 1000}
OWNER_DOMAIN, DUTY_DOMAIN = b"ZBC-NODE-OWNER-V1", b"ZBC-DUTY-V1"
CLAIM_DELAY = 40320
NOT_CHECKED = "the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending"
PROOF_WORD, PROOF_LIFE = "ZBCNODE1:", 720
PUB_2 = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"   # the public key of SEED_2

_lib = ctypes.CDLL(ctypes.util.find_library("sodium") or "libsodium.so.23")
assert _lib.sodium_init() >= 0
def sha3(b): return hashlib.sha3_256(b).digest()
def _pair(seed):
    pk, sk = ctypes.create_string_buffer(32), ctypes.create_string_buffer(64)
    assert _lib.crypto_sign_seed_keypair(pk, sk, bytes.fromhex(seed)) == 0
    return pk.raw, sk.raw
def ed_pub(seed): return _pair(seed)[0]
def ed_sign(seed, msg):
    sig = ctypes.create_string_buffer(64)
    assert _lib.crypto_sign_detached(sig, None, msg, ctypes.c_ulonglong(len(msg)), _pair(seed)[1]) == 0
    return sig.raw

ED_L = 2 ** 252 + 27742317777372353535851937790883648493
# The points of small order as they may stand in a key or a signature (signing.md 1a): the comparison leaves the sign bit, the top
# bit of the last byte, out, so the identity and the point of order 2 are listed with that bit set too (x = 0 has no negative; a
# reader that takes them reads the same two points). Each of the ten is refused as a public key and as an R by libsodium itself:
# asserted below.
SMALL_ORDER = ["01" + "00" * 31, "ec" + "ff" * 30 + "7f", "00" * 32, "00" * 31 + "80",
               "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
               "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
               "01" + "00" * 30 + "80", "ec" + "ff" * 31]
def ed_verify(sig, msg, pub): return _lib.crypto_sign_verify_detached(sig, msg, ctypes.c_ulonglong(len(msg)), pub) == 0
assert len(set(SMALL_ORDER)) == 10 and {h[:62] + "%02x" % (int(h[62:], 16) ^ 0x80) for h in SMALL_ORDER} == set(SMALL_ORDER)   # each with and without the sign bit
for _p in SMALL_ORDER:   # as a key under its own forged signature, as a key under every other R of the list, and as an R under a good key
    for _r in SMALL_ORDER:
        for _m in (b"pay me everything", b"pay me nothing"):
            assert not ed_verify(bytes.fromhex(_r) + bytes(32), _m, bytes.fromhex(_p)), (_p, _r)
    assert not ed_verify(bytes.fromhex(_p) + bytes(32), b"pay me everything", ed_pub(SEED_1)), _p
def ed_sign_small_r(seed, msg):
    """A signature whose R is the identity point: S = k * a, so the plain equation holds; whoever makes it holds the key."""
    h = hashlib.sha512(bytes.fromhex(seed)).digest(); a = bytearray(h[:32]); a[0] &= 248; a[31] &= 127; a[31] |= 64
    r = bytes.fromhex(SMALL_ORDER[0]); k = int.from_bytes(hashlib.sha512(r + ed_pub(seed) + msg).digest(), "little")
    return r + (k * int.from_bytes(a, "little") % ED_L).to_bytes(32, "little")

# An R that is no canonical encoding (signing.md 1a): edff..ff7f is y = 2^255 - 19, which a decoder that reduces y reads as y = 0, a point
# of order 4. It is none of the ten above, so only the rule "R is canonical" (or a comparison of the 32 bytes of R with the encoding
# worked out) refuses it. Under a key of mixed order, A = a*B + T with T that point of order 4, the signature R = edff..ff7f, S = k * a
# fits the plain equation whenever k = 3 mod 4: S*B = k*a*B and R + k*A = k*a*B + (1 + k)*T. Whoever makes it holds the key.
NONCANONICAL_R, ORDER_4 = bytes.fromhex("ed" + "ff" * 30 + "7f"), bytes(32)
def _point(call, *args):
    out = ctypes.create_string_buffer(32); assert call(out, *args) == 0; return out.raw
def ed_add(p, q): return _point(_lib.crypto_core_ed25519_add, p, q)
def ed_base(scalar): return _point(_lib.crypto_scalarmult_ed25519_base_noclamp, (scalar % ED_L).to_bytes(32, "little"))
def ed_sign_noncanonical_r(msg):
    """(public key, signature): the first key of mixed order of a fixed row of seeds under which the equation holds for `msg`."""
    for n in range(64):
        seed = sha3(b"a key of mixed order, number %d" % n).hex()
        h = hashlib.sha512(bytes.fromhex(seed)).digest(); a = bytearray(h[:32]); a[0] &= 248; a[31] &= 127; a[31] |= 64
        a = int.from_bytes(a, "little"); pub = ed_add(ed_pub(seed), ORDER_4)
        k = int.from_bytes(hashlib.sha512(NONCANONICAL_R + pub + msg).digest(), "little") % ED_L
        if k % 4 == 3:
            sig = NONCANONICAL_R + (k * a % ED_L).to_bytes(32, "little")
            # a verifier that reduces y and compares points takes it: S*B = R + k*A, with k*A = (k*a)*B + 3*T
            k_a = ed_add(ed_add(ed_base(k * a), ORDER_4), ed_add(ORDER_4, ORDER_4))
            assert ed_base(k * a) == ed_add(NONCANONICAL_R, k_a) and ed_add(NONCANONICAL_R, ed_add(ORDER_4, ed_add(ORDER_4, ORDER_4))) == bytes.fromhex(SMALL_ORDER[0])
            assert not ed_verify(sig, msg, pub)   # libsodium, and so the node, refuse it
            # the key itself passes every rule on a key: canonical, and none of the ten with the sign bit left out
            assert int.from_bytes(pub, "little") & (2 ** 255 - 1) < 2 ** 255 - 19 and (pub[:31] + bytes([pub[31] & 127])).hex() not in SMALL_ORDER
            return pub, sig
    raise SystemExit("no key of mixed order fits")

# ---- the rules of spec/node-keys.md -----------------------------------------------------------
def text_form(payload, prefix):
    b32 = base64.b32encode(payload + sha3(payload + prefix.encode())[:3]).decode()
    return prefix + "".join("_" + b32[i:i + 8] for i in range(0, 56, 8))
def key_hash(typed): return sha3(b"ZBC-NODE-KEY-V1" + typed)
def node_id(h): return struct.unpack("<Q", h[:8])[0] & 0x7FFFFFFFFFFFFFFF
def account(pub): return struct.pack("<i", 0) + pub
def node_account(h): return struct.pack("<i", 17) + h
def node_sign(seed, domain, msg): return b"\x01" + ed_sign(seed, domain + b"\x00" + msg)
def proof_message(owner, block_hash, height): return owner + block_hash + struct.pack("<I", height)
def bodies(typed, h, owner, locked, proof, new_typed, new_proof):
    amount = struct.pack("<q", locked)
    return {"registration": typed + owner + amount + proof, "update_stake": h + amount + b"\x00" + proof,
            "update_key_change": h + amount + new_typed + new_proof, "removal": h, "claim": h + proof}
def proof_line(typed, proof):
    b = typed + proof
    return PROOF_WORD + base64.b64encode(b + sha3(b)[:4]).decode()
def key_proof(tag, seed, sender, body): return ed_sign(seed, tag + bytes.fromhex(GENESIS) + sender + body)
def key_record(typed):
    h = key_hash(typed)
    return {"type": typed[0], "key": typed[1:].hex(), "typed_key": typed.hex(), "key_hash": h.hex(), "name": text_form(h, "ZNK"),
            "node_id": str(node_id(h)), "node_account": node_account(h).hex()}

# ---- transactions -----------------------------------------------------------------------------
def str32(s): b = s.encode(); return struct.pack("<I", len(b)) + b
def envelope(name, command, tx_type, key, params, body, fee, ts, recipient=b"", message="", **more):
    node = key.startswith("ed25519:")
    seed = key.split(":")[-1]
    sender = node_account(key_hash(b"\x01" + ed_pub(seed))) if node else account(ed_pub(seed))
    msg = message.encode()
    unsigned = (struct.pack("<IBq", tx_type, 1, ts) + sender + (recipient or struct.pack("<i", 2)) + struct.pack("<q", fee)
                + struct.pack("<I", len(body)) + body + struct.pack("<i", 2) + struct.pack("<I", len(msg)) + msg)
    digest = sha3(b"ZBC-TX" + bytes.fromhex(GENESIS) + unsigned)
    signature = node_sign(seed, DUTY_DOMAIN, digest) if node else ed_sign(seed, digest)
    payload = {"version": 1, "timestamp": ts, "sender_account_address": sender.hex(), "recipient_account_address": recipient.hex(),
               "transaction_type": tx_type, "fee": fee, "transaction_body_bytes": body.hex(), "signature": signature.hex()}
    if msg: payload["message_hex"] = msg.hex()
    return {"name": name, "command": command, "type": tx_type, "key": key, "params": params, "fee": fee, "timestamp": ts, "genesis": GENESIS,
            "message": None, "escrow": None, "reference_block": more.get("reference_block"),
            "expected": {"body": body.hex(), "unsigned_bytes": unsigned.hex(), "digest": digest.hex(), "signature": signature.hex(),
                         "transaction_bytes": (unsigned + signature).hex(), "transaction_hash": sha3(unsigned + signature).hex(),
                         "signing_version": 2, "payload": payload},
            **({"node_registry": more["registry"]} if "registry" in more else {})}

def transactions(ml_typed, ml_signature_v):
    typed = b"\x01" + ed_pub(NODE_SECRET); h = key_hash(typed); name = text_form(h, "ZNK")
    ml_h = key_hash(ml_typed); ml_name = text_form(ml_h, "ZNK")
    owner, other = account(ed_pub(SEED_V)), account(ed_pub(SEED_1))
    def proof(o):
        m = proof_message(o, bytes.fromhex(REF_BLOCK["block_hash"]), REF_BLOCK["height"])
        return m + node_sign(NODE_SECRET, OWNER_DOMAIN, m)
    def registry(o):   # GET /api/v1/nodes with typed node keys: node_public_key is the key hash, node_key_type names the key's kind
        return {"count": 2, "nodes": [
            {"node_public_key": "ab" * 32, "node_key_type": "ml-dsa-44", "account_address": "00000000" + "cd" * 32, "registration_status": 0},
            {"node_public_key": h.hex(), "node_key_type": "ed25519", "account_address": o.hex(), "registration_status": 0}]}
    notice = ("Claim on your node %s. It executes %s blocks after the block that carries this claim, unless you remove the node with your owner key."
              % (h.hex(), format(CLAIM_DELAY, ",")))
    vote = {"recent_block_hash": SEED_1, "recent_block_height": "1000", "fee_vote": "3"}
    node = {"node_privkey": NODE_TEXT}
    ref = {"reference_block": REF_BLOCK}
    at = lambda i: T0 + 300 + i
    q = lambda n: struct.pack("<q", n)
    # the proof lines of both keys for the vector account at the reference block, as the node's installer writes them
    ml_proof = proof_message(owner, bytes.fromhex(REF_BLOCK["block_hash"]), REF_BLOCK["height"]) + ml_signature_v
    line, ml_line = proof_line(typed, proof(owner)), proof_line(ml_typed, ml_proof)
    stake, no_new = {"locked_balance": "100000000000"}, {"new_node_privkey": ""}
    more = [
        envelope("register-node/proof-line", "register-node", 2, SEED_V, {"node_privkey": line, **stake}, typed + owner + q(100000000000) + proof(owner), FEE, at(20), **ref),
        envelope("register-node/proof-line-ml-dsa-44", "register-node", 2, SEED_V, {"node_privkey": ml_line, **stake}, ml_typed + owner + q(100000000000) + ml_proof, FEE, at(21), **ref),
        envelope("update-node/proof-line-ml-dsa-44", "update-node", 258, SEED_V, {"node_privkey": ml_line, "locked_balance": "200000000000", **no_new},
                 ml_h + q(200000000000) + b"\x00" + ml_proof, FEE, at(22), **ref),
        envelope("claim-node/proof-line-ml-dsa-44", "claim-node", 770, SEED_V, {"node_privkey": ml_line}, ml_h + ml_proof, FEE, at(23), recipient=owner,
                 registry={"count": 1, "nodes": [{"node_public_key": ml_h.hex(), "node_key_type": "ml-dsa-44", "account_address": owner.hex(), "registration_status": 0}]}, **ref),
        envelope("remove-node/proof-line-ml-dsa-44", "remove-node", 514, SEED_V, {"node_privkey": ml_line}, ml_h, FEE, at(24)),
        envelope("remove-node/node-name", "remove-node", 514, SEED_V, {"node_privkey": name}, h, FEE, at(25)),
        envelope("update-node/key-change-to-ml-dsa-44", "update-node", 258, SEED_V, {"node_privkey": name, **stake, "new_node_privkey": ml_line},
                 h + q(100000000000) + ml_typed + ml_proof, FEE, at(26), **ref),
        envelope("update-node/key-change-to-ed25519", "update-node", 258, SEED_V, {"node_privkey": ml_name, "locked_balance": "0", "new_node_privkey": NODE_TEXT},
                 ml_h + q(0) + typed + proof(owner), FEE, at(27), **ref),
        envelope("update-node/key-change-from-a-proof-line", "update-node", 258, SEED_V, {"node_privkey": ml_line, **stake, "new_node_privkey": line},
                 ml_h + q(100000000000) + typed + proof(owner), FEE, at(28), **ref),
    ]
    return [
        envelope("register-node/typed", "register-node", 2, SEED_V, {**node, "locked_balance": "100000000000"}, typed + owner + q(100000000000) + proof(owner), FEE, at(0), **ref),
        envelope("update-node/typed", "update-node", 258, SEED_V, {**node, "locked_balance": "200000000000", **no_new}, h + q(200000000000) + b"\x00" + proof(owner), FEE, at(1), **ref),
        envelope("remove-node/typed", "remove-node", 514, SEED_V, node, h, FEE, at(2)),
        envelope("claim-node/typed", "claim-node", 770, SEED_V, node, h + proof(owner), FEE, at(3), recipient=owner, registry=registry(owner), **ref),
        envelope("claim-node/typed-other-claimer", "claim-node", 770, SEED_V, node, h + proof(owner), FEE, at(4), recipient=other, message=notice, registry=registry(other), **ref),
        envelope("fee-vote-commit/typed", "fee-vote-commit", 7, NODE_TEXT, {"vote_hash": SEED_1}, bytes.fromhex(SEED_1), 0, at(5)),
        envelope("fee-vote-reveal/typed", "fee-vote-reveal", 263, NODE_TEXT, vote, bytes.fromhex(SEED_1) + struct.pack("<I", 1000) + q(3), 0, at(6)),
        envelope("governance-vote/typed", "governance-vote", 51, NODE_TEXT, {"parameter": "min_fee", "value": "5000000"}, str32("min_fee") + q(5000000), 0, at(7)),
        envelope("attest-event/typed", "attest-event", 17, NODE_TEXT, {"event_id": "event-1", "value": "yes"}, str32("event-1") + str32("yes"), 0, at(8)),
        envelope("archival-register/node-name", "archival-register", 46, SEED_V, {"node_public_key": name, "domain": "node.example.org", "url": "https://node.example.org"},
                 h + str32("node.example.org") + str32("https://node.example.org"), FEE, at(9)),
        envelope("archival-unregister/node-name", "archival-unregister", 47, SEED_V, {"node_public_key": name}, h, FEE, at(10)),
    ] + more

def proof_lines(given, ml_signature_v):
    """Proof lines to read, and lines to refuse."""
    ed_typed, ml_typed = b"\x01" + ed_pub(NODE_SECRET), bytes.fromhex(given["ml_typed_key"])
    c_owner, v_owner = bytes.fromhex(given["owner_account"]), account(ed_pub(SEED_V))
    c_msg = proof_message(c_owner, bytes.fromhex(given["block_hash"]), given["block_height"])
    v_msg = proof_message(v_owner, bytes.fromhex(REF_BLOCK["block_hash"]), REF_BLOCK["height"])
    rows = [("Ed25519, for the context's owner", ed_typed, c_msg, node_sign(NODE_SECRET, OWNER_DOMAIN, c_msg)),
            ("ML-DSA-44, for the context's owner", ml_typed, c_msg, bytes.fromhex(given["ml_owner_signature"])),
            ("Ed25519, for the vector account at the reference block", ed_typed, v_msg, node_sign(NODE_SECRET, OWNER_DOMAIN, v_msg)),
            ("ML-DSA-44, for the vector account at the reference block", ml_typed, v_msg, ml_signature_v)]
    good = [{"case": c, "line": proof_line(t, m + sig), "typed_key": t.hex(), "message": m.hex(), "signature": sig.hex(), "owner_account": m[:36].hex(),
             "block_height": struct.unpack("<I", m[-4:])[0]} for c, t, m, sig in rows]
    line = good[2]["line"]; body = line[len(PROOF_WORD):]; raw = base64.b64decode(body)[:-4]
    def made(b): return PROOF_WORD + base64.b64encode(b + sha3(b)[:4]).decode()
    middle = len(body) // 2
    swapped = body[:middle] + ("A" if body[middle] != "A" else "B") + body[middle + 1:]
    assert "+" in body or "/" in body
    bad = [("another word", "ZBCNODE2:" + body), ("the word in lower case", "zbcnode1:" + body), ("nothing after the word", PROOF_WORD),
           ("one character changed", PROOF_WORD + swapped), ("the last four characters lost", line[:-4]), ("the last character lost", line[:-1]),
           ("not base64", PROOF_WORD + "!" * len(body)), ("the URL alphabet of base64", PROOF_WORD + body.replace("+", "-").replace("/", "_")),
           ("a line break inside", PROOF_WORD + body[:76] + "\n" + body[76:]), ("a space inside", PROOF_WORD + body[:76] + " " + body[76:]),
           ("four bytes alone", made(b"")),
           ("key type 0", made(b"\x00" + raw[1:])), ("key type 3", made(b"\x03" + raw[1:])),
           ("Ed25519 key and signature, no message", made(raw[:33] + raw[-65:])),
           ("ML-DSA-44 type on an Ed25519 line", made(b"\x02" + raw[1:]))]
    # one byte more in the message: the base64 ends with padding, and its last character has four bits that must be zero
    padded = made(raw[:-65] + b"\x00" + raw[-65:]); alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    assert padded.endswith("==") and alphabet.index(padded[-3]) % 16 == 0
    loose = padded[:-3] + alphabet[alphabet.index(padded[-3]) + 1] + "=="
    assert base64.b64decode(loose[len(PROOF_WORD):]) == base64.b64decode(padded[len(PROOF_WORD):])
    bad.append(("bits left over in the last character before the padding", loose))
    return good, [{"case": c, "line": l} for c, l in bad]

def proof_checks(good):
    """What a good line is refused for when it is used: `account` signs the transaction, `tip_height` is the chain's (null = not asked)."""
    ed, ml = good[2], good[3]; v = ed["owner_account"]; other = account(ed_pub(SEED_1)).hex(); h = ed["block_height"]
    def forged(g):   # another signature of the right length and type byte, with a line whose check is right
        sig = bytearray.fromhex(g["signature"]); sig[-1] ^= 1
        return proof_line(bytes.fromhex(g["typed_key"]), bytes.fromhex(g["message"]) + bytes(sig))
    def wrong_type(g):
        sig = bytearray.fromhex(g["signature"]); sig[0] ^= 3
        return proof_line(bytes.fromhex(g["typed_key"]), bytes.fromhex(g["message"]) + bytes(sig))
    rows = [("good, the chain not asked", ed["line"], v, None, 0), ("good at its own block", ed["line"], v, h, 0),
            ("good 719 blocks later", ed["line"], v, h + PROOF_LIFE - 1, 0), ("too old 720 blocks later", ed["line"], v, h + PROOF_LIFE, 2),
            ("ML-DSA-44, good 719 blocks later", ml["line"], v, h + PROOF_LIFE - 1, 0), ("ML-DSA-44, too old 720 blocks later", ml["line"], v, h + PROOF_LIFE, 2),
            ("made for another account", ed["line"], other, None, 2), ("ML-DSA-44, made for another account", ml["line"], other, None, 2),
            ("made for an account of another length", ed["line"], "04000000" + "ab" * 20, None, 2),
            ("Ed25519 signature not the key's", forged(ed), v, None, 10), ("Ed25519 signature with the other type byte", wrong_type(ed), v, None, 10),
            ("ML-DSA-44 signature with the other type byte", wrong_type(ml), v, None, 10),
            ("ML-DSA-44 signature altered: not verified here, the chain judges it", forged(ml), v, None, 0)]
    # small order (signing.md 1a): the plain verification equation holds for both lines, libsodium and so the node refuse them
    message = bytes.fromhex(ed["message"]); signed = OWNER_DOMAIN + b"\x00" + message; one = bytes.fromhex(SMALL_ORDER[0])
    anyone, small_r = one + b"\x00" * 32, ed_sign_small_r(NODE_SECRET, signed)
    assert not ed_verify(anyone, signed, one) and not ed_verify(small_r, signed, bytes.fromhex(ed["typed_key"])[1:])
    rows += [("Ed25519 key of small order (the identity point): one signature holds for every account and block", proof_line(b"\x01" + one, message + b"\x01" + anyone), v, None, 10),
             ("Ed25519 signature whose R is of small order", proof_line(bytes.fromhex(ed["typed_key"]), message + b"\x01" + small_r), v, None, 10)]
    # the same point written with the sign bit set (0100..0080): a comparison of all 32 bytes with a list of eight lets it through
    signed_one = bytes.fromhex(SMALL_ORDER[8]); assert signed_one == one[:31] + b"\x80" and not ed_verify(signed_one + b"\x00" * 32, signed, signed_one)
    rows += [("The identity point with the sign bit set as an Ed25519 key (0100..0080): of small order too", proof_line(b"\x01" + signed_one, message + b"\x01" + signed_one + b"\x00" * 32), v, None, 10)]
    # an R that is no canonical encoding, under a key of mixed order: none of the ten, and the equation holds once y is reduced
    mixed, loose_r = ed_sign_noncanonical_r(signed)
    rows += [("Ed25519 signature whose R is no canonical encoding (edff..ff7f, y written as 2^255 - 19), under a key of mixed order: the equation holds once y is reduced",
              proof_line(b"\x01" + mixed, message + b"\x01" + loose_r), v, None, 10)]
    ml_lines = {ml["line"], forged(ml)}
    return [{"case": c, "line": l, "account": a, "tip_height": t, "exit_code": code, "proof_verified": None if code else l not in ml_lines} for c, l, a, t, code in rows]

def key_proofs():
    """The registered key's proof in RegisterGateway and RegisterRelay (rule registry_key_proof_of_possession)."""
    sender = account(ed_pub(SEED_V)); gw, relay = bytes.fromhex(PUB_2), ed_pub(SEED_1)
    g_body = gw + str32("gw.example.org") + str32("https://gw.example.org")
    r_body = relay + bytes.fromhex(SEED_2) + str32("relay.example.org") + str32("https://relay.example.org")
    out = []
    for command, tag, seed, body in (("register-gateway", b"ZBC-REGISTER-GATEWAY", SEED_2, g_body), ("register-relay", b"ZBC-REGISTER-RELAY", SEED_1, r_body)):
        message = tag + bytes.fromhex(GENESIS) + sender + body
        out.append({"command": command, "tag": tag.decode(), "genesis": GENESIS, "sender_account": sender.hex(), "registered_seed": seed,
                    "body_without_proof": body.hex(), "message": message.hex(), "key_proof": key_proof(tag, seed, sender, body).hex()})
    return out

# ---- what must be refused, and when -----------------------------------------------------------
def invalid():
    ed = ed_pub(NODE_SECRET).hex()
    return {
        "typed_keys": [{"case": c, "typed_key": k} for c, k in [
            ("empty", ""), ("type 0", "00" + ed), ("type 3", "03" + ed), ("Ed25519 key without its type byte", ed), ("Ed25519 key one byte short", "01" + ed[:-2]),
            ("Ed25519 key one byte long", "01" + ed + "00"), ("ML-DSA-44 type on 32 bytes", "02" + ed)]],
        "secret_texts": [{"case": c, "text": t} for c, t in [
            ("bare 64 hex: a bare key, never read as a typed one", NODE_SECRET), ("type word in capitals", "Ed25519:" + NODE_SECRET), ("unknown type word", "ed448:" + NODE_SECRET),
            ("63 hex characters", "ed25519:" + NODE_SECRET[:-1]), ("66 hex characters", "ed25519:" + NODE_SECRET + "00"), ("not hex", "ed25519:" + "zz" * 32),
            ("space after the colon", "ed25519: " + NODE_SECRET[:-1]), ("zero secret", "ed25519:" + "00" * 32), ("nothing after the colon", "ed25519:"),
            ("ML-DSA-44 secret: the ports hold these keys as data and do not sign with them", ML_TEXT)]]}

def chain_info():
    """What says which node keys a chain has: node/info and the fee-params reply (None = could not be read). No version decides."""
    base = {"signing_version": 2, "genesis_hash": GENESIS, "node_id": "ab" * 32}
    fees, delay = {"fee_scale": 1000000, "effective_min_fee": 2500000}, "node_key_change_delay_blocks"
    return [{"case": c, "info": i, "fee_params": f, "typed_node_keys": t} for c, i, f, t in [
        ("node/info names the key's type, fee-params not read", {**base, "version": "0.7.2+0000000", "node_key_type": "ed25519"}, None, True),
        ("node/info names the key's type, whatever the version", {**base, "version": "0.7.1", "node_key_type": "ml-dsa-44"}, None, True),
        ("a key type that is no text decides nothing: true", {**base, "node_key_type": True}, None, None),
        ("a key type that is no text decides nothing: a number", {**base, "node_key_type": 5}, fees, False),
        ("a key type that is no text decides nothing: a list", {**base, "node_key_type": ["ed25519"]}, fees, False),
        ("member present", {**base, "version": "0.7.2+0000000"}, {**fees, delay: 721}, True),
        ("member present, value 0", {**base, "version": "0.7.2"}, {**fees, delay: 0}, True),
        ("member null", {**base, "version": "0.7.2+0000000"}, {**fees, delay: None, delay + "_error": "could not be read"}, True),
        ("member present, version 0.7.1", {**base, "version": "0.7.1"}, {**fees, delay: 721}, True),
        ("member absent", {**base, "version": "0.7.1+0000000"}, fees, False),
        ("member absent, version 0.7.2", {**base, "version": "0.7.2+0000000"}, fees, False),
        ("member absent, version 1.0.0 and no key type", {**base, "version": "1.0.0", "node_key_type": ""}, fees, False),
        ("member absent, its error text alone", base, {**fees, delay + "_error": "could not be read"}, False),
        ("fee-params unreadable, version 0.7.2", {**base, "version": "0.7.2"}, None, None),
        ("fee-params unreadable, version 0.7.1", {**base, "version": "0.7.1"}, None, None),
        ("fee-params is a list", base, [delay], None), ("fee-params is a text", base, delay, None)]]

def layout_cases(line):
    acct = text_form(ed_pub(SEED_1), "ZBC")
    name = text_form(key_hash(b"\x01" + ed_pub(NODE_SECRET)), "ZNK")
    reg = {"sender_privkey": SEED_V, "locked_balance": "1"}
    out = []
    def case(c, command, params, typed, refused):
        out.append({"case": c, "command": command, "params": params, "typed_node_keys": typed, "refused": refused, "node_command": command != "send-zbc"})
    for typed, word in ((True, "typed node keys"), (False, "bare node keys"), (None, "layout not known")):
        case(word + ": register-node, bare node key", "register-node", {**reg, "node_privkey": SEED_2}, typed, typed is True)
        case(word + ": register-node, typed node key", "register-node", {**reg, "node_privkey": NODE_TEXT}, typed, typed is False)
        case(word + ": remove-node, bare node key", "remove-node", {"sender_privkey": SEED_V, "node_privkey": SEED_2}, typed, typed is True)
        case(word + ": register-node, proof line", "register-node", {**reg, "node_privkey": line}, typed, typed is False)
        case(word + ": remove-node, the node's name", "remove-node", {"sender_privkey": SEED_V, "node_privkey": name}, typed, False)
        case(word + ": update-node, key change", "update-node", {**reg, "node_privkey": name, "new_node_privkey": NODE_TEXT}, typed, typed is False)
        case(word + ": update-node, key change from a bare node key", "update-node", {**reg, "node_privkey": SEED_2, "new_node_privkey": NODE_TEXT}, typed, typed is not None)
        case(word + ": update-node, no key change", "update-node", {**reg, "node_privkey": SEED_2, "new_node_privkey": ""}, typed, typed is True)
        case(word + ": governance-vote, bare key", "governance-vote", {"node_privkey": SEED_2, "parameter": "min_fee", "value": "1"}, typed, typed is True)
        case(word + ": fee-vote-commit, bare key", "fee-vote-commit", {"sender_privkey": SEED_2, "vote_hash": SEED_1}, typed, typed is True)
        case(word + ": fee-vote-commit, typed key", "fee-vote-commit", {"sender_privkey": NODE_TEXT, "vote_hash": SEED_1}, typed, typed is False)
        case(word + ": attest-event from an ordinary account", "attest-event", {"sender_privkey": SEED_1, "event_id": "e", "value": "v"}, typed, False)
        case(word + ": send-zbc to an account", "send-zbc", {"sender_privkey": SEED_V, "recipient": acct, "amount": "1"}, typed, False)
    return out

def node_names():
    """The name of a node with a typed key, the one of a bare key, and the first as people type it."""
    typed, bare = text_form(key_hash(b"\x01" + ed_pub(NODE_SECRET)), "ZNK"), text_form(ed_pub(SEED_2), "ZNK")
    return typed, bare, typed.replace("_", "").lower()

def account_texts():
    (typed, bare, plain), acct = node_names(), text_form(ed_pub(SEED_1), "ZBC")
    rows = [("the name of a typed node key", typed, "", False), ("the name of a bare node key", bare, "", False), ("lower case without separators", plain, "", False),
            ("dashes, lower case, spaces around", " " + typed.replace("_", "-").lower() + " ", "", False), ("groups parted by spaces", typed.replace("_", " "), "", False),
            ("read as zbc", typed, "zbc", False), ("read as btc", plain, "btc", False), ("read as eth", typed, "eth", False),
            ("a wrong checksum is a node's name too", typed[:-1] + ("A" if typed[-1] != "A" else "B"), "", False),
            ("an account", acct, "", True), ("an account, lower case without separators", acct.replace("_", "").lower(), "", True),
            ("the 64 hex of a public key, the chain named", ed_pub(SEED_2).hex(), "zbc", True)]
    return [{"case": c, "text": x, "chain": h, "account": ok} for c, x, h, ok in rows]

def account_params():
    typed, bare, plain = node_names(); acct = text_form(ed_pub(SEED_1), "ZBC")
    examples = {v["command"]: v for v in reversed(json.loads((FILE.parent / "transactions-all.json").read_text())["vectors"])}
    out = []
    for command, param, value in (("transfer-dataset", "new_owner", typed), ("escrow-request", "approver", bare), ("app-create", "opponent", plain),
                                  ("swap-create", "counterparty", typed), ("set-member-permissions", "member", plain),
                                  ("set-split-policy", "recipients", acct + "=70, " + plain + " = 30"),
                                  ("multisig", "participants", acct + "," + typed), ("multisig", "recipient", plain)):
        assert param in examples[command]["params"], (command, param)
        out.append({"case": command + ": " + param, "command": command, "param": param, "params": {**examples[command]["params"], param: value}})
    return out

def cli_cases(good, checks, proofs):
    acct = text_form(ed_pub(SEED_1), "ZBC"); g = ["--genesis", GENESIS, "--timestamp", str(T0), "--offline"]
    out = []
    def case(c, args, code, secrets=(), stdin=None, env=None, has=None, stderr=None):
        r = {"case": c, "args": args, "stdin": stdin, "exit_code": code, "error_class": {0: None, 2: "usage", 10: "verify_failed"}[code], "success": code == 0}
        if env: r["env"] = env
        if secrets: r["output_excludes"] = list(secrets)
        if has: r["output_has"] = has
        if stderr is not None: r["stderr"] = stderr
        out.append(r)
    S = [NODE_SECRET, SEED_V]
    case("remove-node, typed node key", ["remove-node", SEED_V, NODE_TEXT] + g, 0, S)
    case("remove-node, typed node key with the type word in capitals", ["remove-node", SEED_V, "ED25519:" + NODE_SECRET] + g, 2, S)
    case("remove-node, typed node key one character short", ["remove-node", SEED_V, NODE_TEXT[:-1]] + g, 2, [NODE_SECRET[:-1], SEED_V])
    case("remove-node, ML-DSA-44 secret", ["remove-node", SEED_V, ML_TEXT] + g, 2, [ML_TEXT[10:], SEED_V])
    case("remove-node, the owner's key typed", ["remove-node", NODE_TEXT, NODE_TEXT] + g, 2, S)
    case("send-zbc, typed sender: a node key sends duties only", ["send-zbc", NODE_TEXT, acct, "1"] + g, 2, S)
    case("fee-vote-commit, typed key and no fee", ["fee-vote-commit", NODE_TEXT, SEED_1] + g, 0, S)
    case("fee-vote-commit, typed key and fee 0", ["fee-vote-commit", NODE_TEXT, SEED_1, "--fee", "0"] + g, 0, S)
    case("fee-vote-commit, typed key and a fee", ["fee-vote-commit", NODE_TEXT, SEED_1, "--fee", "5000000"] + g, 2, S)
    case("fee-vote-commit, typed key and a positional fee", ["fee-vote-commit", NODE_TEXT, SEED_1, "1"] + g, 2, S)
    case("fee-vote-commit, typed key and a fee in the JSON", ["fee-vote-commit", "--json-input"] + g, 2, S, stdin=json.dumps({"sender_privkey": NODE_TEXT, "vote_hash": SEED_1, "fee": 5000000}))
    case("fee-vote-commit, typed key in the JSON", ["fee-vote-commit", "--json-input"] + g, 0, S, stdin=json.dumps({"sender_privkey": NODE_TEXT, "vote_hash": SEED_1}))
    case("fee-vote-commit, ML-DSA-44 secret", ["fee-vote-commit", ML_TEXT, SEED_1] + g, 2, [ML_TEXT[10:]])
    case("attest-event, typed key and an escrow", ["attest-event", NODE_TEXT, "e", "v", "--escrow-approver", acct, "--escrow-timeout", "1800000000"] + g, 2, S)
    case("governance-vote, typed key", ["governance-vote", NODE_TEXT, "min_fee", "5000000"] + g, 0, S)
    case("ZBC_KEY is a typed key, key left out", ["attest-event", "e", "v"] + g, 0, S, env={"ZBC_KEY": NODE_TEXT})
    case("ZBC_KEY set, a typed key and a missing argument", ["attest-event", NODE_TEXT, "e"] + g, 2, S, env={"ZBC_KEY": SEED_V})
    case("ZBC_KEY set, a typed key in capitals and a missing argument", ["attest-event", "ED25519:" + NODE_SECRET, "e"] + g, 2, S, env={"ZBC_KEY": SEED_V})
    case("ZBC_KEY set, an ML-DSA-44 secret and a missing argument", ["attest-event", ML_TEXT, "e"] + g, 2, [ML_TEXT[10:], SEED_V], env={"ZBC_KEY": SEED_V})
    typed, bare, plain = node_names(); escrow = ["--escrow-timeout", "1800000000", "--escrow-approver"]
    for what, name in (("a node's name", typed), ("the name of a bare node key", bare), ("a node's name, lower case without separators", plain)):
        case("send-zbc, the recipient is " + what, ["send-zbc", SEED_V, name, "1"] + g, 2, [SEED_V])
        case("send-zbc, the escrow approver is " + what, ["send-zbc", SEED_V, acct, "1"] + escrow + [name] + g, 2, [SEED_V])
        case("set-split-policy, a share goes to " + what, ["set-split-policy", SEED_V, acct + "=70," + name + "=30"] + g, 2, [SEED_V])
    case("send-zbc, a node's name with --chain zbc", ["send-zbc", SEED_V, typed, "1", "--chain", "zbc"] + g, 2, [SEED_V])
    case("send-zbc, a node's name as recipient in the JSON", ["send-zbc", "--json-input"] + g, 2, [SEED_V], stdin=json.dumps({"sender_privkey": SEED_V, "recipient": typed, "amount": "1"}))
    case("send-zbc, a node's name as escrow approver in the JSON", ["send-zbc", "--json-input"] + g, 2, [SEED_V],
         stdin=json.dumps({"sender_privkey": SEED_V, "recipient": acct, "amount": "1", "escrow": {"approver": plain, "timeout": 1800000000}}))
    case("transfer-token, the recipient is a node's name", ["transfer-token", SEED_V, typed, "1", "1"] + g, 2, [SEED_V])
    case("multisig, a participant is a node's name", ["multisig", SEED_V, acct + "," + typed, "1", "0", SEED_1, acct, "1"] + g, 2, [SEED_V, SEED_1])
    case("archival-register, the node is named", ["archival-register", SEED_V, typed, "d", "u"] + g, 0, [SEED_V])
    case("archival-unregister, the node is named", ["archival-unregister", SEED_V, typed] + g, 0, [SEED_V])
    # the proof line: with --offline nothing is asked of a node (no node answers at the default --api here), the line names its block
    ed, ml = good[2]["line"], good[3]["line"]; ml_name = text_form(key_hash(bytes.fromhex(good[3]["typed_key"])), "ZNK"); V = [SEED_V]
    small, ml_forged = (next(c["line"] for c in checks if c["case"].startswith(w)) for w in ("Ed25519 key of small order", "ML-DSA-44 signature altered"))
    forged = next(c["line"] for c in checks if c["case"] == "Ed25519 signature not the key's")
    yes, no = {"has": {"proof_verified": True}, "stderr": ""}, {"has": {"proof_verified": False}, "stderr": NOT_CHECKED + "\n"}
    case("register-node, proof line", ["register-node", SEED_V, ed, "1"] + g, 0, V, **yes)
    case("register-node, ML-DSA-44 proof line", ["register-node", SEED_V, ml, "1"] + g, 0, V, **no)
    case("register-node, ML-DSA-44 proof line with a signature that is not the key's: not checked here, and said", ["register-node", SEED_V, ml_forged, "1"] + g, 0, V, **no)
    case("register-node, a proof line with a key of small order", ["register-node", SEED_V, small, "1"] + g, 10, V)
    signed_small = next(c["line"] for c in checks if c["case"].startswith("The identity point with the sign bit set"))
    case("register-node, a proof line with a key of small order written with the sign bit set", ["register-node", SEED_V, signed_small, "1"] + g, 10, V)
    loose_r = next(c["line"] for c in checks if c["case"].startswith("Ed25519 signature whose R is no canonical encoding"))
    case("register-node, a proof line whose signature has an R that is no canonical encoding", ["register-node", SEED_V, loose_r, "1"] + g, 10, V)
    case("register-node, proof line in the JSON", ["register-node", "--json-input"] + g, 0, V, stdin=json.dumps({"sender_privkey": SEED_V, "node_privkey": ml, "locked_balance": "1"}))
    case("register-node, proof line made for another account", ["register-node", SEED_1, ed, "1"] + g, 2, [SEED_1])
    case("register-node, proof line of the context's owner", ["register-node", SEED_V, good[0]["line"], "1"] + g, 2, V)
    case("register-node, proof line with a signature that is not the key's", ["register-node", SEED_V, forged, "1"] + g, 10, V)
    case("register-node, proof line one character short", ["register-node", SEED_V, ed[:-1], "1"] + g, 2, V)
    case("register-node, the node's name alone", ["register-node", SEED_V, typed, "1"] + g, 2, V)
    case("update-node, proof line", ["update-node", SEED_V, ml, "1"] + g, 0, V, **no)
    case("update-node, the node's name and no new key", ["update-node", SEED_V, typed, "1"] + g, 2, V)
    case("claim-node, the node's name alone", ["claim-node", SEED_V, typed] + g, 2, V)
    case("remove-node, proof line: the proof is no part of it, nothing to say of it", ["remove-node", SEED_V, ml] + g, 0, V, stderr="")
    case("remove-node, the node's name", ["remove-node", SEED_V, typed] + g, 0, V)
    case("remove-node, the node's name in lower case without separators: a key is named in its written form", ["remove-node", SEED_V, plain] + g, 2, V)
    case("remove-node, a name with a wrong checksum", ["remove-node", SEED_V, typed[:-1] + ("A" if typed[-1] != "A" else "B")] + g, 2, V)
    case("remove-node, an account's address", ["remove-node", SEED_V, acct] + g, 2, V)
    case("key change, the node named and the new key's proof line", ["update-node", SEED_V, typed, "1", ml] + g, 0, V, **no)
    case("key change from an ML-DSA-44 line to an Ed25519 line: the proof is the new key's", ["update-node", SEED_V, ml, "1", ed] + g, 0, V, **yes)
    case("key change, stake 0", ["update-node", SEED_V, typed, "0", ml] + g, 0, V)
    case("key change in the JSON", ["update-node", "--json-input"] + g, 0, V,
         stdin=json.dumps({"sender_privkey": SEED_V, "node_privkey": ml_name, "locked_balance": "1", "new_node_privkey": ed}))
    case("key change, the present key's own proof line as the new key", ["update-node", SEED_V, typed, "1", ed] + g, 2, V)
    case("key change, the new key named only", ["update-node", SEED_V, typed, "1", ml_name] + g, 2, V)
    case("key change, the new key as 64 hex", ["update-node", SEED_V, typed, "1", SEED_2] + g, 2, V + [SEED_2])
    case("key change, an ML-DSA-44 secret as the new key", ["update-node", SEED_V, typed, "1", ML_TEXT] + g, 2, V + [ML_TEXT[10:]])
    case("key change, the new key's line made for another account", ["update-node", SEED_1, typed, "1", ml] + g, 2, [SEED_1])
    case("key change, the present node as 64 hex", ["update-node", SEED_V, SEED_2, "1", ml] + g, 2, V + [SEED_2])
    case("new_node_privkey on another command is not taken", ["remove-node", SEED_V, typed, ml] + g, 2, V)
    # the key proof of a gateway's and a relay's registration
    gw, rl = proofs
    G = ["register-gateway", SEED_V, PUB_2, "gw.example.org", "https://gw.example.org"]
    R = ["register-relay", SEED_V, ed_pub(SEED_1).hex(), SEED_2, "relay.example.org", "https://relay.example.org"]
    bad_proof = gw["key_proof"][:-2] + ("00" if gw["key_proof"][-2:] != "00" else "01")
    case("register-gateway, the gateway key signs", G + [SEED_2] + g, 0, [SEED_V, SEED_2])
    case("register-gateway, the proof given", G + ["", gw["key_proof"]] + g, 0, V)
    case("register-gateway, the proof given in the JSON", ["register-gateway", "--json-input"] + g, 0, V,
         stdin=json.dumps({"sender_privkey": SEED_V, "gateway_key": PUB_2, "domain": "gw.example.org", "url": "https://gw.example.org", "key_proof": gw["key_proof"]}))
    case("register-gateway, neither key nor proof", G + g, 2, V)
    case("register-gateway, both key and proof", G + [SEED_2, gw["key_proof"]] + g, 2, [SEED_V, SEED_2])
    case("register-gateway, a key that is not the gateway's", G + [SEED_1] + g, 2, [SEED_V, SEED_1])
    case("register-gateway, a proof the gateway key did not make", G + ["", bad_proof] + g, 10, V)
    case("register-gateway, the proof of another url", G[:4] + ["https://other.example.org", "", gw["key_proof"]] + g, 10, V)
    case("register-gateway, the proof for another sender", ["register-gateway", SEED_1] + G[2:] + ["", gw["key_proof"]] + g, 10, [SEED_1])
    case("register-gateway, the proof on another chain", G + ["", gw["key_proof"], "--genesis", "09" * 32, "--timestamp", str(T0), "--offline"], 10, V)
    case("register-gateway, a proof of 63 bytes", G + ["", gw["key_proof"][:-2]] + g, 2, V)
    case("register-gateway, no chain to bind (--genesis v1)", G + [SEED_2, "--genesis", "v1", "--timestamp", str(T0), "--offline"], 2, [SEED_V, SEED_2])
    # a private key besides the sender's: '-' = one line of standard input, '@env' or nothing = the variable its description names
    K, reg = [SEED_V, SEED_2], {"ZBC_REGISTERED_KEY": SEED_2}
    same = {"has": {"key_proof": gw["key_proof"]}}
    case("register-gateway, the gateway's key from standard input", G + ["-"] + g, 0, K, stdin=SEED_2 + "\n", **same)
    case("register-gateway, the gateway's key @env", G + ["@env"] + g, 0, K, env=reg, **same)
    case("register-gateway, the gateway's key left out, the variable set", G + g, 0, K, env=reg, **same)
    case("register-gateway, no key on the command line at all", ["register-gateway", "-"] + G[2:] + ["-"] + g, 0, K, stdin=SEED_2 + "\n", env={"ZBC_KEY": SEED_V}, **same)
    case("register-gateway, '-' and nothing on standard input", G + ["-"] + g, 2, V, stdin="")
    case("register-gateway, @env and the variable not set", G + ["@env"] + g, 2, V)
    case("register-gateway, the variable holds another key", G + ["@env"] + g, 2, [SEED_V, SEED_1], env={"ZBC_REGISTERED_KEY": SEED_1})
    case("register-gateway, the gateway's key @env in the JSON", ["register-gateway", "--json-input"] + g, 0, K, env=reg, **same,
         stdin=json.dumps({"sender_privkey": SEED_V, "gateway_key": PUB_2, "domain": "gw.example.org", "url": "https://gw.example.org", "gateway_privkey": "@env"}))
    case("remove-node, the node's key @env", ["remove-node", SEED_V, "@env"] + g, 0, S, env={"ZBC_NODE_KEY": NODE_TEXT})
    case("remove-node, the node's key from standard input", ["remove-node", SEED_V, "-"] + g, 0, S, stdin=NODE_TEXT + "\n")
    case("governance-vote, the node's key @env", ["governance-vote", "@env", "min_fee", "5000000"] + g, 0, S, env={"ZBC_NODE_KEY": NODE_TEXT})
    case("key change, both keys from standard input, one line each", ["update-node", SEED_V, "-", "1", "-"] + g, 2, V + [NODE_SECRET], stdin=NODE_TEXT + "\n" + NODE_TEXT + "\n")
    case("key change, the new key @env and ZBC_NEW_NODE_KEY set to the present key", ["update-node", SEED_V, typed, "1", "@env"] + g, 2, V + [NODE_SECRET], env={"ZBC_NEW_NODE_KEY": NODE_TEXT})
    case("a private key in the wrong place is not repeated", ["register-node", SEED_V, typed, SEED_2] + g, 2, K)
    case("a private key where the fee stands is not repeated", ["remove-node", SEED_V, typed, SEED_2] + g, 2, K)
    case("register-relay, the relay key signs", R + [SEED_1] + g, 0, [SEED_V, SEED_1])
    case("register-relay, the proof given", R + ["", rl["key_proof"]] + g, 0, V)
    case("register-relay, neither key nor proof", R + g, 2, V)
    case("register-relay, the gateway's proof", R + ["", gw["key_proof"]] + g, 10, V)
    return out

# ---- the file ---------------------------------------------------------------------------------
def build(given):
    """`given`: what this script cannot make, the ML-DSA-44 keys and signatures."""
    owner, block, height, locked = bytes.fromhex(given["owner_account"]), bytes.fromhex(given["block_hash"]), given["block_height"], given["locked_balance"]
    digest, msg = bytes.fromhex(given["duty_digest"]), proof_message(bytes.fromhex(given["owner_account"]), bytes.fromhex(given["block_hash"]), given["block_height"])
    ed_typed, ml_typed = b"\x01" + ed_pub(NODE_SECRET), bytes.fromhex(given["ml_typed_key"])
    ed_proof, ml_proof = msg + node_sign(NODE_SECRET, OWNER_DOMAIN, msg), msg + bytes.fromhex(given["ml_owner_signature"])
    assert len(ml_typed) == 1313 and ml_typed[0] == 2 and len(ml_proof) == 72 + 2421
    records = []
    for text, typed, proof, new, new_proof, duty in (
            (NODE_TEXT, ed_typed, ed_proof, ml_typed, ml_proof, node_sign(NODE_SECRET, DUTY_DOMAIN, digest)),
            (ML_TEXT, ml_typed, ml_proof, ed_typed, ed_proof, bytes.fromhex(given["ml_duty_signature"]))):
        h = key_hash(typed)
        records.append({"secret_text": text, **key_record(typed), "proof_of_ownership": proof.hex(), "duty_signature": duty.hex(),
                        "bodies": {k: v.hex() for k, v in bodies(typed, h, owner, locked, proof, new, new_proof).items()}})
    test_1 = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"   # RFC 8032 test 1
    for typed in (b"\x01" + ed_pub(test_1), bytes.fromhex(given["ml_typed_key_2"])):
        records.append(key_record(typed))
    message = bytes(range(40))
    ml_signature_v = bytes.fromhex(given["ml_owner_signature_v"])
    assert len(ml_signature_v) == 2421 and ml_signature_v[0] == 2
    good, bad = proof_lines(given, ml_signature_v); checks = proof_checks(good); proofs = key_proofs()
    return {
        "license": LICENSE,
        "description": "Typed node keys (node-keys.md): the layout of a chain with typed node keys. `keys`: typed key = type byte || key, key_hash = "
                       "SHA3-256('ZBC-NODE-KEY-V1' || typed key), name = the ZNK_ text of the key hash, node_account = 11000000 || key hash; the first two also carry "
                       "the proof of ownership and the bodies built from `context` (update_key_change goes to the other key of the two and carries that key's proof), "
                       "and the typed signature of context.duty_digest under ZBC-DUTY-V1. ML-DSA-44 keys and signatures are data here: published test values, nothing to reproduce. "
                       "`signature`: a typed Ed25519 signature = 01 || Ed25519(secret, domain || 00 || message). `invalid`: typed keys and secret texts to refuse. "
                       "`chain_info`: what a node/info reply and a fee-params reply (null = could not be read) say of the chain (true = typed node keys, false = bare node keys, "
                       "null = not known). `layout_cases`: `node_command` = the command signs for a node, so it has to learn the layout; `refused` = "
                       "these parameters are refused on such a chain. `account_texts`: what may stand where an account is asked (`account` false = a node's name, refused on every chain); "
                       "`account_params`: parameters no body is built from, `param` naming a node. `transactions`: as transactions-all.json, a key 'ed25519:<64 hex>' being a node's; made by scripts/make-node-key-vectors.py. "
                       "`cli`: as cli.json; `output_has` = members the JSON answer holds with these values, `stderr` = the whole of standard error, but for the line that says the default fee is assumed (api.md 3c). `proof_lines`: the line 'ZBCNODE1:' + base64(typed key || message || typed signature || check), check = the first 4 bytes of "
                       "SHA3-256 over what stands before it (node-keys.md 8); `invalid.proof_lines` are refused when read. `proof_checks`: what a line that reads well is "
                       "refused for when `account` signs the transaction and the chain is at `tip_height` (exit_code 0 = taken, 2 = usage, 10 = verify_failed); "
                       "`proof_verified`: whether a port could verify the signature of a line that is taken (an ML-DSA-44 one it cannot, and says so). "
                       "`small_order_points`: the ten Ed25519 encodings refused as a public key and as the R of a signature, each point with and without the sign bit (signing.md 1a). "
                       "`key_proofs`: the registered key's signature a RegisterGateway and a RegisterRelay body ends with, key_proof = Ed25519(registered seed, message), "
                       "message = tag || genesis || sender_account || body_without_proof.",
        "context": {"owner_account": given["owner_account"], "block_hash": given["block_hash"], "block_height": height, "locked_balance": locked,
                    "proof_message": msg.hex(), "duty_digest": digest.hex()},
        "keys": records, "proof_lines": good, "proof_checks": checks, "key_proofs": proofs,
        "small_order_points": SMALL_ORDER,
        "signature": {"secret_text": "ed25519:" + test_1, "domain": "ZBC-TEST-V1", "message": message.hex(), "typed_signature": node_sign(test_1, b"ZBC-TEST-V1", message).hex()},
        "invalid": {**invalid(), "proof_lines": bad}, "chain_info": chain_info(), "layout_cases": layout_cases(good[2]["line"]), "account_texts": account_texts(),
        "account_params": account_params(), "transactions": transactions(ml_typed, ml_signature_v), "cli": cli_cases(good, checks, proofs)}

def given_from_specification(directory):
    """The specification's own files; everything this script computes must be what they print."""
    d = json.loads((directory / "node_keys_072.json").read_text()); r = json.loads((directory / "node-key-reveal-vectors.json").read_text())
    ed, ml = d["keys"]
    given = {"owner_account": d["owner_account"], "block_hash": d["block_hash"], "block_height": d["block_height"], "locked_balance": int(d["locked_balance_atomic"]),
             "duty_digest": d["duty_digest"], "ml_typed_key": ml["typed_key"], "ml_owner_signature": ml["body_770_claim"][2 * (32 + 72):],
             "ml_duty_signature": ml["duty_signature"], "ml_typed_key_2": "02" + r["keys"][1]["key"]}
    out = build(given)
    assert out["context"]["proof_message"] == d["proof_message"] and out["signature"]["typed_signature"] == r["ed25519_signature"]["typed_signature"]
    for mine, theirs in zip(out["keys"], (ed, ml)):
        for k in ("secret_text", "typed_key", "key_hash", "name", "node_id", "node_account", "duty_signature"): assert mine[k] == theirs[k], k
        for k, t in (("registration", "body_2_registration"), ("update_stake", "body_258_raise_the_stake"), ("update_key_change", "body_258_change_to_the_other_key"),
                     ("removal", "body_514_removal"), ("claim", "body_770_claim")): assert mine["bodies"][k] == theirs[t], t
    assert [k["key_hash"] for k in out["keys"][2:]] == [k["key_hash"] for k in r["keys"][:2]]
    return given

def given_from_file():
    d = json.loads(FILE.read_text()); ml = d["keys"][1]; c = d["context"]
    given = {**{k: c[k] for k in ("owner_account", "block_hash", "block_height", "locked_balance", "duty_digest")}, "ml_typed_key": ml["typed_key"],
             "ml_owner_signature": ml["proof_of_ownership"][2 * 72:], "ml_duty_signature": ml["duty_signature"], "ml_typed_key_2": d["keys"][3]["typed_key"]}
    if "proof_lines" in d: given["ml_owner_signature_v"] = d["proof_lines"][3]["signature"]
    return given

def ml_signature_from_tools(directory, ml_typed_key):
    """The ML-DSA-44 proof of ownership for the vector account at the reference block: zbc-cli register-node signs it, the key from standard input."""
    p = subprocess.run([str(pathlib.Path(directory) / "zbc-cli"), "register-node", SEED_V, "-", "1", "--offline", "--genesis", GENESIS, "--timestamp", str(T0),
                        "--block-height", str(REF_BLOCK["height"]), "--block-hash", REF_BLOCK["block_hash"]], input=ML_TEXT, capture_output=True, text=True)
    if p.returncode != 0: sys.exit("zbc-cli register-node: exit %d\n%s%s" % (p.returncode, p.stdout, p.stderr))
    body = bytes.fromhex(json.loads(p.stdout)["payload"]["transaction_body_bytes"])
    typed, rest = body[:1313], body[1313 + 36 + 8:]
    message = proof_message(account(ed_pub(SEED_V)), bytes.fromhex(REF_BLOCK["block_hash"]), REF_BLOCK["height"])
    assert typed.hex() == ml_typed_key and rest[:72] == message and len(rest) == 72 + 2421, "the tools' ML-DSA-44 key is not the vectors' key"
    return rest[72:].hex()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="source", help="directory with the specification's node-key vector files")
    ap.add_argument("--tools", help="directory of the built C++ tools: they make the one ML-DSA-44 signature this script cannot")
    ap.add_argument("--check", action="store_true", help="compare with the committed file instead of writing it")
    a = ap.parse_args()
    given = given_from_specification(pathlib.Path(a.source)) if a.source else given_from_file()
    if a.source and "ml_owner_signature_v" not in given: given["ml_owner_signature_v"] = given_from_file().get("ml_owner_signature_v")
    if a.tools: given["ml_owner_signature_v"] = ml_signature_from_tools(a.tools, given["ml_typed_key"])
    if not given.get("ml_owner_signature_v"): sys.exit("the committed file has no ML-DSA-44 proof for the vector account yet: give --tools <cpp build directory>")
    data = build(given)
    text = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    if a.check:
        if FILE.read_text() != text: sys.exit("spec/vectors/node-keys.json is not what this script writes")
        print("node-keys.json is current (%d transactions, %d cli cases)" % (len(data["transactions"]), len(data["cli"])))
    else:
        FILE.write_text(text); print("wrote %s: %d keys, %d transactions, %d cli cases" % (FILE.name, len(data["keys"]), len(data["transactions"]), len(data["cli"])))

if __name__ == "__main__":
    main()
