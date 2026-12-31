#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Generate spec/vectors/*.json by running the C++ reference tools.

    python3 scripts/make-vectors.py [--bin cpp/build] [--out spec/vectors] [--check]

Every value in the vectors is what the C++ tools printed; nothing is computed here. --check
regenerates into a temporary directory and fails if any file differs from the committed one,
which is what CI runs. A tiny local HTTP server stands in for a node during the three
node-registration commands, whose proof of ownership needs a reference block (and claim-node the
node registry, for the owner it notifies); standin_node.py for the runs of commands.json, whose
cases are in command_cases.py.

The C++ tools are those of node release 0.7.3. One kind of vector they no longer print is KEPT
as committed, and every run lists it: the layout with bare node keys (chains started before
0.7.2). The tools build typed node keys only; the typed forms are in node-keys.json, and this
script runs the tools on each of them. Nothing else: a vector the tools do not print is not a
vector.

Where what is signed depends on a chain rule, the tools are told offline that the rule is in
force (--rule <name>=on), for every rule the command's description names: the vectors are the
forms of the chains of 0.7.2 and later.
"""
import argparse, base64, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
GENESIS = "cf30b4a8c165da3bc004b3a397b18c68986271b0395f9df0e984552fb455cf1d"   # devnet, signing v2
GENESIS_B = "090ab3c7e0ce0630f9b6a3d9694dc4d2d5e1ccd018352ef27de6cd8de0a61878" # reference chain R
FEE = 5000000
T0 = 1700000000
SEED_V = "51bae95d58f32304a5c9d894819989a4fb04da6115d9a43612a026e7a5dd5d96"   # vector wallet account 0
SEED_1 = "11" * 32
SEED_2 = "22" * 32
MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
A_V = "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX"
A_1 = "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
# The quantum account of the secret 11 x 32 (addresses.md 2a), and the same 32 bytes with the common checksum.
Q_1 = "ZBQ_BXR7VTNC_3CCADZPJ_MZP6XD3X_SE7NUBC5_F3KCJKA2_NC7UTRN4_JULXJYHK"
Q_1_COMMON_CHECKSUM = "ZBQ_BXR7VTNC_3CCADZPJ_MZP6XD3X_SE7NUBC5_F3KCJKA2_NC7UTRN4_JULUOKFC"
Z_V = "ZBS_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJBNBJQ"   # the vector key's bytes as a ZBS_ (dataset) address
NODE_NAME = "ZNK_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43WTXZ7"   # a node's name: the reader gives its account, type 17
PUB_1 = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"   # public key of SEED_1 (A_1 as 64 hex)
REF_BLOCK = {"block_hash": "5a" * 32, "height": 1000}
# GET /api/v1/nodes as the stand-in node answers it. claim-node reads it for the node's owner, the transaction's recipient
# (node 0.6.1, rule claim_notifies_owner): node key 22..22 is registered to the vector key itself (SEED_V), node key 33..33
# to SEED_1's account, so the example is the owner's own claim and claim-node/other-claimer is someone else's.
NODE_REGISTRY = {"nodes": [
    {"node_public_key": "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
     "account_address": "000000005e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152", "registration_status": 0},
    {"node_public_key": "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce",
     "account_address": "00000000" + PUB_1, "registration_status": 0}]}
# ZBC-MSG-v1 vectors frozen when v2 shipped (2026-10-19): the tools no longer PRODUCE v1 signatures, but
# verify-message accepted them until MESSAGE_SIGNING_V1_SUNSET (2026-12-01T00:00:00Z), which has passed: every
# port checks that they are refused now, and with an earlier clock that they still verify.
LEGACY_V1_MESSAGE_VECTORS = [
 {
  "seed": "1111111111111111111111111111111111111111111111111111111111111111",
  "message": "hello zoobc",
  "message_hex": "68656c6c6f207a6f6f6263",
  "hex_input": False,
  "address": "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I",
  "public_key": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
  "digest": "124e46e8b679ff7d2e9b20d40c07b2f9b25fc4589a8050b4db77fb7d58bf8db7",
  "signature": "4cdf8cafca5d06dd6c81c5460c9affec7eada96a63943e485b673ae33da6330570885a8b3f5dd752cbbe2b4404ae9402cdd2f6c36a09941e5d8546dbdd4ef10b",
  "scheme": "ZBC-MSG-v1"
 },
 {
  "seed": "51bae95d58f32304a5c9d894819989a4fb04da6115d9a43612a026e7a5dd5d96",
  "message": "",
  "message_hex": "",
  "hex_input": False,
  "address": "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX",
  "public_key": "5e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152",
  "digest": "254fc9a7e66e381f0131d380d5f0cad5308eb941d17a618159e6749d2ae7987e",
  "signature": "539a64d654ededde23ca2300caf730eb92fea8f020b93867f99e0eae52f848a5bc021cc67374abbf173d901fae645f2a637900930176eccdf3cd3c3ed295360e",
  "scheme": "ZBC-MSG-v1"
 },
 {
  "seed": "51bae95d58f32304a5c9d894819989a4fb04da6115d9a43612a026e7a5dd5d96",
  "message": "héllo ✓ zoobc",
  "message_hex": "68c3a96c6c6f20e29c93207a6f6f6263",
  "hex_input": False,
  "address": "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX",
  "public_key": "5e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152",
  "digest": "3fe22c6eebd90012a7b42c1026ac5a4251248106bcb83a2e3270f18a728513ca",
  "signature": "e073445c513326d9952ecea037640b84aa3d8d7838db125983a6ec4ffc7a34b387128c9e0658d7d9239f621ee6513de18541e1dc08473fb9ac68ce31dbd8bb06",
  "scheme": "ZBC-MSG-v1"
 },
 {
  "seed": "2222222222222222222222222222222222222222222222222222222222222222",
  "message": None,
  "message_hex": "00ff10",
  "hex_input": True,
  "address": "ZBC_UCNKL5D2_M5MYAL7Z_KX4NYLJK_CSS4THJD_X2L7QZAS_P74TQNCV_UTYAGL5D",
  "public_key": "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
  "digest": "c95cb3b96b40032834abb7aaa8e549321c55a72f74a4feeda5de516ac62d365b",
  "signature": "c844a6c49bed43d0a65814c809a70fdd0bce3b6ed93d59649f48d70228cfe8fcdb1820b42fb1bd162b59a68237e0c17b852eb21199ded46730bf70a19d1eec0a",
  "scheme": "ZBC-MSG-v1"
 },
 {
  "seed": "2222222222222222222222222222222222222222222222222222222222222222",
  "message": None,
  "message_hex": "",
  "hex_input": True,
  "address": "ZBC_UCNKL5D2_M5MYAL7Z_KX4NYLJK_CSS4THJD_X2L7QZAS_P74TQNCV_UTYAGL5D",
  "public_key": "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
  "digest": "254fc9a7e66e381f0131d380d5f0cad5308eb941d17a618159e6749d2ae7987e",
  "signature": "7bf51671eebbaca6d4912e508305d62b2d0a77135e2ed66922b2a3944639c6a4372117fe6681560267d157b9bd5cb52385d137de989ee68444db57fd086ba406",
  "scheme": "ZBC-MSG-v1"
 },
 {
  "seed": "51bae95d58f32304a5c9d894819989a4fb04da6115d9a43612a026e7a5dd5d96",
  "message": "The quick brown fox jumps over the lazy dog",
  "message_hex": "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
  "hex_input": False,
  "address": "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX",
  "public_key": "5e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152",
  "digest": "996fd492a482c0c70b96f7e83828ccc82651b56adb4b7ae2bf9486b02d89bdfd",
  "signature": "a02defa0f79f37ab9c88a54b52e1518adb844706c13b94dbbc97ca525be9eaf15efb28f294eb4b63837a5d51433c48ffa8786d7874495dd94e67ae3945c73a03",
  "scheme": "ZBC-MSG-v1"
 }
]

# ---- what the 0.7.2 tools no longer print: kept as committed, never silently ----------------
BARE = "bare node keys: the 0.7.2 tools build typed node keys only (node-keys.json has the typed form)"
KEPT_NODE_NAME = "bare node keys: the 0.7.2 tools print the name of a typed key only (the name is worked out again here, addresses.md 2)"
# Every kept entry by file and name, with its reason. The list is exact: a run that keeps another entry, or one fewer, fails, and
# a vector that differs from what the tools print and is not named here fails --check.
KEPT = {
    "transactions-all.json": {name: BARE for name in (
        "register-node/example", "update-node/example", "remove-node/example", "claim-node/example", "claim-node/other-claimer",
        "fee-vote-commit/example", "fee-vote-reveal/example", "governance-vote/example")},
    "keys.json": {"node_address of " + name: KEPT_NODE_NAME for name in (
        "seed 51bae95d", "seed 11111111", "seed 22222222", "seed 00000000", "seed ffffffff", "seed 9d61b19d",
        "wallet account 0", "wallet account 1", "wallet account 2",
        "wallet account 0 with a passphrase", "wallet account 1 with a passphrase", "wallet account 2 with a passphrase")},
}
kept = []   # (file, name) of this run
def keep(file, name):
    if name not in KEPT.get(file, {}): sys.exit("%s: %s is not in the list of what may be kept" % (file, name))
    kept.append((file, name))
def bare_node_name(public_key_hex):
    """The ZNK_ text of a bare Ed25519 key (addresses.md 2), which the tools no longer print."""
    k = bytes.fromhex(public_key_hex); b32 = base64.b32encode(k + hashlib.sha3_256(k + b"ZNK").digest()[:3]).decode()
    return "ZNK" + "".join("_" + b32[i:i + 8] for i in range(0, 56, 8))
_committed = {}
def committed(name):
    if name not in _committed: _committed[name] = json.loads((ROOT / "spec" / "vectors" / name).read_text())
    return _committed[name]

BIN = None
def run(args, stdin=None, env_set=None):
    env = dict(os.environ)
    for k in ("ZBC_KEY", "ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH"): env.pop(k, None)
    env.update(env_set or {})
    p = subprocess.run(args, input=stdin, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout, p.stderr
def cli(*args, stdin=None, env=None):
    return run([str(BIN / "zbc-cli"), *args], stdin=stdin, env_set=env)
def must_json(rc, out, err, what):
    if rc != 0:
        sys.exit("%s: exit %d\n%s\n%s" % (what, rc, out, err))
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        sys.exit("%s: not JSON:\n%s" % (what, out))

# ---------------------------------------------------------------- keys ----------------------
def keys_vectors():
    seeds = [SEED_V, SEED_1, SEED_2, "00" * 31 + "01", "ff" * 32,
             "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"]  # RFC 8032 test 1 seed
    out = []
    was = {k["seed"]: k for k in committed("keys.json")["seeds"]}
    for s in seeds:
        a = must_json(*run([str(BIN / "zbc-account-from-key"), s]), "account-from-key")
        assert a["public_key"] == was[s]["public_key"]
        keep("keys.json", "node_address of seed " + s[:8])
        out.append({"seed": s, "public_key": a["public_key"], "address": a["account_address"], "node_address": bare_node_name(a["public_key"])})
    wallets = []
    for passphrase in ("", "TREZOR"):
        args = [str(BIN / "zbc-wallet-gen"), "--mnemonic", MNEMONIC, "--count", "3"]
        if passphrase: args += ["--password", passphrase]
        w = must_json(*run(args), "wallet-gen")
        was_w = next(x for x in committed("keys.json")["wallets"] if x["passphrase"] == passphrase)["accounts"]
        accts = []
        for a, n in zip(w["accounts"], was_w):
            assert a["private_key"] == n["seed"]
            keep("keys.json", "node_address of wallet account %d%s" % (a["account"], " with a passphrase" if passphrase else ""))
            accts.append({"index": a["account"], "path": a["path"], "seed": a["private_key"], "public_key": a["public_key"],
                          "address": a["address"], "node_address": bare_node_name(a["public_key"])})
        wallets.append({"mnemonic": MNEMONIC, "passphrase": passphrase, "accounts": accts})
    return {"description": "Ed25519 seed -> public key -> ZBC_ account address and ZNK_ node address (signing.md 1, addresses.md 2); "
                           "BIP-39 mnemonic + passphrase -> SLIP-10 m/44'/883'/<index>' accounts.",
            "seeds": out, "wallets": wallets}

# ---------------------------------------------------------------- addresses -----------------
def bech32_encode(hrp, data):
    """Plain bech32 (BIP 173) of raw bytes, used only to build one Cardano input string."""
    CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    bits = "".join(f"{b:08b}" for b in data); bits += "0" * (-len(bits) % 5)
    d = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    def polymod(v):
        c = 1
        for x in v:
            b = c >> 25; c = ((c & 0x1ffffff) << 5) ^ x
            for k in range(5):
                if (b >> k) & 1: c ^= G[k]
        return c
    hrpx = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = polymod(hrpx + d + [0] * 6) ^ 1
    return hrp + "1" + "".join(CS[x] for x in d) + "".join(CS[(pm >> 5 * (5 - i)) & 31] for i in range(6))

CARDANO_BASE = bech32_encode("addr", bytes([0x01]) + bytes(range(1, 29)) + bytes(range(101, 129)))      # payment key + stake key
CARDANO_REWARD = bech32_encode("stake", bytes([0xe1]) + bytes(range(1, 29)))
CARDANO_SCRIPT = bech32_encode("addr", bytes([0x71]) + bytes(range(1, 29)))                             # enterprise address of a script
CARDANO_TESTNET = bech32_encode("addr_test", bytes([0x60]) + bytes(range(1, 29)))
ADDRESS_INPUTS = [
    A_V, A_1, A_1.lower(), A_1.replace("_", "-"), "ZBC-2BFLEMTU_FO2KWOQT-NC6UMFPE_43ICESVX-DIAWXL4F_ECRTFSLX-Q43UIV2I",
    "ZNK_" + A_1[4:],                       # ZBC_ body behind a ZNK_ prefix: bad checksum (the prefix is hashed)
    "ZNK_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43WTXZ7",   # genuine ZNK_ form of seed 11..11: same key, type 0
    "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2J",   # last char changed: bad checksum
    "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX",            # too short
    "5e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152",     # 64 hex = raw ZooBC key
    "5E8EB28DCCAA94A992F7169FA67966207D96AA55DF7D24D2D6EC1F538C9F2152",
    "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", "d8da6bf26964af9d7eed9e03e53415d37aa96045",
    "0x1234",                                                              # not an address
    "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
    "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    "11111111111111111111111111111111", "So11111111111111111111111111111111111111112",
    "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5", "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
    "TJRabPrwbZy45sbavfcjinPJC18kjpRTv8", "rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH", "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx",
    "addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3jcu5d8ps",       # not a valid enterprise address
    bech32_encode("addr", bytes([0x61]) + bytes(range(1, 29))),            # a valid one: header 0x61 + 28-byte key hash
    "", "hello", "ZBC_",
    # what the reader of 0.7.2 refuses or reads otherwise than the reader before it (addresses.md 3)
    "0xD8dA6BF26964aF9D7eEd9e03E53415D37aA96045",                          # mixed case, one letter's case wrong: EIP-55 fails
    "0xD8DA6BF26964AF9D7EED9E03E53415D37AA96045",                          # one case: no checksum to fail
    CARDANO_BASE, CARDANO_BASE.upper(), CARDANO_REWARD, CARDANO_SCRIPT, CARDANO_TESTNET,
    "ZTX_" + A_1[4:], "ZBG_" + A_1[4:], "ZBR_" + A_1[4:], "ZXX_" + A_1[4:],
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",                          # a bech32 Bitcoin address with one character wrong
    "TJRabPrwbZy45sbavfcjinPJC18kjpRTv9",                                  # a Tron address with one character wrong
    "abcdefghijkmnopqrstuvwxyzabcdefghijkmnopq", "ABCDEFGHJKLMNPQRSTUVWXYZABCDEFGHJKLMNPQRS",   # base58 in one case: no Solana key without the chain named
    # the 59-character rule (addresses.md 2): separators and whitespace are cosmetic, case is free
    A_V.replace("_", ""), A_1.replace("_", "").lower(), "ZBS" + A_V[3:].replace("_", ""),
    A_V[:28] + " " + A_V[28:], A_V.replace("_", "\t"), "  " + A_V.replace("_", "-") + "\n",
    "ZNK" + A_V[3:].replace("_", ""),                                       # bare form is ZooBC only behind ZBC/ZBS: bad checksum anyway
    "zbc" + A_V[3:].replace("_", "").lower()[:55] + "8",                   # bare form with a character outside base32
    A_V.replace("_", "")[:58],                                             # 58 significant characters
    # a node's name without separators, and with spaces for them
    "ZNK2BFLEMTUFO2KWOQTNC6UMFPE43ICESVXDIAWXL4FECRTFSLXQ43WTXZ7", "ZNK 2BFLEMTU FO2KWOQT NC6UMFPE 43ICESVX DIAWXL4F ECRTFSLX Q43WTXZ7",
    Z_V,                                                                    # a genuine ZBS_ address: type 10
    # a quantum account (type 18): its checksum covers the four type bytes too
    Q_1, Q_1.lower(), Q_1.replace("_", ""), Q_1.replace("_", " "), Q_1[:-1] + "J", Q_1_COMMON_CHECKSUM, "ZBC" + Q_1[3:], "ZNK" + Q_1[3:],
]
# --chain: the hinted reading; for btc/ada/xrp/trx/xtz an address detection reads as another chain is refused. A reading that
# fails is the answer: nothing reads the text a second time.
CHAIN_INPUTS = [
    ("eth", "d8da6bf26964af9d7eed9e03e53415d37aa96045"), ("zbc", "5e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152"),
    ("sol", "11111111111111111111111111111111"), ("btc", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"),
    ("btc", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), ("btc", A_1), ("btc", "5e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152"),
    ("btc", "11111111111111111111111111111111"), ("btc", "11" * 32), ("btc", "  0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045\n"),
    ("btc", "ZNK2BFLEMTUFO2KWOQTNC6UMFPE43ICESVXDIAWXL4FECRTFSLXQ43WTXZ7"), ("btc", Z_V),
    ("trx", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), ("tron", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
    ("xrp", "TJRabPrwbZy45sbavfcjinPJC18kjpRTv8"), ("ada", "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"),
    ("xtz", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"),
    ("eth", A_1), ("eth", "ZNK_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43WTXZ7"), ("eth", Z_V),
    ("eth", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), ("eth", "11" * 32),
    ("sol", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"), ("sol", "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"),
    ("dot", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"),
    ("zbc", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"), ("zbc", "11111111111111111111111111111111"), ("zbs", A_V),
    ("eth", "0xD8dA6BF26964aF9D7eEd9e03E53415D37aA96045"), ("eth", "D8dA6BF26964aF9D7eEd9e03E53415D37aA96045"),
    ("sol", "abcdefghijkmnopqrstuvwxyzabcdefghijkmnopq"), ("ada", CARDANO_BASE), ("bitcoin", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"),
    ("nochain", A_V), ("nochain", "5e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152"),
    ("zbc", "ZNK_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43WTXZ7"), ("zbc", "ZBG_" + A_1[4:]),
    ("zbc", Q_1), ("zbs", Q_1), ("eth", Q_1), ("btc", Q_1), ("btc", Q_1.replace("_", "")), ("nochain", Q_1),
]
def decode_recipient(unsigned_hex):
    """Recipient field of the envelope: offset 4+1+8+36 = 49; type int32 LE then the payload."""
    b = bytes.fromhex(unsigned_hex)
    t = int.from_bytes(b[49:53], "little", signed=True)
    sizes = {0: 32, 1: 20, 4: 20, 5: 20, 6: 20, 7: 20, 8: 32, 9: 32, 10: 32, 11: 32, 12: 32, 13: 28, 14: 20, 15: 20, 16: 20, 17: 32, 18: 32}
    n = sizes[t]
    return t, b[49:53 + n].hex()
def node_name(text, chain, refusal):
    """A node's name (ZNK_): refused as a recipient (`account` false), and read as type 17 wherever the tools only name an account.
    The bytes are those sender-list-entry prints, which pays nobody; None for any other refusal."""
    if "a node's own account (type 17) receives nothing" not in (refusal.get("error") or ""): return None
    j = must_json(*cli("sender-list-entry", text, A_1, *(["--chain", chain] if chain else []), "--genesis", GENESIS, "--offline"), "sender-list-entry " + text)
    assert j["holder"].startswith("11000000") and len(j["holder"]) == 72, j
    return {"input": text, **({"chain": chain} if chain else {}), "valid": True, "account": False, "account_type": 17, "address_bytes": j["holder"], "type_label": "Node"}

def addresses_vectors():
    out = []
    for a in ADDRESS_INPUTS:
        rc, o, e = cli("send-zbc", SEED_V, a, "1", "--fee", "1", "--timestamp", "1", "--genesis", "v1", "--offline")
        if rc == 0:
            j = json.loads(o); t, typed = decode_recipient(j["unsigned_bytes"])
            # zbc-send (the standalone) also names the type; same decoder, so the bytes must agree
            k = must_json(*run([str(BIN / "zbc-send"), SEED_V, a, "1", "--fee", "1", "--timestamp", "1", "--genesis", "v1", "--offline"]), "zbc-send " + a)
            assert k["unsigned_bytes"] == j["unsigned_bytes"], a
            new = {"input": a, "valid": True, "account_type": t, "address_bytes": typed, "type_label": k["recipient_type"], "display": k["recipient"]}
            out.append(new)
        else:
            j = json.loads(o) if o.strip().startswith("{") else {}
            out.append(node_name(a, "", j) or {"input": a, "valid": False, "exit_code": rc, "error_class": j.get("error_class")})
    for chain, a in CHAIN_INPUTS:
        rc, o, e = cli("send-zbc", SEED_V, a, "1", "--chain", chain, "--fee", "1", "--timestamp", "1", "--genesis", "v1", "--offline")
        if rc == 0:
            j = json.loads(o); t, typed = decode_recipient(j["unsigned_bytes"])
            k = must_json(*run([str(BIN / "zbc-send"), SEED_V, a, "1", "--chain", chain, "--fee", "1", "--timestamp", "1", "--genesis", "v1", "--offline"]), "zbc-send --chain " + a)
            assert k["unsigned_bytes"] == j["unsigned_bytes"], a
            new = {"input": a, "chain": chain, "valid": True, "account_type": t, "address_bytes": typed, "type_label": k["recipient_type"], "display": k["recipient"]}
            out.append(new)
        else:
            j = json.loads(o) if o.strip().startswith("{") else {}
            out.append(node_name(a, chain, j) or {"input": a, "chain": chain, "valid": False, "exit_code": rc, "error_class": j.get("error_class")})
    return {"description": "What parse_address (addresses.md 3) makes of each input as a send-zbc recipient: valid or not, the account type and "
                           "the full typed address bytes (4-byte type LE + payload). `chain` = the --chain option. `type_label` is the recipient_type the "
                           "tools print (the account type's name); `display` is zbc-send's recipient. A node's name (ZNK_) is read as the node's own "
                           "account, type 17, and refused wherever an ACCOUNT is asked (`account` false: addresses.md 3, `account_texts` of "
                           "node-keys.json): its bytes are those sender-list-entry prints. The rest is produced by zbc-cli send-zbc --offline and zbc-send.",
            "vectors": out}

# ---------------------------------------------------------------- messages ------------------
def messages_vectors():
    cases = [(SEED_1, "hello zoobc", False), (SEED_V, "", False), (SEED_V, "héllo ✓ zoobc", False), (SEED_2, "00ff10", True), (SEED_2, "", True),
             (SEED_V, "The quick brown fox jumps over the lazy dog", False)]
    out = []
    for seed, msg, hexin in cases:
        args = ["sign-message", seed, msg, "--genesis", GENESIS] + (["--hex"] if hexin else [])
        j = must_json(*cli(*args), "sign-message")
        assert j["scheme"] == "ZBC-MSG-v2" and j["genesis_hash"] == GENESIS
        v = must_json(*cli("verify-message", j["address"], msg, j["signature"], "--genesis", GENESIS, *(["--hex"] if hexin else [])), "verify-message")
        assert v["valid"] is True and v["exit_code"] == 0 and v["scheme"] == "ZBC-MSG-v2"
        out.append({"seed": seed, "message": None if hexin else msg, "message_hex": j["message_hex"], "hex_input": hexin, "genesis_hash": GENESIS,
                    "address": j["address"], "public_key": j["public_key"], "digest": j["digest"], "signature": j["signature"], "scheme": j["scheme"]})
    v0 = out[0]
    neg = []
    for name, addr, msg, sig, genesis in [("tampered message", v0["address"], "hello zoobd", v0["signature"], GENESIS),
                                          ("other signer", out[1]["address"], "hello zoobc", v0["signature"], GENESIS),
                                          ("corrupted signature", v0["address"], "hello zoobc", "00" + v0["signature"][2:], GENESIS),
                                          ("other chain (v2 is chain-bound)", v0["address"], "hello zoobc", v0["signature"], GENESIS_B)]:
        rc, o, e = cli("verify-message", addr, msg, sig, "--genesis", genesis)
        j = json.loads(o)
        neg.append({"case": name, "address": addr, "message": msg, "signature": sig, "genesis_hash": genesis, "valid": j["valid"], "exit_code": rc, "error_class": j["error_class"]})
    for name, addr, msg, sig, code in [("signature not hex", v0["address"], "hello zoobc", "zz" * 64, 2),
                                       ("signature wrong length", v0["address"], "hello zoobc", "00" * 63, 2),
                                       ("address not ZBC", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "hello zoobc", v0["signature"], 2)]:
        rc, o, e = cli("verify-message", addr, msg, sig)
        neg.append({"case": name, "address": addr, "message": msg, "signature": sig, "valid": False, "exit_code": rc, "error_class": json.loads(o)["error_class"]})
    return {"description": "ZBC-MSG-v2 (signing.md 5a): digest = SHA3-256('ZBC-MSG-v2' || genesis_hash || message), signature = Ed25519(seed, digest); "
                           "`genesis_hash` is the chain signed for. `hex_input` = the message was given as hex bytes. `invalid` lists verify-message "
                           "outcomes that must fail (one of them: a v2 signature checked against another chain). `legacy_v1`: ZBC-MSG-v1 vectors, "
                           "digest = SHA3-256('ZBC-MSG' || message); verify-message accepts them until 2026-12-01T00:00:00Z, never produces them.",
            "vectors": out, "invalid": neg, "legacy_v1": LEGACY_V1_MESSAGE_VECTORS}

# ---------------------------------------------------------------- encryption ----------------
# The sealed-message construction (signing.md 9) is libsodium's crypto_box_seal, which draws a random
# ephemeral key, so the tools' own output cannot be compared byte for byte. The `sealed` vectors are
# therefore built by libsodium itself (the library the tools link) with a FIXED ephemeral key, opened
# back by libsodium and by the C++ tool; the `samples` are the tools' own random-key output, which every
# implementation must open. --check ignores the samples (they differ on every run) and re-checks the rest.
def _sodium():
    import ctypes, ctypes.util
    lib = ctypes.CDLL(ctypes.util.find_library("sodium") or "libsodium.so.23")
    assert lib.sodium_init() >= 0
    return lib

def encryption_vectors():
    import ctypes
    lib = _sodium()
    def buf(n): return ctypes.create_string_buffer(max(n, 1))
    def convert(seed_hex):
        edpk, edsk, xpk, xsk = buf(32), buf(64), buf(32), buf(32)
        assert lib.crypto_sign_seed_keypair(edpk, edsk, bytes.fromhex(seed_hex)) == 0
        assert lib.crypto_sign_ed25519_pk_to_curve25519(xpk, edpk) == 0 and lib.crypto_sign_ed25519_sk_to_curve25519(xsk, edsk) == 0
        return edpk.raw, xpk.raw, xsk.raw
    keys = []
    for seed in (SEED_V, SEED_1, SEED_2):
        edpk, xpk, xsk = convert(seed)
        keys.append({"seed": seed, "public_key": edpk.hex(), "x25519_public_key": xpk.hex(), "x25519_secret_key": xsk.hex()})
    sealed = []
    for name, seed, pt, esk_hex in [("text", SEED_1, b"hello sealed", "22" * 32), ("empty", SEED_1, b"", "33" * 32),
                                    ("utf8", SEED_V, "h\u00e9llo \u2713 sealed".encode(), "44" * 32), ("binary-64", SEED_2, bytes(range(64)), "55" * 32),
                                    ("plain-256", SEED_V, bytes([0x5a]) * 256, "66" * 32)]:
        edpk, xpk, xsk = convert(seed)
        esk = bytes.fromhex(esk_hex); epk, nonce, c = buf(32), buf(24), buf(len(pt) + 16)
        assert lib.crypto_scalarmult_base(epk, esk) == 0
        assert lib.crypto_generichash(nonce, 24, epk.raw + xpk, 64, None, 0) == 0
        assert lib.crypto_box_easy(c, pt, len(pt), nonce, xpk, esk) == 0
        field = b"ZBE1" + epk.raw + c.raw[:len(pt) + 16]
        out = buf(len(pt))
        assert lib.crypto_box_seal_open(out, field[4:], len(field) - 4, xpk, xsk) == 0 and out.raw[:len(pt)] == pt   # libsodium opens its own construction
        j = must_json(*cli("decrypt-message", seed, field.hex()), "decrypt-message " + name)                            # and so does the C++ tool
        assert j["message_hex"] == pt.hex(), name
        sealed.append({"name": name, "recipient_seed": seed, "recipient_public_key": edpk.hex(), "plaintext_hex": pt.hex(),
                       "ephemeral_secret_key": esk_hex, "ephemeral_public_key": epk.raw.hex(), "nonce": nonce.raw.hex(), "message_field": field.hex()})
    samples = []
    for name, seed, addr, text in [("send-zbc", SEED_1, A_1, "hello sealed"), ("send-zbc-utf8", SEED_V, A_V, "h\u00e9llo \u2713 sealed")]:
        j = must_json(*cli("send-zbc", SEED_V, addr, "1", "--message", text, "--encrypt", "--genesis", GENESIS, "--timestamp", str(T0), "--offline"), "send-zbc --encrypt")
        field = j["payload"]["message_hex"]
        assert field.startswith("5a424531") and j["message"] == text and len(bytes.fromhex(field)) == len(text.encode()) + 52, name
        assert must_json(*cli("decrypt-message", seed, field), "decrypt-message " + name)["message"] == text
        samples.append({"name": name, "recipient_seed": seed, "recipient_address": addr, "plaintext": text, "plaintext_hex": text.encode().hex(),
                        "message_field": field, "unsigned_bytes": j["unsigned_bytes"], "transaction_hash": j["transaction_hash"]})
    f0 = sealed[0]["message_field"]
    def flip(h, i): return h[:i] + ("00" if h[i:i + 2] != "00" else "01") + h[i + 2:]
    invalid = []
    for name, seed, field, code in [("wrong key", SEED_V, f0, 10), ("tag altered", SEED_1, flip(f0, 8 + 64), 10), ("ciphertext altered", SEED_1, flip(f0, len(f0) - 2), 10),
                                    ("ephemeral key altered", SEED_1, flip(f0, 8), 10), ("box too short", SEED_1, f0[:8 + 64 + 30], 10),
                                    ("not encrypted", SEED_1, b"hello".hex(), 2), ("prefix only", SEED_1, "5a424531", 10), ("not hex", SEED_1, "5a4245zz", 2)]:
        rc, o, e = cli("decrypt-message", seed, field)
        assert rc == code, (name, rc, o, e)
        invalid.append({"case": name, "recipient_seed": seed, "message_field": field, "exit_code": rc, "error_class": json.loads(o)["error_class"]})
    return {"description": "Sealed messages (signing.md 9): 'ZBE1' || crypto_box_seal to the recipient's Curve25519 key converted from the Ed25519 account key. "
                           "`keys`: the conversion. `sealed`: built by libsodium with the given ephemeral secret key, so the field is reproducible; opened by libsodium "
                           "and by zbc-cli decrypt-message. `samples`: fields produced by zbc-cli send-zbc --encrypt --offline (random ephemeral key) that every "
                           "implementation must open. `invalid`: decrypt-message outcomes that must fail with the given exit code.",
            "keys": keys, "sealed": sealed, "samples": samples, "invalid": invalid}

# ---------------------------------------------------------------- transactions --------------
class FakeNode(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = None
        if self.path.endswith("/api/v1/blocks/latest"): body = REF_BLOCK
        elif self.path.endswith("/api/v1/node/info"): body = {"signing_version": 2, "genesis_hash": GENESIS}
        elif self.path.endswith("/api/v1/nodes"): body = NODE_REGISTRY
        if body is None:
            self.send_response(404); self.end_headers(); return
        data = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)

def transaction_vector(name, spec, params, *, key=SEED_V, fee=FEE, ts=T0, genesis=GENESIS, message=None, escrow=None, extra_args=(), api=None, files=None,
                       registry=None, chain=None, options=None):
    cmd = spec["command"]
    if name in KEPT["transactions-all.json"]:   # the tools no longer print it: the committed vector stays, with the parameters the description has today
        old = next(v for v in committed("transactions-all.json")["vectors"] if v["name"] == name)
        keep("transactions-all.json", name)
        return {**old, "params": {p["name"]: old["params"].get(p["name"], p.get("default", "")) for p in spec["params"][1:]}}
    env = {}
    if key.startswith("ed25519:"):   # a node's key is never on the tools' command line
        env["ZBC_NODE_KEY"] = key
    if spec["binary"] and not spec.get("_cli", True):
        argv = [str(BIN / spec["binary"])]
    else:
        argv = [str(BIN / "zbc-cli"), cmd]
    argv.append("@env" if env else key)
    option_args = []
    for p in spec["params"][1:]:
        v = params.get(p["name"], p.get("default", ""))
        if p["kind"] == "file": v = files[p["name"]]
        if spec["custom"] == "key_proof" and p["kind"] == "privkey":
            # the registered key never goes on the tools' command line: ZBC_REGISTERED_KEY holds it. Offline the rule is stated.
            env["ZBC_REGISTERED_KEY"] = v; v = "@env"
        if spec["custom"] == "key_proof" and p["name"] == "key_proof" and not v: continue
        if cmd == "liquid-payment" and p["name"] == "token_id":
            # zbc-liquid-pay takes the token as --token; zbc-cli liquid-payment has no token at all
            if int(v or 0) != 0: option_args += ["--token", str(v)]
            continue
        argv.append(str(v))
    argv += option_args
    for rule in spec.get("rules", []): argv += ["--rule", rule + "=on"]
    if chain: argv += ["--chain", chain]
    for k, v in (options or {}).items(): argv += ["--" + k] + ([] if v is True else [str(v)])
    argv += ["--fee", str(fee), "--timestamp", str(ts), "--genesis", genesis, "--offline"]
    if message is not None: argv += ["--message", message]
    if escrow:
        argv += ["--escrow-approver", escrow["approver"], "--escrow-commission", str(escrow["commission"]), "--escrow-timeout", str(escrow["timeout"])]
        if escrow.get("instruction"): argv += ["--escrow-instruction", escrow["instruction"]]
    if api: argv += ["--api", api]
    argv += list(extra_args)
    j = must_json(*run(argv, env_set=env), name)
    assert j["transaction_type"] == spec["type"], (name, j["transaction_type"], spec["type"])
    rec = {"name": name, "command": cmd, "type": spec["type"], "key": key,
           "params": {p["name"]: str(params.get(p["name"], p.get("default", ""))) for p in spec["params"][1:]},
           "fee": fee, "timestamp": ts, "genesis": genesis, "message": message, "escrow": escrow, "reference_block": REF_BLOCK if api else None,
           "expected": {"body": j["payload"]["transaction_body_bytes"], "unsigned_bytes": j["unsigned_bytes"], "digest": j["digest"],
                        "signature": j["signature"], "transaction_bytes": j["transaction_bytes"], "transaction_hash": j["transaction_hash"],
                        "signing_version": j["signing_version"], "payload": j["payload"]}}
    if files:
        rec["files"] = {k: pathlib.Path(v).read_bytes().hex() for k, v in files.items()}
    if registry is not None:
        rec["node_registry"] = registry
    if chain: rec["chain"] = chain
    if options: rec["options"] = options
    return rec

# Commands added after the first vectors: they come last, so that a new command moves no other vector's timestamp.
LATER = ("send-message", "voucher-extend", "allowance-offer", "place-stop-order", "dfs-update-file", "dfs-delete-file", "fund-stored-file", "sender-list-mode",
         "sender-list-add", "sender-list-remove", "block-set", "block-remove", "set-transact-policy", "decline-escrow-request", "escrow-approve-when",
         "declare-source", "link-account", "transfer-group-control", "queue-attendance")

def transactions_vectors():
    rc, listing, _ = cli("list"); assert rc == 0
    cli_commands = {line.split()[0] for line in listing.splitlines() if line.startswith("  ") and line.strip()}
    specs = {}
    for f in sorted((ROOT / "spec" / "transactions").glob("*.json")):
        if f.name == "index.json": continue
        s = json.loads(f.read_text()); s["_cli"] = s["command"] in cli_commands; specs[s["command"]] = s
    core, every = [], []
    send = specs["send-zbc"]; appr = specs["approve-escrow"]
    core.append(transaction_vector("send-zbc/plain", send, {"recipient": A_V, "amount": "100000000"}))
    core.append(transaction_vector("send-zbc/message", send, {"recipient": A_V, "amount": "100000000"}, ts=T0 + 1, message="hello zoobc"))
    core.append(transaction_vector("send-zbc/escrow", send, {"recipient": A_V, "amount": "100000000"}, ts=T0 + 2,
                                   escrow={"approver": A_V, "commission": 1000, "timeout": 720, "instruction": "release on delivery"}))
    core.append(transaction_vector("send-zbc/escrow-no-instruction", send, {"recipient": A_1, "amount": "250000000"}, ts=T0 + 3,
                                   escrow={"approver": A_V, "commission": 0, "timeout": 1800000000, "instruction": ""}))
    core.append(transaction_vector("send-zbc/escrow-and-message", send, {"recipient": A_1, "amount": "250000000"}, ts=T0 + 4, message="invoice 42",
                                   escrow={"approver": A_V, "commission": 5000, "timeout": 1800000000, "instruction": "ship first"}))
    core.append(transaction_vector("send-zbc/other-sender", send, {"recipient": A_V, "amount": "1"}, key=SEED_1, ts=T0 + 5))
    core.append(transaction_vector("send-zbc/large-fee-above-2^53", send, {"recipient": A_V, "amount": "100000000"}, ts=T0 + 6, fee=9007199254740995))
    core.append(transaction_vector("send-zbc/hex-recipient", send, {"recipient": "5e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152", "amount": "7"}, ts=T0 + 7, chain="zbc"))
    core.append(transaction_vector("send-zbc/eth-recipient", send, {"recipient": "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "amount": "100000000"}, ts=T0 + 8))
    core.append(transaction_vector("send-zbc/signing-v1", send, {"recipient": A_V, "amount": "100000000"}, ts=T0, genesis="v1"))
    core.append(transaction_vector("send-zbc/other-genesis", send, {"recipient": A_V, "amount": "100000000"}, ts=T0, genesis=GENESIS_B))
    core.append(transaction_vector("send-zbc/utf8-message", send, {"recipient": A_V, "amount": "100000000"}, ts=T0 + 9, message="héllo ✓ zoobc"))
    core.append(transaction_vector("approve-escrow/approve", appr, {"approval": "0", "transaction_hash": core[2]["expected"]["transaction_hash"]}, ts=T0 + 10))
    core.append(transaction_vector("approve-escrow/reject", appr, {"approval": "1", "transaction_hash": core[2]["expected"]["transaction_hash"]}, key=SEED_1, ts=T0 + 11))
    core.append(transaction_vector("approve-escrow/expire", appr, {"approval": "2", "transaction_hash": "ab" * 32}, ts=T0 + 12, fee=1000000))

    srv = HTTPServer(("127.0.0.1", 0), FakeNode); port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tmp = tempfile.mkdtemp()
    try:
        content = pathlib.Path(tmp) / "hello.txt"; content.write_bytes(b"hello zoobc\n")
        listed = [c for c in sorted(specs) if not specs[c].get("vector", {}).get("file")]   # commands.json has the others
        for i, cmd in enumerate([c for c in listed if c not in LATER] + list(LATER)):
            s = specs[cmd]
            ex = s["example"]
            kw = {"ts": T0 + 100 + i}
            if s["needs_node"]: kw["api"] = "http://127.0.0.1:%d" % port
            if any(p["kind"] == "file" for p in s["params"]): kw["files"] = {"content_file": str(content)}
            if s["command"] == "liquid-payment": kw["extra_args"] = ()
            if s["command"] == "claim-node": kw["registry"] = NODE_REGISTRY
            for k in ("options", "genesis", "message", "chain", "key"):
                if k in s.get("vector", {}): kw[k] = s["vector"][k]
            every.append(transaction_vector("%s/example" % cmd, s, ex, **kw))
        lp = specs["liquid-payment"]; lp2 = dict(lp); lp2["_cli"] = False
        every.append(transaction_vector("liquid-payment/token", lp2, {"recipient": A_1, "amount": "500000000", "complete_minutes": "60", "token_id": "123456789"}, ts=T0 + 200))
        every.append(transaction_vector("store-file/private-allow", specs["store-file"], specs["store-file"]["example"], ts=T0 + 202, options={"private": True, "allow": A_1}))
        # someone else's claim: the recipient is the owner (SEED_1's account) and the message is the notice
        every.append(transaction_vector("claim-node/other-claimer", specs["claim-node"], {"node_privkey": "33" * 32}, ts=T0 + 201,
                                        api="http://127.0.0.1:%d" % port, registry=NODE_REGISTRY))
    finally:
        srv.shutdown(); shutil.rmtree(tmp)
    desc = ("Transactions built by the C++ tools with --offline --timestamp (signing.md). `params` are the command-line strings in "
            "spec/transactions order after the key; `expected` is what the tools printed: body, unsigned envelope, digest, signature, "
            "transaction_bytes = unsigned || signature, transaction_hash = SHA3-256(transaction_bytes), and the submit payload. "
            "`genesis` = the chain signed for ('v1' = legacy bare digest). `reference_block` is the block a proof of ownership used. "
            "`node_registry` (claim-node) is GET /api/v1/nodes as the stand-in node answered it: the recipient is the node's owner, and "
            "when the signer is not the owner the message is the claim notice. `chain` = the --chain option, `options` = the command's "
            "own options (--private, --allow ...), each as the description of the command names it.")
    return ({"description": desc + " Core set: SendZBC and ApprovalEscrow.", "vectors": core},
            {"description": desc + " One vector per transaction type, from each spec/transactions example.", "vectors": every})

# ---------------------------------------------------------------- cli behaviour -------------
def new_key_cases():
    """update-node never takes ZBC_NEW_NODE_KEY unless the command names it (cli-contract.md 1): (name, arguments, stdin)."""
    offline = ["--genesis", GENESIS, "--offline"]
    return [("a stake update with ZBC_NEW_NODE_KEY left in the environment", ["update-node", SEED_V, NODE_NAME, "1"] + offline, None),
            ("a stake update in the JSON with ZBC_NEW_NODE_KEY left in the environment", ["update-node", "--json-input"] + offline,
             json.dumps({"sender_privkey": SEED_V, "node_privkey": NODE_NAME, "locked_balance": "1"}))]

def node_account_cases():
    """A node's own account (type 17) as recipient or escrow approver is refused before anything is asked or signed
    (addresses.md 3): (name, arguments, stdin, words the error holds)."""
    receives, approves = "a node's own account (type 17) receives nothing: name its owner's account", "a node's own account (type 17) approves no escrow"
    offline, online = ["--genesis", GENESIS, "--offline"], ["--genesis", GENESIS, "--api", "http://127.0.0.1:9", "--timeout", "2"]   # nobody listens there: 3 if it were asked
    escrow = ["--escrow-timeout", "1800000000", "--escrow-approver", NODE_NAME]
    js = {"sender_privkey": SEED_V, "recipient": A_1, "amount": "1"}
    return [
        ("a node's account as recipient, offline", ["send-zbc", SEED_V, NODE_NAME, "1"] + offline, None, receives),
        ("a node's account as recipient, online: refused before the node is asked", ["send-zbc", SEED_V, NODE_NAME, "1"] + online, None, receives),
        ("a node's account as recipient, --chain zbc", ["send-zbc", SEED_V, NODE_NAME, "1", "--chain", "zbc"] + offline, None, receives),
        ("a node's account as recipient in the JSON", ["send-zbc", "--json-input"] + offline, json.dumps({**js, "recipient": NODE_NAME}), receives),
        ("a node's account as a token's recipient", ["transfer-token", SEED_V, NODE_NAME, "42", "1"] + offline, None, receives),
        ("a node's account as a message's recipient", ["send-message", SEED_V, NODE_NAME, "--message", "hello"] + offline, None, receives),
        ("a node's account as the payer an escrow request goes to", ["escrow-request", SEED_V, NODE_NAME, "1", A_1, "0", "1900000000"] + offline, None, receives),
        ("a node's account as escrow approver, offline", ["send-zbc", SEED_V, A_1, "1"] + escrow + offline, None, approves),
        ("a node's account as escrow approver, online: refused before the node is asked", ["send-zbc", SEED_V, A_1, "1"] + escrow + online, None, approves),
        ("a node's account as escrow approver in the JSON", ["send-zbc", "--json-input"] + offline, json.dumps({**js, "escrow": {"approver": NODE_NAME, "timeout": 1800000000}}), approves),
        ("a node's account as the approver an escrow request names", ["escrow-request", SEED_V, A_1, "1", NODE_NAME, "0", "1900000000"] + offline, None, approves)]

def cli_vectors():
    cases = []
    def case(name, args, expect_code, stdin=None, env=None, secrets=(), has=None):
        # env: variables set for this run (ZBC_KEY, ZBC_API, ZBC_TIMEOUT and ZOOBC_GENESIS_HASH are cleared first).
        # secrets: private keys that must appear nowhere in stdout or stderr (recorded as output_excludes).
        # has: words the error must hold (recorded as error_has).
        rc, o, e = cli(*args, stdin=stdin, env=env)
        j = json.loads(o) if o.strip().startswith("{") else None
        c = {"case": name, "args": list(args), "stdin": stdin, "exit_code": rc, "error_class": (j or {}).get("error_class"), "success": (j or {}).get("success")}
        if env: c["env"] = dict(env)
        if has: c["error_has"] = has
        if secrets: c["output_excludes"] = list(secrets)
        cases.append(c)
        assert rc == expect_code, (name, rc, o, e)
        assert not [k for k in secrets if k in o or k in e], (name, "a private key is in the output", o, e)
        assert not has or has in ((j or {}).get("error") or ""), (name, "the words", has, o)
    case("missing amount", ["send-zbc", SEED_V, A_V], 2)
    case("bad recipient", ["send-zbc", SEED_V, "not-an-address", "1", "--genesis", "v1", "--offline"], 2)
    case("fee not a number", ["send-zbc", SEED_V, A_V, "1", "--fee", "abc"], 2)
    case("unknown option", ["send-zbc", SEED_V, A_V, "1", "--bogus"], 2)
    case("offline without genesis", ["send-zbc", SEED_V, A_V, "1", "--offline"], 2)
    case("timestamp not a number", ["send-zbc", SEED_V, A_V, "1", "--timestamp", "x", "--genesis", "v1", "--offline"], 2)
    case("escrow without approver", ["send-zbc", SEED_V, A_V, "1", "--escrow-timeout", "1800000000", "--genesis", "v1", "--offline"], 2)
    case("escrow without timeout", ["send-zbc", SEED_V, A_V, "1", "--escrow-approver", A_1, "--genesis", "v1", "--offline"], 2)
    case("key placeholder without ZBC_KEY", ["send-zbc", "-", A_V, "1", "--genesis", "v1", "--offline"], 2)
    case("key wrong length", ["send-zbc", "abcd", A_V, "1", "--genesis", "v1", "--offline"], 2)
    # ZBC_KEY with one positional short: the key is taken from ZBC_KEY only when the first positional is not 64 hex.
    # A typed key with a later argument missing (an empty $RECIPIENT) would otherwise become the recipient, on chain.
    env_key = {"ZBC_KEY": SEED_V}
    case("ZBC_KEY set, a typed key and a missing argument", ["send-zbc", SEED_1, "1", "--genesis", "v1", "--offline"], 2,
         env=env_key, secrets=[SEED_1, SEED_V])
    case("ZBC_KEY set, a key as the only argument", ["accept-dataset", SEED_1, "--genesis", "v1", "--offline"], 2,
         env=env_key, secrets=[SEED_1, SEED_V])
    case("ZBC_KEY set, sign-message given only a key", ["sign-message", SEED_1, "--genesis", GENESIS], 2, env=env_key, secrets=[SEED_1, SEED_V])
    case("ZBC_KEY set, a 64-hex recipient without '-'", ["send-zbc", PUB_1, "1", "--genesis", "v1", "--offline"], 2, env=env_key, secrets=[SEED_V])
    case("ZBC_KEY set, '-' and a 64-hex recipient", ["send-zbc", "-", PUB_1, "1", "--chain", "zbc", "--genesis", "v1", "--offline"], 0, env=env_key, secrets=[SEED_V])
    case("a 64-hex recipient, the chain not named", ["send-zbc", SEED_V, PUB_1, "1", "--genesis", "v1", "--offline"], 2, secrets=[SEED_V])
    case("ZBC_KEY set, key left out", ["send-zbc", A_V, "1", "--genesis", "v1", "--offline"], 0, env=env_key, secrets=[SEED_V])
    # No output carries a private key: the co-signer keys of a multisig are parameters of kind privkey.
    case("multisig prints no co-signer key", ["multisig", SEED_2, A_V + "," + A_1, "2", "0", SEED_V + "," + SEED_1, A_1, "1000",
                                              "--timestamp", str(T0), "--genesis", GENESIS, "--rule", "multisig_participant_tag=on", "--offline"], 0, secrets=[SEED_V, SEED_1, SEED_2])
    case("multisig without the chain's genesis hash", ["multisig", SEED_2, A_V + "," + A_1, "2", "0", SEED_V + "," + SEED_1, A_1, "1000",
                                                       "--timestamp", str(T0), "--genesis", "v1", "--rule", "multisig_participant_tag=on", "--offline"], 2,
         secrets=[SEED_V, SEED_1, SEED_2])
    case("a rule not stated as on or off", ["multisig", SEED_2, A_V + "," + A_1, "2", "0", SEED_V + "," + SEED_1, A_1, "1000",
                                            "--timestamp", str(T0), "--genesis", GENESIS, "--rule", "multisig_participant_tag=maybe", "--offline"], 2,
         secrets=[SEED_V, SEED_1, SEED_2])
    case("finance-token without the amount", ["finance-token", SEED_V, "123456789", "--genesis", GENESIS, "--offline"], 2)
    case("swap-accept without the terms", ["swap-accept", SEED_V, "42", "--genesis", GENESIS, "--offline"], 2)
    case("store-file, a piece size that is not 1 MiB", ["store-file", SEED_V, "auto", "4096", "2048", "100000000", "11" * 32 + "22" * 32, "--genesis", GENESIS,
                                                         "--rule", "stored_file_size_bound=on", "--rule", "stored_file_owner_root=on", "--offline"], 2)
    case("store-file, a size the pieces cannot hold", ["store-file", SEED_V, "auto", "3000000", "1048576", "100000000", "11" * 32 + "22" * 32, "--genesis", GENESIS,
                                                       "--rule", "stored_file_size_bound=on", "--rule", "stored_file_owner_root=on", "--offline"], 2)
    case("store-file, a root that is not the pieces'", ["store-file", SEED_V, "33" * 32, "1500000", "1048576", "100000000", "11" * 32 + "22" * 32, "--genesis", GENESIS,
                                                        "--rule", "stored_file_size_bound=on", "--rule", "stored_file_owner_root=on", "--offline"], 2)
    case("approve-escrow bad approval", ["approve-escrow", SEED_V, "3", "11" * 32, "--genesis", "v1", "--offline"], 2)
    case("approve-escrow short hash", ["approve-escrow", SEED_V, "0", "1111", "--genesis", "v1", "--offline"], 2)
    case("unreachable node", ["send-zbc", SEED_V, A_V, "1", "--api", "http://127.0.0.1:9", "--genesis", "v1", "--timeout", "2"], 3)
    case("json-input missing field", ["send-zbc", "--json-input", "--genesis", "v1", "--offline"], 2, stdin=json.dumps({"sender_privkey": SEED_V, "recipient": A_V}))
    case("json-input invalid json", ["send-zbc", "--json-input"], 2, stdin="{not json")
    case("verify-message wrong signature", ["verify-message", A_1, "hello zoobc", "00" * 64], 10)
    # The address-shape cases use a ZBC-MSG-v2 signature made here (chain GENESIS), so they outlive the v1 sunset.
    v2sig = must_json(*cli("sign-message", SEED_1, "hello zoobc", "--genesis", GENESIS), "sign-message for cli cases")["signature"]
    case("verify-message dashed address", ["verify-message", A_1.replace("_", "-"), "hello zoobc", v2sig, "--genesis", GENESIS], 0)
    case("verify-message bare address", ["verify-message", A_1.replace("_", "").lower(), "hello zoobc", v2sig, "--genesis", GENESIS], 0)
    case("send-zbc bare recipient", ["send-zbc", SEED_V, A_V.replace("_", ""), "1", "--genesis", "v1", "--offline"], 0)
    case("the fee given twice", ["send-zbc", SEED_V, A_V, "1", "777", "--fee", "5000000", "--genesis", "v1", "--offline"], 2)
    case("the node's URL given twice", ["send-zbc", SEED_V, A_V, "1", "777", "http://127.0.0.1:9", "--api", "http://127.0.0.1:9", "--genesis", "v1", "--offline"], 2)
    case("one argument too many", ["send-zbc", SEED_V, A_V, "1", "777", "http://127.0.0.1:9", "more", "--genesis", "v1", "--offline"], 2)
    case("a rule stated twice", ["send-zbc", SEED_V, A_V, "1", "--rule", "a_rule=on", "--rule", "a_rule=on", "--genesis", "v1", "--offline"], 2)
    # No number is negative (cli-contract.md 1): the fee, an amount, a count, a time; an id may be, it is 8 bytes of a hash read with a sign.
    off, js = ["--genesis", GENESIS, "--offline"], {"sender_privkey": SEED_V, "recipient": A_V, "amount": "5"}
    held = ["--escrow-approver", A_1, "--escrow-timeout", "1800000000"]
    case("a negative --fee", ["send-zbc", SEED_V, A_V, "5", "--fee", "-1"] + off, 2, has="--fee must not be negative, got: -1")
    case("a negative amount", ["mint-token", SEED_V, "7", "-1"] + off, 2, has="amount must not be negative, got: -1")
    case("a negative amount to pay", ["send-zbc", SEED_V, A_V, "-5"] + off, 2, has="amount must not be negative, got: -5")
    case("a negative positional fee", ["send-zbc", SEED_V, A_V, "5", "-3"] + off, 2, has="Fee must be a whole number of atomic units, got \"-3\"")
    case("a negative count of 32 bits", ["scheduled-transfer", SEED_V, A_V, "0", "100000000", "86400", "-3"] + off, 2, has="remaining_fires must not be negative, got: -3")
    case("a negative id is an id", ["mint-token", SEED_V, "-7", "1"] + off, 0)
    # The minus is what is refused, not a value below 0: -0 is no amount, and it is an id like any other.
    case("a negative zero amount", ["send-zbc", SEED_V, A_V, "-0"] + off, 2, has="amount must not be negative, got: -0")
    case("a negative zero amount of a token", ["mint-token", SEED_V, "7", "-0"] + off, 2, has="amount must not be negative, got: -0")
    case("a negative zero count of 32 bits", ["scheduled-transfer", SEED_V, A_V, "0", "100000000", "86400", "-0"] + off, 2, has="remaining_fires must not be negative, got: -0")
    case("a negative zero is an id", ["mint-token", SEED_V, "-0", "1"] + off, 0)
    case("json-input, a negative zero amount as a text", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "amount": "-0"}), has="amount must not be negative, got: -0")
    case("a negative --escrow-commission", ["send-zbc", SEED_V, A_V, "5", "--escrow-commission", "-1"] + held + off, 2, has="--escrow-commission must not be negative, got: -1")
    case("a negative --escrow-timeout", ["send-zbc", SEED_V, A_V, "5", "--escrow-approver", A_1, "--escrow-timeout", "-1"] + off, 2, has="must not be negative, got: -1")
    case("a negative --timestamp", ["send-zbc", SEED_V, A_V, "5", "--timestamp", "-1"] + off, 2, has="must not be negative, got: -1")
    case("json-input, a negative fee", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "fee": -1}), has="fee must not be negative, got: -1")
    case("json-input, a negative fee as a text", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "fee": "-1"}), has="fee must not be negative, got: -1")
    case("json-input, a negative amount", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "amount": -1}), has="amount must not be negative, got: -1")
    case("json-input, a negative amount as a text", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "amount": "-1"}), has="amount must not be negative, got: -1")
    case("json-input, a negative timestamp", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "timestamp": -1}), has="timestamp must not be negative, got: -1")
    case("json-input, a negative escrow commission", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "escrow": {"approver": A_1, "timeout": 1800000000, "commission": -1}}),
         has="escrow.commission must not be negative, got: -1")
    # A whole number in --json-input is a JSON integer or a text of digits; anything else is a usage error that names the field (never an internal error).
    def held_with(**kw): return json.dumps({**js, "escrow": {"approver": A_1, "timeout": 1800000000, **kw}})
    for name, field, value in (("a word", "timeout", "abc"), ("a fraction", "timeout", 1.5), ("true", "timeout", True), ("null", "timeout", None), ("a list", "timeout", [1800000000]),
                               ("a fraction", "commission", 0.5), ("an exponent", "commission", "1e3"), ("a word", "commission", "x")):
        case("json-input, the escrow's %s is %s" % (field, name), ["send-zbc", "--json-input"] + off, 2, stdin=held_with(**{field: value}), has="escrow.%s must be a whole number" % field)
    case("json-input, the escrow's approver is a number", ["send-zbc", "--json-input"] + off, 2, stdin=held_with(approver=5))
    case("json-input, the escrow's instruction is a number", ["send-zbc", "--json-input"] + off, 2, stdin=held_with(instruction=5))
    case("json-input, the escrow's numbers as texts", ["send-zbc", "--json-input"] + off, 0, stdin=held_with(timeout="1800000000", commission="7"))
    case("json-input, a fee with a fraction", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "fee": 1.5}), has="fee must be a whole number")
    case("json-input, a fee that is true", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "fee": True}), has="fee must be a whole number")
    case("json-input, an amount with a fraction", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "amount": 1.5}), has="amount must be a whole number")
    # The digits of a number are 0 to 9, and a line end is no part of it: a pattern's \\d takes the digits of every script, and its $ stands
    # before a last line end too (cli-contract.md 7).
    case("a number in the digits of another script, as an amount", ["send-zbc", SEED_V, A_V, "\u0661\u0662"] + off, 2, has="amount must be a whole number")
    case("a number in full-width digits, as --fee", ["send-zbc", SEED_V, A_V, "5", "--fee", "\uff11\uff12"] + off, 2, has="--fee must be a whole number")
    case("a number with a line end after it, as an amount", ["send-zbc", SEED_V, A_V, "7\n"] + off, 2, has="amount must be a whole number")
    case("a number with a line end after it, as the positional fee", ["send-zbc", SEED_V, A_V, "5", "7\n"] + off, 2, has="Fee must be a whole number of atomic units")
    case("json-input, a fee in the digits of another script", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "fee": "\u0661\u0662"}), has="fee must be a whole number")
    case("json-input, an amount with a line end after it", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "amount": "7\n"}), has="amount must be a whole number")
    # No error repeats a typed value that may be a key: one that holds 48 or more hex characters in a row, or a whole value of 60 to 130
    # characters that is hex but for one or two of them (a key with a slip). It may be a key given one place too far, and whoever runs the
    # tool as a child process logs its error (cli-contract.md 4). Typed = the command line, the text of --json-input and the values of the
    # environment the tool reads. The C++ tools write in its place: <64 hex characters, not repeated: they may be a key>. A port may say
    # less; it never says the value.
    case("a key typed in the place of the fee is not repeated", ["send-zbc", SEED_V, A_V, "1", "--fee", SEED_1, "--genesis", "v1", "--offline"], 2, secrets=[SEED_1])
    case("a key typed in the place of the fee is not repeated, --verbose", ["send-zbc", SEED_V, A_V, "1", "--fee", SEED_1, "--genesis", "v1", "--offline", "--verbose"], 2, secrets=[SEED_1])
    case("a key typed in the place of an amount is not repeated", ["mint-token", SEED_V, "7", SEED_1, "--genesis", "v1", "--offline"], 2, secrets=[SEED_1])
    case("a key typed in the place of the recipient, in capitals with 0x, is not repeated", ["send-zbc", SEED_V, "0x" + SEED_1.upper(), "1", "--genesis", "v1", "--offline"], 2,
         secrets=[SEED_1, SEED_1.upper()])
    case("a key typed in the place of the timestamp is not repeated", ["send-zbc", SEED_V, A_V, "1", "--timestamp", SEED_1, "--genesis", "v1", "--offline"], 2, secrets=[SEED_1])
    case("two keys in one argument are not repeated", ["send-zbc", SEED_V, A_V, SEED_1 + SEED_2, "--genesis", "v1", "--offline"], 2, secrets=[SEED_1, SEED_2])
    case("json-input, a key in the place of the fee is not repeated", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "fee": SEED_1}), secrets=[SEED_1])
    case("json-input, a key in the place of the amount is not repeated", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "amount": SEED_1}), secrets=[SEED_1])
    case("a key typed as the command is not repeated", [SEED_1], 2, secrets=[SEED_1])
    h48, slip = "3a7c" * 12, SEED_1[:31] + "O" + SEED_1[32:]   # a key with 'O' for a digit in its middle: no 48 hex characters in a row
    case("48 hex characters in the place of the fee are not repeated", ["send-zbc", SEED_V, A_V, "1", "--fee", h48, "--genesis", "v1", "--offline"], 2, secrets=[h48])
    case("48 hex characters in the place of an amount are not repeated", ["send-zbc", SEED_V, A_V, h48, "--genesis", "v1", "--offline"], 2, secrets=[h48])
    case("47 hex characters in the place of an amount are shown", ["send-zbc", SEED_V, A_V, h48[:47], "--genesis", "v1", "--offline"], 2, has=h48[:47])
    case("json-input, 48 hex characters in the place of the amount are not repeated", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "amount": h48}), secrets=[h48])
    case("a key with one wrong character in the place of the fee is not repeated", ["send-zbc", SEED_V, A_V, "1", "--fee", slip, "--genesis", "v1", "--offline"], 2, secrets=[slip])
    case("a key with one wrong character in the place of an amount is not repeated", ["mint-token", SEED_V, "7", slip, "--genesis", "v1", "--offline"], 2, secrets=[slip])
    case("a key with two wrong characters in the place of an amount is not repeated", ["mint-token", SEED_V, "7", slip[:50] + "l" + slip[51:], "--genesis", "v1", "--offline"], 2,
         secrets=[slip[:50] + "l" + slip[51:]])
    case("a key with one wrong character and 0x in the place of an amount is not repeated", ["mint-token", SEED_V, "7", "0x" + slip, "--genesis", "v1", "--offline"], 2, secrets=[slip])
    case("json-input, a key with one wrong character in the place of the amount is not repeated", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "amount": slip}), secrets=[slip])
    case("a key with one wrong character typed as the command is not repeated", [slip], 2, secrets=[slip])
    case("60 characters, one of them no hex, in the place of an amount are not repeated", ["mint-token", SEED_V, "7", slip[:60], "--genesis", "v1", "--offline"], 2, secrets=[slip[:60]])
    case("59 characters, one of them no hex, in the place of an amount are shown", ["mint-token", SEED_V, "7", slip[:59], "--genesis", "v1", "--offline"], 2, has=slip[:59])
    # the ends of the second limit: three characters that are no hex are shown; 130 bytes are hidden and 131 shown (no 48 hex in a row in
    # either); the argument without its dashes is a whole value too
    three = slip[:10] + "l" + slip[11:50] + "I" + slip[51:60]
    case("60 characters, three of them no hex, in the place of an amount are shown", ["mint-token", SEED_V, "7", three, "--genesis", "v1", "--offline"], 2, has=three)
    long = ("3a7c" * 33)[:43] + "O" + ("3a7c" * 33)[44:87] + "l" + ("3a7c" * 33)[88:131]
    case("130 characters, two of them no hex, in the place of an amount are not repeated", ["mint-token", SEED_V, "7", long[:130], "--genesis", "v1", "--offline"], 2, secrets=[long[:130]])
    case("131 characters, two of them no hex, in the place of an amount are shown", ["mint-token", SEED_V, "7", long, "--genesis", "v1", "--offline"], 2, has=long)
    case("a key with one wrong character typed as an option, after two dashes, is not repeated", ["send-zbc", SEED_V, A_V, "1", "--" + slip, "--genesis", "v1", "--offline"], 2, secrets=[slip])
    # The node's URL (cli-contract.md 2): http or https, a host, a port from 1 to 65535, a path without '?', '#', a space; anything else is a
    # usage error before anything is asked. A text without a scheme is a host, asked over http. A host that is nothing but 48 or more hex
    # characters (with or without a scheme, 0x, a port, a path) names no machine: it is a key in the wrong place, refused before it is
    # looked up, with --offline and from ZBC_API too, and never repeated. With --offline nothing else of the URL is looked at.
    on = ["send-zbc", SEED_V, A_V, "1", "--fee", "1000", "--genesis", GENESIS]
    case("--api with another scheme", on + ["--api", "ftp://127.0.0.1:9"], 2, has="is neither http:// nor https://")
    case("--api that names a file", on + ["--api", "file:///var/lib/node"], 2, has="is neither http:// nor https://")
    case("--api that names no host", on + ["--api", "http://"], 2, has="names no host")
    case("--api that is empty", on + ["--api", ""], 2, has="names no host")
    case("--api with a port that is no number", on + ["--api", "http://127.0.0.1:port"], 2, has="has a port that is not a number from 1 to 65535")
    case("--api with a port above 65535", on + ["--api", "http://127.0.0.1:65536"], 2, has="has a port that is not a number from 1 to 65535")
    case("--api with a space in its path", on + ["--api", "http://127.0.0.1:9/a b"], 2, has="its path holds")
    case("--api with a name and a password before the host", on + ["--api", "http://user:word@127.0.0.1:9"], 2, has="its host part holds")
    case("--api with a query", on + ["--api", "http://127.0.0.1:9/?x=1"], 2, has="its path holds")
    case("--api with an IPv6 address that is not closed", on + ["--api", "http://[::1"], 2, has="does not close it")
    case("the positional URL with another scheme", ["send-zbc", SEED_V, A_V, "1", "1000", "ftp://127.0.0.1:9", "--genesis", GENESIS], 2, has="is neither http:// nor https://")
    case("--api that is no address, --offline: it is not looked at", on + ["--api", "ftp://127.0.0.1:9", "--offline"], 0)
    no_machine = "is nothing but %d hex characters, which names no machine"
    case("a key typed after --api names no machine: refused, and not repeated", on + ["--api", SEED_1], 2, secrets=[SEED_1], has=no_machine % 64)
    case("a key typed after --api, no chain given: refused, and not repeated", ["send-zbc", SEED_V, A_V, "1", "--fee", "1000", "--api", SEED_1], 2, secrets=[SEED_1], has=no_machine % 64)
    case("a key typed after --api, --offline: refused all the same", on + ["--api", SEED_1, "--offline"], 2, secrets=[SEED_1], has=no_machine % 64)
    case("a key typed after --api with a scheme, a port and a path", on + ["--api", "http://" + SEED_1 + ":8080/api"], 2, secrets=[SEED_1], has=no_machine % 64)
    case("a key typed after --api in capitals with https and 0x", on + ["--api", "https://0x" + SEED_1.upper()], 2, secrets=[SEED_1, SEED_1.upper()], has=no_machine % 66)
    case("a key typed as the positional URL", ["send-zbc", SEED_V, A_V, "1", "1000", SEED_1, "--genesis", GENESIS], 2, secrets=[SEED_1], has=no_machine % 64)
    case("48 hex characters after --api, --offline: refused", on + ["--api", h48, "--offline"], 2, secrets=[h48], has=no_machine % 48)
    case("47 hex characters after --api, --offline: a host like another, not looked at", on + ["--api", h48[:47], "--offline"], 0)
    case("ZBC_API holds a key: refused, and not repeated", on, 2, env={"ZBC_API": SEED_1}, secrets=[SEED_1], has=no_machine % 64)
    case("ZBC_API holds a key, --offline: refused all the same", on + ["--offline"], 2, env={"ZBC_API": SEED_1}, secrets=[SEED_1], has=no_machine % 64)
    case("ZBC_API holds a key, --api names a node, --offline: what is typed wins", on + ["--api", "http://127.0.0.1:9", "--offline"], 0, env={"ZBC_API": SEED_1}, secrets=[SEED_1])
    # the environment's values the tool reads count as typed: a refusal that quotes one does not repeat what may be a key
    case("ZBC_API with another scheme and a key in it: the key is not repeated", on, 2, env={"ZBC_API": "ftp://" + SEED_1}, secrets=[SEED_1], has="is neither http:// nor https://")
    # The place of the hex test in the rule: after the scheme's and the characters' (a URL one of those refuses is refused in their words,
    # the key in it not repeated), before the port's. With --offline it is the only test, and only of a URL that passes those before it: a
    # URL they would refuse is not looked at, a key in it or not, and the transaction is signed.
    case("a key typed after --api with a port above 65535: the hex is seen before the port", on + ["--api", SEED_1 + ":99999"], 2, secrets=[SEED_1], has=no_machine % 64)
    case("a key typed after --api with a port above 65535, --offline: refused all the same", on + ["--api", SEED_1 + ":99999", "--offline"], 2, secrets=[SEED_1], has=no_machine % 64)
    case("a key typed after --api with a space in its path: the path is refused first, and the key is not repeated", on + ["--api", SEED_1 + "/a b"], 2, secrets=[SEED_1], has="its path holds")
    case("a key typed after --api with a name before it: the host part is refused first, and the key is not repeated", on + ["--api", "u@" + SEED_1], 2, secrets=[SEED_1], has="its host part holds")
    case("a key typed after --api with another scheme, --offline: not looked at, and signed", on + ["--api", "ftp://" + SEED_1, "--offline"], 0, secrets=[SEED_1])
    case("a key typed after --api with a space in its path, --offline: not looked at, and signed", on + ["--api", SEED_1 + "/a b", "--offline"], 0, secrets=[SEED_1])
    case("a key typed after --api with a name before it, --offline: not looked at, and signed", on + ["--api", "u@" + SEED_1, "--offline"], 0, secrets=[SEED_1])
    case("ZBC_API with another scheme and a key in it, --offline: not looked at, and signed", on + ["--offline"], 0, env={"ZBC_API": "ftp://" + SEED_1}, secrets=[SEED_1])
    # --timeout: at most a day. ZBC_TIMEOUT is its default when it is digits only and from 1 to 86400; any other value is not used, and is no
    # usage error. These runs ask no node, so they hold "no error" only. That it IS used, that a typed --timeout wins and that a value
    # with a sign is NOT used (the wait is the default's 20 seconds): "the time-out, ..." in commands.json
    for value in ("abc", "12abc", "0", "86401", "-5", " 5", "+5", ""):
        case("ZBC_TIMEOUT=%r is not used, and is no error" % value, ["send-zbc", SEED_V, A_V, "1"] + off, 0, env={"ZBC_TIMEOUT": value})
    case("ZBC_TIMEOUT that is no number, and a --timeout that is none: the option is refused", ["send-zbc", SEED_V, A_V, "1", "--timeout", "abc"] + off, 2, env={"ZBC_TIMEOUT": "abc"})
    case("--timeout of a day", ["send-zbc", SEED_V, A_V, "1", "--timeout", "86400"] + off, 0)
    case("--timeout of more than a day", ["send-zbc", SEED_V, A_V, "1", "--timeout", "86401"] + off, 2, has="is out of range (at most 86400)")
    case("--timeout that fits no 64 bits", ["send-zbc", SEED_V, A_V, "1", "--timeout", "18446744073709551616"] + off, 2, has="is out of range (at most 86400)")
    case("json-input, a timeout of more than a day", ["send-zbc", "--json-input"] + off, 2, stdin=json.dumps({**js, "timeout_seconds": 86401}))
    case("json-input, a timeout of a day", ["send-zbc", "--json-input"] + off, 0, stdin=json.dumps({**js, "timeout_seconds": 86400}))
    case("unknown command", ["no-such-command"], 2)
    case("no arguments", [], 2)
    for name, args, stdin, words in node_account_cases(): case(name, args, 2, stdin=stdin, secrets=[SEED_V], has=words)
    new = "33" * 32
    for name, args, stdin in new_key_cases():
        case(name, args, 2, stdin=stdin, env={"ZBC_NEW_NODE_KEY": "ed25519:" + new}, secrets=[SEED_V, new],
             has="ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only")
    return {"description": "Exit codes and error_class for command-line mistakes (cli-contract.md 5), as zbc-cli behaves. "
                           "`error_has`: words the error holds. "
                           "A port's zbc-cli must produce the same exit code and error_class for the same arguments.", "vectors": cases}

# ---------------------------------------------------------------- commands.md ---------------
def commands_vectors():
    """Every case of command_cases.py as the C++ zbc-cli answers it, against the stand-in node."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import command_cases, standin_node
    node, out = standin_node.StandIn(), []
    for c in command_cases.cases():
        rc, o, e, left = standin_node.run_case(node, [str(BIN / "zbc-cli")], c)
        j = json.loads(o)
        want = {"exit_code": rc, "error_class": j.get("error_class")}
        if c.get("has"):
            assert rc != 0 and c["has"] in j["error"], (c["case"], c["has"], j)
            want["error_has"] = c["has"]
        elif rc != 0 and c["words"] and "error" in j: want["error"] = j["error"]
        assert c.get("stderr_has", "") in e, (c["case"], c["stderr_has"], e)
        assert "stderr_lacks" not in c or c["stderr_lacks"] not in e, (c["case"], c["stderr_lacks"], e)
        assert not [t for t in c.get("output_excludes", []) if t.lower() in (o + e).lower()], (c["case"], "the output repeats what it must not")
        made = [r for r in node.requests if any(r.split(" ", 1)[1].startswith(route) for route in c.get("not_asked", []))]
        assert not made, (c["case"], "the tools made a request the case says is never made", made)
        want["output"] = {k: j.get(k) for k in c["keep"]}
        if c.get("states"): want["statuses"] = [t["status"] for t in j["transactions"]]
        if c.get("random"): want["posted_count"] = len(node.posted)
        else: want["posted"] = node.posted
        want["deleted"] = node.deleted
        assert not left, (c["case"], sorted(left))
        assert "seconds_at_most" not in c or node.seconds <= c["seconds_at_most"], (c["case"], "took %.1f seconds" % node.seconds)
        assert "seconds_at_least" not in c or node.seconds >= c["seconds_at_least"], (c["case"], "took %.1f seconds" % node.seconds)
        out.append({k: v for k, v in c.items() if k not in ("keep", "words", "has", "random", "states")} | {"expected": want})
    names = [c["case"] for c in out]
    first, second = (next(c["expected"]["output"] for c in out if c["case"].startswith("multisig, " + name)) for name in ("the inner fee left empty: the node's price, when it is higher", "a second signer"))
    assert all(first[k] == second[k] and first[k] for k in ("inner_tx_hash", "inner_fee", "inner_timestamp", "participant_digest")), (first, second)
    if len(set(names)) != len(names): sys.exit("command_cases.py: a name is used twice: " + ", ".join(sorted({n for n in names if names.count(n) > 1})))
    node.close()
    return {"description": "Runs of zbc-cli (commands.md), as the C++ zbc-cli of 0.7.2 answered them against a stand-in node. `args`: the command line, where "
                           "{file:<name>} is the path of a file of `files` and {dir} an empty folder; when the case has a `node` (its answers by method and route, [HTTP status, JSON]; 301 to 308 with a route as a text: a redirect, its `Location` that route of the stand-in node; "
                           "{\"not_json\": <text>} in the place of the JSON: a body that is that text and no JSON; HTTP status 0: the request is taken and never answered; "
                           "any other route answers 404) --api is added. `post`: the answer to each submission, [HTTP status, error text], the last repeated (200 to 299 without a text: accepted, the answer names the transaction; 200 to 299 with a text: an answer that names no transaction; 301 to 308 with a route: a redirect, its `Location` that route of the stand-in node); none = "
                           "accepted. `stdin`, `env`: what the run is given. `stderr_has`, `stderr_lacks`: words that stand on standard error, or must not. `output_excludes`: texts that stand nowhere on standard output or standard error, in any letter case. `seconds_at_most`, `seconds_at_least`: how long the run may take, and must. `not_asked`: routes of which no request may arrive, whatever its method (a route and whatever follows it). `seconds_at_most`: the run ends within so many seconds. `expected`: exit_code, error_class, `error` (the words of the refusal; left out where a "
                           "port may use its own), `error_has` (words the refusal holds; what follows them is the port's own), `output` (fields of the answer; null = the answer has no such field), `posted` (every payload submitted; only "
                           "`posted_count` where a sealed message makes it random), `deleted` (every DELETE), `statuses` (the `status` of each row of `transactions`). A port runs them with scripts/check-commands-cli.py.",
            "genesis": GENESIS, "seeds": {"sender": SEED_V, "one": SEED_1, "two": SEED_2}, "vectors": out}

# ---------------------------------------------------------------- typed node keys -----------
def node_key_vectors_check():
    """Run the tools on every transaction of node-keys.json (made by make-node-key-vectors.py, which does not use them) and on its
    one ML-DSA-44 proof: both must give the same bytes. Returns the number compared."""
    d = json.loads((ROOT / "spec" / "vectors" / "node-keys.json").read_text())
    specs = {f.stem: json.loads(f.read_text()) for f in (ROOT / "spec" / "transactions").glob("*.json") if f.name != "index.json"}
    rc, listing, _ = cli("list"); assert rc == 0
    cli_commands = {line.split()[0] for line in listing.splitlines() if line.startswith("  ") and line.strip()}
    n = 0
    if True:
        for t in d["transactions"]:
            spec, env = specs[t["command"]], {}
            argv = [str(BIN / "zbc-cli"), t["command"]] if t["command"] in cli_commands else [str(BIN / spec["binary"])]
            def secret(text, *variables):   # a node's key is never on the tools' command line: the environment holds it
                if not text.startswith("ed25519:"): return text
                env.update({v: text for v in variables}); return "@env"
            argv.append(secret(t["key"], "ZBC_KEY", "ZBC_NODE_KEY"))
            for p in spec["params"][1:]:
                v = t["params"].get(p["name"], "")
                if p["name"] == "new_node_privkey" and not v: continue
                argv.append(secret(v, "ZBC_NEW_NODE_KEY" if p["name"] == "new_node_privkey" else "ZBC_NODE_KEY"))
            argv += ["--fee", str(t["fee"]), "--timestamp", str(t["timestamp"]), "--genesis", t["genesis"], "--offline"]
            block = ["--block-height", str(REF_BLOCK["height"]), "--block-hash", REF_BLOCK["block_hash"]]
            if t["command"] == "claim-node":   # offline the block and the registered owner are stated, as the stand-in registry has them
                owner = next(x["account_address"] for x in t["node_registry"]["nodes"] if x["node_public_key"] == t["expected"]["body"][:64])
                address = next(k["address"] for k in committed("keys.json")["seeds"] if "00000000" + k["public_key"] == owner)
                argv += ([] if "ZBCNODE1:" in t["params"]["node_privkey"] else block) + ["--node-owner", address]
            elif t["command"] in ("register-node", "update-node") and "ZBCNODE1:" not in (t["params"].get("new_node_privkey") or t["params"]["node_privkey"]):
                argv += block   # the tools make the proof here; a proof line names its own block
            j = must_json(*run(argv, env_set=env), "node-keys.json " + t["name"])
            got = {"body": j["payload"]["transaction_body_bytes"], "transaction_hash": j["transaction_hash"], "payload": j["payload"]}
            want = {k: t["expected"][k] for k in got}
            if got != want: sys.exit("node-keys.json %s: the C++ tools print another transaction" % t["name"])
            n += 1
    # the proof lines: the tools check both key types, so only the ML-DSA-44 signature the ports cannot check has another end there
    for c in d["proof_checks"]:
        if c["account"] != "00000000" + committed("keys.json")["seeds"][0]["public_key"] or c["tip_height"] is not None: continue
        rc, o, e = cli("register-node", SEED_V, c["line"], "1", "--genesis", GENESIS, "--timestamp", str(T0), "--offline")
        want = 10 if c["exit_code"] == 0 and "altered" in c["case"] else c["exit_code"]
        if rc != want: sys.exit("node-keys.json proof_checks %s: the C++ tools exit %d, not %d" % (c["case"], rc, want))
    return n

def main():
    global BIN
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=str(ROOT / "cpp" / "build")); ap.add_argument("--out", default=str(ROOT / "spec" / "vectors"))
    ap.add_argument("--check", action="store_true", help="regenerate into a temp dir and diff against --out")
    a = ap.parse_args(); BIN = pathlib.Path(a.bin).resolve()
    if not (BIN / "zbc-cli").exists(): sys.exit("no zbc-cli in %s (build cpp/ first)" % BIN)
    out = pathlib.Path(tempfile.mkdtemp()) if a.check else pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    core, every = transactions_vectors()
    files = {"keys.json": keys_vectors(), "addresses.json": addresses_vectors(), "messages.json": messages_vectors(),
             "transactions.json": core, "transactions-all.json": every, "cli.json": cli_vectors(), "commands.json": commands_vectors(), "encryption.json": encryption_vectors()}
    for name, data in files.items():
        data = {"license": "MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci", **data}
        (out / name).write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
    # No recorded error holds what may be a key: 48 or more hex characters in a row (cli-contract.md 4).
    for name in ("cli.json", "commands.json"):
        for v in files[name]["vectors"]:
            for text in (v.get("error_has"), v.get("expected", {}).get("error"), v.get("expected", {}).get("error_has")):
                if re.search(r"[0-9a-fA-F]{48}", text or ""): sys.exit("%s, %s: a recorded error holds 48 hex characters in a row" % (name, v["case"]))
    typed = node_key_vectors_check()
    if sorted(kept) != sorted((f, n) for f in KEPT for n in KEPT[f]): sys.exit("the list of what is kept names entries this run did not keep, or one twice")
    if a.check:
        def stable(path):   # encryption.json: the tool-made samples carry a random ephemeral key and differ on every run
            d = json.loads(path.read_text()); d.pop("samples", None); return json.dumps(d, sort_keys=True)
        bad = [n for n in files if stable(out / n) != stable(pathlib.Path(a.out) / n)]
        shutil.rmtree(out)
        if bad: sys.exit("vectors differ from the C++ tools' output: " + ", ".join(bad))
        print("vectors match the C++ tools' output (%d files), and so do the %d transactions of node-keys.json" % (len(files), typed))
    else:
        for name, data in files.items():
            n = len(data.get("vectors", data.get("seeds", data.get("sealed", [])))); print("%-22s %d vectors" % (name, n))
        print("node-keys.json         %d transactions: the C++ tools print the same" % typed)
    print("KEPT as committed, not printed by the 0.7.2 tools: %d" % len(kept))
    for file in KEPT:
        names = [n for f, n in kept if f == file]
        print("  %s: %d" % (file, len(names)))
        for why in dict.fromkeys(KEPT[file].values()):
            print("    %s:" % why)
            for name in names:
                if KEPT[file][name] == why: print("      " + name)

if __name__ == "__main__":
    main()
