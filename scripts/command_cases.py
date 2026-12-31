# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""The cases of spec/vectors/commands.json: command lines, the files they read and what the stand-in node answers.

make-vectors.py runs the C++ zbc-cli on each and records the outcome. `keep` names the fields of the answer that are part of
the contract; `has`: words the refusal must hold, what follows them being the tool's own; `words` False: the exit code counts, the sentence does
not (a check a port makes from the table, in its own words); `stderr_has`, `stderr_lacks`: words that stand on standard error, or must not; `output_excludes`: texts that
stand nowhere on standard output or standard error, whatever their letter case; `seconds_at_most`, `seconds_at_least`: how long the run
may take, and must."""
import json

from standin_node import zbc

GENESIS = "cf30b4a8c165da3bc004b3a397b18c68986271b0395f9df0e984552fb455cf1d"
SEED_V = "51bae95d58f32304a5c9d894819989a4fb04da6115d9a43612a026e7a5dd5d96"
SEED_1, SEED_2 = "11" * 32, "22" * 32
A_V = "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX"
A_1 = "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"
A_2 = "ZBC_UCNKL5D2_M5MYAL7Z_KX4NYLJK_CSS4THJD_X2L7QZAS_P74TQNCV_UTYAGL5D"
PUB_V = "5e8eb28dccaa94a992f7169fa67966207d96aa55df7d24d2d6ec1f538c9f2152"
PUB_1 = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
PUB_2 = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"
V, ONE, TWO = "00000000" + PUB_V, "00000000" + PUB_1, "00000000" + PUB_2
ETH = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
H = "ab" * 32
G = ["--genesis", GENESIS, "--timestamp", "1700000000"]
OFF = G + ["--offline"]
QR = ("zbcv1:%s:%s" % (GENESIS[:8], SEED_1)).upper()


def cases():
    out = []

    def case(name, args, keep=(), words=True, **kw):
        out.append({"case": name, "args": args, "keep": list(keep), "words": words, **{k: v for k, v in kw.items() if v is not None}})

    # ---- 1. small checks
    case("stop order, an expiry in the past", ["place-stop-order", SEED_V, "7", "1", "5", "6", "7", "0", "0", "1700000000"] + OFF)
    case("order, an expiry in the past", ["order-place", SEED_V, "7", "1", "5", "6", "0", "1600000000"] + OFF)
    case("market order, an expiry in the past does nothing", ["order-place", SEED_V, "7", "1", "5", "6", "1", "1600000000"] + OFF, ["transaction_hash"])
    case("swap offer, an expiry in the past", ["swap-create", SEED_V, "0", "5", "9", "5", "1600000000"] + OFF)
    case("stop order, price 0", ["place-stop-order", SEED_V, "7", "1", "0", "6", "7", "0"] + OFF, words=False)
    case("stop order, trigger price 0", ["place-stop-order", SEED_V, "7", "1", "5", "6", "0", "0"] + OFF, words=False)
    case("stop order, direction 2", ["place-stop-order", SEED_V, "7", "1", "5", "6", "7", "2"] + OFF, words=False)
    case("stop order, post-only", ["place-stop-order", SEED_V, "7", "1", "5", "6", "7", "0", "2"] + OFF, words=False)
    case("dfs-delete-file, a path without /", ["dfs-delete-file", SEED_V, "docs/a.txt"] + OFF)
    case("dfs-update-file, a path without /", ["dfs-update-file", SEED_V, "docs/a.txt", "{file:a}"] + OFF, files={"a": "x"})
    case("fund-stored-file below the minimum", ["fund-stored-file", SEED_V, H, "999999"] + OFF, words=False)
    case("fund-stored-file, a short root", ["fund-stored-file", SEED_V, "ab", "1000000"] + OFF, words=False)
    case("set-dataset-policy, public and final", ["set-dataset-policy", SEED_V, H, "3"] + OFF, ["transaction_hash"])
    case("set-dataset-policy, mode 4", ["set-dataset-policy", SEED_V, H, "4"] + OFF, words=False)
    case("transact policy, none", ["set-transact-policy", SEED_V, "none"] + OFF, ["transaction_hash", "mask", "refused"])
    case("transact policy, all nine", ["set-transact-policy", SEED_V, "payments, apps,tokens,exchange,data,escrow,node,bridge,governance"] + OFF, ["transaction_hash", "mask", "refused"])
    case("transact policy, an unknown category", ["set-transact-policy", SEED_V, "payments,games"] + OFF)
    case("voucher-extend, 0 blocks", ["voucher-extend", SEED_V, "42", PUB_1, "0"] + OFF, words=False)
    case("voucher-extend, too many blocks", ["voucher-extend", SEED_V, "42", PUB_1, "2102401"] + OFF, words=False)
    case("allowance-offer, 101 replies", ["allowance-offer", SEED_V, A_1, "1", "101", "2"] + OFF, words=False)
    case("allowance-offer, one block", ["allowance-offer", SEED_V, A_1, "1", "1", "1"] + OFF, words=False)
    case("allowance-offer, amount 0", ["allowance-offer", SEED_V, A_1, "0", "1", "2"] + OFF, words=False)
    node_key = {"ZBC_NODE_KEY": "ed25519:" + SEED_2}
    case("queue-attendance, the default fee", ["queue-attendance", "@env", "1000", H] + OFF, ["fee", "transaction_hash"], env=node_key)
    case("queue-attendance, fee 0", ["queue-attendance", "@env", "1000", H, "--fee", "0"] + OFF, ["fee", "transaction_hash"], env=node_key)
    case("queue-attendance, a bare key", ["queue-attendance", "@env", "1000", H] + OFF, words=False, env={"ZBC_NODE_KEY": SEED_2})
    case("queue-attendance, a short hash", ["queue-attendance", "@env", "1000", "ab"] + OFF, words=False, env=node_key)
    # the fee of a schedule: once per fire (api.md 3c)
    def schedule(fires): return ["scheduled-transfer", SEED_V, A_1, "0", "100000000", "86400", fires] + G
    def estimate(fires, fee, message=0): return {"GET /api/v1/blockchain/estimate-fee?type=29&body_length=47&message_length=%d&fires=%s" % (message, fires): [200, {"minimum_fee": fee}]}
    case("scheduled-transfer, 3 fires without a fee: the node's price", schedule("3") + ["--message", "rent"], ["transaction_hash"], node=estimate("3", 15000000, 4))
    case("scheduled-transfer, 3 fires, the node's price is below the default", schedule("3"), ["transaction_hash"], node=estimate("3", 4500000))
    case("scheduled-transfer, 3 fires, the node names no price: the default, and it is said", schedule("3"), ["transaction_hash"], node={}, stderr_has="assumed")
    case("scheduled-transfer, 3 fires and a fee: sent as given", schedule("3") + ["--fee", "7000000"], ["transaction_hash"], node=estimate("3", 15000000))
    case("scheduled-transfer, one fire: the node's price", schedule("1"), ["transaction_hash"], node=estimate("1", 15000000))
    # what a transaction costs is asked of the node, whatever its size (api.md 3c)
    def price(query, fee): return {"GET /api/v1/blockchain/estimate-fee?" + query: [200, {"minimum_fee": fee}]}
    pay, long, note = ["send-zbc", SEED_V, A_1, "1"], ["--message", "x" * 249], ["fee", "transaction_hash"]   # 8 bytes of body: 257
    short, asks = "type=1&body_length=8&message_length=0", "type=1&body_length=8&message_length=249"
    case("fee question, a short payment: the node's price", pay + G, note, node=price(short, 5200000), stderr_lacks="assumed")
    case("fee question, a short payment, the node's price is below the default", pay + G, note, node=price(short, 1000000))
    case("fee question, a short payment, the node names no price: the default, and nothing is said", pay + G, note, node={}, stderr_lacks="assumed")
    case("fee question, a short payment --offline: the default, and nothing is said", pay + OFF, note, stderr_lacks="assumed")
    case("fee question, a short payment above the ceiling: nothing is signed", pay + G, node=price(short, 500000001))
    case("fee question, a short payment with a fee: sent as given", pay + ["--fee", "1000"] + G, note, node=price(short, 5200000))
    case("fee question, the price is no whole number: no answer", pay + G, note, node=price(short, "5200000"))
    case("fee question, a price at the ceiling is paid", pay + long + G, note, node=price(asks, 500000000))
    case("fee question, a price above the ceiling: nothing is signed", pay + long + G, node=price(asks, 500000001))
    case("fee question, a fee given above the ceiling is sent as given", pay + long + ["--fee", "600000000"] + G, note, node=price(asks, 500000001))
    case("fee question, the node names no price: the default, and it is said", pay + long + G, note, node={}, stderr_has="assumed")
    case("fee question, --offline: the default, and it is said", pay + long + OFF, note, stderr_has="assumed")
    def held(instruction): return pay + ["--escrow-approver", A_2, "--escrow-timeout", "1800000000", "--escrow-instruction", "y" * instruction] + G   # 57 bytes and the instruction
    part = "type=1&body_length=8&message_length=0&escrow=1&escrow_instruction_length=%d&escrow_lock_seconds=100000000&escrow_approver_length=36&escrow_kind=single"
    case("fee question, the escrow part is in the question", held(192), note, node=price(part % 192, 6100000))
    case("fee question, the escrow part makes it 257 bytes: without an answer it is said", held(192), note, node={}, stderr_has="assumed")
    case("fee question, 256 bytes with the escrow part: without an answer nothing is said", held(191), note, node={}, stderr_lacks="assumed")
    asked = {"escrow_requests": [{"id_str": "42", "status_name": "pending", "requester_address": ONE, "proposed_amount": 5, "approver_address": TWO, "commission": 0, "timeout": 1800000000,
                                  "instruction": "z" * 180, "instruction_hex": (b"z" * 180).hex()}]}   # 69 bytes and the instruction: 257 with the body
    case("fee question, an escrow request funded", ["fund-escrow-request", SEED_V, "42", "--request", "{file:r.json}"] + G, note, files={"r.json": json.dumps(asked)},
         node=price("type=1&body_length=8&message_length=0&escrow=1&escrow_instruction_length=180&escrow_lock_seconds=100000000&escrow_approver_length=36&escrow_kind=request", 6200000))
    case("fee question, a node's own check-in: asked with its sender", ["queue-attendance", "@env", "1000", H] + G, note, env=node_key,
         node=price("type=59&body_length=36&message_length=0&sender=" + zbc.node_key_pair("ed25519:" + SEED_2).account_bytes.hex(), 5300000))
    case("fee question, a node's own check-in, the node names no price: it is said", ["queue-attendance", "@env", "1000", H] + G, note, env=node_key, node={}, stderr_has="assumed")
    case("fee question, a long attestation names its sender", ["attest-event", SEED_V, "e", "v" * 248] + G, note, node=price("type=17&body_length=257&message_length=0&sender=" + V, 5400000))
    lines = "".join("%s,1\n" % A_1 for _ in range(26))
    case("fee question, a batch above the ceiling: the summary, nothing sent", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + G, ["command", "lines", "lines_sent", "transactions"], files={"pay.csv": lines},
         node=price("type=257&body_length=1127&message_length=0&actions=25", 500000001))
    # ---- the chain to sign for: only a node that names one is signed for (api.md 1); nothing is sent, and no price is asked first
    info, estimate_route = "GET /api/v1/node/info", "/api/v1/blockchain/estimate-fee"
    for name, answer in (("an empty object", {}), ("signing_version 1", {"signing_version": 1, "genesis_hash": GENESIS}), ("signing_version as a text", {"signing_version": "2", "genesis_hash": GENESIS}),
                         ("signing_version true", {"signing_version": True, "genesis_hash": GENESIS}), ("no genesis hash", {"signing_version": 2}),
                         ("a genesis hash of 62 characters", {"signing_version": 2, "genesis_hash": GENESIS[:62]}), ("null", None), ("a list", [2, GENESIS]),
                         # the version is read at its full width: a number that is 2 only when cut to 32 bits is no 2, and no number below 0 is one
                         ("signing_version -1", {"signing_version": -1, "genesis_hash": GENESIS}), ("signing_version 2 - 2^32", {"signing_version": 2 - (1 << 32), "genesis_hash": GENESIS}),
                         ("signing_version 2^64, which fits no 64 bits", {"signing_version": 1 << 64, "genesis_hash": GENESIS}), ("signing_version 2.5", {"signing_version": 2.5, "genesis_hash": GENESIS}),
                         ("a genesis hash that is a number", {"signing_version": 2, "genesis_hash": 7}),
                         # a number written with a fraction or an exponent is no integer, whatever its value: the body as a text, because a
                         # JSON writer would not keep the form
                         ("signing_version 2.0", {"not_json": '{"signing_version": 2.0, "genesis_hash": "%s"}' % GENESIS}),
                         ("signing_version 1e1", {"not_json": '{"signing_version": 1e1, "genesis_hash": "%s"}' % GENESIS}),
                         ("signing_version 2E0", {"not_json": '{"signing_version": 2E0, "genesis_hash": "%s"}' % GENESIS}),
                         ("no JSON", {"not_json": "<html><body>502 Bad Gateway</body></html>"}), ("JSON cut short", {"not_json": '{"signing_version": 2, "genesis_hash": "' + GENESIS})):
        case("no chain to sign for, node/info is %s" % name, pay + ["--fee", "1000", "--timestamp", "1700000000"], node={info: [200, answer]}, not_asked=[estimate_route])
    case("a chain to sign for, node/info is signing_version 2 in a body sent as a text", pay + ["--fee", "1000", "--timestamp", "1700000000"], ["success", "transaction_hash"],
         node={info: [200, {"not_json": '{"signing_version": 2, "genesis_hash": "%s"}' % GENESIS}]}, env={"ZBC_KNOWN_CHAINS": "test=" + GENESIS})
    for name, version in (("3", 3), ("2^32 + 2", (1 << 32) + 2), ("2^32 + 1", (1 << 32) + 1), ("2^63", 1 << 63), ("2^64 - 1", (1 << 64) - 1)):   # 2 or more, whatever its width: the chain is signed for
        case("a chain to sign for, signing_version %s" % name, pay + ["--fee", "1000", "--timestamp", "1700000000"], ["success", "transaction_hash"],
             node={info: [200, {"signing_version": version, "genesis_hash": GENESIS}]}, env={"ZBC_KNOWN_CHAINS": "test=" + GENESIS})
    # ---- an answer to a submission from 200 to 299 that names the transaction is an acceptance (api.md 2a); one that does not is none
    for status in (201, 202, 299):
        case("a submission answered HTTP %d that names the transaction is accepted" % status, pay + ["--fee", "1000"] + G, ["success", "transaction_hash"], node={}, post=[[status, None]])
    for status in (201, 299):
        case("a submission answered HTTP %d that does not name the transaction: unknown" % status, pay + ["--fee", "1000"] + G, ["http_code", "transaction_hash"], node={}, post=[[status, "welcome"]],
             has="without naming this transaction")
    # ---- the time-out (cli-contract.md 2): ZBC_TIMEOUT when no --timeout is typed, and a typed one wins. The stand-in takes the question
    # for the chain and never answers it: with the default of 20 seconds, or with the variable's 60, the case would not end in 10
    silent = pay + ["--fee", "1000", "--timestamp", "1700000000"]
    case("the time-out, ZBC_TIMEOUT=1 and a node that never answers: the run ends in seconds", silent, words=False, node={info: [0, None]}, env={"ZBC_TIMEOUT": "1"}, seconds_at_most=10)
    case("the time-out, --timeout 1 wins over ZBC_TIMEOUT=60", silent + ["--timeout", "1"], words=False, node={info: [0, None]}, env={"ZBC_TIMEOUT": "60"}, seconds_at_most=10)
    # a value of the variable that is not digits only is NOT used: the wait is the default's 20 seconds, not the 1 second a lenient reading
    # of "+1" gives (this one case takes 20 seconds; the stand-in holds a request for 60)
    case("the time-out, ZBC_TIMEOUT=+1 is not used: the node that never answers is waited for 20 seconds", silent, words=False, node={info: [0, None]}, env={"ZBC_TIMEOUT": "+1"},
         seconds_at_least=15, seconds_at_most=40)
    # ---- a node's address that is nothing but hex characters, in ZBC_API: refused before anything is asked, of this stand-in too
    case("ZBC_API holds a key: refused, and no request is made", pay + ["--fee", "1000"] + G, env={"ZBC_API": SEED_1}, not_asked=["/"], has="is nothing but 64 hex characters, which names no machine")
    case("no chain to sign for and no fee given: the price is not asked", pay + ["--timestamp", "1700000000"], node={info: [200, {"signing_version": 1}], **price(short, 5200000)}, not_asked=[estimate_route])
    # ---- a redirect of a submission is an answer, never a place to go (api.md 2a): the stand-in answers the POST with a redirect to a
    # second route of its own, which would answer 200, and records every request: none may reach that route, by any method
    moved = "/api/v1/moved"
    for status in (301, 302, 303, 307, 308):
        case("a submission answered with a redirect (HTTP %d) is not sent on" % status, pay + ["--fee", "1000"] + G, ["http_code", "transaction_hash"],
             node={"GET " + moved: [200, {"status": "staging"}]}, post=[[status, moved]], not_asked=[moved])
    # ---- no redirect is followed, of a question either (api.md): the chain to sign for and the price are learned from the address that
    # was given, never from one a Location names; that address gets no question at all
    for status in (301, 302, 307, 308):
        case("node/info answered with a redirect (HTTP %d): no chain is learned from the address it names" % status, pay + ["--fee", "1000", "--timestamp", "1700000000"],
             node={info: [status, moved], "GET " + moved: [200, {"signing_version": 2, "genesis_hash": GENESIS}]}, not_asked=[moved])
    for status in (302, 307):
        case("fee question answered with a redirect (HTTP %d): no price, the default, and the address it names is not asked" % status, pay + G, note,
             node={"GET /api/v1/blockchain/estimate-fee?" + short: [status, moved], "GET " + moved: [200, {"minimum_fee": 5200000}]}, not_asked=[moved], stderr_lacks="the node names")
    # ---- a price is a whole number from 0 up that fits 64 bits (api.md 3c): anything else is no answer, never a low price
    for name, value in (("-1", -1), ("the text \"5\"", "5"), ("1e30", 1e30), ("a number with a fraction", 5200000.5), ("true", True), ("null", None), ("2^64, which fits no 64 bits", 1 << 64)):
        case("fee question, the price is %s: no answer, the default" % name, pay + G, note, node=price(short, value), stderr_lacks="the node names")
    case("fee question, the price is the largest of 64 bits: above the ceiling, by name", pay + G, node=price(short, (1 << 64) - 1), has="names a fee of 18446744073709551615 atomic units")
    case("fee question, a price of 0: the default", pay + G, note, node=price(short, 0))
    # ---- the inner fee of a multisig has no default of its own: left empty the node is asked, after the chain is known, and the higher of
    # 10000000 and its answer is signed by every participant; a typed one stands and is not asked for. With no price named (no answer, or
    # --offline) 10000000 is signed and standard error says that it is assumed. The answer names inner_fee and inner_timestamp, which a
    # second signer gives again: also when the send did not succeed
    def shared(*inner): return ["multisig", SEED_2, A_V + "," + A_1, "2", "0", SEED_V + "," + SEED_1, A_1, "1000"] + list(inner) + ["--fee", "7000000", "--rule", "multisig_participant_tag=on"]
    inner = ["inner_tx_hash", "participant_digest", "transaction_hash", "fee", "inner_fee", "inner_timestamp"]
    assumed = "inner fee: none was given"
    case("multisig, the inner fee left empty: the node's price, when it is higher", shared() + G, inner, node=price(short, 12000000), stderr_has="the inner fee: 12000000 atomic units")
    case("multisig, the inner fee left empty: 10000000, when the node's price is lower", shared() + G, inner, node=price(short, 5200000), stderr_lacks="inner fee")
    case("multisig, the inner fee left empty: 10000000, when the node's price is 10000000", shared() + G, inner, node=price(short, 10000000), stderr_lacks="inner fee")
    case("multisig, the inner fee left empty: 10000000, when the node's price is 0", shared() + G, inner, node=price(short, 0), stderr_lacks="inner fee")
    case("multisig, the inner fee left empty and the node names no price: 10000000, and it is said", shared() + G, inner, node={}, stderr_has=assumed)
    case("multisig, the inner fee left empty and the price is no whole number: 10000000, and it is said", shared() + G, inner, node=price(short, "12000000"), stderr_has=assumed, stderr_lacks="the inner fee")
    case("multisig, the inner fee typed: it stands, and the node is not asked", shared("20000000") + G, inner, node=price(short, 12000000), not_asked=[estimate_route], stderr_lacks="inner fee")
    case("multisig, the inner fee typed below the node's price: it stands", shared("1000") + G, inner, node=price(short, 12000000), not_asked=[estimate_route])
    case("multisig, the inner fee left empty and the price above the ceiling: nothing is signed", shared() + G, node=price(short, 500000001), has="give the inner fee if it is meant")
    case("multisig, the inner fee left empty and the price at the ceiling: signed", shared() + G, inner, node=price(short, 500000000), stderr_has="the inner fee: 500000000 atomic units")
    case("multisig, the inner fee left empty and the question answered with a redirect: 10000000, and the address it names is not asked", shared() + G, inner,
         node={"GET /api/v1/blockchain/estimate-fee?" + short: [302, "/api/v1/moved"], "GET /api/v1/moved": [200, {"minimum_fee": 20000000}]}, not_asked=["/api/v1/moved"], stderr_has=assumed, stderr_lacks="the inner fee")
    case("multisig, the inner fee left empty, --offline: 10000000, and it is said", shared() + OFF, inner, stderr_has=assumed + " and no node is asked (--offline)")
    case("multisig, the inner fee typed, --offline: nothing is said", shared("10000000") + OFF, inner, stderr_lacks="inner fee")
    refused = ["inner_fee", "inner_timestamp", "inner_tx_hash", "transaction_hash", "http_code"]
    case("multisig, the send is refused: the answer names inner_fee, inner_timestamp and inner_tx_hash", shared() + G, refused, node=price(short, 12000000), post=[[400, "insufficient balance"]])
    case("multisig, the node says nothing to the send: the answer names inner_fee, inner_timestamp and inner_tx_hash", shared() + G, refused, node={}, post=[[500, "busy"]])
    # the second signer: the same inner_fee and --timestamp, another key; the inner transaction, and so inner_tx_hash, is the first signer's
    case("multisig, a second signer gives the same inner_fee and --timestamp: the same inner transaction",
         ["multisig", SEED_1, A_V + "," + A_1, "2", "0", SEED_1, A_1, "1000", "12000000", "--fee", "7000000", "--rule", "multisig_participant_tag=on"] + G, inner, node={}, not_asked=[estimate_route])
    case("multisig, the inner fee left empty and no chain to sign for: the price is not asked", shared() + ["--timestamp", "1700000000"], node={info: [200, {"signing_version": 1}], **price(short, 12000000)},
         not_asked=[estimate_route])
    case("multisig, both fees left empty: the inner one is asked first, then the outer one", shared()[:-4] + ["--rule", "multisig_participant_tag=on"] + G, inner,
         node={**price(short, 12000000), **price("type=5&body_length=457&message_length=0", 6300000)})
    # values the reference refuses before it signs: a row's min, max, min_bytes, max_bytes, not_zero, zbc_only (transactions/README.md), and one check of commands.md 1
    reg, proof = {"ZBC_REGISTERED_KEY": SEED_2}, ["--rule", "registry_key_proof_of_possession=on"]
    fires = ["scheduled-transfer", SEED_V, A_1, "0", "5", "60"]
    ask = ["escrow-request", SEED_V, A_1, "5", A_2, "0", "1900000000", ""]
    owned = ["register-gateway", SEED_V, PUB_2]
    served = ["register-relay", SEED_V, PUB_2, PUB_1]
    for name, args, env in (
            ("order-place, side 2", ["order-place", SEED_V, "7", "2", "5", "6"], None),
            ("scheduled-transfer, funding mode 2", fires + ["1", "0", "2", "0"], None),
            ("scheduled-transfer, cancel policy 2", fires + ["1", "0", "0", "2"], None),
            ("scheduled-transfer, 2147483648 fires", fires + ["2147483648"], None),
            ("escrow-request, an expiry of 9223372036854775808 blocks", ask + ["9223372036854775808"], None),
            ("transfer-token, amount 0", ["transfer-token", SEED_V, A_1, "7", "0"], None),
            ("register-release, an empty version", ["register-release", SEED_V, "", H, A_1], None),
            ("register-release, a version of 257 bytes", ["register-release", SEED_V, "v" * 255 + "\u00e9", H, A_1], None),
            ("revoke-release, an empty version", ["revoke-release", SEED_V, ""], None),
            ("revoke-release, a version of 257 bytes", ["revoke-release", SEED_V, "v" * 257], None),
            ("register-gateway, an empty domain", owned + ["", "https://gw.example.org"], reg),
            ("register-gateway, a domain of 257 bytes", owned + ["d" * 257, "https://gw.example.org"], reg),
            ("register-gateway, an empty url", owned + ["gw.example.org", ""], reg),
            ("register-relay, an empty domain", served + ["", "https://relay.example.org"], reg),
            ("register-relay, a domain of 257 bytes", served + ["d" * 257, "https://relay.example.org"], reg),
            ("register-relay, an empty url", served + ["relay.example.org", ""], reg),
            ("register-gateway, an account's address as the gateway's key", ["register-gateway", SEED_V, A_2, "gw.example.org", "https://gw.example.org"], reg),
            ("register-relay, an account's address as the relay's key", ["register-relay", SEED_V, A_2, PUB_1, "relay.example.org", "https://relay.example.org"], reg),
            ("register-relay, an account's address as the gateway's key", ["register-relay", SEED_V, PUB_2, A_1, "relay.example.org", "https://relay.example.org"], reg),
            ("unregister-gateway, an account's address as the gateway's key", ["unregister-gateway", SEED_V, A_1], None),
            ("attest-event, an empty event id", ["attest-event", SEED_V, "", "4242"], None),
            ("close-longevity, the id 0", ["close-longevity", SEED_V, "0"], None),
            ("setup-dataset, an empty value", ["setup-dataset", SEED_V, A_V, "name", ""], None),
            ("set-member-permissions, a limit without its window", ["set-member-permissions", SEED_V, A_1, "1", "5", "0"], None),
            ("release-authority-propose, an Ethereum account", ["release-authority-propose", SEED_V, ETH], None)):
        case(name, args + (proof if env else []) + OFF, words=False, env=env)
    case("multisig, an empty nonce", ["multisig", SEED_2, A_V + "," + A_1, "2", "", SEED_V + "," + SEED_1, A_1, "1000", "--rule", "multisig_participant_tag=on"] + OFF, words=False)
    # ... and the last values they take
    for name, args in (
            ("scheduled-transfer, 2147483647 fires, each option at its last value", fires + ["2147483647", "0", "1", "1"]),
            ("escrow-request, an expiry of 9223372036854775807 blocks", ask + ["9223372036854775807"]),
            ("register-release, a version of 256 bytes", ["register-release", SEED_V, "v" * 254 + "\u00e9", H, A_1]),
            ("revoke-release, a version of 256 bytes", ["revoke-release", SEED_V, "v" * 256]),
            ("close-longevity, a negative id", ["close-longevity", SEED_V, "-1"]),
            ("set-member-permissions, a window without a limit", ["set-member-permissions", SEED_V, A_1, "1", "0", "5"]),
            # an empty text in the place of a parameter with a default is the default
            ("order-place, empty places for flags and expiry", ["order-place", SEED_V, "7", "1", "5", "6", "", ""]),
            ("place-stop-order, empty places for flags and expiry", ["place-stop-order", SEED_V, "7", "1", "5", "6", "7", "0", "", ""]),
            ("swap-create, an empty place for the expiry", ["swap-create", SEED_V, "0", "5", "9", "5", ""]),
            ("escrow-request, empty places for commission and instruction", ["escrow-request", SEED_V, A_1, "5", A_2, "", "1900000000", "", "100"]),   # without the blocks they follow the clock
            ("scheduled-transfer, empty places", ["scheduled-transfer", SEED_V, A_1, "", "5", "", "1", "", "", "", ""]),
            ("set-member-permissions, empty places", ["set-member-permissions", SEED_V, A_1, "1", "", ""])):
        case(name, args + OFF, ["transaction_hash"])
    case("order-place, empty texts in the JSON", ["order-place", "--json-input"] + OFF, ["transaction_hash"],
         stdin=json.dumps({"sender_privkey": SEED_V, "market_id": 7, "side": 1, "price": 5, "amount": 6, "flags": "", "expiry": ""}))
    # ---- the object of --json-input (cli-contract.md 1): every member is read or refused, never passed over. The words count up to where has= ends
    body = {"sender_privkey": SEED_V, "recipient": A_1, "amount": 5}
    ends = {"approver": A_2, "commission": 7, "timeout": 1900000000, "instruction": "on delivery"}
    for name, more, words in (
            ("a message that is a number", {"message": 12345}, "message must be a text"), ("a message that is null", {"message": None}, "message must be a text"),
            ("an api_url that is a number", {"api_url": 5}, "api_url must be a text"), ("offline as a text", {"offline": "true"}, "offline must be true or false"),
            ("offline as 1", {"offline": 1}, "offline must be true or false"), ("hex as 1", {"hex": 1}, "hex must be true or false"), ("verbose as a text", {"verbose": "yes"}, "verbose must be true or false"),
            ("an escrow that is a text", {"escrow": "x"}, "escrow must be an object"), ("an escrow that is a list", {"escrow": [ends]}, "escrow must be an object"),
            ("an escrow that is null", {"escrow": None}, "escrow must be an object"), ("an empty escrow", {"escrow": {}}, "Escrow requires --escrow-approver"),
            ("an escrow without an approver", {"escrow": {"timeout": 1900000000}}, "Escrow requires --escrow-approver"),
            ("an escrow with a misspelt member", {"escrow": {**ends, "comission": 7}}, "unknown field in the JSON: escrow.comission"),
            ("an approver that is a number", {"escrow": {**ends, "approver": 5}}, "escrow.approver must be a text"), ("an instruction that is a number", {"escrow": {**ends, "instruction": 7}}, "escrow.instruction must be a text"),
            ("an option that is typed only: encrypt", {"message": "x", "encrypt": True}, "unknown field in the JSON: encrypt"), ("an option that is typed only: genesis", {"genesis": "v1"}, "unknown field in the JSON: genesis"),
            ("a misspelt member", {"Message": "77"}, "unknown field in the JSON: Message"), ("a member of another command", {"token_id": 7}, "unknown field in the JSON: token_id"),
            ("a recipient that is a list", {"recipient": [A_1]}, "recipient must be a whole number or a text"), ("an amount that is null", {"amount": None}, "amount must be a whole number")):
        case("json, %s: nothing is signed, nothing is asked" % name, ["send-zbc", "--json-input", "--genesis", GENESIS], node={}, has=words, stdin=json.dumps({**body, **more}), not_asked=["/"])
    case("json, --offline typed and offline false: it stays offline", ["send-zbc", "--json-input"] + OFF, ["offline", "transaction_hash"], node={}, stdin=json.dumps({**body, "offline": False}), not_asked=["/"])
    case("json, every member of the right kind", ["send-zbc", "--json-input", "--genesis", GENESIS], ["offline", "transaction_hash", "fee", "timestamp"],
         stdin=json.dumps({**body, "fee": "7000000", "timestamp": 1700000000, "timeout_seconds": 5, "offline": True, "hex": False, "verbose": False, "api_url": "http://127.0.0.1:9", "message": "hi", "escrow": ends}))
    data = {"sender_privkey": SEED_V, "recipient": A_1, "property": "p"}
    for name, x in (("an object", {"b": 1, "a": [1, 2]}), ("a list", [1, 2]), ("a number with a fraction", 1.5), ("true", True), ("null", None), ("more than 64 bits hold", 1 << 64)):
        case("json, a text parameter that is %s: refused, in quotes it is a text" % name, ["setup-dataset", "--json-input"] + OFF, has="value must be a whole number or a text", stdin=json.dumps({**data, "value": x}))
    for x in (7, -7, (1 << 64) - 1, -(1 << 63), '{"b": 1}'):
        case("json, a text parameter that is %s" % json.dumps(x), ["setup-dataset", "--json-input"] + OFF, ["transaction_hash"], stdin=json.dumps({**data, "value": x}))
    # What the JSON says counts as typed, also where a character of a key is written as an escape (\\u0063 is c).
    keyish = "c0ffee" * 10 + "c0ff"
    escaped = json.dumps({**body, "amount": "KEYISH"}), json.dumps({**body, "KEYISH": 1}), json.dumps({**body, "escrow": {"KEYISH": 1}}), json.dumps({**body, "fee": "KEYISH"})
    for name, text in zip(("in a parameter's place", "as a member's name", "as a part of the escrow", "as the fee"), escaped):
        case("json, a key with a character written as an escape, %s: it is not repeated" % name, ["send-zbc", "--json-input"] + OFF, words=False,
             stdin=text.replace("KEYISH", "\\u0063" + keyish[1:]), output_excludes=[keyish])
    # A field behind a length of two bytes holds 65535 bytes: what is longer is refused, never cut.
    token = {"sender_privkey": SEED_V, "symbol": "AB", "name": "n", "decimals": 2, "supply": 100, "backing": 0}
    app = {"sender_privkey": SEED_V, "app_type": 1, "stake_token": 0, "stake_amount": 5}
    for cmd, field, unit, more in (("issue-token", "symbol", "S", token), ("issue-token", "name", "n", token), ("app-move", "move_hex", "ab", {"sender_privkey": SEED_V, "app_id": 7}), ("app-create", "params_hex", "ab", app)):
        for n in (65535, 65536):
            long = json.dumps({**more, field: "{times:%d:%s}" % (n, unit)})
            if n == 65535: case("%s, a %s of 65535 bytes" % (cmd, field), [cmd, "--json-input"] + OFF, ["transaction_hash"], stdin=long)
            else: case("%s, a %s of 65536 bytes is refused, not cut" % (cmd, field), [cmd, "--json-input"] + OFF, has="%s is longer than 65535 bytes" % field, stdin=long)
    case("declare-source, 65536 rounds", ["declare-source", SEED_V, "https://example.org/p", "/price", "900", "4", "65536", "number"] + OFF, words=False)
    case("json, a list instead of an object", ["send-zbc", "--json-input"] + OFF, has="Invalid JSON input", stdin="[1]")
    case("json, liquid-payment: the token to stream", ["liquid-payment", "--json-input"] + OFF, ["transaction_hash"], stdin=json.dumps({**body, "complete_minutes": 60, "token_id": "-7"}))
    # The token named twice, by --token and in the JSON: the same number, or nothing is signed (--token won without a word).
    for name, words, member in (("7 and --token 9", "9", {"token_id": 7}), ("0 and --token 9", "9", {"token_id": "0"}), ("7 and --token 0", "0", {"token_id": 7})):
        case("json, liquid-payment: token_id %s are refused" % name, ["liquid-payment", "--json-input", "--token", words] + OFF, has="token_id and --token disagree; give it once", stdin=json.dumps({**body, "complete_minutes": 60, **member}))
    for name, words, member in (("7 and --token 07 are one token", "07", {"token_id": 7}), ("empty and --token 9 are the token 9", "9", {"token_id": ""}), ("left out, --token 9", "9", {})):
        case("json, liquid-payment: token_id %s" % name, ["liquid-payment", "--json-input", "--token", words] + OFF, ["transaction_hash"], stdin=json.dumps({**body, "complete_minutes": 60, **member}))
    for x in ("x", "", "7.0", "9223372036854775808"):
        case("liquid-payment, --token %s is no token" % json.dumps(x), ["liquid-payment", SEED_V, A_1, "5", "60", "--token", x] + OFF, words=False)
    # What a JSON library may read in two ways: half of a surrogate pair is no text; of two members of one name the last counts; -0 is the number 0.
    for name, text in (("in a parameter", '"amount": "\\ud800"'), ("in a member's name", '"amount": 5, "\\udc00": 1'), ("in the escrow", '"amount": 5, "escrow": {"approver": "\\ud800"}'), ("in a member that is said again", '"amount": 5, "message": "\\ud800", "message": "a"'), ("the wrong way round", '"amount": "\\udc00\\ud800"')):
        case("json, half of a surrogate pair %s: it is no JSON" % name, ["send-zbc", "--json-input"] + OFF, has="Invalid JSON input", stdin='{"sender_privkey": "%s", "recipient": "%s", %s}' % (SEED_V, A_1, text))
    case("json, a character written as a whole surrogate pair", ["setup-dataset", "--json-input"] + OFF, ["transaction_hash"], stdin='{"sender_privkey": "%s", "recipient": "%s", "property": "p", "value": "\\ud83d\\ude00"}' % (SEED_V, A_1))
    case("json, an amount given twice: the last one counts", ["send-zbc", "--json-input"] + OFF, ["transaction_hash"], stdin='{"sender_privkey": "%s", "recipient": "%s", "amount": 5, "amount": 6}' % (SEED_V, A_1))
    case("json, a value that is the number -0: the text 0", ["setup-dataset", "--json-input"] + OFF, ["transaction_hash"], stdin='{"sender_privkey": "%s", "recipient": "%s", "property": "p", "value": -0}' % (SEED_V, A_1))
    # ---- 2. send-message
    case("send-message without a message", ["send-message", SEED_V, A_1] + OFF)
    case("send-message to an Ethereum account", ["send-message", SEED_V, ETH, "--message", "hello"] + OFF, ["transaction_hash", "message"])
    case("send-message, sealed to an Ethereum account", ["send-message", SEED_V, ETH, "--message", "hello", "--encrypt"] + OFF, words=False)
    # ---- 3. batches
    pay = "# wages\n%s,100000000\r\n\n  %s\t250000000\n%s 7\n" % (A_1, A_2, ETH)
    summary = ["command", "lines", "lines_sent", "transactions"]
    case("send-zbc-batch, one transaction", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + OFF, summary, files={"pay.csv": pay})
    case("send-zbc-batch, with an escrow", ["send-zbc-batch", SEED_V, "{file:pay.csv}", "--escrow-approver", A_1, "--escrow-timeout", "1900000000"] + OFF, summary, files={"pay.csv": pay})
    many = "".join("%s,%d\n" % (A_1 if i % 2 else A_2, i + 1) for i in range(27))
    case("send-zbc-batch, 27 lines are two transactions", ["send-zbc-batch", SEED_V, "{file:pay.csv}", "--fee", "3000000", "--message", "pay day"] + OFF, summary, files={"pay.csv": many})
    case("send-zbc-batch, sent", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + G, summary, files={"pay.csv": many}, node={})
    case("send-zbc-batch, the first refused: the second is not sent", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + G, summary, files={"pay.csv": many}, node={}, post=[[400, "fee too low"]])
    case("send-zbc-batch, the second refused", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + G, summary, files={"pay.csv": many}, node={}, post=[[200, None], [400, "insufficient balance"]])
    case("send-zbc-batch, the node's answer says nothing: unknown", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + G, ["lines_sent"], files={"pay.csv": many}, node={}, post=[[500, "busy"]], states=True)
    for name, answer in (("a node's 503: not sent", [503, "the pool is full"]), ("429: not sent", [429, "slow down"]), ("a gateway's own refusal: not sent", [403, "FORBIDDEN_PATH"]),
                         ("a 403 in nobody's words: unknown", [403, ""]), ("a 200 that names no transaction: unknown", [200, "welcome"])):
        case("send-zbc-batch, " + name, ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + G, ["lines_sent"], files={"pay.csv": many}, node={}, post=[answer], states=True)
    case("send-zbc-batch, a redirect: not sent, and not sent on", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + G, ["lines_sent"], files={"pay.csv": many}, node={"GET /api/v1/moved": [200, {"status": "staging"}]},
         post=[[302, "/api/v1/moved"]], states=True, not_asked=["/api/v1/moved"])
    token = "42,%s,100\n-7,%s,250\n" % (A_1, ETH)
    case("transfer-token-batch", ["transfer-token-batch", SEED_V, "{file:t.csv}"] + OFF, summary, files={"t.csv": token})
    case("transfer-token-batch, 33 lines are two transactions", ["transfer-token-batch", SEED_V, "{file:t.csv}"] + OFF, summary, files={"t.csv": "42,%s,1\n" % A_1 * 33})
    for name, cmd, text in (("no payments", "send-zbc-batch", "# nothing\n\n"), ("no transfers", "transfer-token-batch", ""), ("three fields", "send-zbc-batch", "%s,1\n%s,2,3\n" % (A_1, A_1)),
                            ("a bad recipient", "send-zbc-batch", "%s,1\nnobody,2\n" % A_1), ("amount 0", "send-zbc-batch", "%s,0\n" % A_1), ("ZBC as a token", "transfer-token-batch", "0,%s,1\n" % A_1)):
        case("batch, %s" % name, [cmd, SEED_V, "{file:b.csv}"] + OFF, files={"b.csv": text}, has="{dir}/b.csv line 2: invalid recipient nobody" if name == "a bad recipient" else None)
    slip = SEED_1[:31] + "O" + SEED_1[32:]   # a key with 'O' for a digit in its middle
    for name, cmd, text, key in (("a private key as the recipient", "send-zbc-batch", "%s,1\n%s,2\n" % (A_1, SEED_2), SEED_2),
                                 ("a private key with a wrong character as the recipient", "transfer-token-batch", "42,%s,1\n42,%s,2\n" % (A_1, slip), slip),
                                 ("48 hex characters as the amount", "send-zbc-batch", "%s,1\n%s,%s\n" % (A_1, A_1, SEED_2[:48]), SEED_2[:48]),
                                 ("a private key as the token id", "transfer-token-batch", "42,%s,1\n%s,%s,2\n" % (A_1, SEED_2, A_1), SEED_2)):
        case("batch, %s: the line is named, and the key is not repeated" % name, [cmd, SEED_V, "{file:b.csv}"] + OFF, files={"b.csv": text}, has="{dir}/b.csv line 2: ", output_excludes=[key])
    # a blank parts two fields: a key with a blank in it is two of them, each too short to be known as one
    untold = "; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
    for name, cmd, text, form, parts in (
            ("a private key with a blank in it, alone on the line", "send-zbc-batch", "%s,1\n%s %s\n" % (A_1, SEED_2[:40], SEED_2[40:]), "recipient,amount", (SEED_2[:40], SEED_2[40:])),
            ("a private key with a blank in it as the recipient", "send-zbc-batch", "%s,1\n%s %s,2\n" % (A_1, SEED_2[:32], SEED_2[32:]), "recipient,amount", (SEED_2[:32], SEED_2[32:])),
            ("a private key with a tab in it as the amount", "send-zbc-batch", "%s,1\n%s,%s\t%s\n" % (A_1, A_1, SEED_2[:47], SEED_2[47:]), "recipient,amount", (SEED_2[:47], SEED_2[47:])),
            ("a private key with a blank in it as the token id", "transfer-token-batch", "42,%s,1\n%s %s,%s,2\n" % (A_1, SEED_2[:16], SEED_2[16:], A_1), "token_id,recipient,amount", (SEED_2[:16], SEED_2[16:]))):
        case("batch, %s: the line's number and its form alone" % name, [cmd, SEED_V, "{file:b.csv}"] + OFF, files={"b.csv": text}, has="{dir}/b.csv line 2: expected %s%s" % (form, untold), output_excludes=list(parts))
    case("send-zbc-batch, an Ethereum address, a blank and a long amount: a good line", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + OFF, summary, files={"pay.csv": "%s 250000000\n" % ETH})
    # a list saved by a spreadsheet: a byte-order mark before the first line, quotes around the fields, CR LF
    case("send-zbc-batch, a list saved by a spreadsheet", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + OFF, summary, files={"pay.csv": "\ufeff\"%s\",\"100000000\"\r\n\"%s\",\"7\"\r\n" % (A_1, ETH)})
    case("send-zbc-batch, a comment after a byte-order mark", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + OFF, summary, files={"pay.csv": "\ufeff# wages\n%s,5\n" % A_1})
    case("transfer-token-batch, a list saved by a spreadsheet", ["transfer-token-batch", SEED_V, "{file:t.csv}"] + OFF, summary, files={"t.csv": "\ufeff\"42\",\"%s\",\"100\"\r\n\"-7\",\"%s\",\"250\"\r\n" % (A_1, ETH)})
    for name, line in (("a quote that is not closed around its field", '"%s,2' % A_1), ("an amount with a comma in quotes", '"%s","1,000"' % A_1), ("a byte-order mark on the second line", "\ufeff%s,2" % A_1),
                       ("a private key in quotes", '"%s","2"' % SEED_2)):
        case("batch, %s" % name, ["send-zbc-batch", SEED_V, "{file:b.csv}"] + OFF, files={"b.csv": "%s,1\n%s\n" % (A_1, line)}, has="{dir}/b.csv line 2: ", output_excludes=[SEED_2] if "key" in name else None)
    case("batch, an amount with a decimal point", ["send-zbc-batch", SEED_V, "{file:b.csv}"] + OFF, files={"b.csv": "%s,1.5\n" % A_1}, words=False)
    case("batch, 10001 lines", ["send-zbc-batch", SEED_V, "{file:b.csv}"] + OFF, files={"b.csv": "%s,1\n" % A_1 * 10001})
    case("batch, no such file", ["send-zbc-batch", SEED_V, "{dir}/none.csv"] + OFF)
    # the fee is paid per line; it and the sum of the amounts are no number of 64 bits' remains
    most, pair, by_fee = (1 << 63) - 1, "%s,1\n%s,2\n" % (A_1, A_2), "--fee %d for each of the %d lines of a transaction is more than 9223372036854775807, the most a fee can be: nothing was signed"
    case("send-zbc-batch, the greatest fee two lines can pay", ["send-zbc-batch", SEED_V, "{file:pay.csv}", "--fee", str(most // 2)] + OFF, summary, files={"pay.csv": pair})
    case("send-zbc-batch, one line may pay the greatest fee there is", ["send-zbc-batch", SEED_V, "{file:pay.csv}", "--fee", str(most)] + OFF, summary, files={"pay.csv": "%s,1\n" % A_1})
    for name, cmd, text, fee, n in (("two lines", "send-zbc-batch", pair, most // 2 + 1, 2), ("26 lines, 25 of them in a transaction", "send-zbc-batch", "%s,1\n" % A_1 * 26, most // 25 + 1, 25),
                                    ("33 transfers, 32 of them in a transaction", "transfer-token-batch", "42,%s,1\n" % A_1 * 33, most // 32 + 1, 32), ("the greatest fee there is", "transfer-token-batch", "42,%s,1\n" % A_1 * 2, most, 2)):
        case("batch, a fee that is more than 64 bits hold over the lines, %s: nothing is signed" % name, [cmd, SEED_V, "{file:b.csv}", "--fee", str(fee)] + G, files={"b.csv": text}, node={}, has=by_fee % (fee, n))
    case("send-zbc-batch, amounts whose sum is more than 64 bits hold: the row has no total", ["send-zbc-batch", SEED_V, "{file:pay.csv}"] + OFF, summary, files={"pay.csv": "%s,%d\n%s,1\n" % (A_1, most, A_2)})
    case("transfer-token-batch, only the first transaction's amounts have a sum", ["transfer-token-batch", SEED_V, "{file:t.csv}"] + OFF, summary,
         files={"t.csv": "42,%s,%d\n" % (A_1, most // 32) * 32 + "42,%s,%d\n" % (A_1, most) * 2})
    # ---- 4. vouchers (a creation's keys are random: vouchers.json and the checks of check-commands-cli.py)
    case("voucher-create, no vouchers", ["voucher-create", SEED_V, "0", "10000000", "100", "--qr-file", "{dir}/v"] + OFF, words=False)
    case("voucher-create, 101 vouchers", ["voucher-create", SEED_V, "101", "10000000", "100", "--qr-file", "{dir}/v"] + OFF, words=False)
    case("voucher-create, below 0.1 ZBC", ["voucher-create", SEED_V, "1", "9999999", "100", "--qr-file", "{dir}/v"] + OFF)
    case("voucher-create, a token's amount 0", ["voucher-create", SEED_V, "1", "0", "100", "42", "--qr-file", "{dir}/v"] + OFF)
    case("voucher-create, a life of 0 blocks", ["voucher-create", SEED_V, "1", "10000000", "0", "--qr-file", "{dir}/v"] + OFF, words=False)
    case("voucher-create, no chain (--genesis v1)", ["voucher-create", SEED_V, "1", "10000000", "100", "--qr-file", "{dir}/v", "--genesis", "v1", "--offline"])
    case("voucher-create, the file is there already", ["voucher-create", SEED_V, "1", "10000000", "100", "--qr-file", "{file:v}"] + OFF, files={"v": "mine"})
    case("voucher-create, a folder that is not there", ["voucher-create", SEED_V, "1", "10000000", "100", "--qr-file", "{dir}/no/v"] + OFF)
    qr = {"ZBC_VOUCHER": QR}
    claim = ["voucher-claim", "@env", A_2]
    def voucher(create_id, claimable=True, **kw):
        return {"create_tx_id": create_id, "claim_key": PUB_1, "amount": 10000000, "status": "open", "blocks_left": 100, "claimable": claimable, "claim_yield": 9000000,
                "claim_declare_fee": 2500000, "claim_allowance": 2600000, **kw}
    first = "GET /api/v1/vouchers/%s?limit=1000" % PUB_1
    fields = ["claim_key", "create_tx_id", "amount", "yield", "receiver", "open_vouchers", "tried", "fee", "transaction_hash"]
    one = {first: [200, {"vouchers": [voucher("-5")]}]}
    case("voucher-claim", claim + G, fields, env=qr, node=one)
    case("voucher-claim, the QR text in lower case on standard input", ["voucher-claim", "-", A_2] + G, fields, stdin=QR.lower() + "\n", node=one)
    case("voucher-claim, a fee given", claim + ["--fee", "7"] + G, ["fee"], env=qr, node=one)
    two = {first: [200, {"vouchers": [voucher("-5"), voucher("6"), voucher("7", False, status="claimed", blocks_left=0)]}]}
    case("voucher-claim, the first refused: the next open one", claim + G, fields, env=qr, node=two, post=[[400, "a claim of it is pending"], [200, None]])
    case("voucher-claim, both refused", claim + G, ["tried"], env=qr, node=two, post=[[400, "no"]])
    case("voucher-claim, the node says nothing: the run ends", claim + G, [], env=qr, node=two, post=[[500, "busy"]])
    case("voucher-claim, with an escrow", claim + ["--escrow-approver", A_1, "--escrow-timeout", "1900000000"] + G, fields, env=qr, node=one)
    case("voucher-claim, --create-tx-id", claim + ["--create-tx-id", "6"] + G, fields, env=qr, node=two)
    case("voucher-claim, --create-tx-id of another key", claim + ["--create-tx-id", "8"] + G, env=qr, node=two)
    pages = {first: [200, {"vouchers": [voucher("1", False, why_not="its fee rose")], "next_cursor": "00ab.1"}], first + "&cursor=00ab.1": [200, {"vouchers": [voucher("2")]}]}
    case("voucher-claim, the second page", claim + G, fields, env=qr, node=pages)
    case("voucher-claim, none open", claim + G, env=qr, node={first: [200, {"vouchers": [voucher("7", False, status="ended", blocks_left=0)]}]})
    case("voucher-claim, no voucher under the key", claim + G, env=qr, node={})
    case("voucher-claim, offline", claim + OFF, env=qr)
    case("voucher-claim, a voucher of another chain", claim + G, env={"ZBC_VOUCHER": "ZBCV1:00000000:" + SEED_1}, node=one)
    case("voucher-claim, not a QR text", claim + G, env={"ZBC_VOUCHER": "ZBCV1:" + SEED_1}, node=one)
    case("voucher-claim, the QR text on the command line", ["voucher-claim", QR, A_2] + G, node=one)
    case("voucher-claim, a message", claim + ["--message", "thanks"] + G, words=False, env=qr, node=one)
    # the fee a node names: a whole number from 0 to 9223372036854775807, or nothing is signed
    named = lambda **kw: {first: [200, {"vouchers": [{k: x for k, x in {**voucher("-5"), **kw}.items() if x is not None}]}]}
    no_fee = (("a text", "2500000"), ("a number below 0", -1), ("a number with a fraction", 2500000.5), ("true", True), ("a list", [2500000]), ("more than 64 bits hold", 1 << 63), ("2^64 - 1", (1 << 64) - 1))
    for name, x in no_fee: case("voucher-claim, the fee the node names is %s: nothing is signed" % name, claim + G, env=qr, node=named(claim_declare_fee=x))
    for name, more in (("create_tx_id is a number", {"create_tx_id": 7}), ("create_tx_id is abc", {"create_tx_id": "abc"}), ("create_tx_id is above 64 bits", {"create_tx_id": "18446744073709551616"}),
                       ("create_tx_id is not there", {"create_tx_id": None}), ("blocks_left is a text", {"blocks_left": "100"}), ("claimable is a text", {"claimable": "true"}), ("amount is a text", {"amount": "10"}),
                       ("claim_yield is 0.5", {"claim_yield": 0.5}), ("status is a number", {"status": 1})):
        case("voucher-claim, the node's %s: nothing is signed" % name, claim + G, env=qr, node=named(**more))
    case("voucher-claim, a voucher that is no object: nothing is signed", claim + G, env=qr, node={first: [200, {"vouchers": [7]}]})
    case("voucher-claim, the node names no fee: nothing is signed", claim + G, env=qr, node=named(claim_declare_fee=None, claim_allowance=None))
    case("voucher-claim, a node before claim_declare_fee: the allowance", claim + G, fields, env=qr, node=named(claim_declare_fee=None))
    case("voucher-claim, the fee the node names is declared whatever it is", claim + G, fields, env=qr, node=named(claim_declare_fee=most))
    case("voucher-claim, the fee the node names is 0", claim + G, fields, env=qr, node=named(claim_declare_fee=0))
    case("voucher-claim, a fee given: the node's is not looked at", claim + ["--fee", "7"] + G, ["fee"], env=qr, node=named(claim_declare_fee="2500000"))
    # ---- 5. reply allowance
    route = "GET /api/v1/allowances/42?message_bytes=%d"
    allowed = {"giver": ONE, "can_reply": True, "left": 90000000, "replies_left": 2, "reply_minimum_fee": 2600000}
    reply = ["allowance-reply", SEED_V, "42", "--message", "yes"]
    fields = ["offer_tx_id", "left", "replies_left", "fee", "transaction_hash", "recipient_account_address"]
    case("allowance-reply", reply + G, fields, node={route % 3: [200, allowed]})
    case("allowance-reply, a fee given", reply + ["--fee", "9"] + G, fields, node={route % 3: [200, allowed]})
    case("allowance-reply, a sealed answer is 52 bytes longer", reply + ["--encrypt"] + G, ["fee"], node={route % 55: [200, allowed]}, random=True)
    case("allowance-reply, used up", reply + G, node={route % 3: [200, {**allowed, "can_reply": False, "why_not": "no reply is left"}]})
    case("allowance-reply, no such offer", reply + G, node={})
    case("allowance-reply, the node is busy", reply + G, node={route % 3: [500, {"error": "busy"}]})
    case("allowance-reply, offline", reply + OFF)
    for name, x in no_fee: case("allowance-reply, the fee the node names is %s: nothing is signed" % name, reply + G, node={route % 3: [200, {**allowed, "reply_minimum_fee": x}]})
    for name, more in (("giver is a number", {"giver": 7}), ("giver is no hex", {"giver": "xyz"}), ("can_reply is a text", {"can_reply": "true"}), ("left is a text", {"left": "5"})):
        case("allowance-reply, the node's %s: nothing is signed" % name, reply + G, node={route % 3: [200, {**allowed, **more}]})
    for name, more in (("no giver", {"giver": None}), ("an empty giver", {"giver": ""})):
        for can in (True, False):
            case("allowance-reply, %s, can_reply %s: no answer" % (name, str(can).lower()), reply + G, node={route % 3: [200, {k: x for k, x in {**allowed, "can_reply": can, "why_not": "no reply is left", **more}.items() if x is not None}]})
    case("allowance-reply, the node names no fee: nothing is signed", reply + G, node={route % 3: [200, {k: x for k, x in allowed.items() if k != "reply_minimum_fee"}]})
    case("allowance-reply, the fee the node names is declared whatever it is", reply + G, fields, node={route % 3: [200, {**allowed, "reply_minimum_fee": most}]})
    case("allowance-reply, a fee given: the node's is not looked at", reply + ["--fee", "9"] + G, ["fee"], node={route % 3: [200, {**allowed, "reply_minimum_fee": True}]})
    # ---- 6. declines and funded requests
    me = "GET /api/v1/escrow_requests?address="
    row = {"id_str": "42", "status_name": "pending", "requester_address": ONE, "proposed_amount": 250000000, "approver_address": TWO, "commission": 1000, "timeout": 1800000000,
           "instruction": "on delivery", "instruction_hex": b"on delivery".hex()}
    fields = ["target_id", "target", "recipient", "recipient_note", "transaction_hash"]
    case("decline a request, the requester read from the node", ["decline-escrow-request", SEED_V, "42", "not mine"] + G, fields, node={me + V: [200, {"escrow_requests": [row]}]})
    case("decline a request, from its transaction", ["decline-escrow-request", SEED_V, "42"] + G, fields,
         node={me + V: [200, {"escrow_requests": []}], "GET /api/v1/transactions/42": [200, {"sender_account_address": ONE, "transaction_type": 260}]})
    case("decline an escrow, its sender read from the node", ["decline-escrow-request", SEED_V, "42", "", "escrow"] + G, fields,
         node={"GET /api/v1/transactions/42": [200, {"sender_account_address": ONE, "transaction_type": 1}]})
    case("decline, the other side refuses escrow transactions", ["decline-escrow-request", SEED_V, "42"] + G, fields,
         node={me + V: [200, {"escrow_requests": [row]}], "GET /api/v1/accounts/" + ONE: [200, {"transact_policy": 32}]})
    case("decline, the node knows nothing of it", ["decline-escrow-request", SEED_V, "42"] + G, node={})
    case("decline, the transaction is no request", ["decline-escrow-request", SEED_V, "42"] + G, node={"GET /api/v1/transactions/42": [200, {"sender_account_address": ONE, "transaction_type": 1}]})
    case("decline offline, nobody told", ["decline-escrow-request", SEED_V, "42"] + OFF, fields)
    case("decline, the counterparty left empty", ["decline-escrow-request", SEED_V, "42", "no", "request", "-"] + OFF, fields)
    case("decline, a wrong target", ["decline-escrow-request", SEED_V, "42", "no", "both"] + OFF)
    case("decline, a reason of 513 bytes", ["decline-escrow-request", SEED_V, "42", "x" * 513] + OFF)
    case("decline, a wrong counterparty", ["decline-escrow-request", SEED_V, "42", "no", "request", "nobody"] + OFF, has="invalid counterparty address")
    fund = ["fund-escrow-request", SEED_V, "42"]
    fields = ["escrow_request_id", "amount", "requester", "escrow", "transaction_hash"]
    case("fund a request, from a file", fund + ["--request", "{file:r.json}"] + OFF, fields, files={"r.json": json.dumps({"escrow_requests": [{**row, "id_str": "41"}, row]})})
    case("fund a request, from a file with the one row", fund + ["--request", "{file:r.json}"] + OFF, fields, files={"r.json": json.dumps(row)})
    case("fund a request, from the node", fund + G, fields, node={me + A_V: [200, {"escrow_requests": [row]}]})
    case("fund a request, offline without the file", fund + OFF)
    case("fund a request that names you not", fund + ["--request", "{file:r.json}"] + OFF, files={"r.json": json.dumps({"escrow_requests": []})})
    case("fund a request that is declined", fund + ["--request", "{file:r.json}"] + OFF, files={"r.json": json.dumps({**row, "status_name": "declined"})})
    case("fund a request, the file holds none", fund + ["--request", "{file:r.json}"] + OFF, files={"r.json": "7"})
    case("fund a request, with escrow options", fund + ["--request", "{file:r.json}", "--escrow-approver", A_1, "--escrow-timeout", "1800000000"] + OFF, files={"r.json": json.dumps(row)})
    for name, more in (("a commission of -1", {"commission": -1}), ("a commission that is a text", {"commission": "5"}), ("a commission of 1.5", {"commission": 1.5}), ("a timeout of -1", {"timeout": -1}),
                       ("a timeout that is a text", {"timeout": "1900000000"}), ("an amount that is a text", {"proposed_amount": "5"}), ("an amount of 1.5", {"proposed_amount": 1.5}), ("an amount of 0", {"proposed_amount": 0}),
                       ("an amount above 64 bits", {"proposed_amount": 1 << 63}), ("an instruction_hex of one digit", {"instruction_hex": "7"}), ("an instruction_hex that is no UTF-8", {"instruction_hex": "ff"}),
                       ("an instruction that is a number", {"instruction_hex": "", "instruction": 5}), ("a requester that is a number", {"requester_address": 5}), ("an approver that is no hex", {"approver_address": "xyz"})):
        case("fund a request with %s: nothing is signed" % name, fund + ["--request", "{file:r.json}"] + OFF, files={"r.json": json.dumps({**row, **more})})
    case("fund a request made by a node's own account", fund + ["--request", "{file:r.json}"] + OFF, files={"r.json": json.dumps({**row, "requester_address": "11000000" + "5a" * 32})}, has="a node's own account (type 17) receives nothing")
    half = {**row, "instruction": "on \ud800", "instruction_hex": ""}
    for name, r in (("in its instruction", half), ("in an instruction whose hex is there", {**half, "instruction_hex": b"on delivery".hex()}), ("in a member nobody reads", {**row, "note": "\ud800"})):
        case("fund a request, half of a surrogate pair %s: the file is no JSON" % name, fund + ["--request", "{file:r.json}"] + OFF, files={"r.json": json.dumps({"escrow_requests": [r]})})
    case("fund a request, half of a surrogate pair in the node's answer: it is no JSON", fund + G, words=False, node={me + A_V: [200, {"raw": json.dumps({"escrow_requests": [half]})}]})
    # ---- 7. an escrow approved by a fact
    when = ["escrow-approve-when", SEED_V, H]
    for name, args in (("a height", ["200", "height", "150"]), ("an event", ["200", "event", "match-1", "home"]), ("an app won", ["200", "app", "5", A_1]), ("an app drawn", ["200", "app", "5"]),
                       ("a payment", ["200", "payment", "42", "7", ETH, A_1]), ("another escrow", ["200", "escrow", "cd" * 32])):
        case("approve when: %s" % name, when + args + OFF, ["fact", "until_height", "body_hex", "transaction_hash"])
    for name, args in (("an unknown fact", ["200", "weather", "sun"]), ("until 0", ["0", "height", "150"]), ("height 0", ["200", "height", "0"]), ("an empty event id", ["200", "event", "", "x"]),
                       ("an event id of 129 bytes", ["200", "event", "x" * 129]), ("a value of 129 bytes", ["200", "event", "x", "y" * 129]), ("a value that is not ASCII", ["200", "event", "x", "\u00e9"]),
                       ("a payment of 0", ["200", "payment", "0", "0", A_1, A_V]), ("a wrong payer", ["200", "payment", "0", "1", "nobody", A_V]), ("no payee", ["200", "payment", "0", "1", A_1]),
                       ("a wrong winner", ["200", "app", "5", "nobody"]), ("a short hash", ["200", "escrow", "abcd"]), ("the same escrow", ["200", "escrow", H])):
        case("approve when, %s" % name, when + args + OFF, words=name != "an empty event id",
             has={"a wrong payer": "invalid payer", "no payee": "invalid payee", "a wrong winner": "invalid winner"}.get(name))
    case("approve when: the answer does not repeat the fact's parts", when + ["200", "event", "order-77-paid", "first-of-May"] + OFF, ["fact", "until_height", "body_hex", "transaction_hash"],
         output_excludes=["order-77-paid", "first-of-May"])
    case("approve when, a payment with two wrong numbers: the first is named", when + ["200", "payment", "coin", "much", A_1, A_V] + OFF, has="coin", output_excludes=["much"])
    # ---- 8. an outside source
    def source(url="https://prices.example.org/zbc", pointer="/price", first="200", interval="4", rounds="2", form="number", decimals="8"):
        return ["declare-source", SEED_V, url, pointer, first, interval, rounds, form, decimals] + OFF
    case("source, one round of text, the whole document", source(url="https://a.b-c.example", pointer="", interval="0", rounds="1", form="text", decimals="0"), ["body_hex", "transaction_hash"])
    for name, kw in (("http", {"url": "http://prices.example.org/"}), ("an IP address", {"url": "https://127.0.0.1/"}), ("a port", {"url": "https://example.org:8443/"}), ("one label", {"url": "https://localhost/"}),
                     ("an upper-case host", {"url": "https://Example.org/"}), ("a label ending in -", {"url": "https://a-.org/"}), ("a # in the path", {"url": "https://example.org/a#b"}), ("a query without a path", {"url": "https://example.org?x"}),
                     ("a URL of 257 bytes", {"url": "https://example.org/" + "a" * 237}), ("a pointer without /", {"pointer": "price"}), ("a pointer of 129 bytes", {"pointer": "/" + "a" * 128}),
                     ("no round", {"rounds": "0"}), ("1001 rounds", {"rounds": "1001"}), ("height 0", {"first": "0"}), ("one round with an interval", {"rounds": "1"}), ("rounds 3 blocks apart", {"interval": "3"}),
                     ("a last round past 4 bytes", {"first": "4294967295"}), ("19 decimals", {"decimals": "19"}), ("text with decimals", {"form": "text"}), ("an unknown form", {"form": "json"})):
        case("source, %s" % name, source(**kw))
    # ---- 9. account groups
    case("link-account, no chain (--genesis v1)", ["link-account", SEED_V, SEED_1, "200", "--genesis", "v1", "--offline"])
    case("link-account, the member's key on standard input", ["link-account", SEED_V, SEED_1, "200", "7"] + OFF, ["member", "valid_until_height", "link_seq", "transaction_hash"])
    case("transfer-group-control", ["transfer-group-control", SEED_V, SEED_2, "200", "7"] + OFF, ["new_controller", "valid_until_height", "link_seq", "transaction_hash"])
    case("link-account, a wrong member key", ["link-account", SEED_V, "abcd", "200"] + OFF, words=False)
    # ---- 10. sender lists
    entry = "GET /api/v1/sender-list/entry?holder=%s&sender=%s" % (V, V)
    case("sender list off", ["sender-list-mode", SEED_V, "off"] + OFF, ["property", "mode", "transaction_type", "transaction_hash"])
    case("sender list, a wrong mode", ["sender-list-mode", SEED_V, "on"] + OFF)
    fields = ["list", "entry", "property", "holder", "transaction_hash"]
    case("sender list, add for the group the node names", ["sender-list-add", SEED_V, "accept", ETH] + G, fields, node={entry: [200, {"list_holder": TWO}]})
    case("sender list, add with --holder", ["sender-list-add", SEED_V, "accept", A_1, "--holder", A_2] + OFF, fields)
    case("sender list, remove by entry", ["sender-list-remove", SEED_V, "accept", H] + OFF, ["list", "entry", "property", "transaction_hash"])
    case("sender list, a wrong list", ["sender-list-add", SEED_V, "both", A_1] + OFF)
    case("sender list, add no entry", ["sender-list-add", SEED_V, "accept", H] + OFF, words=False)
    case("sender list, no address", ["sender-list-add", SEED_V, "accept", "nobody"] + OFF)
    case("sender list, a wrong holder", ["sender-list-add", SEED_V, "accept", A_1, "--holder", "nobody"] + OFF)
    case("sender list, no chain (--genesis v1)", ["sender-list-add", SEED_V, "accept", A_1, "--genesis", "v1", "--offline"])
    case("sender list, the node cannot say whose", ["sender-list-add", SEED_V, "accept", A_1] + G, node={entry: [500, {"error": "busy"}]})
    for name, x in (("a number", 7), ("no hex", "xyz"), ("empty", ""), ("of 256 bytes", "ab" * 256)):   # its length is one byte in the entry's hash
        case("sender list, the list_holder the node names is %s: nothing is signed" % name, ["sender-list-add", SEED_V, "accept", A_1] + G, node={entry: [200, {"list_holder": x}]})
    case("block-set, the list_holder the node names is a number: nothing is signed", ["block-set", SEED_V, "block everything " + ETH] + G, node={entry: [200, {"list_holder": 7}]})
    case("sender list, the node names no holder: the key's own list", ["sender-list-add", SEED_V, "accept", A_1] + G, ["holder", "entry", "transaction_hash"], node={entry: [200, {}]})
    case("sender list, a message", ["sender-list-mode", SEED_V, "off", "--message", "x"] + OFF, words=False)
    # ---- 11. blocking lines
    lines = ["lines", "fee", "transaction_hash"]
    case("block-set, the fee is paid per line", ["block-set", SEED_V, "block games everybody, allow games %s,block funds me" % A_1] + OFF, lines)
    case("block-set, a fee given is the whole fee", ["block-set", SEED_V, "block games everybody,block tokens me", "--fee", "9"] + OFF, lines)
    case("block-set for the group the node names", ["block-set", SEED_V, "block everything " + ETH] + G, lines, node={entry: [200, {"list_holder": TWO}]})
    case("block-remove", ["block-remove", SEED_V, "everything everybody,games %s,funds %s" % (H, A_1), "--holder", A_2] + OFF, lines)
    for name, cmd, text in (("a wrong line", "block-set", "games everybody"), ("a wrong removal", "block-remove", "block games everybody"), ("a wrong kind", "block-set", "block chess everybody"),
                            ("a wrong account", "block-set", "block games nobody"), ("a wrong account to remove", "block-remove", "games nobody"), ("me and everything", "block-set", "block everything me"),
                            ("allow me", "block-set", "allow games me"), ("the same line twice", "block-set", "block games everybody,allow games everybody"), ("no line", "block-set", " , "),
                            ("33 lines", "block-remove", ",".join("games %064x" % i for i in range(33)))):
        case("blocking lines, %s" % name, [cmd, SEED_V, text] + OFF)
    # ---- 12. commands that send nothing
    g = ["--genesis", GENESIS]
    proof = ["success", "kind", "tag", "genesis_hash", "owner", "owner_account_hex", "registered_key", "signed_message_bytes", "proof", "registration"]
    reg = {"ZBC_REGISTERED_KEY": SEED_2}
    case("registration-proof, a gateway", ["registration-proof", "gateway", A_V, "gw.example.org", "https://gw.example.org"] + g, proof, env=reg)
    case("registration-proof, a relay", ["registration-proof", "relay", A_V, "r.example.org", "https://r.example.org", PUB_1, "-"] + g, proof, stdin=SEED_2 + "\n")
    for name, args in (("an unknown kind", ["node", A_V, "a", "b"]), ("no domain", ["gateway", A_V, "", "b"]), ("no url", ["gateway", A_V, "a", ""]), ("a gateway's gateway", ["gateway", A_V, "a", "b", PUB_1]),
                       ("a relay without its gateway", ["relay", A_V, "a", "b"])):
        case("registration-proof, %s" % name, ["registration-proof"] + args + g, env=reg, words=name not in ("no domain", "no url"))
    case("registration-proof, no key", ["registration-proof", "gateway", A_V, "a", "b"] + g)
    case("registration-proof, no chain (--genesis v1)", ["registration-proof", "gateway", A_V, "a", "b", "--genesis", "v1"], env=reg)
    case("sender-list-entry", ["sender-list-entry", A_V, ETH] + g, ["holder", "sender", "genesis_hash", "entry", "accept_property", "refuse_property"])
    case("sender-list-entry, no address", ["sender-list-entry", A_V, "nobody"] + g)
    case("block-entry, the chain from the node", ["block-entry", A_V, A_1], ["holder", "sender", "genesis_hash", "entry", "property"],
         env={"ZBC_KNOWN_CHAINS": "test=" + GENESIS}, node={"GET /api/v1/node/info": [200, {"signing_version": 2, "genesis_hash": GENESIS}]})
    case("block-entry, no chain (--genesis v1)", ["block-entry", A_V, A_1, "--genesis", "v1"])
    check = "GET /api/v1/accounts/%s/sender-list/check?sender=%s" % (V, ONE)
    case("sender-list-check, accepted", ["sender-list-check", A_V, A_1], ["accepted", "mode", "reason"], node={check: [200, {"accepted": True, "mode": "accept", "reason": "on the list"}]})
    case("sender-list-check, refused", ["sender-list-check", A_V, A_1], ["accepted", "mode", "reason"], node={check: [200, {"accepted": False, "mode": "accept", "reason": "not on the list"}]})
    case("sender-list-check, no such account", ["sender-list-check", A_V, A_1], node={check: [404, {"error": "no such account"}]})
    case("sender-list-check, a bad request", ["sender-list-check", A_V, A_1], node={check: [400, {"error": "bad sender"}]})
    case("sender-list-check, offline", ["sender-list-check", A_V, A_1] + OFF)
    blocked = "GET /api/v1/accounts/%s/block-lines/check?sender=%s&type=" % (V, ONE)
    case("block-check, blocked", ["block-check", A_V, A_1], ["blocked", "reason"], node={blocked + "1": [200, {"blocked": True, "reason": "block funds"}]})
    case("block-check, a type, arrives", ["block-check", A_V, A_1, "11"], ["blocked", "reason"], node={blocked + "11": [200, {"blocked": False, "reason": "no line"}]})
    case("block-check, a type in words", ["block-check", A_V, A_1, "tokens"], node={})
    listed = "GET /api/v1/accounts/%s/sender-list?limit=2001" % V

    entry_1 = zbc.commands.sender_entry(bytes.fromhex(GENESIS), bytes.fromhex(V), bytes.fromhex(ONE)).hex()
    head = {"holder": V, "mode": "accept", "accept_count": 1, "refuse_count": 1, "cap": 2000}
    show = {listed: [200, {**head, "entries": [{"list": "refuse", "entry": H, "height": 5}], "next": H}], listed + "&after=" + H: [200, {**head, "entries": [{"list": "accept", "entry": entry_1, "height": 6}]}]}
    case("sender-list-show, two pages", ["sender-list-show", A_V], ["holder", "mode", "entries"], node=show)
    case("sender-list-show, tested addresses", ["sender-list-show", A_V, "--test", "{file:a.txt}"] + g, ["tested"], node=show, files={"a.txt": "# friends\n%s\r\n\n %s \nnobody\n" % (A_1, A_2)})
    case("sender-list-show, no file to test", ["sender-list-show", A_V, "--test", "{dir}/none"] + g, node=show)
    listed = "GET /api/v1/accounts/%s/block-lines?limit=2000" % V
    case("block-show, tested addresses", ["block-show", A_V, "--test", "{file:a.txt}"] + g, ["holder", "lines", "tested"], files={"a.txt": A_1 + "\n" + A_2 + "\n"},
         node={listed: [200, {"holder": V, "count": 2, "cap": 1000, "lines": [{"action": "block", "kind": "games", "who": "everybody", "height": 5}, {"action": "allow", "kind": "games", "who": entry_1, "height": 6}]}]})
    for command, route, member, wrong in (("sender-list-show", "sender-list?limit=2001", "entries", {"list": "accept", "entry": 7}), ("block-show", "block-lines?limit=2000", "lines", {"action": "block", "kind": 5, "who": "everybody"})):
        listed = "GET /api/v1/accounts/%s/%s" % (V, route)
        for name, rows in (("a number for a row", [5]), ("a text for a row", ["x"]), ("null for a row", [None]), ("a text for the list", "abc"), ("an object for the list", {"a": 1}), ("a member of another kind", [wrong])):
            case("%s, %s: no answer" % (command, name), [command, A_V] + g, node={listed: [200, {"holder": V, member: rows}]})
        case("%s, %s --test, a number for a row: no answer" % (command, command), [command, A_V, "--test", "{file:a.txt}"] + g, files={"a.txt": A_1 + "\n"}, node={listed: [200, {"holder": V, member: [5]}]})
        case("%s, null for the list: no rows" % command, [command, A_V] + g, [member], node={listed: [200, {"holder": V, member: None}]})
    # the latest block goes into a proof of ownership: 32 bytes and a whole number of 32 bits, or nothing is signed
    typed, latest = {"ZBC_NODE_KEY": "ed25519:" + SEED_2}, "GET /api/v1/blocks/latest"
    register = ["register-node", SEED_V, "@env", "100000000000", "--fee", "100000000"] + G
    for name, block in (("the highest height", {"block_hash": H, "height": (1 << 32) - 1}), ("a gateway's, which says hash", {"hash": H, "height": 77}), ("an empty block_hash beside a hash", {"block_hash": "", "hash": H, "height": 77})):
        case("register-node, the latest block: %s" % name, register, ["transaction_hash"], node={latest: [200, block]}, env=typed)
    for name, block in (("a height of 2^32", {"height": 1 << 32}), ("a height above 64 bits", {"height": (1 << 64) + 7}), ("a height of -1", {"height": -1}), ("a height of 1.5", {"height": 1.5}), ("a height that is true", {"height": True}),
                        ("a height that is a text", {"height": "77"}), ("a height that is null", {"height": None}), ("no height", {"height": ...}), ("a hash of 62 digits", {"block_hash": H[2:]}), ("a hash that is no hex", {"block_hash": "x" * 64}),
                        ("a hash that is a number", {"block_hash": 7}), ("no hash", {"block_hash": ...})):
        case("register-node, the latest block with %s: nothing is signed" % name, register, node={latest: [200, {k: x for k, x in {"block_hash": H, "height": 77, **block}.items() if x is not ...}]}, env=typed, has="Failed to fetch latest block")
    case("register-node, the latest block is a list: nothing is signed", register, node={latest: [200, [1]]}, env=typed, has="Failed to fetch latest block")
    case("register-node, no latest block: nothing is signed", register, node={latest: [404, {"error": "no"}]}, env=typed, has="Failed to fetch latest block")
    duty = {"node_id": "42", "rule_active": True, "misses_in_window": 1}
    name = "ZNK_ZOQCL5CM_DYMYSTRS_K3VHBWHB_OEIJIQDN_UQM7D4FW_BXDFDAZF_AS3SAT7F"
    case("storage-duty, the API's own node", ["storage-duty"], list(duty), node={"GET /api/v1/storage/duty": [200, duty]})
    case("storage-duty, by name", ["storage-duty", name], list(duty), node={"GET /api/v1/storage/duty?node=cba025f44c1e19894e3256ea70d8e1711094406da419f1f0b60dc651832504b7": [200, duty]})
    case("storage-duty, --node", ["storage-duty", "--node", "42"], list(duty), node={"GET /api/v1/storage/duty?node=42": [200, duty]})
    case("storage-duty, named twice", ["storage-duty", "41", "--node", "42"], node={})
    case("storage-duty, no node", ["storage-duty", "nobody"], node={})
    case("storage-duty, offline", ["storage-duty"] + OFF)
    drop = ["cancel-pending", SEED_V, H]
    route, fields = "DELETE /api/v1/transactions/pending/" + H, ["http_code", "timestamp", "digest", "signature"]
    case("cancel-pending", drop + G, fields, node={route: [200, {"status": "cancelled"}]})
    for status in (404, 403, 400, 500):
        case("cancel-pending, HTTP %d" % status, drop + G, fields, node={route: [status, {"error": "no"}]})
    # a gateway passes only GET and POST: its 405 gets a hint that names the way out (commands.md 12.6)
    case("cancel-pending, HTTP 405: a gateway takes no cancel, and the answer says so", drop + G, fields + ["hint"], node={route: [405, {"error": "Method Not Allowed"}]})
    case("cancel-pending, a key that is no key", ["cancel-pending", SEED_V[:62] + "zz", H] + G, words=False, node={}, output_excludes=[SEED_V[:62]])
    case("cancel-pending, offline", drop + OFF)
    case("cancel-pending, a short hash", ["cancel-pending", SEED_V, "abcd"] + G, node={})
    case("cancel-pending, no chain (--genesis v1)", drop + ["--genesis", "v1"], node={})
    def notice(key=SEED_1, tag="ZBC-UPDATE-NOTICE-v1", **kw):
        n = {"version": "V2.17", "url": "https://wallet.example.org/w.html", "sha256": "AB" * 32, "published": 1700000000, **kw}
        text = "%s|%s|%s|%s|%s" % (tag, n["version"], str(n["sha256"]).lower(), n["url"], n["published"])
        return json.dumps({**n, "sig": zbc.ed25519_sign(text.encode(), bytes.fromhex(key)).hex()})
    def row_of(value, setter=ONE, height=9, recipient=ONE): return {"setter": setter, "recipient": recipient, "property": "wallet.release", "value": value, "height": height}
    good, fields = row_of(notice()), ["verdict", "version", "sha256", "url", "published", "height", "reason"]
    newer = notice(version="V2.18")
    for name, height in (("above 64 bits", (1 << 64) + 9), ("of 2^63", 1 << 63), ("that is a text", "10"), ("of 10.5", 10.5), ("of -1", -1)):
        case("wallet notice, a row with a height %s does not count" % name, ["verify-wallet-notice", A_1, "{file:n.json}"], fields, files={"n.json": json.dumps({"datasets": [good, row_of(newer, height=height)]})})
    case("wallet notice, half of a surrogate pair in the file: no answer", ["verify-wallet-notice", A_1, "{file:n.json}"], fields, files={"n.json": json.dumps({"datasets": [good, row_of("\ud800", TWO)]})})
    for name, answer, who in (("the publisher's", {"found": True, **good}, A_1), ("the publisher as 72 hex", {"found": True, **good}, ONE), ("a list, the newest counts", {"datasets": [good, row_of(notice(version="V2.18"), height=10)]}, A_1),
                              ("none", {"found": False}, A_1), ("a stranger's row in the list", {"datasets": [row_of(notice(SEED_2), TWO)]}, A_1), ("a stranger's row", {"found": True, **row_of(notice(SEED_2), TWO)}, A_1),
                              ("a wrong signature", {"found": True, **row_of(notice(SEED_2))}, A_1), ("the newest is broken: no older one is taken", {"datasets": [good, row_of("{}", height=10)]}, A_1),
                              ("two at one height", {"datasets": [good, row_of(notice(version="V3"))]}, A_1), ("milliseconds", {"found": True, **row_of(notice(published=1700000000000))}, A_1),
                              ("http", {"found": True, **row_of(notice(url="http://wallet.example.org/"))}, A_1), ("a user part in the address", {"found": True, **row_of(notice(url="https://a@b.example/"))}, A_1),
                              ("a version of 33 letters", {"found": True, **row_of(notice(version="V" * 33))}, A_1), ("a short sha256", {"found": True, **row_of(notice(sha256="ab"))}, A_1),
                              ("published 0", {"found": True, **row_of(notice(published=0))}, A_1), ("not JSON", {"found": True, **row_of("V2.17")}, A_1), ("no signature", {"found": True, **row_of(json.dumps({**json.loads(notice()), "sig": ""}))}, A_1),
                              ("no list", {"rows": []}, A_1), ("a publisher that is no account", {"found": False}, "nobody")):
        case("wallet notice, %s" % name, ["verify-wallet-notice", who, "{file:n.json}"], fields, files={"n.json": json.dumps(answer)})
    case("wallet notice, no file", ["verify-wallet-notice", A_1, "{dir}/none"])
    return out
