#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Run a port's zbc-cli on typed node keys against a stand-in node on this machine.

The ports' own suites cover what needs no node; this covers the rest of spec/node-keys.md 7: the proof of ownership from
the latest block, the claim's recipient from the registry, the submitted payload, how the tool learns which node keys the
chain has (node/info, then fee-params, never a version), what is refused then, and that a node's name (ZNK_) is refused as
an account before anything is asked. Everything is compared with spec/vectors/node-keys.json.

    python3 scripts/check-node-key-cli.py <command that starts zbc-cli> [arguments...]
"""
import collections, json, os, pathlib, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from standin_node import hash_of

D = json.loads((pathlib.Path(__file__).resolve().parent.parent / "spec" / "vectors" / "node-keys.json").read_text())
TX = {t["name"]: t for t in D["transactions"]}
ALL = {t["name"]: t for t in json.loads((pathlib.Path(__file__).resolve().parent.parent / "spec" / "vectors" / "transactions-all.json").read_text())["vectors"]}
GENESIS = D["transactions"][0]["genesis"]
FEE_PARAMS, MEMBER = "/api/v1/blockchain/fee-params", "node_key_change_delay_blocks"
ESTIMATE = "/api/v1/blockchain/estimate-fee?"
FEES = {"fee_scale": 1000000, "effective_min_fee": 2500000}
# info, fees, registry, block: what the node answers; fees is a JSON value, or (HTTP status, raw text), or None = the connection is closed
STATE = {"info": {}, "fees": None, "registry": {}, "block": {}, "posted": None, "asked": [], "estimate": None}

class Node(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, body, status=200):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        STATE["asked"].append(self.path)
        if self.path == FEE_PARAMS:
            fees = STATE["fees"]
            if fees is None: self.close_connection = True; return
            return self.reply(fees[1].encode(), fees[0]) if isinstance(fees, tuple) else self.reply(fees)
        if self.path.startswith(ESTIMATE):
            if STATE["estimate"] is None: self.close_connection = True; return
            return self.reply(STATE["estimate"])
        self.reply({"/api/v1/node/info": STATE["info"], "/api/v1/nodes": STATE["registry"],
                    "/api/v1/blocks/latest": {**STATE["block"], "block_reveal": "00" * 32, "block_signature": "01" + "00" * 64}}[self.path])
    def do_POST(self):
        STATE["posted"] = json.loads(self.rfile.read(int(self.headers["Content-Length"]))); self.reply({"status": "staging", "transaction_hash": hash_of(STATE["posted"])})

def json_of(p):
    """The run's JSON object; an empty one that has every field as None when it printed no JSON, so that a check fails and the rest still runs."""
    try: j = json.loads(p.stdout)
    except ValueError: j = None
    return collections.defaultdict(lambda: None, j if isinstance(j, dict) else {})

def main():
    cli = sys.argv[1:]
    if not cli: sys.exit(__doc__)
    srv = HTTPServer(("127.0.0.1", 0), Node); threading.Thread(target=srv.serve_forever, daemon=True).start()
    api = ["--api", "http://127.0.0.1:%d" % srv.server_address[1]]
    env = {k: v for k, v in os.environ.items() if k not in ("ZBC_KEY", "ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH")}
    count, bad = 0, []
    more_env = {}   # variables set for the runs of one block of checks
    def run(args): return subprocess.run(cli + args, capture_output=True, text=True, env={**env, **more_env}, stdin=subprocess.DEVNULL)
    def expect(name, cond, p):
        nonlocal count
        count += 1
        if not cond: bad.append(name); print("FAIL %s: exit %d\n%s%s" % (name, p.returncode, p.stdout, p.stderr))
    def ask(args, info, fees, t={}):   # t: the vector whose registry and latest block the node has
        STATE.update(info=info, fees=fees, registry=t.get("node_registry") or {}, block=t.get("reference_block") or {}, posted=None, asked=[])
        return run(args + api)
    def sent(t, p):
        return p.returncode == 0 and STATE["posted"] == t["expected"]["payload"] and json_of(p)["transaction_hash"] == t["expected"]["transaction_hash"]
    def refused(p, code):
        return p.returncode == code and STATE["posted"] is None and json_of(p)["exit_code"] == code
    def args_of(t):
        return [t["command"], t["key"], *t["params"].values(), "--timestamp", str(t["timestamp"])] + (["--fee", str(t["fee"])] if t["fee"] else [])
    base = {"signing_version": 2, "genesis_hash": GENESIS}
    # the versions say nothing: the node with typed keys is named 0.7.1 here, the one with bare keys 0.7.2
    named, typed, bare = {**base, "version": "0.7.1", "node_key_type": "ed25519"}, {**base, "version": "0.7.1"}, {**base, "version": "0.7.2+0000000"}
    delay, null = {**FEES, MEMBER: 721}, {**FEES, MEMBER: None, MEMBER + "_error": "could not be read"}
    for t in D["transactions"]:
        # a typed key, a proof line or a key change is for typed node keys only; a node named in remove-node is right in both layouts
        neutral = t["name"] == "remove-node/node-name"
        args, matters = args_of(t), t["command"] not in ("archival-register", "archival-unregister") and not neutral
        # someone else's claim tells the owner the chain's wait: fee-params is asked once for it, after the registry, and for nothing else
        notice = 1 if t["command"] == "claim-node" and "message_hex" in t["expected"]["payload"] else 0
        p = ask(args + ["--genesis", GENESIS], {}, None, t)
        expect("%s, --genesis: the layout not asked of the chain" % t["name"], sent(t, p) and STATE["asked"].count(FEE_PARAMS) == notice and "/api/v1/node/info" not in STATE["asked"], p)
        p = ask(args, named, None, t)
        expect("%s, node/info names the key type" % t["name"], sent(t, p) and STATE["asked"].count(FEE_PARAMS) == notice, p)
        for how, fees in (("member present", delay), ("member null", null)):
            p = ask(args, typed, fees, t)
            expect("%s, fee-params with the %s" % (t["name"], how), sent(t, p) and STATE["asked"].count(FEE_PARAMS) == (1 if matters or neutral else 0) + notice, p)
        if notice:
            p = ask(args, named, {**FEES, "node_claim_delay_blocks": 2880}, t)
            said = bytes.fromhex((STATE["posted"] or {}).get("message_hex", "")).decode()
            expect("%s, the notice states the wait the chain names" % t["name"], p.returncode == 0 and "It executes 2,880 blocks after the block that carries this claim" in said, p)
            p = ask(args, named, {**FEES, "node_claim_delay_blocks": 0}, t)
            expect("%s, a wait of 0 is no answer: 40,320" % t["name"], sent(t, p), p)
        if neutral:
            p = ask(args, bare, FEES, t)
            expect("%s, taken with bare node keys too" % t["name"], sent(t, p), p)
            p = ask(args, bare, (500, '{"error": "no"}'), t)
            expect("%s, layout not known" % t["name"], refused(p, 3), p)
        if "proof-line" in t["name"] and t.get("reference_block"):   # a proof is good for 720 blocks after the block it names
            h = t["reference_block"]["height"]
            p = ask(args, typed, delay, {**t, "reference_block": {**t["reference_block"], "height": h + 720}})
            expect("%s, the chain 720 blocks on: too old" % t["name"], refused(p, 2) and "too old" in p.stdout, p)
            if t["command"] != "claim-node":   # (a claim names the latest block in its notice)
                p = ask(args, typed, delay, {**t, "reference_block": {**t["reference_block"], "height": h + 719}})
                expect("%s, the chain 719 blocks on" % t["name"], sent(t, p), p)
        if matters:
            p = ask(args, bare, FEES, t)
            expect("%s, refused with bare node keys" % t["name"], refused(p, 2), p)
            p = ask(args, bare, (500, '{"error": "no"}'), t)
            expect("%s, layout not known" % t["name"], refused(p, 3), p)
    # the node named 0.7.2 has the layout with bare node keys: 64 hex is right, and the transactions are the ones of always
    for name in ("register-node", "update-node", "remove-node", "claim-node", "fee-vote-commit", "fee-vote-reveal", "governance-vote", "attest-event"):
        t = ALL[name + "/example"]; args = args_of(t)
        p = ask(args, bare, FEES, t)
        expect("%s, node named 0.7.2 with the old layout accepts 64 hex" % name, sent(t, p) and STATE["asked"].count(FEE_PARAMS) == 1, p)
        p = ask(args, typed, delay, t)
        expect("%s, 64 hex with typed node keys" % name, sent(t, p) if name == "attest-event" else refused(p, 2), p)
        for how, fees in (("closed connection", None), ("HTTP 404", (404, "{}")), ("not JSON", (200, "<html></html>")), ("a list", [MEMBER])):
            p = ask(args, bare, fees, t)
            expect("%s, fee-params unreadable: %s" % (name, how), refused(p, 3) and "fee-params" in p.stdout, p)
        p = ask(args + ["--genesis", GENESIS], {}, None, t)
        expect("%s, 64 hex with --genesis" % name, sent(t, p) and FEE_PARAMS not in STATE["asked"], p)
    t = TX["archival-register/node-name"]; seed, name = TX["register-node/typed"]["key"], t["params"]["node_public_key"]
    acct = next(c["text"] for c in D["account_texts"] if c["account"]); plain = name.replace("_", "").lower()
    escrow = ["send-zbc", seed, acct, "1", "--escrow-timeout", "1800000000", "--escrow-approver"]
    for what, args in (("recipient", ["send-zbc", seed, name, "1"]), ("recipient, lower case without separators", ["send-zbc", seed, plain, "1"]),
                       ("recipient, --chain zbc", ["send-zbc", seed, name, "1", "--chain", "zbc"]), ("approver", escrow + [name]),
                       ("approver, lower case without separators", escrow + [plain]), ("share of a split", ["set-split-policy", seed, acct + "=70," + name + "=30"]),
                       ("share of a split, lower case without separators", ["set-split-policy", seed, acct + "=70," + plain + "=30"]),
                       ("participant", ["multisig", seed, acct + "," + name, "1", "0", seed, acct, "1"]), ("new owner", ["transfer-dataset", seed, "11" * 32, plain])):
        words = ("a node's own account (type 17) receives nothing: name its owner's account" if what.startswith("recipient") else
                 "a node's own account (type 17) approves no escrow" if what.startswith("approver") else "this is a node's name, not an account: name its owner's ZBC_ account")
        for how, info, fees, more in (("typed", typed, delay, []), ("named", named, None, []), ("bare", bare, FEES, []), ("not known", bare, None, []),
                                      ("--genesis", {}, None, ["--genesis", GENESIS]), ("--offline", {}, None, ["--genesis", GENESIS, "--offline"])):
            p = ask(args + more, info, fees)
            expect("a node as %s, %s: refused, nothing asked" % (what, how), refused(p, 2) and words in p.stdout and not STATE["asked"], p)
    p = ask(args_of(t), bare, None)
    expect("archival-register names the node and asks no fee-params", sent(t, p) and FEE_PARAMS not in STATE["asked"], p)
    # a gateway's and a relay's registration carry the registered key's proof, bound to the chain the node names
    for name in ("register-gateway", "register-relay"):
        t = ALL[name + "/example"]
        p = ask(args_of(t), bare, None)
        expect("%s, the chain from node/info" % name, sent(t, p) and FEE_PARAMS not in STATE["asked"], p)
        p = ask([name, t["key"]] + [v for k, v in t["params"].items() if not k.endswith("privkey") and k != "key_proof"] + ["--timestamp", str(t["timestamp"])], bare, None)
        expect("%s without key or proof: refused" % name, refused(p, 2), p)
    # without --fee a transaction pays what the node says it costs, when that is more than the default; the price unknown, the default
    t = TX["register-node/proof-line-ml-dsa-44"]; no_fee = [t["command"], t["key"], *t["params"].values(), "--timestamp", str(t["timestamp"]), "--genesis", GENESIS]
    asks = ESTIMATE + "type=2&body_length=%d&message_length=0" % (len(t["expected"]["body"]) // 2)
    for how, answer, fee in (("more than the default", {"minimum_fee": 6538815}, 6538815), ("less than the default", {"minimum_fee": 2500000}, 5000000),
                             ("no number", {"minimum_fee": None}, 5000000), ("no answer", None, 5000000)):
        STATE["estimate"] = answer
        p = ask(no_fee, {}, None, t)
        expect("a long transaction without a fee, the node says %s" % how, p.returncode == 0 and STATE["posted"]["fee"] == fee and asks in STATE["asked"], p)
    STATE["estimate"] = {"minimum_fee": 6538815}
    p = ask(no_fee + ["--fee", "1000"], {}, None, t)
    expect("a long transaction with a fee: sent as given, nothing asked", p.returncode == 0 and STATE["posted"]["fee"] == 1000 and asks not in STATE["asked"], p)
    s = ALL["send-zbc/example"]; send = ["send-zbc", s["key"], *s["params"].values(), "--genesis", GENESIS, "--message"]
    p = ask(send + ["x" * 248], {}, None)
    expect("256 bytes of body and message: asked like any other", p.returncode == 0 and STATE["posted"]["fee"] == 6538815 and STATE["asked"] == [ESTIMATE + "type=1&body_length=8&message_length=248"], p)
    STATE["estimate"] = None
    for size, said in ((248, False), (249, True)):
        p = ask(send + ["x" * size], {}, None)
        expect("%d bytes of body and message, no answer: the default fee, %s" % (8 + size, "and it is said" if said else "nothing is said"),
               p.returncode == 0 and STATE["posted"]["fee"] == 5000000 and ("assumed" in p.stderr) == said, p)
    STATE["estimate"] = {"minimum_fee": 6538815}
    p = ask(send + ["x" * 249, "--escrow-approver", s["params"]["recipient"], "--escrow-timeout", "1800000000", "--escrow-instruction", "on delivery", "--timestamp", "1700000000"], {}, None)
    expect("an escrow with a long message: its sizes are in the question", p.returncode == 0 and STATE["posted"]["fee"] == 6538815 and STATE["asked"] == [
        ESTIMATE + "type=1&body_length=8&message_length=249&escrow=1&escrow_instruction_length=11&escrow_lock_seconds=100000000&escrow_approver_length=36&escrow_kind=single"], p)
    # ZOOBC_GENESIS_HASH names the chain to sign for; online it does not stop the question which node keys the chain has (node-keys.md 7)
    more_env["ZOOBC_GENESIS_HASH"] = GENESIS
    for name in ("register-node/typed", "remove-node/typed", "fee-vote-commit/typed", "register-node/proof-line-ml-dsa-44"):
        t = TX[name]
        p = ask(args_of(t), typed, delay, t)
        expect("%s, ZOOBC_GENESIS_HASH set: the layout asked" % name, sent(t, p) and STATE["asked"].count(FEE_PARAMS) == 1, p)
        p = ask(args_of(t), bare, FEES, t)
        expect("%s, ZOOBC_GENESIS_HASH set: refused with bare node keys" % name, refused(p, 2), p)
        p = ask(args_of(t), bare, None, t)
        expect("%s, ZOOBC_GENESIS_HASH set: layout not known" % name, refused(p, 3), p)
        p = ask(args_of(t) + ["--genesis", GENESIS], {}, None, t)
        expect("%s, ZOOBC_GENESIS_HASH set and --genesis: not asked" % name, sent(t, p) and FEE_PARAMS not in STATE["asked"], p)
    t = ALL["remove-node/example"]
    p = ask(args_of(t), typed, delay, t)
    expect("remove-node, 64 hex, ZOOBC_GENESIS_HASH set: refused with typed node keys", refused(p, 2), p)
    more_env.clear()
    t = ALL["send-zbc/example"]
    p = ask(args_of(t), bare, None)
    expect("send-zbc to an account asks no fee-params", sent(t, p) and FEE_PARAMS not in STATE["asked"], p)
    srv.shutdown()
    if bad: sys.exit("%d of %d checks failed" % (len(bad), count))
    print("%d checks passed" % count)

if __name__ == "__main__":
    main()
