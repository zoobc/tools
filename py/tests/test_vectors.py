# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Every file in spec/vectors, run through the library and through zbc-cli. python3 -m unittest -v (from py/)."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
V = ROOT / "spec" / "vectors"
sys.path.insert(0, str(ROOT / "py"))
import zbc  # noqa: E402
from zbc import _commands, cli as zbc_cli  # noqa: E402

CLI = [sys.executable, "-m", "zbc.cli"]
ENV = {k: v for k, v in os.environ.items() if k not in ("ZBC_KEY", "ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH", "ZBC_NODE_KEY", "ZBC_NEW_NODE_KEY", "ZBC_REGISTERED_KEY", "ZBC_VOUCHER")}


def load(name):
    return json.loads((V / name).read_text())


def run_cli(args, stdin=None, env=None):
    p = subprocess.run(CLI + args, input=stdin, capture_output=True, text=True, env=env or ENV, cwd=str(ROOT / "py"))
    return p.returncode, p.stdout, p.stderr


def params_of(v):
    """The parameters with the command's own options beside them, under their names with the two dashes, as the CLI passes them."""
    return dict(v["params"], **{"--" + k: "" if x is True else str(x) for k, x in (v.get("options") or {}).items()})


def option_args(v, spec):
    """What a vector adds to the command line: the rules of its description stated as on, --chain, the command's own options."""
    args = []
    for rule in spec.get("rules", []):
        args += ["--rule", rule + "=on"]
    if v.get("chain"):
        args += ["--chain", v["chain"]]
    for k, x in (v.get("options") or {}).items():
        args += ["--" + k] + ([] if x is True else [str(x)])
    return args


def sender_of(v):
    return zbc.node_key_pair(v["key"]) if zbc.is_node_key_text(v["key"]) else zbc.key_pair(v["key"])


def envelope(v, body, recipient=b""):
    spec = _commands.COMMAND_BY_NAME[v["command"]]
    sender = sender_of(v)
    if spec["recipient"] == "required":
        recipient = zbc.parse_account(v["params"]["recipient"], v.get("chain", "")).bytes
    elif spec["recipient"].startswith("from:"):
        recipient = zbc.parse_account(v["params"][spec["recipient"][5:]]).bytes
    message = v.get("message") or ""
    if v.get("node_registry") is not None:   # claim-node: the registered owner, and the notice when the signer is someone else
        text = v["params"]["node_privkey"]
        node = zbc.node_arg(text).hash if zbc.typed_node_layout(v["command"], v["params"]) else zbc.key_pair(text).public_key
        recipient, message = zbc.claim_notice(v["node_registry"], node, sender.account_bytes)
    escrow = zbc.Escrow(**v["escrow"]) if v.get("escrow") else None
    return zbc.sign_transaction(v["type"], v["timestamp"], sender, recipient, v["fee"], body, zbc.SigningContext.of(v["genesis"]),
                                escrow, message.encode())


class Vectors(unittest.TestCase):
    def check_signed(self, v, signed):
        e = v["expected"]
        self.assertEqual(signed.unsigned.hex(), e["unsigned_bytes"], v["name"])
        self.assertEqual(signed.digest.hex(), e["digest"], v["name"])
        self.assertEqual(signed.signature.hex(), e["signature"], v["name"])
        self.assertEqual(signed.bytes.hex(), e["transaction_bytes"], v["name"])
        self.assertEqual(signed.hash.hex(), e["transaction_hash"], v["name"])
        self.assertEqual(signed.payload, e["payload"], v["name"])

    def test_keys(self):
        d = load("keys.json")
        for s in d["seeds"]:
            kp = zbc.key_pair(s["seed"])
            self.assertEqual(kp.public_key.hex(), s["public_key"])
            self.assertEqual(kp.address, s["address"])
            self.assertEqual(kp.node_address, s["node_address"])
        for w in d["wallets"]:
            self.assertTrue(zbc.validate_mnemonic(w["mnemonic"]))
            for a in w["accounts"]:
                acct = zbc.wallet_account(w["mnemonic"], a["index"], w["passphrase"])
                self.assertEqual((acct.path, acct.seed.hex(), acct.address, acct.node_address), (a["path"], a["seed"], a["address"], a["node_address"]))

    def test_addresses(self):
        for v in load("addresses.json")["vectors"]:
            if v["valid"]:
                p = zbc.parse_address(v["input"], v.get("chain", ""))
                self.assertEqual((p.type, p.bytes.hex(), p.type_name), (v["account_type"], v["address_bytes"], v["type_label"]), v["input"])
            else:
                with self.assertRaises(ValueError, msg=v["input"]):
                    zbc.parse_address(v["input"], v.get("chain", ""))

    def test_messages(self):
        m = load("messages.json")
        before, after = zbc.MESSAGE_SIGNING_V1_SUNSET - 1, zbc.MESSAGE_SIGNING_V1_SUNSET
        for v in m["vectors"]:
            msg = bytes.fromhex(v["message_hex"])
            s = zbc.sign_message(v["seed"], msg, v["genesis_hash"])
            self.assertEqual((s["scheme"], s["genesis_hash"], s["address"], s["public_key"], s["digest"], s["signature"]),
                             ("ZBC-MSG-v2", v["genesis_hash"], v["address"], v["public_key"], v["digest"], v["signature"]))
            self.assertEqual(zbc.verify_message_scheme(v["address"], msg, v["signature"], v["genesis_hash"]), "ZBC-MSG-v2")
            self.assertTrue(zbc.verify_message(v["address"], msg, v["signature"], v["genesis_hash"], now=after), "v2 has no sunset")
            self.assertFalse(zbc.verify_message(v["address"], msg, v["signature"]), "v2 never verifies without the genesis")
        for v in m["legacy_v1"]:
            msg = bytes.fromhex(v["message_hex"])
            self.assertEqual(zbc.message_digest_v1(msg).hex(), v["digest"])
            self.assertEqual(zbc.verify_message_scheme(v["address"], msg, v["signature"], now=before), "ZBC-MSG-v1 (accepted until 2026-12-01)")
            self.assertTrue(zbc.verify_message(v["address"], msg, v["signature"], m["vectors"][0]["genesis_hash"], now=before), "v1 still passes with a genesis")
            self.assertFalse(zbc.verify_message(v["address"], msg, v["signature"], now=after), "v1 is refused after the sunset")
        for n in m["invalid"]:
            self.assertFalse(zbc.verify_message(n["address"], n["message"].encode(), n["signature"], n.get("genesis_hash")), n["case"])

    def test_core_transactions(self):
        for v in load("transactions.json")["vectors"]:
            if v["command"] == "send-zbc":
                body = zbc.send_zbc_body(int(v["params"]["amount"]))
            else:
                body = zbc.approval_escrow_body(int(v["params"]["approval"]), bytes.fromhex(v["params"]["transaction_hash"]))
            self.assertEqual(body.hex(), v["expected"]["body"], v["name"])
            self.check_signed(v, envelope(v, body))

    def test_all_transaction_types(self):
        for v in load("transactions-all.json")["vectors"] + load("node-keys.json")["transactions"]:
            spec = _commands.COMMAND_BY_NAME[v["command"]]
            sender = sender_of(v)
            ctx, recipient = zbc.SigningContext.of(v["genesis"]), b""
            if spec["custom"] in zbc.commands.CUSTOM:
                built = zbc.commands.build(spec, params_of(v), sender, ctx, v.get("chain", ""), message_bytes=len((v.get("message") or "").encode()))
                self.assertEqual(built.type, v["type"], v["name"])
                body, recipient = built.body, built.recipient
            elif spec["custom"] in ("multisig", "settle"):
                body, _ = zbc.custom_body(spec, params_of(v), sender, ctx, v["timestamp"])
            else:
                computed = {}
                ref = (bytes.fromhex(v["reference_block"]["block_hash"]), v["reference_block"]["height"]) if v.get("reference_block") else None
                zbc.compute_fields(spec, params_of(v), sender, computed, ref, ctx)
                files = {k: bytes.fromhex(h) for k, h in (v.get("files") or {}).items()}
                body = zbc.build_body(spec, v["params"], sender, files, computed)
            self.assertEqual(body.hex(), v["expected"]["body"], v["name"])
            if v["name"] == "claim-node/other-claimer":
                # kept as committed (bare node keys, which the tools no longer build): its notice has the wording of the tools
                # before 0.7.2, so its body is compared and its envelope is not. node-keys.json has the claim with the notice of today.
                continue
            self.check_signed(v, envelope(v, body, recipient))

    def test_every_command_has_a_vector(self):
        have = {v["command"] for f in ("transactions-all.json", "node-keys.json") for v in load(f).get("vectors", load(f).get("transactions"))}
        have |= {c["args"][0] for c in load("commands.json")["vectors"] if c["expected"]["exit_code"] == 0} | {"voucher-create"}   # its keys are random: check-commands-cli.py
        self.assertEqual({c for c in _commands.COMMAND_BY_NAME if c not in have}, set())
        self.assertEqual({c for c in _commands.HELPERS if c not in have}, set())

    def test_node_keys(self):
        d = load("node-keys.json")
        c = d["context"]
        owner, block, height, locked = bytes.fromhex(c["owner_account"]), bytes.fromhex(c["block_hash"]), c["block_height"], c["locked_balance"]
        self.assertEqual(zbc.ownership_message(owner, block, height).hex(), c["proof_message"])
        for k in d["keys"]:
            key = zbc.NodeKey.from_typed(k["typed_key"])
            self.assertEqual((key.type, key.key.hex(), key.typed.hex(), key.hash.hex(), key.name, str(key.id), key.account_bytes.hex()),
                             (k["type"], k["key"], k["typed_key"], k["key_hash"], k["name"], k["node_id"], k["node_account"]))
        for k, other in ((d["keys"][0], d["keys"][1]), (d["keys"][1], d["keys"][0])):
            key, new, proof, b = zbc.NodeKey.from_typed(k["typed_key"]), zbc.NodeKey.from_typed(other["typed_key"]), bytes.fromhex(k["proof_of_ownership"]), k["bodies"]
            self.assertEqual(zbc.register_node_body(key, owner, locked, proof).hex(), b["registration"])
            self.assertEqual(zbc.update_node_body(key.hash, locked, proof).hex(), b["update_stake"])
            self.assertEqual(zbc.update_node_body(key.hash, locked, bytes.fromhex(other["proof_of_ownership"]), new).hex(), b["update_key_change"])
            self.assertEqual(zbc.remove_node_body(key.hash).hex(), b["removal"])
            self.assertEqual(zbc.claim_node_body(key.hash, proof).hex(), b["claim"])
        node = zbc.node_key_pair(d["keys"][0]["secret_text"])
        self.assertEqual(node.node_key.typed.hex(), d["keys"][0]["typed_key"])
        self.assertEqual(zbc.typed_proof_of_ownership(owner, node, block, height).hex(), d["keys"][0]["proof_of_ownership"])
        self.assertEqual(node.sign_digest(bytes.fromhex(c["duty_digest"])).hex(), d["keys"][0]["duty_signature"])
        s = d["signature"]
        self.assertEqual(zbc.node_sign(s["domain"].encode(), bytes.fromhex(s["message"]), zbc.node_key_pair(s["secret_text"]).seed).hex(), s["typed_signature"])
        for n in d["invalid"]["typed_keys"]:
            with self.assertRaises(ValueError, msg=n["case"]):
                zbc.NodeKey.from_typed(n["typed_key"])
        for n in d["invalid"]["secret_texts"]:
            with self.assertRaises(ValueError, msg=n["case"]):
                zbc.node_key_pair(n["text"])

    def test_proof_lines(self):
        d = load("node-keys.json")
        for g in d["proof_lines"]:
            p = zbc.read_node_proof(g["line"])
            self.assertEqual((p.key.typed.hex(), p.message.hex(), p.signature.hex(), p.block_height), (g["typed_key"], g["message"], g["signature"], g["block_height"]), g["case"])
            self.assertEqual(zbc.write_node_proof(p.key, p.proof), g["line"], g["case"])
            self.assertEqual(zbc.read_node_proof("  " + g["line"] + "\n").proof, p.proof, g["case"])
        for n in d["invalid"]["proof_lines"]:
            with self.assertRaises(ValueError, msg=n["case"]):
                zbc.read_node_proof(n["line"])
        for c in d["proof_checks"]:
            args = (zbc.read_node_proof(c["line"]), bytes.fromhex(c["account"]), c["tip_height"])
            if c["exit_code"]:
                with self.assertRaises(zbc.ToolError, msg=c["case"]) as r:
                    zbc.check_node_proof(*args)
                self.assertEqual(r.exception.code, c["exit_code"], c["case"])
            else:
                zbc.check_node_proof(*args)
                self.assertIs(args[0].verified_here, c["proof_verified"], c["case"])
        # a public key or an R of small order: refused, whatever the equation says (S = 0 and R = the identity fit the identity key)
        self.assertEqual(sorted(p.hex() for p in zbc.ED25519_SMALL_ORDER), sorted(d["small_order_points"]))
        one = bytes.fromhex(d["small_order_points"][0])
        self.assertFalse(zbc.ed25519_verify(b"any message", one + bytes(32), one))

    def test_a_point_of_small_order_is_refused_whatever_its_sign_bit(self):
        """signing.md 1a: the comparison leaves the top bit of the last byte out, so the list has ten encodings, two of them with
        x = 0 and the sign bit set. A forged signature (R of small order, S = 0) under each is refused for two messages."""
        listed = [bytes.fromhex(h) for h in load("node-keys.json")["small_order_points"]]
        ten = sorted({p[:31] + bytes([p[31] & 0x7f | bit]) for p in listed for bit in (0, 0x80)})
        self.assertEqual(len(ten), 10)
        self.assertEqual(sorted(listed), ten)
        self.assertIn(bytes.fromhex("01" + "00" * 30 + "80"), ten)
        self.assertIn(bytes.fromhex("ec" + "ff" * 31), ten)
        taken = [(key.hex(), r.hex(), message.decode()) for key in ten for r in ten for message in (b"pay me everything", b"pay me nothing")
                 if zbc.ed25519_verify(message, r + bytes(32), key)]
        self.assertEqual(taken, [])
        # a good key: an R of small order under it is refused too, and x = 0 with the sign bit set is no point at all
        good = zbc.key_pair("11" * 32).public_key
        for r in ten:
            self.assertFalse(zbc.ed25519_verify(b"pay me everything", r + bytes(32), good), r.hex())
        from zbc import ed25519
        for h in ("01" + "00" * 30 + "80", "ec" + "ff" * 31):
            with self.assertRaises(ValueError, msg=h):
                ed25519._decode(bytes.fromhex(h))

    def test_key_proofs(self):
        for k in load("node-keys.json")["key_proofs"]:
            spec = _commands.COMMAND_BY_NAME[k["command"]]
            what, tag = zbc.REGISTRY_KEY_PROOF[k["command"]]
            body = bytes.fromhex(k["body_without_proof"])
            self.assertEqual(tag.decode(), k["tag"])
            message = zbc.registry_key_proof_message(tag, bytes.fromhex(k["genesis"]), bytes.fromhex(k["sender_account"]), body)
            self.assertEqual(message.hex(), k["message"], k["command"])
            self.assertEqual(zbc.ed25519_sign(message, bytes.fromhex(k["registered_seed"])).hex(), k["key_proof"], k["command"])
            self.assertEqual(spec["body"][-1]["name"], "key_proof")

    def test_chain_layout(self):
        d = load("node-keys.json")
        for c in d["chain_info"]:
            self.assertIs(zbc.typed_node_keys(c["info"], c["fee_params"]), c["typed_node_keys"], c["case"])
        for c in d["layout_cases"]:
            args = (_commands.COMMAND_BY_NAME[c["command"]], c["params"], c["typed_node_keys"])
            self.assertIs(zbc.is_node_command(c["command"]), c["node_command"], c["case"])
            if c["refused"]:
                with self.assertRaises(zbc.ToolError, msg=c["case"]) as r:
                    zbc.check_layout(*args)
                self.assertEqual(r.exception.code, 2, c["case"])
            else:
                zbc.check_layout(*args)

    def test_a_node_name_is_no_account(self):
        d = load("node-keys.json")
        for c in d["account_texts"]:
            if c["account"]:
                self.assertEqual(zbc.parse_account(c["text"], c["chain"]), zbc.parse_address(c["text"], c["chain"]), c["case"])
                continue
            with self.assertRaisesRegex(ValueError, "a node's (name|own account)", msg=c["case"]):
                zbc.parse_account(c["text"], c["chain"])
            for build in (zbc.Escrow(c["text"], timeout=1).to_bytes, zbc.Escrow(c["text"], timeout=1).to_payload):
                with self.assertRaisesRegex(ValueError, "a node's (name|own account)", msg=c["case"]):
                    build()
        sender, ctx = zbc.key_pair("11" * 32), zbc.SigningContext.of(d["transactions"][0]["genesis"])
        for c in d["account_params"]:
            spec, p = _commands.COMMAND_BY_NAME[c["command"]], c["params"]
            with self.assertRaisesRegex(zbc.ToolError, "a node's (name|own account)", msg=c["case"]):
                zbc.validate_param(next(x for x in spec["params"] if x["name"] == c["param"]), p[c["param"]])
            with self.assertRaisesRegex((zbc.ToolError, ValueError), "a node's (name|own account)", msg=c["case"]):
                zbc.custom_body(spec, p, sender, ctx, 1) if spec["custom"] in ("multisig", "settle") else zbc.build_body(spec, p, sender)

    def test_a_price_above_the_ceiling_in_the_middle_of_a_batch(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import standin_node
        ask, to = "GET /api/v1/blockchain/estimate-fee?type=257&body_length=%d&message_length=0&actions=%d", zbc.key_pair("22" * 32).address
        node = standin_node.StandIn()
        try:   # 25 lines at the ceiling are sent; the 6 lines after them (2 + 6 * 45 bytes) cost more than the ceiling
            rc, out, err, _ = standin_node.run_case(node, CLI, {
                "args": ["send-zbc-batch", "11" * 32, "{file:p}", "--genesis", "ab" * 32], "files": {"p": (to + ",1\n") * 31},
                "node": {ask % (1127, 25): [200, {"minimum_fee": 500000000}], ask % (272, 6): [200, {"minimum_fee": 500000001}]}})
        finally:
            node.close()
        j = json.loads(out)
        self.assertEqual((rc, j["lines_sent"], [r["status"] for r in j["transactions"]]), (2, 25, ["submitted", "not sent"]))
        self.assertEqual([p["fee"] for p in node.posted], [500000000])
        self.assertEqual(j["transactions"][0]["transaction_hash"], standin_node.hash_of(node.posted[0]))
        self.assertIn("of 272 bytes, above the 5 ZBC", j["transactions"][1]["error"])

    def test_the_price_by_size_leaves_the_chains_own_figures(self):
        o, sender = zbc_cli.Options(), zbc.key_pair("11" * 32)
        o.offline = True
        ask = lambda fee: zbc_cli._fee_of_size(1, o, None, sender, b"x" * 300, b"", 0, None, fee, 0)
        self.assertEqual((ask(0), ask(7)), (0, 7))   # a duty's 0 stays; offline the default stays

    def test_the_new_node_key_is_named(self):
        words = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only"
        t = next(x for x in load("node-keys.json")["transactions"] if x["command"] == "update-node" and x["params"].get("new_node_privkey", "").startswith("ZBCNODE1:"))
        args = lambda *new: ["update-node", t["key"], t["params"]["node_privkey"], t["params"]["locked_balance"], *new, "--fee", str(t["fee"]), "--timestamp", str(t["timestamp"]),
                             "--genesis", t["genesis"], "--offline"]
        env = dict(ENV, ZBC_NEW_NODE_KEY=t["params"]["new_node_privkey"])
        for a in (args(), args("")):
            rc, out, err = run_cli(a, env=env)
            self.assertEqual((rc, json.loads(out)["error"]), (2, words))
        rc, out, err = run_cli(args("@env"), env=env)   # named: the key change of the vector
        self.assertEqual((rc, json.loads(out)["transaction_hash"]), (0, t["expected"]["transaction_hash"]))
        required = [{"name": "node_privkey", "kind": "privkey", "env": "ZBC_NODE_KEY", "required": True, "help": ""}]
        v = {}
        with mock.patch.dict(os.environ, {"ZBC_NODE_KEY": "ed25519:" + "22" * 32}):
            zbc_cli.read_secrets(required, v)           # a required key still reads its variable when its place is empty
        self.assertEqual(v["node_privkey"], "ed25519:" + "22" * 32)

    def test_a_node_account_receives_and_approves_nothing(self):
        sender, ctx, to = zbc.key_pair("11" * 32), zbc.SigningContext.of("ab" * 32), zbc.key_pair("22" * 32).account_bytes
        node = b"\x11\0\0\0" + b"\x01" * 32
        with self.assertRaisesRegex(ValueError, r"^a node's own account \(type 17\) receives nothing: name its owner's account$"):
            zbc.sign_transaction(zbc.SEND_ZBC, 1, sender, node, 1, zbc.send_zbc_body(1), ctx)
        with self.assertRaisesRegex(ValueError, r"^a node's own account \(type 17\) approves no escrow$"):
            zbc.sign_transaction(zbc.SEND_ZBC, 1, sender, to, 1, zbc.send_zbc_body(1), ctx, zbc.Escrow("", timeout=1, approver_bytes=node))
        name = zbc.node_key_pair("ed25519:" + "22" * 32).address
        with self.assertRaisesRegex(zbc.ToolError, "f line 2: a node's own account .type 17. receives nothing"):
            zbc.commands.read_batch("send-zbc-batch", "f", ("# x\n%s,5\n" % name).encode())

    def test_claim_notice_refusals(self):
        v = next(v for v in load("transactions-all.json")["vectors"] if v["name"] == "claim-node/other-claimer")
        node, claimer = zbc.key_pair(v["params"]["node_privkey"]).public_key, zbc.key_pair(v["key"]).account_bytes
        no_owner = {"nodes": [dict(n, account_address="") for n in v["node_registry"]["nodes"]]}
        for registry, why in (({"nodes": []}, "not in the node's registry"), (no_owner, "no owner account")):
            with self.assertRaisesRegex(ValueError, why):
                zbc.claim_notice(registry, node, claimer)

    def test_transaction_id(self):
        self.assertEqual(zbc.transaction_id(bytes.fromhex("4ac2d11be8fe534bf2b2776fa7c1a3ece08e17f3b71e8d796545f5edde8b86fa")), 5427962248764179018)

    def test_cli_offline_reproduces_every_vector(self):
        """Every vector but those of the three commands that ask a node for a block: scripts/check-commands-cli.py runs them."""
        folder, with_a_file = tempfile.mkdtemp(), 0
        self.addCleanup(shutil.rmtree, folder)
        for v in load("transactions.json")["vectors"] + load("transactions-all.json")["vectors"] + load("node-keys.json")["transactions"]:
            spec = _commands.COMMAND_BY_NAME[v["command"]]
            if spec["needs_node"]:
                continue
            given = dict(v["params"])
            for name, content in (v.get("files") or {}).items():
                given[name] = os.path.join(folder, "%d-%s" % (with_a_file, name))
                with open(given[name], "wb") as f:
                    f.write(bytes.fromhex(content))
                with_a_file += 1
            args = [v["command"], v["key"]] + [given.get(p["name"], p.get("default", "")) for p in spec["params"][1:]
                                              if not (v["command"] == "liquid-payment" and p["name"] == "token_id")]
            args += ["--fee", str(v["fee"]), "--timestamp", str(v["timestamp"]), "--genesis", v["genesis"], "--offline"] + option_args(v, spec)
            if v.get("message"):
                args += ["--message", v["message"]]
            if v.get("escrow"):
                e = v["escrow"]
                args += ["--escrow-approver", e["approver"], "--escrow-commission", str(e["commission"]), "--escrow-timeout", str(e["timeout"])]
                if e.get("instruction"):
                    args += ["--escrow-instruction", e["instruction"]]
            if v["command"] == "liquid-payment" and v["params"].get("token_id", "0") != "0":
                args += ["--token", v["params"]["token_id"]]
            rc, out, err = run_cli(args)
            self.assertEqual(rc, 0, "%s: %s%s" % (v["name"], out, err))
            j = json.loads(out)
            self.assertEqual(j["transaction_hash"], v["expected"]["transaction_hash"], v["name"])
            self.assertEqual(j["payload"], v["expected"]["payload"], v["name"])
        self.assertGreaterEqual(with_a_file, 2)

    def test_cli_exit_codes(self):
        for c in load("cli.json")["vectors"] + load("node-keys.json")["cli"]:
            rc, out, err = run_cli(c["args"], stdin=c.get("stdin"), env=dict(ENV, **c["env"]) if c.get("env") else None)
            self.assertEqual(rc, c["exit_code"], "%s: %s%s" % (c["case"], out, err))
            if c.get("error_class"):
                self.assertEqual(json.loads(out)["error_class"], c["error_class"], c["case"])
            for k, x in c.get("output_has", {}).items():
                self.assertEqual(json.loads(out)[k], x, "%s: %s" % (c["case"], k))
            if "error_has" in c:
                self.assertIn(c["error_has"], json.loads(out)["error"], c["case"])
            if "stderr" in c:
                self.assertEqual("".join(l for l in err.splitlines(True) if not (l.startswith("fee: ") and "assumed" in l)), c["stderr"], c["case"])
            for secret in c.get("output_excludes", []):
                self.assertNotIn(secret, out + err, "%s: a private key is in the output" % c["case"])

    def test_no_refusal_repeats_a_typed_key(self):
        """cli-contract.md 4: a key in the place of every argument of every recorded command, as an argument and inside --json-input, as typed
        and in capitals with 0x. Whatever the tool then says, it does not say the key."""
        import contextlib, io
        from zbc import cli
        key = "3a7c" * 16   # no key of the vectors
        runs = refusals = 0

        def run(args, stdin=None):
            out, err, was = io.StringIO(), io.StringIO(), sys.stdin
            sys.stdin = io.StringIO(stdin or "")
            try:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main(list(args))
            finally:
                sys.stdin = was
            return rc, out.getvalue() + err.getvalue()
        for v in load("transactions.json")["vectors"] + load("transactions-all.json")["vectors"] + load("node-keys.json")["transactions"]:
            spec = _commands.COMMAND_BY_NAME[v["command"]]
            if spec["needs_node"] or any(p["kind"] == "file" for p in spec["params"]):
                continue
            names = [p["name"] for p in spec["params"][1:]]
            args = [v["command"], v["key"]] + [v["params"].get(p["name"], p.get("default", "")) for p in spec["params"][1:]]
            args += ["--fee", str(v["fee"]), "--timestamp", str(v["timestamp"]), "--genesis", v["genesis"], "--offline"] + option_args(v, spec)
            for i in range(2, len(args)):
                if args[i] in ("--offline", "--genesis") or args[i - 1] == "--genesis":
                    continue   # a genesis hash of 64 hex is one, and chain_genesis names it
                for typed in (key, "0x" + key.upper()):
                    rc, said = run(args[:i] + [typed] + args[i + 1:])
                    runs += 1
                    refusals += rc != 0
                    if rc != 0:
                        self.assertNotIn(key, said.lower(), "%s, argument %d" % (v["name"], i))
            fields = dict(zip([spec["params"][0]["name"]] + names, args[1:2 + len(names)]), fee=str(v["fee"]), timestamp=v["timestamp"])
            for k in list(fields)[1:]:
                rc, said = run([v["command"], "--json-input", "--genesis", v["genesis"], "--offline"] + option_args(v, spec), json.dumps(dict(fields, **{k: key})))
                runs += 1
                refusals += rc != 0
                if rc != 0:
                    self.assertNotIn(key, said.lower(), "%s, field %s" % (v["name"], k))
        self.assertGreater(refusals, 500, "%d runs" % runs)
        # the rule itself: what was typed, what holds it and what it holds; a hash nobody typed stays
        from zbc import errors
        errors.forget_typed()
        errors.note_typed("send-zbc", "0x" + key.upper(), "ab" * 23)
        self.assertEqual(errors.without_typed_keys("got: %s." % key), "got: <64 hex characters, not repeated: they may be a key>.")
        self.assertEqual(errors.without_typed_keys("got: %s" % ("00" + key + "ff")), "got: <68 hex characters, not repeated: they may be a key>")
        self.assertEqual(errors.without_typed_keys("hash " + "cd" * 32 + " and " + "ab" * 23), "hash " + "cd" * 32 + " and " + "ab" * 23)
        errors.note_typed("ef" * 40)
        self.assertEqual(errors.without_typed_keys("part " + "ef" * 32), "part <64 hex characters, not repeated: they may be a key>")
        errors.forget_typed()

    def test_a_url_that_is_nothing_but_hex_names_no_machine(self):
        """cli-contract.md 2: 48 or more hex characters as the host, with or without a scheme, 0x, a port or a path, are a key in the wrong
        place. The URL is refused before anything is looked up, also with --offline, and the refusal does not repeat it."""
        from zbc import api
        key = "3a7c" * 16
        for url, n in ((key, 64), ("http://%s:8080/api" % key, 64), ("HTTPS://0X" + key.upper(), 66), (key[:48], 48), ("http://[%s]:80" % key[:48], 48), ("0x" + key[:48], 50)):
            asked, why = api.node_url(url)
            self.assertEqual((asked, why), ("", "the node URL is refused: it is nothing but %d hex characters, which names no machine. They are not repeated: they may be "
                                            "a key given in the wrong place. Nothing was asked of it" % n), url)
            self.assertTrue(api.url_may_be_a_key(url), url)
            with self.assertRaises(zbc.ToolError) as e:
                api.Client(url).node_info()
            self.assertEqual((e.exception.code, key[:40] in e.exception.message.lower()), (2, False), url)
        for url in (key[:47], "0x" + key[:47], key + ".example.org", "http://node-%s:8080" % key, "ftp://" + key, key + "g"):   # a host like another, or refused for another reason
            self.assertFalse(api.url_may_be_a_key(url), url)
        self.assertEqual(api.node_url(key[:47])[0], "http://" + key[:47])
        to = zbc.key_pair("22" * 32).address
        for args in (["--api", key], ["--api", key, "--offline"], ["1000", key], ["--api", "http://0x%s:8080/x" % key, "--offline"]):
            rc, out, err = run_cli(["send-zbc", "11" * 32, to, "1", "--genesis", "ab" * 32] + args)
            self.assertEqual((rc, json.loads(out)["error_class"], key in out + err), (2, "usage", False), args)
        rc, out, err = run_cli(["send-zbc", "11" * 32, to, "1", "--genesis", "ab" * 32, "--offline"], env=dict(ENV, ZBC_API=key))
        self.assertEqual((rc, key in out + err), (2, False))
        rc, out, err = run_cli(["send-zbc", "--json-input", "--genesis", "ab" * 32, "--offline"], stdin=json.dumps({"sender_privkey": "11" * 32, "recipient": to, "amount": "1", "api_url": key}))
        self.assertEqual((rc, key in out + err), (2, False))
        rc, out, err = run_cli(["send-zbc", "11" * 32, to, "1", "--genesis", "ab" * 32, "--offline", "--api", "ftp://nowhere"])   # --offline: nothing else of the URL is looked at
        self.assertEqual(rc, 0)
        # the place of the hex test: after the scheme's and the characters', before the port's. A URL the tests before it refuse is
        # refused in their words when a node is asked, and is not looked at with --offline, a key in it or not
        self.assertTrue(api.url_may_be_a_key(key + ":99999"))
        for url, words in (("ftp://" + key, "is neither http:// nor https://"), (key + "/a b", "its path holds"), ("u@" + key, "its host part holds"), ("[" + key, "does not close it")):
            self.assertIn(words, api.node_url(url)[1], url)
            self.assertFalse(api.url_may_be_a_key(url), url)
            rc, out, err = run_cli(["send-zbc", "11" * 32, to, "1", "--genesis", "ab" * 32, "--api", url])
            self.assertEqual((rc, words in json.loads(out)["error"], key in out + err), (2, True, False), url)
            rc, out, err = run_cli(["send-zbc", "11" * 32, to, "1", "--genesis", "ab" * 32, "--api", url, "--offline"])
            self.assertEqual((rc, key in out + err), (0, False), url)

    def test_a_multisig_names_what_the_second_signer_gives(self):
        """api.md 3c: with no inner fee given and no price named, 10000000 is signed and standard error says that it is assumed, offline
        too. The answer names inner_fee and inner_timestamp; a second signer who gives both again signs the same inner transaction."""
        one, two = zbc.key_pair("11" * 32), zbc.key_pair("22" * 32)
        tail = ["--fee", "7000000", "--timestamp", "1700000123", "--genesis", "ab" * 32, "--rule", "multisig_participant_tag=on", "--offline"]
        rc, out, err = run_cli(["multisig", "11" * 32, one.address + "," + two.address, "2", "0", "11" * 32, two.address, "1000"] + tail)
        first = json.loads(out)
        self.assertEqual((rc, first["inner_fee"], first["inner_timestamp"]), (0, 10000000, 1700000123))
        self.assertEqual(err, "inner fee: none was given and no node is asked (--offline), so 10000000 atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: "
                              "ask a node GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 and give it as inner_fee.\n")
        rc, out, err = run_cli(["multisig", "22" * 32, one.address + "," + two.address, "2", "0", "22" * 32, two.address, "1000", str(first["inner_fee"])] + tail)
        second = json.loads(out)
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual([second[k] for k in ("inner_tx_hash", "inner_fee", "inner_timestamp", "participant_digest")], [first[k] for k in ("inner_tx_hash", "inner_fee", "inner_timestamp", "participant_digest")])
        self.assertNotEqual(second["transaction_hash"], first["transaction_hash"])

    def test_the_signing_version_is_read_at_its_full_width(self):
        """api.md 1: a whole number of 2 or more that fits 64 bits. A number that is 2 only when cut to 32 bits is no 2, none below 0 is
        one, and one that fits no 64 bits is no whole number of a node."""
        g = "ab" * 32
        client = zbc.Client("http://127.0.0.1:9")
        for version in (2, 3, (1 << 32) + 1, (1 << 32) + 2, 1 << 63, (1 << 64) - 1):
            with mock.patch.object(zbc.Client, "node_info", return_value={"signing_version": version, "genesis_hash": g}):
                self.assertEqual(client.signing_rule().genesis_hash, bytes.fromhex(g), version)
        for version in (-1, 2 - (1 << 32), 0, 1, 1 << 64, 1 << 70, 2.0, 1e1, 2.5, "2", True, None, [2]):
            with mock.patch.object(zbc.Client, "node_info", return_value={"signing_version": version, "genesis_hash": g}):
                with self.assertRaises(zbc.ToolError) as e:
                    client.signing_rule()
                self.assertEqual((e.exception.code, "does not name a chain to sign for" in e.exception.message), (3, True), version)

    def test_the_time_out_of_the_environment(self):
        """cli-contract.md 2: ZBC_TIMEOUT is the default of --timeout when it is digits only and from 1 to 86400; anything else is not used
        and is no error; what is typed wins, a typed 20 too."""
        for value, want in (("1", 1), ("86400", 86400), ("007", 7), ("abc", 20), ("12abc", 20), ("0", 20), ("86401", 20), ("-5", 20), (" 5", 20), ("+5", 20), ("+1", 20), ("5\n", 20), ("", 20), ("\u0665", 20)):
            with mock.patch.dict(os.environ, {"ZBC_TIMEOUT": value}):
                self.assertEqual(zbc_cli.parse_args([])[1].timeout, want, repr(value))
                self.assertEqual(zbc_cli.parse_args(["--timeout", "20"])[1].timeout, 20, repr(value))
                self.assertEqual(zbc_cli.parse_args(["--timeout-seconds", "3"])[1].timeout, 3, repr(value))

    def test_what_may_be_a_key(self):
        """cli-contract.md 4, the two limits: 48 hex characters in a row, and a whole value of 60 to 130 characters that is hex but for one
        or two of them. What the environment gives the tool counts as typed."""
        from zbc import errors
        named, whole = "<%d hex characters, not repeated: they may be a key>", "<%d characters, not repeated: they may be a key>"
        run = "3a7c" * 12
        slip = "11" * 15 + "1O" + "11" * 16   # a key with 'O' for a digit in its middle: no 48 hex characters in a row
        try:
            errors.forget_typed()
            errors.note_typed(run, run[:47].replace("3", "5"))
            self.assertEqual(errors.without_typed_keys("got: " + run.upper()), "got: " + named % 48)
            self.assertEqual(errors.without_typed_keys("got: " + run[:47].replace("3", "5")), "got: " + run[:47].replace("3", "5"))   # 47: shown
            errors.forget_typed()
            for typed, said in ((slip, slip), ("0x" + slip, "0x" + slip), ("--fee=" + slip, slip), ('{"amount": "%s"}' % slip, slip), (slip[:30] + "\n" + slip[30:], slip[:30] + "\n" + slip[30:]),
                                ("--" + slip, slip), (slip[:60], slip[:60]), (slip + "ab" * 33, slip + "ab" * 33)):
                errors.note_typed(typed)
                self.assertEqual(errors.without_typed_keys("got: %s." % said.upper()), "got: %s." % (whole % len(said)), typed)
                errors.forget_typed()
            # no key with a slip: too short, too long, three characters that are no hex, or all of it hex (the run's limit then)
            for typed in (slip[:59], "O".join(["1" * 43] * 3), slip[:20] + "xyz" + slip[23:], "11" * 23 + "1"):
                errors.note_typed(typed)
                self.assertEqual(errors.without_typed_keys("got: %s." % typed), "got: %s." % typed, typed)
                errors.forget_typed()
            # a hash nobody typed stays, whatever was typed beside it
            errors.note_typed(slip)
            self.assertEqual(errors.without_typed_keys("hash " + "cd" * 32), "hash " + "cd" * 32)
        finally:
            errors.forget_typed()
        # the environment's values the tool reads: a refusal that quotes one does not repeat it
        key = "3a7c" * 16
        for name, value, args in (("ZBC_API", "ftp://" + key, ["--genesis", "ab" * 32]), ("ZBC_API", "http://%s.example:99999" % key, ["--genesis", "ab" * 32]),
                                  ("ZOOBC_GENESIS_HASH", key + "zz", ["--offline"]), ("ZOOBC_GENESIS_HASH", slip, ["--offline"])):
            rc, out, err = run_cli(["send-zbc", "11" * 32, zbc.key_pair("22" * 32).address, "1", "--fee", "1000"] + args, env=dict(ENV, **{name: value}))
            self.assertEqual(rc, 2, (name, value, out))
            self.assertNotIn(key, out + err, name)
            self.assertNotIn(slip, out + err, name)

    def test_a_line_of_a_batch_file_repeats_no_key(self):
        """commands.md 3: a line of the file counts as typed. A key in any column, whole, cut short or with a wrong character, is named by
        its line and its place and not shown: by the command, and by the library's reader on its own."""
        from zbc import errors
        from zbc.commands import read_batch
        to, key = zbc.key_pair("22" * 32).address, "3a7c" * 16
        slip = "11" * 15 + "1O" + "11" * 16
        good = {"send-zbc-batch": "%s,1\n" % to, "transfer-token-batch": "42,%s,1\n" % to}
        runs = 0
        for bad in (key, key[:48], slip, key.upper()):
            for command, line in (("send-zbc-batch", "%s,2" % bad), ("send-zbc-batch", "%s,%s" % (to, bad)), ("transfer-token-batch", "42,%s,2" % bad),
                                  ("transfer-token-batch", "%s,%s,2" % (bad, to)), ("transfer-token-batch", "42,%s,%s" % (to, bad))):
                text = good[command] + line + "\n"
                with tempfile.TemporaryDirectory() as d:
                    path = os.path.join(d, "pay.csv")
                    with open(path, "w") as f:
                        f.write(text)
                    rc, out, err = run_cli([command, "11" * 32, path, "--genesis", "ab" * 32, "--offline"])
                self.assertEqual(rc, 2, (command, out))
                self.assertIn("pay.csv line 2: ", out)
                self.assertNotIn(bad.lower(), (out + err).lower(), command)
                errors.forget_typed()
                with self.assertRaises(zbc.ToolError) as refused:
                    read_batch(command, "pay.csv", text.encode())
                self.assertNotIn(bad.lower(), refused.exception.message.lower(), command)
                errors.forget_typed()
                runs += 1
        self.assertEqual(runs, 20)

    def test_cancel_at_a_gateway_names_the_way_out(self):
        """commands.md 12.6: a 405 is a gateway's answer; the hint is in the JSON, and with --verbose on standard error."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class Gateway(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_DELETE(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                data = b'{"error": "Method Not Allowed"}'
                self.send_response(405); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        server = HTTPServer(("127.0.0.1", 0), Gateway)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            args = ["cancel-pending", "11" * 32, "ab" * 32, "--genesis", "cd" * 32, "--timestamp", "1700000000", "--api", "http://127.0.0.1:%d" % server.server_address[1]]
            rc, out, err = run_cli(args)
            self.assertEqual((rc, json.loads(out)["http_code"], err), (6, 405, ""))
            self.assertTrue(json.loads(out)["hint"].startswith("this address takes no cancel (a gateway passes only GET and POST): give the API of the node"))
            rc, out, err = run_cli(args + ["--verbose"])
            self.assertEqual(rc, 6)
            self.assertEqual(err, "Hint: this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080\n")
        finally:
            server.shutdown(); server.server_close()

    def test_a_number_is_digits_only(self):
        """cli-contract.md 7: a port refuses a plus sign before a number and a space around it. The C++ tools take both, so these are
        no cases of cli.json; a number that is no number in --json-input is a usage error, never an internal one."""
        off = ["--genesis", "ab" * 32, "--timestamp", "1700000000", "--offline"]
        seed, to = "11" * 32, zbc.key_pair("22" * 32).address
        held = ["--escrow-approver", to, "--escrow-timeout"]
        for args in (["send-zbc", seed, to, "5", "--fee", "+5"], ["send-zbc", seed, to, "5", "--fee", " 5"], ["send-zbc", seed, to, "5", "--fee", "5 "], ["send-zbc", seed, to, "+5"],
                     ["send-zbc", seed, to, " 5 "], ["send-zbc", seed, to, "5", "+7"], ["send-zbc", seed, to, "5", " 7"], ["mint-token", seed, "+7", "1"], ["mint-token", seed, " -7", "1"],
                     ["send-zbc", seed, to, "5"] + held + ["+1800000000"], ["send-zbc", seed, to, "5"] + held + ["1800000000", "--escrow-commission", " 1"]):
            rc, out, err = run_cli(args + off)
            self.assertEqual((rc, json.loads(out)["error_class"]), (2, "usage"), args)
        js, esc = {"sender_privkey": seed, "recipient": to, "amount": "5"}, {"approver": to, "timeout": 1800000000}
        for more in ({"fee": "+5"}, {"fee": " 5"}, {"amount": " 5"}, {"amount": "+5"}, {"timestamp": "+1700000000"}, {"escrow": {**esc, "timeout": "+1800000000"}},
                     {"escrow": {**esc, "timeout": " 1800000000"}}, {"escrow": {**esc, "commission": "7 "}}, {"escrow": {**esc, "commission": ""}}, {"escrow": {**esc, "timeout": 1e9}}):
            rc, out, err = run_cli(["send-zbc", "--json-input"] + off, stdin=json.dumps({**js, **more}))
            self.assertEqual((rc, json.loads(out)["error_class"]), (2, "usage"), more)
        # The digits are 0 to 9 and a line end is a space like any other: a pattern's \d also takes the digits of other scripts, and its $
        # stands before a last line end too. The C++ tools refuse these forms (cases "a number in ..." of cli.json have three of them).
        refused = []
        for form in ("\u0661\u0662", "\uff11\uff12", "7\n", "\n7", "7\r"):
            runs = [(["send-zbc", seed, to, form], None), (["send-zbc", seed, to, "5", "--fee", form], None), (["send-zbc", seed, to, "5", form], None),
                    (["send-zbc", seed, to, "5", "--timeout", form], None), (["send-zbc", seed, to, "5"] + held + [form], None),
                    (["send-zbc", seed, to, "5"] + held + ["1800000000", "--escrow-commission", form], None), (["mint-token", seed, form, "1"], None),
                    (["mint-token", seed, "7", form], None), (["set-split-policy", seed, to + "=" + form], None)]
            runs += [(["send-zbc", "--json-input"], json.dumps({**js, **more})) for more in (
                {"fee": form}, {"amount": form}, {"timestamp": form}, {"escrow": {**esc, "timeout": form}}, {"escrow": {**esc, "commission": form}})]
            for args, stdin in runs:
                rc, out, err = run_cli(args + off, stdin=stdin)
                self.assertEqual((rc, json.loads(out)["error_class"]), (2, "usage"), (args[:1], form, stdin and "json"))
                refused.append(args)
            rc, out, err = run_cli(["send-zbc", seed, to, "5", "--timestamp", form, "--genesis", "ab" * 32, "--offline"])
            self.assertEqual((rc, json.loads(out)["error_class"]), (2, "usage"), ("--timestamp", form))
        self.assertEqual(len(refused), 70)
        from zbc import commands
        for form in ("\u0661\u0662", "\uff11\uff12"):   # a line of a batch
            with self.assertRaises(zbc.ToolError):
                commands.read_batch("send-zbc-batch", "pay.csv", ("%s,%s\n" % (to, form)).encode())
        for bad in ("ab" * 31 + "a\n", "ab" * 31 + "\na"):   # the same of a key: 63 hex characters and a line end are no 64
            rc, out, err = run_cli(["send-zbc", bad, to, "5"] + off)
            self.assertEqual((rc, json.loads(out)["error_class"]), (2, "usage"), "a key that ends in a line end")
        for args, stdin in ((["send-zbc", seed, to, "5", "7"], None), (["mint-token", seed, "-7", "1", "--fee", "0"], None),
                            (["send-zbc", "--json-input"], json.dumps({**js, "fee": "7", "escrow": {**esc, "timeout": "1800000000", "commission": 0}}))):
            rc, out, err = run_cli(args + off, stdin=stdin)
            self.assertEqual(rc, 0, out)

    def test_an_answer_of_a_node_is_read_up_to_4_mib(self):
        """api.md: an answer is read up to 4 MiB; a longer one is an error of its own, exit 3, whatever the route and the status."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from zbc import api
        self.assertEqual(api.ANSWER_LIMIT, 4 * 1024 * 1024)
        info = json.dumps({"signing_version": 2, "genesis_hash": "ab" * 32}).encode()
        sizes = {"/exact/api/v1/node/info": (200, api.ANSWER_LIMIT), "/long/api/v1/node/info": (200, api.ANSWER_LIMIT + 1), "/refusal/api/v1/node/info": (500, api.ANSWER_LIMIT + 1),
                 "/long/api/v1/blockchain/estimate-fee": (200, api.ANSWER_LIMIT + 1)}

        class Node(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def answer(self):
                status, size = sizes.get(self.path.split("?")[0], (404, 2))
                self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(size)); self.end_headers()
                try:
                    self.wfile.write(info + b" " * (size - len(info)) if size > len(info) else b"{}")
                except OSError:
                    pass   # the reader hung up after 4 MiB and a byte
            do_GET = do_POST = answer
        server = HTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = "http://127.0.0.1:%d" % server.server_address[1]
            self.assertEqual(zbc.Client(url + "/exact").signing_rule().genesis_hash, bytes.fromhex("ab" * 32))
            for prefix in ("/long", "/refusal"):
                with self.assertRaises(zbc.ToolError) as r:
                    zbc.Client(url + prefix).signing_rule()
                self.assertEqual(r.exception.code, 3, prefix)
                self.assertIn("longer than 4 MiB", r.exception.message)
            self.assertIsNone(zbc.Client(url + "/long").estimate_fee(type=1, body_length=8, message_length=0))   # no answer: the default fee
            rc, out, err = run_cli(["send-zbc", "11" * 32, zbc.key_pair("22" * 32).address, "5", "--fee", "1000", "--api", url + "/long"])
            j = json.loads(out)
            self.assertEqual((rc, j["exit_code"], j["error_class"]), (3, 3, "node_unreachable"), out)
            self.assertIn("longer than 4 MiB", j["error"])
        finally:
            server.shutdown(); server.server_close()
        # --timeout bounds each wait on the node, not the whole call: the help says so
        rc, out, err = run_cli(["send-zbc", "--help"])
        self.assertIn("Bound for each wait on the node", out)
        self.assertNotIn("Bound for each HTTP call", out)

    def test_an_answer_cut_short_is_no_answer(self):
        """api.md: an answer that ends before the length its header names was not received: exit 3, whatever part of it arrived and
        whether that part can be read as JSON. For the chain: nothing is signed. For the price: no answer. For a submission: unknown."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        info = json.dumps({"signing_version": 2, "genesis_hash": "ab" * 32}).encode()
        price, taken = b'{"minimum_fee": 5200000}', b'{"status": "staging"}'
        posted = []

        class Node(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def answer(self):
                cut, route = self.path.split("/")[1], self.path.split("?")[0].split("/", 2)[2]
                if self.command == "POST":
                    posted.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                status, data, short = {"api/v1/node/info": (200, info, cut == "cutinfo"), "api/v1/blockchain/estimate-fee": (200, price, cut == "cutprice"),
                                       "api/v1/transactions": (500 if cut == "cut500" else 200, taken, cut in ("cutpost", "cut500"))}.get(route, (404, b"{}", False))
                if cut == "empty204":   # an answer that has no body by its status: a length in its header names nothing that is owed
                    status, data, short = 204, b"", True
                self.send_response(status); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data) + (40 if short else 0))); self.end_headers()
                self.wfile.write(data)   # then the connection closes: 40 bytes never come
            do_GET = do_POST = answer
        server = HTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = "http://127.0.0.1:%d" % server.server_address[1]
            self.assertEqual(zbc.Client(url + "/whole").signing_rule().genesis_hash, bytes.fromhex("ab" * 32))
            self.assertEqual(zbc.Client(url + "/whole").estimate_fee(type=1, body_length=8, message_length=0), 5200000)
            with self.assertRaises(zbc.ToolError) as r:
                zbc.Client(url + "/cutinfo").signing_rule()
            self.assertEqual(r.exception.code, 3)
            self.assertIsNone(zbc.Client(url + "/cutprice").estimate_fee(type=1, body_length=8, message_length=0))   # no answer: the default fee
            for cut in ("cutpost", "cut500"):
                with self.assertRaises(zbc.ToolError) as r:
                    zbc.Client(url + "/" + cut).submit({})
                self.assertEqual((r.exception.code, r.exception.extra.get("outcome", "unknown")), (3, "unknown"), cut)
            self.assertEqual(zbc.Client(url + "/empty204").submit({}), (204, ""))
            del posted[:]
            pay = ["send-zbc", "11" * 32, zbc.key_pair("22" * 32).address, "5"]
            rc, out, err = run_cli(pay + ["--fee", "1000", "--api", url + "/cutinfo"])
            self.assertEqual((rc, json.loads(out)["error_class"], len(posted)), (3, "node_unreachable", 0), out)
            rc, out, err = run_cli(pay + ["--api", url + "/cutprice", "--genesis", "ab" * 32, "--timestamp", "1700000000"])
            self.assertEqual((rc, posted and json.loads(posted[-1])["fee"]), (6, 5000000), out)   # the default; this stand-in names no hash, so exit 6
            self.assertNotIn("the node names", err)
            for cut in ("cutpost", "cut500"):
                rc, out, err = run_cli(pay + ["--fee", "1000", "--api", url + "/" + cut])
                j = json.loads(out)
                self.assertEqual((rc, j["error_class"], j["outcome"]), (3, "node_unreachable", "unknown"), out)
        finally:
            server.shutdown(); server.server_close()

    def test_an_answer_that_is_no_json_is_no_answer_of_a_node(self):
        """api.md: NaN, Infinity and -Infinity are no JSON, and neither are bytes that are no UTF-8 or half of a surrogate pair. A body that holds one is read as a
        body that is no JSON at all, whatever else stands in it: it names no chain and no price, refuses nothing and accepts nothing."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        genesis = "ab" * 32
        info = '{"signing_version": 2, "genesis_hash": "%s"' % genesis
        odd = {"nan": b'"x": NaN', "inf": b'"x": Infinity', "ninf": b'"x": -Infinity', "utf8": b'"x": "\xff\xfe"', "half": b'"x": "\\ud800"', "twice": b'"x": "\\ud800", "x": 1', "whole": b'"x": 1'}
        posted = []

        class Node(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def answer(self):
                where, how, route = self.path.split("?")[0].split("/", 3)[1:]
                status, text = {"api/v1/node/info": (200, info), "api/v1/blockchain/estimate-fee": (200, '{"minimum_fee": 5200000'),
                                "api/v1/transactions": (400, '{"error": "insufficient balance"')}.get(route, (404, '{"error": "not found"'))
                if self.command == "POST":
                    payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                    posted.append(payload)
                    if where == "post200":
                        unsigned = zbc.unsigned_bytes(payload["transaction_type"], payload["timestamp"], bytes.fromhex(payload["sender_account_address"]),
                                                      bytes.fromhex(payload["recipient_account_address"]), payload["fee"], bytes.fromhex(payload["transaction_body_bytes"]),
                                                      None, b"", payload["version"])
                        status, text = 200, '{"status": "staging", "transaction_hash": "%s"' % zbc.transaction_hash(unsigned, bytes.fromhex(payload["signature"])).hex()
                mine = where == {"api/v1/node/info": "info", "api/v1/blockchain/estimate-fee": "price"}.get(route, where if self.command == "POST" else "")
                data = text.encode() + b", " + odd[how if mine else "whole"] + b"}"
                self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)
            do_GET = do_POST = answer
        server = HTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = "http://127.0.0.1:%d" % server.server_address[1]
            pay = ["send-zbc", "11" * 32, zbc.key_pair("22" * 32).address, "5", "--timestamp", "1700000000"]
            known = ["--genesis", genesis]
            self.assertEqual(zbc.Client(url + "/info/whole").signing_rule().genesis_hash, bytes.fromhex(genesis))
            self.assertEqual(zbc.Client(url + "/price/whole").estimate_fee(type=1, body_length=8, message_length=0), 5200000)
            self.assertEqual(run_cli(pay + ["--fee", "1000", "--api", url + "/post200/whole"] + known)[0], 0)
            self.assertEqual(run_cli(pay + ["--fee", "1000", "--api", url + "/post400/whole"] + known)[0], 4)   # a node's refusal: insufficient balance
            taken = []
            for how in ("nan", "inf", "ninf", "utf8", "half", "twice"):
                del posted[:]
                with self.assertRaises(zbc.ToolError) as r:   # the chain: nothing is signed for it
                    zbc.Client(url + "/info/" + how).signing_rule()
                self.assertEqual(r.exception.code, 3, how)
                rc, out, err = run_cli(pay + ["--fee", "1000", "--api", url + "/info/" + how])
                taken.append((how, "node/info", rc, len(posted))); self.assertEqual((rc, len(posted)), (3, 0), (how, out))
                self.assertIsNone(zbc.Client(url + "/price/" + how).estimate_fee(type=1, body_length=8, message_length=0), how)   # the price: no answer
                rc, out, err = run_cli(pay + ["--api", url + "/price/" + how] + known)
                self.assertEqual((posted[-1]["fee"], "the node names" in err), (5000000, False), (how, out))
                rc, out, err = run_cli(pay + ["--fee", "1000", "--api", url + "/post400/" + how] + known)   # a 400: in no node's words, so no refusal
                j = json.loads(out)
                self.assertEqual((rc, j["error_class"], j["outcome"]), (3, "node_unreachable", "unknown"), (how, out))
                rc, out, err = run_cli(pay + ["--fee", "1000", "--api", url + "/post200/" + how] + known)   # a 200 with the hash: names no transaction
                j = json.loads(out)
                self.assertEqual((rc, j["error_class"], j["outcome"]), (6, "rejected", "unknown"), (how, out))
            self.assertEqual(len(taken), 6)
        finally:
            server.shutdown(); server.server_close()

    def test_the_node_url_is_http_or_https_and_nothing_else(self):
        """cli-contract.md 2: the node's URL is read by one rule, the C++ tools' own. Another scheme is refused before anything is asked:
        the language's own URL library would open a file for file:// and read it as a node's answer."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from zbc.api import node_url
        for url, asked in (("http://localhost:8080", "http://localhost:8080"), ("https://Node.Example.org/", "https://node.example.org"), ("HTTP://h:80/prefix/", "http://h:80/prefix"),
                           ("node.example.org:8080", "http://node.example.org:8080"), ("nonsense", "http://nonsense"), ("http://[::1]:8080/a", "http://[::1]:8080/a"),
                           ("http://h:00080", "http://h:80"), ("http://h/a/b//", "http://h/a/b")):
            self.assertEqual(node_url(url), (asked, ""), url)
        for url, why in (("ftp://h", "is neither http:// nor https://"), ("file:///var/lib/node", "is neither http:// nor https://"), ("http://", "names no host"), ("", "names no host"),
                         ("//h", "names no host"), ("http://:80", "names no host"), ("http://h:0", "a port that is not a number"), ("http://h:65536", "a port that is not a number"),
                         ("http://h:", "a port that is not a number"), ("http://h:8o", "a port that is not a number"), ("http://h:\u0668\u0660", "a port that is not a number"),
                         ("http://u:p@h", "its host part holds"), ("http://h/a?b", "its path holds"), ("http://h/a#b", "its path holds"), ("http://h/a b", "its path holds"),
                         ("http://h\\x", "its host part holds"), ("http://h/a\n", "its path holds"), ("http://[::1", "does not close it"), ("http://[::1]x", "that is not a port"),
                         ("http://[::g]", "a malformed IPv6 address"), ("http://a:1:2", "more than one ':'")):
            asked, refused = node_url(url)
            self.assertEqual((asked, refused.startswith("the node URL " + url + " "), why in refused), ("", True, True), (url, refused))
            with self.assertRaises(zbc.ToolError) as r:   # the library makes no request for it
                zbc.Client(url).node_info()
            self.assertEqual(r.exception.code, 2, url)
        info = json.dumps({"signing_version": 2, "genesis_hash": "ab" * 32})
        pay = ["send-zbc", "11" * 32, zbc.key_pair("22" * 32).address, "5", "--fee", "1000"]
        with tempfile.TemporaryDirectory() as folder:   # a folder that answers like a node, for a library that opens files
            (pathlib.Path(folder) / "api" / "v1" / "node").mkdir(parents=True)
            (pathlib.Path(folder) / "api" / "v1" / "node" / "info").write_text(info)
            with self.assertRaises(zbc.ToolError) as r:
                zbc.Client("file://" + folder).signing_rule()
            self.assertEqual(r.exception.code, 2)
            rc, out, err = run_cli(pay + ["--api", "file://" + folder])
            self.assertEqual((rc, json.loads(out)["error_class"]), (2, "usage"), out)
            self.assertIn("is neither http:// nor https://", json.loads(out)["error"])

        class Node(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_GET(self):
                data = info.encode() if self.path == "/prefix/api/v1/node/info" else b"{}"
                self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        server = HTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:   # a text without a scheme is a host, asked over http; the path is the API's prefix
            for url in ("127.0.0.1:%d/prefix", "HTTP://127.0.0.1:%d/prefix/", "http://127.0.0.1:%d/prefix"):
                self.assertEqual(zbc.Client(url % server.server_address[1]).signing_rule().genesis_hash, bytes.fromhex("ab" * 32), url)
        finally:
            server.shutdown(); server.server_close()

    def test_cli_messages(self):
        m = load("messages.json")
        for v in m["vectors"]:
            hexflag = ["--hex"] if v["hex_input"] else []
            msg = v["message_hex"] if v["hex_input"] else v["message"]
            genesis = ["--genesis", v["genesis_hash"]]
            rc, out, _ = run_cli(["sign-message", v["seed"], msg] + hexflag + genesis)
            self.assertEqual(rc, 0, out)
            j = json.loads(out)
            self.assertEqual((j["scheme"], j["genesis_hash"], j["signature"]), ("ZBC-MSG-v2", v["genesis_hash"], v["signature"]))
            rc, out, _ = run_cli(["verify-message", v["address"], msg, v["signature"]] + hexflag + genesis)
            j = json.loads(out)
            self.assertEqual((rc, j["valid"], j["scheme"], j["digest"]), (0, True, "ZBC-MSG-v2", v["digest"]))
        # sign-message needs the genesis: no node answers at the default --api, 'v1' is not a chain
        rc, out, _ = run_cli(["sign-message", m["vectors"][0]["seed"], "hello zoobc"])
        self.assertEqual(rc, 3, out)
        rc, out, _ = run_cli(["sign-message", m["vectors"][0]["seed"], "hello zoobc", "--genesis", "v1"])
        self.assertEqual((rc, json.loads(out)["error_class"]), (2, "usage"), out)
        accepted = time.time() < zbc.MESSAGE_SIGNING_V1_SUNSET   # v1 signatures verify until the sunset, never after it
        for v in m["legacy_v1"]:
            hexflag = ["--hex"] if v["hex_input"] else []
            msg = v["message_hex"] if v["hex_input"] else v["message"]
            for genesis in ([], ["--genesis", m["vectors"][0]["genesis_hash"]]):
                rc, out, _ = run_cli(["verify-message", v["address"], msg, v["signature"]] + hexflag + genesis)
                j = json.loads(out)
                if accepted:
                    self.assertEqual((rc, j["valid"], j["scheme"], j["digest"]), (0, True, "ZBC-MSG-v1 (accepted until 2026-12-01)", v["digest"]), v["message"])
                else:
                    self.assertEqual((rc, j["valid"]), (10, False), v["message"])
        for n in m["invalid"]:
            genesis = ["--genesis", n["genesis_hash"]] if n.get("genesis_hash") else []
            rc, out, _ = run_cli(["verify-message", n["address"], n["message"], n["signature"]] + genesis)
            self.assertEqual(rc, n["exit_code"], n["case"])
            self.assertEqual(json.loads(out)["error_class"], n["error_class"], n["case"])

    def test_cli_json_input_and_env_key(self):
        v = load("transactions.json")["vectors"][0]
        stdin = json.dumps({"sender_privkey": v["key"], "recipient": v["params"]["recipient"], "amount": v["params"]["amount"],
                            "fee": v["fee"], "timestamp": v["timestamp"], "offline": True})
        rc, out, err = run_cli(["send-zbc", "--json-input", "--genesis", v["genesis"]], stdin=stdin)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["transaction_hash"], v["expected"]["transaction_hash"])
        env = dict(ENV, ZBC_KEY=v["key"])
        for args in ([v["params"]["recipient"], v["params"]["amount"]], ["-", v["params"]["recipient"], v["params"]["amount"]]):
            rc, out, err = run_cli(["send-zbc"] + args + ["--timestamp", str(v["timestamp"]), "--genesis", v["genesis"], "--offline"], env=env)
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(json.loads(out)["transaction_hash"], v["expected"]["transaction_hash"])

    def test_encryption(self):
        d = load("encryption.json")
        for k in d["keys"]:
            self.assertEqual(zbc.ed25519_pk_to_x25519(bytes.fromhex(k["public_key"])).hex(), k["x25519_public_key"])
            self.assertEqual(zbc.ed25519_seed_to_x25519(bytes.fromhex(k["seed"])).hex(), k["x25519_secret_key"])
            self.assertEqual(zbc.x25519_base(bytes.fromhex(k["x25519_secret_key"])).hex(), k["x25519_public_key"])
        for s in d["sealed"]:
            f = zbc.seal(bytes.fromhex(s["plaintext_hex"]), bytes.fromhex(s["recipient_public_key"]), bytes.fromhex(s["ephemeral_secret_key"]))
            self.assertEqual(f.hex(), s["message_field"], s["name"])
            self.assertEqual(zbc.open_sealed(f, bytes.fromhex(s["recipient_seed"])).hex(), s["plaintext_hex"], s["name"])
        for s in d["samples"]:
            self.assertEqual(zbc.open_sealed(bytes.fromhex(s["message_field"]), bytes.fromhex(s["recipient_seed"])).hex(), s["plaintext_hex"], s["name"])
        for i in d["invalid"]:
            if all(c in "0123456789abcdef" for c in i["message_field"]):
                self.assertIsNone(zbc.open_sealed(bytes.fromhex(i["message_field"]), bytes.fromhex(i["recipient_seed"])), i["case"])
        kp = zbc.key_pair(d["keys"][0]["seed"])
        f = zbc.seal(b"round trip", kp.public_key)
        self.assertEqual(len(f), 10 + zbc.SEALED_OVERHEAD)
        self.assertEqual(zbc.open_sealed(f, kp.seed), b"round trip")

    def test_cli_encrypt_and_decrypt(self):
        d = load("encryption.json")
        s = d["samples"][0]
        rc, out, err = run_cli(["send-zbc", d["keys"][0]["seed"], s["recipient_address"], "1", "--message", s["plaintext"], "--encrypt", "--genesis", "v1", "--offline"])
        self.assertEqual(rc, 0, out + err)
        j = json.loads(out)
        self.assertEqual(j["message"], s["plaintext"])
        field = j["payload"]["message_hex"]
        self.assertTrue(field.startswith("5a424531") and len(field) == 2 * (len(s["plaintext"].encode()) + 52))
        rc, out, err = run_cli(["decrypt-message", s["recipient_seed"], field])
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["message"], s["plaintext"])
        for smp in d["samples"]:
            rc, out, _ = run_cli(["decrypt-message", smp["recipient_seed"], smp["message_field"]])
            self.assertEqual((rc, json.loads(out)["message_hex"]), (0, smp["plaintext_hex"]), smp["name"])
        for i in d["invalid"]:
            rc, out, _ = run_cli(["decrypt-message", i["recipient_seed"], i["message_field"]])
            self.assertEqual((rc, json.loads(out)["error_class"]), (i["exit_code"], i["error_class"]), i["case"])
        rc, out, _ = run_cli(["send-zbc", d["keys"][0]["seed"], "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "1", "--message", "x", "--encrypt", "--genesis", "v1", "--offline"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
