#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Run a port's zbc-cli on every case of spec/vectors/commands.json, against a stand-in node on this machine.

Compared with what the C++ tools did: the exit code, the error class, the words of a refusal where the case has them, the
named fields of the answer, what was sent to the node, byte for byte, and the routes a case says are never asked. Then voucher-create, whose keys are random: the QR
file against the transaction, and its name after each answer of the node. No run may print a private key.

    python3 scripts/check-commands-cli.py <command that starts zbc-cli> [arguments...]
"""
import json, re, struct, sys
from standin_node import ROOT, StandIn, hash_of, run_case, unsigned_of, zbc

D = json.loads((ROOT / "spec" / "vectors" / "commands.json").read_text())
SECRETS = [D["seeds"][k] for k in D["seeds"]]
REFUSED = "refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again"


def main():
    cli = sys.argv[1:]
    if not cli: sys.exit(__doc__)
    cases = D["vectors"]
    node, count, failed = StandIn(), 0, set()

    def expect(name, got, want, what):
        nonlocal count
        count += 1
        if got != want:
            failed.add(name); print("FAIL %s: %s\n  want %s\n  got  %s" % (name, what, json.dumps(want, ensure_ascii=False)[:600], json.dumps(got, ensure_ascii=False)[:600]))

    def answer(out):
        try: j = json.loads(out)
        except ValueError: return {"not JSON": out[:200]}
        return j if isinstance(j, dict) else {"not an object": j}

    def no_secret(name, *texts):
        shown = [s[:4] + "..." for s in SECRETS for t in texts if s in t.lower()]
        expect(name, shown, [], "a private key in the output")

    for c in cases:
        rc, out, err, left = run_case(node, cli, c)
        e, j, name = c["expected"], answer(out), c["case"]
        expect(name, rc, e["exit_code"], "exit code")
        expect(name, j.get("error_class"), e["error_class"], "error class")
        if "error" in e: expect(name, j.get("error"), e["error"], "the words")
        if "error_has" in e: expect(name, e["error_has"] in str(j.get("error")), True, "the words %r in %r" % (e["error_has"], j.get("error")))
        for k, x in e["output"].items(): expect(name, j.get(k), x, "field " + k)
        if "statuses" in e: expect(name, [t.get("status") for t in j.get("transactions", [])], e["statuses"], "the rows' status")
        if "posted" in e: expect(name, node.posted, e["posted"], "what was submitted")
        else: expect(name, len(node.posted), e["posted_count"], "how many were submitted")
        expect(name, node.deleted, e["deleted"], "what the node was asked to drop")
        expect(name, sorted(left), [], "files left behind")
        if "stderr_has" in c: expect(name, c["stderr_has"] in err, True, "the words %r on standard error" % c["stderr_has"])
        if "stderr_lacks" in c: expect(name, c["stderr_lacks"] in err, False, "the words %r on standard error" % c["stderr_lacks"])
        for text in c.get("output_excludes", []): expect(name, text.lower() in (out + err).lower(), False, "a text of %d characters that may be a key, repeated" % len(text))
        if "seconds_at_most" in c: expect(name, node.seconds <= c["seconds_at_most"], True, "ended within %d seconds (it took %.1f)" % (c["seconds_at_most"], node.seconds))
        if "seconds_at_least" in c: expect(name, node.seconds >= c["seconds_at_least"], True, "took at least %d seconds (it took %.1f)" % (c["seconds_at_least"], node.seconds))
        if "not_asked" in c: expect(name, [r for r in node.requests if any(r.split(" ", 1)[1].startswith(route) for route in c["not_asked"])], [], "requests that are never made")
        no_secret(name, out, err)

    # ---- voucher-create: commands.md 4.1
    key, genesis = D["seeds"]["sender"], D["genesis"]
    def create(name, token_id="0", args=(), post=None, offline=False, stay=None):
        case = {"args": ["voucher-create", key, "2", "10000000", "172800", token_id, "--qr-file", "{dir}/qr.txt", "--genesis", genesis, "--timestamp", "1700000000"] + list(args) + (["--offline"] if offline else [])}
        if not offline: case.update(node={}, post=post or [])
        rc, out, err, left = run_case(node, cli, case)
        j = answer(out)
        payload = j.get("payload") if offline else node.posted[0] if len(node.posted) == 1 else None
        expect(name, sorted(left), [stay], "the one file and its name")
        if sorted(left) != [stay] or not isinstance(payload, dict): expect(name, payload, "a payload", "one transaction"); return
        text, mode = left[stay]
        expect(name, mode, 0o600, "the file is its owner's only")
        rows = [r.split("\t") for r in text.split("\n")]
        expect(name, (len(rows), rows[-1]), (3, [""]), "two lines, each ended")
        entries, vouchers = b"", []
        for r in rows[:-1]:
            m = re.fullmatch(r"ZBCV1:([0-9A-F]{8}):([0-9A-F]{64})", r[0])
            expect(name, bool(m) and m.group(1).lower(), genesis[:8], "a line's QR text")
            if not m: return
            pub = zbc.key_pair(m.group(2).lower()).public_key
            expect(name, r[1:], ["10000000", pub.hex()], "a line's amount and claim key")
            entries += pub + struct.pack("<Q", 10000000); vouchers.append({"claim_key": pub.hex(), "amount": 10000000})
            expect(name, m.group(2).lower() in (out + err).lower(), False, "a claim key's seed in the output")
        expect(name, len({v["claim_key"] for v in vouchers}), 2, "two different keys")
        body = struct.pack("<IH", 172800, 2) + (struct.pack("<q", int(token_id)) if token_id != "0" else b"") + entries
        expect(name, payload["transaction_body_bytes"], body.hex(), "the body")
        expect(name, payload["transaction_type"], 63, "the type"); expect(name, payload["recipient_account_address"], "", "the recipient")
        sender = zbc.key_pair(key)
        digest = zbc.signing_digest(unsigned_of(payload), zbc.SigningContext.of(genesis))
        expect(name, zbc.ed25519_verify(digest, bytes.fromhex(payload["signature"]), sender.public_key), True, "the signature")
        expect(name, j.get("transaction_hash"), hash_of(payload), "the hash")
        expect(name, j.get("qr_file"), "{dir}/" + stay, "qr_file")
        no_secret(name, out, err)
        if rc == 0:
            for k, x in {"vouchers": vouchers, "token_id": token_id, "lifetime_blocks": 172800, "fee": payload["fee"]}.items(): expect(name, j.get(k), x, "field " + k)
        return rc, j, payload["fee"]
    for name, kw, stay, want in (
            ("voucher-create offline", {"offline": True}, "qr.txt.unconfirmed", (0, None, "unconfirmed", 10000000)),
            ("voucher-create of a token, a fee given is the whole fee", {"offline": True, "token_id": "-42", "args": ["--fee", "7"]}, "qr.txt.unconfirmed", (0, None, "unconfirmed", 7)),
            ("voucher-create accepted", {}, "qr.txt", (0, None, "accepted", 10000000)),
            ("voucher-create refused", {"post": [[400, "insufficient balance"]]}, "qr.txt.refused", (4, "insufficient_balance", REFUSED, 10000000)),
            ("voucher-create, a gateway did not forward it", {"post": [[403, "FORBIDDEN_PATH"]]}, "qr.txt.unconfirmed", (3, "node_unreachable", "unconfirmed", 10000000)),
            ("voucher-create, a 200 that names no transaction", {"post": [[200, "welcome"]]}, "qr.txt.unconfirmed", (6, "rejected", "unconfirmed", 10000000)),
            ("voucher-create, the node says nothing", {"post": [[500, "busy"]]}, "qr.txt.unconfirmed", (9, "node_busy", "unconfirmed", 10000000))):
        got = create(name, stay=stay, **kw)
        if got:
            rc, j, fee = got
            expect(name, [rc, j.get("error_class"), j.get("qr_file_state"), fee], list(want), "exit code, error class, qr_file_state, fee")
            expect(name, "qr_file_expires" in j, name.endswith("refused"), "qr_file_expires only when refused")
    node.close()
    print("%d checks, %d cases: %s" % (count, len(cases) + 7, "all passed" if not failed else "%d cases FAILED" % len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
