// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/** Every file in spec/vectors, run through the library and through the compiled zbc-cli. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, Server, Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeZbcAddress, encodeZbcAddress, parseAccount, parseAddress } from "../address.js";
import { ANSWER_LIMIT, Client, fetchTransport, judgePost, nodeUrl, noMachine, setDefaultTransport, Transport, TransportError, urlMayBeAKey } from "../api.js";
import { BodyContext, buildBody, encodeField, splitList, validateParam } from "../body.js";
import { feeOfSize, main, Options, parseArgs, readSecrets } from "../cli.js";
import { answeredHolder, batchBody, build, CUSTOM, namedFee, ofKinds, openVouchers, readBatch } from "../commands.js";
import { claimNotice, computeFields, customBody, REGISTRY_KEY_PROOF, registryKeyProofMessage } from "../custom.js";
import { decodePoint, SMALL_ORDER, sign as ed25519Sign, verify as ed25519Verify } from "../crypto/ed25519.js";
import { ed25519PublicKeyToX25519, ed25519SeedToX25519, x25519Base } from "../crypto/x25519.js";
import { openSealed, seal, SEALED_OVERHEAD } from "../encryption.js";
import { forgetTyped, longestHexRun, noteTyped, ToolError, withoutTypedKeys } from "../errors.js";
import { COMMAND_BY_NAME, COMMANDS, HELPERS } from "../generated/commands.js";
import { checkWalletNotice, runHelper } from "../helpers.js";
import { keyPairFromSeed, KeyPair, validateMnemonic, walletAccount } from "../keys.js";
import { MESSAGE_SIGNING_V1_SUNSET, signMessage, verifyMessage, verifyMessageDetailed } from "../message.js";
import { nodeTransport } from "../node-http.js";
import { checkLayout, checkNodeProof, claimNodeBody, isNodeCommand, isNodeKeyText, nodeArg, nodeKeyFromTyped, nodeKeyPair, nodeSign, ownershipMessage, readNodeProof,
         registerNodeBody, removeNodeBody, typedNodeKeys, typedNodeLayout, typedProofOfOwnership, updateNodeBody, writeNodeProof } from "../node-key.js";
import { ParamDef, TxDef } from "../spec.js";
import { approvalEscrowBody, escrowApprover, escrowBytes, EscrowTerms, sendZbcBody, SignedTransaction, signingContext, signTransaction, transactionHash, transactionId,
         unsignedBytes } from "../transaction.js";
import { ByteWriter, bytesToHex, concat, fromUtf8, hexToBytes, utf8 } from "../util/bytes.js";
import { parseJson, readJson, stringifyJson } from "../util/json.js";
import { strip, stripOf } from "../util/text.js";

setDefaultTransport(nodeTransport);
const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..", "..");
const V = join(root, "spec", "vectors");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Vec = Record<string, any>;
const load = (f: string): Vec => parseJson(readFileSync(join(V, f), "utf8")) as Vec;
const CLI = join(root, "ts", "dist", "cli.js");
const CLEARED = ["ZBC_KEY", "ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH", "ZBC_NODE_KEY", "ZBC_NEW_NODE_KEY", "ZBC_REGISTERED_KEY", "ZBC_VOUCHER", "ZBC_KNOWN_CHAINS"];
for (const name of CLEARED) delete process.env[name];
const ENV: Record<string, string> = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !CLEARED.includes(k) && v !== undefined)) as Record<string, string>;

/** JSON with sorted keys, so two payloads compare regardless of key order and of how a whole number is held. */
function canonical(v: unknown): string {
  const sort = (x: unknown): unknown => (Array.isArray(x) ? x.map(sort) : x && typeof x === "object" && !(x instanceof Uint8Array)
    ? Object.fromEntries(Object.keys(x as object).sort().map((k) => [k, sort((x as Vec)[k])])) : x);
  return stringifyJson(sort(v));
}
const hex = bytesToHex;
const def = (command: string): TxDef => {
  const d = COMMAND_BY_NAME.get(command);
  if (!d) throw new Error("no description of the command " + command);   // an unknown command fails, it is never skipped
  return d;
};

interface Run { rc: number; out: string; err: string }
/** Run the compiled zbc-cli as a process of its own. */
function runCli(args: string[], stdin?: string | null, env?: Record<string, string>): Promise<Run> {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [CLI, ...args], { env: env ?? ENV, cwd: join(root, "ts") });
    let out = "", err = "";
    p.stdout.setEncoding("utf8").on("data", (c) => { out += c; });
    p.stderr.setEncoding("utf8").on("data", (c) => { err += c; });
    p.on("error", reject);
    p.on("close", (rc) => resolve({ rc: rc ?? -1, out, err }));
    p.stdin.on("error", () => undefined);
    p.stdin.end(stdin ?? "");
  });
}
/** Run zbc-cli inside this process: what it wrote, both streams together, and its exit code. */
async function runMain(args: string[], stdin = ""): Promise<{ rc: number; said: string }> {
  let said = "";
  const rc = await main(args, { stdin, out: (t) => { said += t; }, err: (t) => { said += t; } });
  return { rc, said };
}
const answer = (text: string): Vec => {
  try { return JSON.parse(text) as Vec; } catch { throw new Error("the output is no JSON: " + text.slice(0, 300)); }
};

/** A stand-in node that answers each request with bytes the test chose, as they are: a length that is not the body's too. */
interface Reply { status: number; body: Uint8Array | string; declared?: number; location?: string }
interface StandIn { url: string; close: () => Promise<void> }
function standIn(handler: (method: string, path: string, body: Uint8Array) => Reply): Promise<StandIn> {
  const sockets = new Set<Socket>();
  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => undefined);   // the reader hung up after 4 MiB and a byte
    let got = Buffer.alloc(0), done = false;
    socket.on("data", (chunk) => {
      if (done) return;
      got = Buffer.concat([got, chunk]);
      const end = got.indexOf("\r\n\r\n");
      if (end < 0) return;
      const head = got.subarray(0, end).toString("latin1"), length = Number(/\r\ncontent-length: *([0-9]+)/i.exec(head)?.[1] ?? "0");
      if (got.length < end + 4 + length) return;
      done = true;
      const [method, path] = head.split("\r\n")[0].split(" ");
      const reply = handler(method, path, new Uint8Array(got.subarray(end + 4, end + 4 + length)));
      const body = typeof reply.body === "string" ? Buffer.from(reply.body, "utf8") : Buffer.from(reply.body);
      socket.write(`HTTP/1.1 ${reply.status} X\r\nContent-Type: application/json\r\n${reply.location ? `Location: ${reply.location}\r\n` : ""}Content-Length: ${reply.declared ?? body.length}\r\nConnection: close\r\n\r\n`);
      socket.end(body);   // then the connection closes: what the header names beyond the body never comes
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => {
    const address = server.address() as { port: number };
    resolve({ url: `http://127.0.0.1:${address.port}`, close: () => new Promise<void>((r) => { for (const s of sockets) s.destroy(); server.close(() => r()); }) });
  }));
}
/**
 * A test of what a transport must do, once for each of the two: the one on Node's http (the command line's) and the one on fetch
 * (a browser's, and the only one of js/zbc.js). `client` makes a Client on that transport; `commandLine` is true in one of the two
 * runs, for the part that runs zbc-cli, which has one transport only.
 */
const TRANSPORTS: [string, Transport][] = [["Node's http", nodeTransport], ["fetch", fetchTransport]];
function eachTransport(name: string, run: (client: (api: string) => Client, commandLine: boolean, transport: Transport) => Promise<void>): void {
  TRANSPORTS.forEach(([via, transport], i) => test(`${name} (${via})`, () => run((api) => new Client({ api, transport }), i === 0, transport)));
}
/** The hash a node names for a payload it was sent. */
function hashOf(p: Vec): string {
  const unsigned = unsignedBytes({ type: Number(p.transaction_type), timestamp: BigInt(p.timestamp), sender: hexToBytes(p.sender_account_address),
                                   recipient: hexToBytes(p.recipient_account_address), fee: BigInt(p.fee), body: hexToBytes(p.transaction_body_bytes), version: Number(p.version) });
  return hex(transactionHash(unsigned, hexToBytes(p.signature)));
}
async function refused(run: () => unknown, code: number, what: string): Promise<ToolError> {
  try { await run(); } catch (e) {
    assert.ok(e instanceof ToolError, `${what}: ${(e as Error).message}`);
    assert.equal(e.code, code, `${what}: ${e.message}`);
    return e;
  }
  throw new assert.AssertionError({ message: `${what}: taken, not refused` });
}

/** The parameters with the command's own options beside them, under their names with the two dashes, as the CLI passes them. */
function paramsOf(v: Vec): Record<string, string> {
  const p: Record<string, string> = { ...v.params };
  for (const [k, x] of Object.entries(v.options ?? {})) p["--" + k] = x === true ? "" : String(x);
  return p;
}
/** What a vector adds to the command line: the rules of its description stated as on, --chain, the command's own options. */
function optionArgs(v: Vec, d: TxDef): string[] {
  const args: string[] = [];
  for (const rule of d.rules ?? []) args.push("--rule", rule + "=on");
  if (v.chain) args.push("--chain", v.chain);
  for (const [k, x] of Object.entries(v.options ?? {})) { args.push("--" + k); if (x !== true) args.push(String(x)); }
  return args;
}
const senderOf = (v: Vec): KeyPair => (isNodeKeyText(v.key) ? nodeKeyPair(v.key) : keyPairFromSeed(v.key));

function envelope(v: Vec, body: Uint8Array, recipient: Uint8Array = new Uint8Array()): SignedTransaction {
  const d = def(v.command), sender = senderOf(v);
  if (d.recipient === "required") recipient = parseAccount(v.params.recipient, v.chain ?? "").bytes;
  else if (d.recipient.startsWith("from:")) recipient = parseAccount(v.params[d.recipient.slice(5)]).bytes;
  else assert.equal(d.recipient, "none", v.name + ": a recipient rule this suite does not know");
  let message: string = v.message ?? "";
  if (v.node_registry !== undefined && v.node_registry !== null) {   // claim-node: the registered owner, and the notice when the signer is someone else
    const text = v.params.node_privkey;
    const node = typedNodeLayout(v.command, v.params) ? nodeArg(text).hash : keyPairFromSeed(text).publicKey;
    ({ recipient, message } = claimNotice(v.node_registry, node, sender.accountBytes));
  }
  const escrow: EscrowTerms | null = v.escrow ? { approver: v.escrow.approver, commission: BigInt(v.escrow.commission ?? 0), timeout: BigInt(v.escrow.timeout ?? 0), instruction: v.escrow.instruction ?? "" } : null;
  return signTransaction({ type: v.type, timestamp: BigInt(v.timestamp), sender: sender.accountBytes, recipient, fee: BigInt(v.fee), body, escrow, message: utf8(message) }, sender, signingContext(v.genesis));
}
function checkSigned(v: Vec, signed: SignedTransaction): void {
  const e = v.expected;
  assert.equal(hex(signed.unsigned), e.unsigned_bytes, v.name + " unsigned");
  assert.equal(hex(signed.digest), e.digest, v.name + " digest");
  assert.equal(hex(signed.signature), e.signature, v.name + " signature");
  assert.equal(hex(signed.bytes), e.transaction_bytes, v.name + " bytes");
  assert.equal(hex(signed.hash), e.transaction_hash, v.name + " hash");
  assert.equal(canonical(signed.payload), canonical(e.payload), v.name + " payload");
}

test("keys", () => {
  const d = load("keys.json");
  for (const s of d.seeds) {
    const kp = keyPairFromSeed(s.seed);
    assert.deepEqual([hex(kp.publicKey), kp.address, kp.nodeAddress], [s.public_key, s.address, s.node_address]);
  }
  for (const w of d.wallets) {
    assert.ok(validateMnemonic(w.mnemonic));
    for (const a of w.accounts) {
      const acct = walletAccount(w.mnemonic, a.index, w.passphrase);
      assert.deepEqual([acct.path, hex(acct.seed), acct.address, acct.nodeAddress], [a.path, a.seed, a.address, a.node_address]);
    }
  }
});

test("addresses", () => {
  let valid = 0;
  for (const v of load("addresses.json").vectors) {
    if (v.valid) {
      const p = parseAddress(v.input, v.chain ?? "");
      assert.deepEqual([p.type, hex(p.bytes), p.typeName], [v.account_type, v.address_bytes, v.type_label], v.input);
      valid++;
    } else assert.throws(() => parseAddress(v.input, v.chain ?? ""), Error, v.input);
  }
  assert.ok(valid > 30);
  const a = "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I";
  assert.ok(decodeZbcAddress(a.toLowerCase().replace(/_/g, "-")));
  assert.equal(decodeZbcAddress(a.slice(0, -1) + "J"), null);
});

test("messages", () => {
  const m = load("messages.json");
  const before = MESSAGE_SIGNING_V1_SUNSET - 1, after = MESSAGE_SIGNING_V1_SUNSET;
  for (const v of m.vectors) {
    const msg = hexToBytes(v.message_hex);
    const s = signMessage(v.seed, msg, v.genesis_hash);
    assert.deepEqual([s.scheme, s.genesis_hash, s.address, s.public_key, s.digest, s.signature], ["ZBC-MSG-v2", v.genesis_hash, v.address, v.public_key, v.digest, v.signature]);
    assert.equal(verifyMessageDetailed(v.address, msg, v.signature, v.genesis_hash).scheme, "ZBC-MSG-v2");
    assert.ok(verifyMessage(v.address, msg, v.signature, v.genesis_hash, after), "v2 has no sunset");
    assert.equal(verifyMessage(v.address, msg, v.signature), false, "v2 never verifies without the genesis");
  }
  for (const v of m.legacy_v1) {
    const msg = hexToBytes(v.message_hex);
    const r = verifyMessageDetailed(v.address, msg, v.signature, m.vectors[0].genesis_hash, before);
    assert.deepEqual([r.valid, r.scheme, hex(r.digest)], [true, "ZBC-MSG-v1 (accepted until 2026-12-01)", v.digest], "v1 still passes with a genesis");
    assert.ok(verifyMessage(v.address, msg, v.signature, undefined, before), "v1 verifies without a genesis");
    assert.equal(verifyMessage(v.address, msg, v.signature, undefined, after), false, "v1 is refused after the sunset");
  }
  for (const n of m.invalid) assert.equal(verifyMessage(n.address, utf8(n.message), n.signature, n.genesis_hash), false, n.case);
});

test("core transactions", () => {
  for (const v of load("transactions.json").vectors) {
    assert.ok(v.command === "send-zbc" || v.command === "approve-escrow", v.name + ": a command this test does not know");
    const body = v.command === "send-zbc" ? sendZbcBody(BigInt(v.params.amount)) : approvalEscrowBody(Number(v.params.approval), hexToBytes(v.params.transaction_hash));
    assert.equal(hex(body), v.expected.body, v.name);
    checkSigned(v, envelope(v, body));
  }
});

test("all transaction types", async () => {
  let n = 0;
  for (const v of [...load("transactions-all.json").vectors, ...load("node-keys.json").transactions]) {
    const d = def(v.command), sender = senderOf(v), ctx = signingContext(v.genesis);
    let body: Uint8Array, recipient: Uint8Array = new Uint8Array();
    if (d.custom !== null && CUSTOM.includes(d.custom)) {
      const built = await build(d, paramsOf(v), sender, ctx, { chain: v.chain ?? "", messageBytes: utf8(v.message ?? "").length });
      assert.equal(built.type, v.type, v.name);
      body = built.body; recipient = built.recipient;
    } else if (d.custom === "multisig" || d.custom === "settle") {
      body = customBody({ def: d, params: paramsOf(v), sender, ctx, timestamp: BigInt(v.timestamp) }).body;
    } else {
      const referenceBlock = v.reference_block ? { hash: hexToBytes(v.reference_block.block_hash), height: Number(v.reference_block.height) } : undefined;
      const bc: BodyContext = { sender, files: Object.fromEntries(Object.entries(v.files ?? {}).map(([k, h]) => [k, hexToBytes(h as string)])), computed: {} };
      computeFields({ def: d, params: paramsOf(v), sender, ctx, timestamp: BigInt(v.timestamp), referenceBlock }, bc);
      body = buildBody(d, v.params, bc);
    }
    assert.equal(hex(body), v.expected.body, v.name);
    n++;
    // kept as committed (bare node keys, which the tools no longer build): its notice has the wording of the tools before 0.7.2, so
    // its body is compared and its envelope is not. node-keys.json has the claim with the notice of today.
    if (v.name === "claim-node/other-claimer") continue;
    checkSigned(v, envelope(v, body, recipient));
  }
  assert.ok(n > 100, `${n} vectors`);
});

test("every command has a vector", () => {
  const have = new Set<string>(["voucher-create"]);   // its keys are random: check-commands-cli.py
  for (const v of load("transactions-all.json").vectors) have.add(v.command);
  for (const v of load("node-keys.json").transactions) have.add(v.command);
  for (const c of load("commands.json").vectors) if (c.expected.exit_code === 0) have.add(c.args[0]);
  assert.deepEqual(COMMANDS.map((c) => c.command).filter((c) => !have.has(c)), []);
  assert.deepEqual([...HELPERS.keys()].filter((c) => !have.has(c)), []);
  assert.deepEqual([COMMANDS.length, HELPERS.size], [86, 10]);
});

test("node keys", () => {
  const d = load("node-keys.json"), c = d.context;
  const owner = hexToBytes(c.owner_account), block = { hash: hexToBytes(c.block_hash), height: Number(c.block_height) }, locked = BigInt(c.locked_balance);
  assert.equal(hex(ownershipMessage(owner, block)), c.proof_message);
  for (const k of d.keys) {
    const key = nodeKeyFromTyped(k.typed_key);
    assert.deepEqual([key.type, hex(key.key), hex(key.typed), hex(key.hash), key.name, String(key.id), hex(key.accountBytes)],
                     [k.type, k.key, k.typed_key, k.key_hash, k.name, String(k.node_id), k.node_account]);
  }
  for (const [k, other] of [[d.keys[0], d.keys[1]], [d.keys[1], d.keys[0]]]) {
    const key = nodeKeyFromTyped(k.typed_key), proof = hexToBytes(k.proof_of_ownership), b = k.bodies;
    assert.equal(hex(registerNodeBody(key, owner, locked, proof)), b.registration);
    assert.equal(hex(updateNodeBody(key.hash, locked, proof)), b.update_stake);
    assert.equal(hex(updateNodeBody(key.hash, locked, hexToBytes(other.proof_of_ownership), nodeKeyFromTyped(other.typed_key))), b.update_key_change);
    assert.equal(hex(removeNodeBody(key.hash)), b.removal);
    assert.equal(hex(claimNodeBody(key.hash, proof)), b.claim);
  }
  const node = nodeKeyPair(d.keys[0].secret_text);
  assert.equal(hex(node.nodeKey.typed), d.keys[0].typed_key);
  assert.equal(hex(typedProofOfOwnership(owner, node, block)), d.keys[0].proof_of_ownership);
  assert.equal(hex(node.signDigest!(hexToBytes(c.duty_digest))), d.keys[0].duty_signature);
  const s = d.signature;
  assert.equal(hex(nodeSign(s.domain, hexToBytes(s.message), nodeKeyPair(s.secret_text).seed)), s.typed_signature);
  for (const n of d.invalid.typed_keys) assert.throws(() => nodeKeyFromTyped(n.typed_key), Error, n.case);
  for (const n of d.invalid.secret_texts) assert.throws(() => nodeKeyPair(n.text), Error, n.case);
});

test("proof lines", async () => {
  const d = load("node-keys.json");
  for (const g of d.proof_lines) {
    const p = readNodeProof(g.line);
    assert.deepEqual([hex(p.key.typed), hex(p.message), hex(p.signature), p.blockHeight], [g.typed_key, g.message, g.signature, g.block_height], g.case);
    assert.equal(writeNodeProof(p.key, p.proof), g.line, g.case);
    assert.equal(hex(readNodeProof("  " + g.line + "\n").proof), hex(p.proof), g.case);
  }
  for (const n of d.invalid.proof_lines) assert.throws(() => readNodeProof(n.line), Error, n.case);
  assert.equal(d.proof_checks.length, 17);
  for (const c of d.proof_checks) {
    const p = readNodeProof(c.line);
    const check = (): void => checkNodeProof(p, hexToBytes(c.account), c.tip_height);
    if (c.exit_code) await refused(check, c.exit_code, c.case);
    else { check(); assert.equal(p.verifiedHere, c.proof_verified, c.case); }
  }
  // a public key or an R of small order: refused, whatever the equation says (S = 0 and R = the identity fit the identity key)
  assert.deepEqual([...SMALL_ORDER].sort(), [...d.small_order_points].sort());
  const one = hexToBytes(d.small_order_points[0]);
  assert.equal(ed25519Verify(utf8("any message"), concat(one, new Uint8Array(32)), one), false);
});

test("a point of small order is refused whatever its sign bit", () => {
  // signing.md 1a: the comparison leaves the top bit of the last byte out, so the list has ten encodings, two of them with x = 0 and
  // the sign bit set. A forged signature (R of small order, S = 0) under each is refused for two messages.
  const listed: string[] = load("node-keys.json").small_order_points;
  const ten = [...new Set(listed.flatMap((h) => [0, 0x80].map((bit) => h.slice(0, 62) + ((parseInt(h.slice(62), 16) & 0x7f) | bit).toString(16).padStart(2, "0"))))].sort();
  assert.equal(ten.length, 10);
  assert.deepEqual([...listed].sort(), ten);
  assert.ok(ten.includes("01" + "00".repeat(30) + "80"));
  assert.ok(ten.includes("ec" + "ff".repeat(31)));
  const taken: string[][] = [];
  let forged = 0;
  for (const key of ten) for (const r of ten) for (const message of ["pay me everything", "pay me nothing"]) {
    forged++;
    if (ed25519Verify(utf8(message), concat(hexToBytes(r), new Uint8Array(32)), hexToBytes(key))) taken.push([key, r, message]);
  }
  assert.equal(forged, 200);
  assert.deepEqual(taken, []);
  // a good key: an R of small order under it is refused too, and x = 0 with the sign bit set is no point at all
  const good = keyPairFromSeed("11".repeat(32)).publicKey;
  for (const r of ten) assert.equal(ed25519Verify(utf8("pay me everything"), concat(hexToBytes(r), new Uint8Array(32)), good), false, r);
  for (const h of ["01" + "00".repeat(30) + "80", "ec" + "ff".repeat(31)]) assert.throws(() => decodePoint(hexToBytes(h)), Error, h);
  // and a signature that is good stays good
  const seed = hexToBytes("11".repeat(32));
  assert.ok(ed25519Verify(utf8("pay me everything"), ed25519Sign(utf8("pay me everything"), seed), good));
});

test("key proofs", () => {
  const proofs = load("node-keys.json").key_proofs;
  assert.ok(proofs.length >= 2);
  for (const k of proofs) {
    const d = def(k.command), { tag } = REGISTRY_KEY_PROOF[k.command];
    assert.equal(tag, k.tag);
    const message = registryKeyProofMessage(tag, hexToBytes(k.genesis), hexToBytes(k.sender_account), hexToBytes(k.body_without_proof));
    assert.equal(hex(message), k.message, k.command);
    assert.equal(hex(ed25519Sign(message, hexToBytes(k.registered_seed))), k.key_proof, k.command);
    assert.equal(d.body[d.body.length - 1].name, "key_proof");
  }
});

test("chain layout", async () => {
  const d = load("node-keys.json");
  for (const c of d.chain_info) assert.equal(typedNodeKeys(c.info, c.fee_params), c.typed_node_keys, c.case);
  for (const c of d.layout_cases) {
    const check = (): void => checkLayout(def(c.command), c.params, c.typed_node_keys);
    assert.equal(isNodeCommand(c.command), c.node_command, c.case);
    if (c.refused) await refused(check, 2, c.case); else check();
  }
});

test("a node name is no account", () => {
  const d = load("node-keys.json"), words = /a node's (name|own account)/;
  for (const c of d.account_texts) {
    if (c.account) { assert.deepEqual(parseAccount(c.text, c.chain), parseAddress(c.text, c.chain), c.case); continue; }
    assert.throws(() => parseAccount(c.text, c.chain), words, c.case);
    assert.throws(() => escrowBytes({ approver: c.text, commission: 0, timeout: 1 }), words, c.case);
    assert.throws(() => escrowApprover({ approver: c.text, commission: 0, timeout: 1 }), words, c.case);
  }
  const sender = keyPairFromSeed("11".repeat(32)), ctx = signingContext(d.transactions[0].genesis);
  assert.ok(d.account_params.length > 0);
  for (const c of d.account_params) {
    const spec = def(c.command), p = c.params;
    assert.throws(() => validateParam(spec.params.find((x) => x.name === c.param)!, p[c.param]), (e: Error) => e instanceof ToolError && words.test(e.message), c.case);
    assert.throws(() => (spec.custom === "multisig" || spec.custom === "settle" ? customBody({ def: spec, params: p, sender, ctx, timestamp: 1n }) : buildBody(spec, p, { sender })), words, c.case);
  }
});

test("a price above the ceiling in the middle of a batch", async () => {
  const to = keyPairFromSeed("22".repeat(32)).address;
  const ask = (body: number, actions: number): string => `/api/v1/blockchain/estimate-fee?type=257&body_length=${body}&message_length=0&actions=${actions}`;
  const price: Record<string, string> = { [ask(1127, 25)]: "500000000", [ask(272, 6)]: "500000001" };
  const posted: Vec[] = [];
  // 25 lines at the ceiling are sent; the 6 lines after them (2 + 6 * 45 bytes) cost more than the ceiling
  const node = await standIn((method, path, body) => {
    if (method === "POST" && path === "/api/v1/transactions") {
      const p = readJson(fromUtf8(body)) as Vec;
      posted.push(p);
      return { status: 200, body: stringifyJson({ status: "staging", transaction_hash: hashOf(p) }) };
    }
    return path in price ? { status: 200, body: `{"minimum_fee": ${price[path]}}` } : { status: 404, body: '{"error": "not found"}' };
  });
  const dir = mkdtempSync(join(tmpdir(), "zbc-ts-"));
  try {
    writeFileSync(join(dir, "p"), (to + ",1\n").repeat(31));
    const { rc, out } = await runCli(["send-zbc-batch", "11".repeat(32), join(dir, "p"), "--genesis", "ab".repeat(32), "--api", node.url]);
    const j = answer(out);
    assert.deepEqual([rc, j.lines_sent, j.transactions.map((r: Vec) => r.status)], [2, 25, ["submitted", "not sent"]]);
    assert.deepEqual(posted.map((p) => String(p.fee)), ["500000000"]);
    assert.equal(j.transactions[0].transaction_hash, hashOf(posted[0]));
    assert.ok(j.transactions[1].error.includes("of 272 bytes, above the 5 ZBC"), j.transactions[1].error);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    await node.close();
  }
});

test("the price by size leaves the chain's own figures", async () => {
  const o = new Options(), sender = keyPairFromSeed("11".repeat(32));
  o.offline = true;
  let said = "";
  await main(["list"], { out: () => undefined, err: (t) => { said += t; } });   // what the next lines say goes to `said`
  const ask = (fee: bigint): Promise<bigint> => feeOfSize(1, o, null, sender, new Uint8Array(300), new Uint8Array(), 0n, null, fee, 0);
  assert.deepEqual([await ask(0n), await ask(7n)], [0n, 7n]);   // a duty's 0 stays; offline the default stays
  assert.ok(said.includes("so the default of 7 atomic units is assumed"), said);
  await main(["list"], { out: () => undefined });
});

test("the new node key is named", async () => {
  const words = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only";
  const t = load("node-keys.json").transactions.find((x: Vec) => x.command === "update-node" && (x.params.new_node_privkey ?? "").startsWith("ZBCNODE1:"));
  assert.ok(t, "the vector of a key change by proof line");
  const args = (...next: string[]): string[] => ["update-node", t.key, t.params.node_privkey, t.params.locked_balance, ...next, "--fee", String(t.fee), "--timestamp", String(t.timestamp),
                                                  "--genesis", t.genesis, "--offline"];
  const env = { ...ENV, ZBC_NEW_NODE_KEY: t.params.new_node_privkey };
  for (const a of [args(), args("")]) {
    const { rc, out } = await runCli(a, null, env);
    assert.deepEqual([rc, answer(out).error], [2, words]);
  }
  const { rc, out } = await runCli(args("@env"), null, env);   // named: the key change of the vector
  assert.deepEqual([rc, answer(out).transaction_hash], [0, t.expected.transaction_hash]);
  const required: ParamDef[] = [{ name: "node_privkey", kind: "privkey", env: "ZBC_NODE_KEY", required: true, help: "" }];
  const v: Record<string, string> = {};
  process.env.ZBC_NODE_KEY = "ed25519:" + "22".repeat(32);
  try { readSecrets(required, v); } finally { delete process.env.ZBC_NODE_KEY; }   // a required key still reads its variable when its place is empty
  assert.equal(v.node_privkey, "ed25519:" + "22".repeat(32));
});

test("a node account receives and approves nothing", async () => {
  const sender = keyPairFromSeed("11".repeat(32)), ctx = signingContext("ab".repeat(32)), to = keyPairFromSeed("22".repeat(32)).accountBytes;
  const node = concat(Uint8Array.of(0x11, 0, 0, 0), new Uint8Array(32).fill(1));
  const pay = { type: 1, timestamp: 1n, sender: sender.accountBytes, fee: 1n, body: sendZbcBody(1n) };
  assert.throws(() => signTransaction({ ...pay, recipient: to, escrow: { approver: "", commission: 0, timeout: 1, approverBytes: node } }, sender, ctx),
                (e: Error) => e.message === "a node's own account (type 17) approves no escrow");
  assert.throws(() => signTransaction({ ...pay, recipient: node }, sender, ctx), (e: Error) => e.message === "a node's own account (type 17) receives nothing: name its owner's account");
  assert.ok(signTransaction({ ...pay, recipient: to }, sender, ctx).hash.length === 32);
  const name = nodeKeyPair("ed25519:" + "22".repeat(32)).address;
  const e = await refused(() => readBatch("send-zbc-batch", "f", utf8(`# x\n${name},5\n`)), 2, "a node's name in a batch file");
  assert.match(e.message, /f line 2: a node's own account .type 17. receives nothing/);
});

test("claim notice refusals", () => {
  const v = load("transactions-all.json").vectors.find((x: Vec) => x.name === "claim-node/other-claimer");
  const node = keyPairFromSeed(v.params.node_privkey).publicKey, claimer = keyPairFromSeed(v.key).accountBytes;
  const noOwner = { nodes: v.node_registry.nodes.map((n: Vec) => ({ ...n, account_address: "" })) };
  assert.throws(() => claimNotice({ nodes: [] }, node, claimer), /not in the node's registry/);
  assert.throws(() => claimNotice(noOwner, node, claimer), /no owner account/);
  const said = claimNotice(v.node_registry, node, claimer).message;
  assert.ok(said.includes("It executes 40,320 blocks after the block that carries this claim"), said);
  assert.ok(claimNotice(v.node_registry, node, claimer, 1234567n).message.includes("It executes 1,234,567 blocks after"));
});

test("transaction id", () => {
  assert.equal(transactionId(hexToBytes("4ac2d11be8fe534bf2b2776fa7c1a3ece08e17f3b71e8d796545f5edde8b86fa")), 5427962248764179018n);
});

/** The command line of a recorded vector, without what selects the chain and the fee. */
function vectorArgs(v: Vec, d: TxDef, token = true): string[] {
  return [v.command, v.key, ...d.params.slice(1).filter((p) => !(token && v.command === "liquid-payment" && p.name === "token_id")).map((p) => String(v.params[p.name] ?? p.default ?? ""))];
}
const offlineVectors = (): Vec[] => [...load("transactions.json").vectors, ...load("transactions-all.json").vectors, ...load("node-keys.json").transactions]
  .filter((v) => { const d = def(v.command); return !d.needs_node && !d.params.some((p) => p.kind === "file"); });

test("cli offline reproduces every vector", async () => {
  let n = 0;
  for (const v of offlineVectors()) {
    const d = def(v.command);
    const args = [...vectorArgs(v, d), "--fee", String(v.fee), "--timestamp", String(v.timestamp), "--genesis", v.genesis, "--offline", ...optionArgs(v, d)];
    if (v.message) args.push("--message", v.message);
    if (v.escrow) {
      args.push("--escrow-approver", v.escrow.approver, "--escrow-commission", String(v.escrow.commission), "--escrow-timeout", String(v.escrow.timeout));
      if (v.escrow.instruction) args.push("--escrow-instruction", v.escrow.instruction);
    }
    if (v.command === "liquid-payment" && (v.params.token_id ?? "0") !== "0") args.push("--token", v.params.token_id);
    const { rc, out, err } = await runCli(args);
    assert.equal(rc, 0, `${v.name}: ${out}${err}`);
    const j = parseJson(out) as Vec;
    assert.equal(j.transaction_hash, v.expected.transaction_hash, v.name);
    assert.equal(j.unsigned_bytes, v.expected.unsigned_bytes, v.name);
    assert.equal(canonical(j.payload), canonical(v.expected.payload), v.name);
    n++;
  }
  assert.ok(n > 100, `${n} vectors`);
});

test("cli exit codes", async () => {
  const known = ["case", "args", "stdin", "env", "exit_code", "error_class", "success", "error_has", "output_excludes", "output_has", "stderr"];
  const cases = [...load("cli.json").vectors, ...load("node-keys.json").cli];
  assert.equal(load("cli.json").vectors.length, 164);
  for (const c of cases) {
    for (const k of Object.keys(c)) assert.ok(known.includes(k), `${c.case}: a member this suite does not compare: ${k}`);
    const { rc, out, err } = await runCli(c.args, c.stdin, c.env ? { ...ENV, ...c.env } : undefined);
    assert.equal(rc, c.exit_code, `${c.case}: ${out}${err}`);
    if (c.error_class) assert.equal(answer(out).error_class, c.error_class, c.case);
    if (typeof c.success === "boolean" && out.trim().startsWith("{")) assert.equal(answer(out).success, c.success, c.case);
    for (const [k, x] of Object.entries(c.output_has ?? {})) assert.equal(canonical((parseJson(out) as Vec)[k]), canonical(x), `${c.case}: ${k}`);
    if ("error_has" in c) assert.ok(String(answer(out).error).includes(c.error_has), `${c.case}: ${c.error_has} is not in: ${answer(out).error}`);
    if ("stderr" in c) assert.equal(err.split(/(?<=\n)/).filter((l) => !(l.startsWith("fee: ") && l.includes("assumed"))).join(""), c.stderr, c.case);
    for (const secret of c.output_excludes ?? []) assert.ok(!(out + err).includes(secret), `${c.case}: a private key is in the output`);
  }
});

test("no refusal repeats a typed key", async () => {
  // cli-contract.md 4: a key in the place of every argument of every recorded command, as an argument and inside --json-input, as
  // typed and in capitals with 0x. Whatever the tool then says, it does not say the key.
  const key = "3a7c".repeat(16);   // no key of the vectors
  let runs = 0, refusals = 0;
  for (const v of offlineVectors()) {
    const d = def(v.command);
    const names = d.params.slice(1).map((p) => p.name);
    const args = [...vectorArgs(v, d, false), "--fee", String(v.fee), "--timestamp", String(v.timestamp), "--genesis", v.genesis, "--offline", ...optionArgs(v, d)];
    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--offline" || args[i] === "--genesis" || args[i - 1] === "--genesis") continue;   // a genesis hash of 64 hex is one, and chain_genesis names it
      for (const typed of [key, "0x" + key.toUpperCase()]) {
        const { rc, said } = await runMain([...args.slice(0, i), typed, ...args.slice(i + 1)]);
        runs++;
        if (rc !== 0) { refusals++; assert.ok(!said.toLowerCase().includes(key), `${v.name}, argument ${i}: ${said}`); }
      }
    }
    const fields: Record<string, unknown> = {};
    [d.params[0].name, ...names].forEach((name, i) => { fields[name] = args[1 + i]; });
    fields.fee = String(v.fee); fields.timestamp = v.timestamp;
    for (const k of Object.keys(fields).slice(1)) {
      const { rc, said } = await runMain([v.command, "--json-input", "--genesis", v.genesis, "--offline", ...optionArgs(v, d)], stringifyJson({ ...fields, [k]: key }));
      runs++;
      if (rc !== 0) { refusals++; assert.ok(!said.toLowerCase().includes(key), `${v.name}, field ${k}: ${said}`); }
    }
  }
  assert.ok(refusals > 500, `${runs} runs, ${refusals} refusals`);
  // the rule itself: what was typed, what holds it and what it holds; a hash nobody typed stays
  forgetTyped();
  noteTyped("send-zbc", "0x" + key.toUpperCase(), "ab".repeat(23));
  assert.equal(withoutTypedKeys(`got: ${key}.`), "got: <64 hex characters, not repeated: they may be a key>.");
  assert.equal(withoutTypedKeys(`got: 00${key}ff`), "got: <68 hex characters, not repeated: they may be a key>");
  assert.equal(withoutTypedKeys("hash " + "cd".repeat(32) + " and " + "ab".repeat(23)), "hash " + "cd".repeat(32) + " and " + "ab".repeat(23));
  noteTyped("ef".repeat(40));
  assert.equal(withoutTypedKeys("part " + "ef".repeat(32)), "part <64 hex characters, not repeated: they may be a key>");
  forgetTyped();
});

test("a url that is nothing but hex names no machine", async () => {
  // cli-contract.md 2: 48 or more hex characters as the host, with or without a scheme, 0x, a port or a path, are a key in the wrong
  // place. The URL is refused before anything is looked up, also with --offline, and the refusal does not repeat it.
  const key = "3a7c".repeat(16);
  const urls: [string, number][] = [[key, 64], [`http://${key}:8080/api`, 64], ["HTTPS://0X" + key.toUpperCase(), 66], [key.slice(0, 48), 48], [`http://[${key.slice(0, 48)}]:80`, 48], ["0x" + key.slice(0, 48), 50]];
  for (const [url, n] of urls) {
    assert.deepEqual(nodeUrl(url), { url: "", refused: `the node URL is refused: it is nothing but ${n} hex characters, which names no machine. They are not repeated: they may be ` +
                                                        "a key given in the wrong place. Nothing was asked of it" }, url);
    assert.equal(noMachine(n), nodeUrl(url).refused);
    assert.ok(urlMayBeAKey(url), url);
    const e = await refused(() => new Client(url).nodeInfo(), 2, url);
    assert.ok(!e.message.toLowerCase().includes(key.slice(0, 40)), url);
  }
  // a host like another, or refused for another reason
  for (const url of [key.slice(0, 47), "0x" + key.slice(0, 47), key + ".example.org", `http://node-${key}:8080`, "ftp://" + key, key + "g"]) assert.equal(urlMayBeAKey(url), false, url);
  assert.equal(nodeUrl(key.slice(0, 47)).url, "http://" + key.slice(0, 47));
  const to = keyPairFromSeed("22".repeat(32)).address;
  const pay = ["send-zbc", "11".repeat(32), to, "1", "--genesis", "ab".repeat(32)];
  for (const args of [["--api", key], ["--api", key, "--offline"], ["1000", key], ["--api", `http://0x${key}:8080/x`, "--offline"]]) {
    const { rc, out, err } = await runCli([...pay, ...args]);
    assert.deepEqual([rc, answer(out).error_class, (out + err).includes(key)], [2, "usage", false], args.join(" "));
  }
  let r = await runCli([...pay, "--offline"], null, { ...ENV, ZBC_API: key });
  assert.deepEqual([r.rc, (r.out + r.err).includes(key)], [2, false]);
  r = await runCli(["send-zbc", "--json-input", "--genesis", "ab".repeat(32), "--offline"], JSON.stringify({ sender_privkey: "11".repeat(32), recipient: to, amount: "1", api_url: key }));
  assert.deepEqual([r.rc, (r.out + r.err).includes(key)], [2, false]);
  r = await runCli([...pay, "--offline", "--api", "ftp://nowhere"]);   // --offline: nothing else of the URL is looked at
  assert.equal(r.rc, 0);
  // the place of the hex test: after the scheme's and the characters', before the port's. A URL the tests before it refuse is
  // refused in their words when a node is asked, and is not looked at with --offline, a key in it or not
  assert.ok(urlMayBeAKey(key + ":99999"));
  for (const [url, words] of [["ftp://" + key, "is neither http:// nor https://"], [key + "/a b", "its path holds"], ["u@" + key, "its host part holds"], ["[" + key, "does not close it"]]) {
    assert.ok(nodeUrl(url).refused.includes(words), url);
    assert.equal(urlMayBeAKey(url), false, url);
    r = await runCli([...pay, "--api", url]);
    assert.deepEqual([r.rc, answer(r.out).error.includes(words), (r.out + r.err).includes(key)], [2, true, false], url);
    r = await runCli([...pay, "--api", url, "--offline"]);
    assert.deepEqual([r.rc, (r.out + r.err).includes(key)], [0, false], url);
  }
});

test("a multisig names what the second signer gives", async () => {
  // api.md 3c: with no inner fee given and no price named, 10000000 is signed and standard error says that it is assumed, offline
  // too. The answer names inner_fee and inner_timestamp; a second signer who gives both again signs the same inner transaction.
  const one = keyPairFromSeed("11".repeat(32)), two = keyPairFromSeed("22".repeat(32));
  const tail = ["--fee", "7000000", "--timestamp", "1700000123", "--genesis", "ab".repeat(32), "--rule", "multisig_participant_tag=on", "--offline"];
  let r = await runCli(["multisig", "11".repeat(32), one.address + "," + two.address, "2", "0", "11".repeat(32), two.address, "1000", ...tail]);
  const first = answer(r.out);
  assert.deepEqual([r.rc, first.inner_fee, first.inner_timestamp], [0, 10000000, 1700000123]);
  assert.equal(r.err, "inner fee: none was given and no node is asked (--offline), so 10000000 atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: " +
                      "ask a node GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 and give it as inner_fee.\n");
  r = await runCli(["multisig", "22".repeat(32), one.address + "," + two.address, "2", "0", "22".repeat(32), two.address, "1000", String(first.inner_fee), ...tail]);
  const second = answer(r.out);
  assert.deepEqual([r.rc, r.err], [0, ""]);
  const same = ["inner_tx_hash", "inner_fee", "inner_timestamp", "participant_digest"];
  assert.deepEqual(same.map((k) => second[k]), same.map((k) => first[k]));
  assert.ok(first.participant_digest && first.digest_form === "participant");
  assert.notEqual(second.transaction_hash, first.transaction_hash);
});

test("the signing version is read at its full width", async () => {
  // api.md 1: a whole number of 2 or more that fits 64 bits. A number that is 2 only when cut to 32 bits is no 2, none below 0 is
  // one, and one that fits no 64 bits is no whole number of a node. It is read from the text: 2.0 and 1e1 are no whole numbers.
  const g = "ab".repeat(32);
  let info = "";
  const node = await standIn(() => ({ status: 200, body: info }));
  try {
    const client = new Client(node.url);
    for (const version of ["2", "3", String(2n ** 32n + 1n), String(2n ** 32n + 2n), String(2n ** 63n), String(2n ** 64n - 1n)]) {
      info = `{"signing_version": ${version}, "genesis_hash": "${g}"}`;
      const ctx = await client.signingRule();
      assert.ok(ctx.version === 2 && hex(ctx.genesisHash) === g, version);
    }
    for (const version of ["-1", String(2n - 2n ** 32n), "0", "1", String(2n ** 64n), String(2n ** 70n), "2.0", "1e1", "2E0", "2.5", "\"2\"", "true", "null", "[2]", "20e-1", "2.0e0"]) {
      info = `{"signing_version": ${version}, "genesis_hash": "${g}"}`;
      const e = await refused(() => client.signingRule(), 3, version);
      assert.ok(e.message.includes("does not name a chain to sign for"), version);
    }
    // the same of a value a caller hands over as a number of the language: only a whole number at its full width counts
    for (const version of [2, 2.5, "2", true, null, [2n]]) {
      client.nodeInfo = async () => ({ signing_version: version as never, genesis_hash: g });
      await refused(() => client.signingRule(), 3, String(version));
    }
    client.nodeInfo = async () => ({ signing_version: 2n, genesis_hash: g });
    assert.equal((await client.signingRule()).version, 2);
  } finally { await node.close(); }
});

test("the time-out of the environment", () => {
  // cli-contract.md 2: ZBC_TIMEOUT is the default of --timeout when it is digits only and from 1 to 86400; anything else is not used
  // and is no error; what is typed wins, a typed 20 too.
  const cases: [string, number][] = [["1", 1], ["86400", 86400], ["007", 7], ["abc", 20], ["12abc", 20], ["0", 20], ["86401", 20], ["-5", 20], [" 5", 20], ["+5", 20], ["+1", 20], ["5\n", 20],
                                     ["", 20], ["\u0665", 20], ["99999999999999999999", 20], ["0000000000000000007", 7], ["1e3", 20], ["0x10", 20]];
  try {
    for (const [value, want] of cases) {
      process.env.ZBC_TIMEOUT = value;
      assert.equal(parseArgs([]).o.timeout, want, JSON.stringify(value));
      assert.equal(parseArgs(["--timeout", "20"]).o.timeout, 20, JSON.stringify(value));
      assert.equal(parseArgs(["--timeout-seconds", "3"]).o.timeout, 3, JSON.stringify(value));
    }
  } finally { delete process.env.ZBC_TIMEOUT; }
});

test("what may be a key", async () => {
  // cli-contract.md 4, the two limits: 48 hex characters in a row, and a whole value of 60 to 130 characters that is hex but for one
  // or two of them. What the environment gives the tool counts as typed.
  const named = (n: number): string => `<${n} hex characters, not repeated: they may be a key>`, whole = (n: number): string => `<${n} characters, not repeated: they may be a key>`;
  const run = "3a7c".repeat(12);
  const slip = "11".repeat(15) + "1O" + "11".repeat(16);   // a key with 'O' for a digit in its middle: no 48 hex characters in a row
  try {
    forgetTyped();
    const short = run.slice(0, 47).replace(/3/g, "5");
    noteTyped(run, short);
    assert.equal(withoutTypedKeys("got: " + run.toUpperCase()), "got: " + named(48));
    assert.equal(withoutTypedKeys("got: " + short), "got: " + short);   // 47: shown
    forgetTyped();
    const wrapped = slip.slice(0, 30) + "\n" + slip.slice(30);
    for (const [typed, said] of [[slip, slip], ["0x" + slip, "0x" + slip], ["--fee=" + slip, slip], [`{"amount": "${slip}"}`, slip], [wrapped, wrapped], ["--" + slip, slip],
                                 [slip.slice(0, 60), slip.slice(0, 60)], [slip + "ab".repeat(33), slip + "ab".repeat(33)]]) {
      noteTyped(typed);
      assert.equal(withoutTypedKeys(`got: ${said.toUpperCase()}.`), `got: ${whole(said.length)}.`, typed);
      forgetTyped();
    }
    // a letter that becomes two in lower case: as it was typed, and as a host is named
    const dotted = slip.replace("O", "\u0130");
    noteTyped(dotted);
    assert.equal(withoutTypedKeys(`got: ${dotted}.`), `got: ${whole(64)}.`);
    assert.equal(withoutTypedKeys(`got: ${dotted.toLowerCase()}.`), `got: ${whole(65)}.`);
    forgetTyped();
    // no key with a slip: too short, too long, three characters that are no hex, or all of it hex (the run's limit then)
    for (const typed of [slip.slice(0, 59), ["1".repeat(43), "1".repeat(43), "1".repeat(43)].join("O"), slip.slice(0, 20) + "xyz" + slip.slice(23), "11".repeat(23) + "1"]) {
      noteTyped(typed);
      assert.equal(withoutTypedKeys(`got: ${typed}.`), `got: ${typed}.`, typed);
      forgetTyped();
    }
    // a hash nobody typed stays, whatever was typed beside it
    noteTyped(slip);
    assert.equal(withoutTypedKeys("hash " + "cd".repeat(32)), "hash " + "cd".repeat(32));
  } finally { forgetTyped(); }
  // the environment's values the tool reads: a refusal that quotes one does not repeat it
  const key = "3a7c".repeat(16), genesis = ["--genesis", "ab".repeat(32)];
  const cases: [string, string, string[]][] = [["ZBC_API", "ftp://" + key, genesis], ["ZBC_API", `http://${key}.example:99999`, genesis], ["ZOOBC_GENESIS_HASH", key + "zz", ["--offline"]],
                                               ["ZOOBC_GENESIS_HASH", slip, ["--offline"]]];
  for (const [name, value, args] of cases) {
    const { rc, out, err } = await runCli(["send-zbc", "11".repeat(32), keyPairFromSeed("22".repeat(32)).address, "1", "--fee", "1000", ...args], null, { ...ENV, [name]: value });
    assert.equal(rc, 2, `${name} ${value}: ${out}`);
    assert.ok(!(out + err).includes(key), name);
    assert.ok(!(out + err).includes(slip), name);
  }
});

test("a line of a batch file repeats no key", async () => {
  // commands.md 3: a line of the file counts as typed. A key in any column, whole, cut short or with a wrong character, is named by
  // its line and its place and not shown: by the command, and by the library's reader on its own.
  const to = keyPairFromSeed("22".repeat(32)).address, key = "3a7c".repeat(16);
  const slip = "11".repeat(15) + "1O" + "11".repeat(16);
  const good: Record<string, string> = { "send-zbc-batch": `${to},1\n`, "transfer-token-batch": `42,${to},1\n` };
  let runs = 0;
  const dir = mkdtempSync(join(tmpdir(), "zbc-ts-"));
  try {
    for (const bad of [key, key.slice(0, 48), slip, key.toUpperCase()]) {
      for (const [command, line] of [["send-zbc-batch", `${bad},2`], ["send-zbc-batch", `${to},${bad}`], ["transfer-token-batch", `42,${bad},2`], ["transfer-token-batch", `${bad},${to},2`],
                                     ["transfer-token-batch", `42,${to},${bad}`]]) {
        const text = good[command] + line + "\n", path = join(dir, "pay.csv");
        writeFileSync(path, text);
        const { rc, out, err } = await runCli([command, "11".repeat(32), path, "--genesis", "ab".repeat(32), "--offline"]);
        assert.equal(rc, 2, `${command}: ${out}`);
        assert.ok(out.includes("pay.csv line 2: "), out);
        assert.ok(!(out + err).toLowerCase().includes(bad.toLowerCase()), `${command}: ${out}`);
        forgetTyped();
        const e = await refused(() => readBatch(command, "pay.csv", utf8(text)), 2, command);
        assert.ok(!e.message.toLowerCase().includes(bad.toLowerCase()), `${command}: ${e.message}`);
        forgetTyped();
        runs++;
      }
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
  assert.equal(runs, 20);
});

test("cancel at a gateway names the way out", async () => {
  // commands.md 12.6: a 405 is a gateway's answer; the hint is in the JSON, and with --verbose on standard error.
  const gateway = await standIn(() => ({ status: 405, body: '{"error": "Method Not Allowed"}' }));
  try {
    const args = ["cancel-pending", "11".repeat(32), "ab".repeat(32), "--genesis", "cd".repeat(32), "--timestamp", "1700000000", "--api", gateway.url];
    let r = await runCli(args);
    assert.deepEqual([r.rc, answer(r.out).http_code, r.err], [6, 405, ""]);
    assert.ok(answer(r.out).hint.startsWith("this address takes no cancel (a gateway passes only GET and POST): give the API of the node"));
    r = await runCli([...args, "--verbose"]);
    assert.equal(r.rc, 6);
    assert.equal(r.err, "Hint: this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080\n");
  } finally { await gateway.close(); }
});

test("a number is digits only", async () => {
  // cli-contract.md 7: a port refuses a plus sign before a number and a space around it. The C++ tools take both, so these are no
  // cases of cli.json; a number that is no number in --json-input is a usage error, never an internal one.
  const off = ["--genesis", "ab".repeat(32), "--timestamp", "1700000000", "--offline"];
  const seed = "11".repeat(32), to = keyPairFromSeed("22".repeat(32)).address;
  const held = ["--escrow-approver", to, "--escrow-timeout"];
  const usage = async (args: string[], stdin: string | null, what: string): Promise<void> => {
    const { rc, out } = await runCli(args, stdin);
    assert.deepEqual([rc, answer(out).error_class], [2, "usage"], `${what}: ${out}`);
  };
  for (const args of [["send-zbc", seed, to, "5", "--fee", "+5"], ["send-zbc", seed, to, "5", "--fee", " 5"], ["send-zbc", seed, to, "5", "--fee", "5 "], ["send-zbc", seed, to, "+5"],
                      ["send-zbc", seed, to, " 5 "], ["send-zbc", seed, to, "5", "+7"], ["send-zbc", seed, to, "5", " 7"], ["mint-token", seed, "+7", "1"], ["mint-token", seed, " -7", "1"],
                      ["send-zbc", seed, to, "5", ...held, "+1800000000"], ["send-zbc", seed, to, "5", ...held, "1800000000", "--escrow-commission", " 1"]])
    await usage([...args, ...off], null, JSON.stringify(args.slice(3)));
  const js = { sender_privkey: seed, recipient: to, amount: "5" }, esc = { approver: to, timeout: 1800000000 };
  const texts = [{ fee: "+5" }, { fee: " 5" }, { amount: " 5" }, { amount: "+5" }, { timestamp: "+1700000000" }, { escrow: { ...esc, timeout: "+1800000000" } }, { escrow: { ...esc, timeout: " 1800000000" } },
                 { escrow: { ...esc, commission: "7 " } }, { escrow: { ...esc, commission: "" } }].map((more) => JSON.stringify({ ...js, ...more }));
  texts.push(`{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "5", "escrow": {"approver": "${to}", "timeout": 1e9}}`);   // a number that is no whole number as it is written
  texts.push(`{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "5", "fee": 5.0}`, `{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "5", "timestamp": 17e8}`);
  for (const text of texts) await usage(["send-zbc", "--json-input", ...off], text, text);
  // The digits are 0 to 9 and a line end is a space like any other: a pattern's \d also takes the digits of other scripts, and its $
  // stands before a last line end too. The C++ tools refuse these forms (cases "a number in ..." of cli.json have three of them).
  let refusedRuns = 0;
  for (const form of ["\u0661\u0662", "\uff11\uff12", "7\n", "\n7", "7\r"]) {
    const runs: [string[], string | null][] = [[["send-zbc", seed, to, form], null], [["send-zbc", seed, to, "5", "--fee", form], null], [["send-zbc", seed, to, "5", form], null],
      [["send-zbc", seed, to, "5", "--timeout", form], null], [["send-zbc", seed, to, "5", ...held, form], null],
      [["send-zbc", seed, to, "5", ...held, "1800000000", "--escrow-commission", form], null], [["mint-token", seed, form, "1"], null], [["mint-token", seed, "7", form], null],
      [["set-split-policy", seed, to + "=" + form], null]];
    for (const more of [{ fee: form }, { amount: form }, { timestamp: form }, { escrow: { ...esc, timeout: form } }, { escrow: { ...esc, commission: form } }])
      runs.push([["send-zbc", "--json-input"], JSON.stringify({ ...js, ...more })]);
    for (const [args, stdin] of runs) {
      await usage([...args, ...off], stdin, `${args[0]} ${JSON.stringify(form)} ${stdin ? "json" : ""}`);
      refusedRuns++;
    }
    await usage(["send-zbc", seed, to, "5", "--timestamp", form, "--genesis", "ab".repeat(32), "--offline"], null, "--timestamp " + JSON.stringify(form));
  }
  assert.equal(refusedRuns, 70);
  for (const form of ["\u0661\u0662", "\uff11\uff12"]) await refused(() => readBatch("send-zbc-batch", "pay.csv", utf8(`${to},${form}\n`)), 2, "a line of a batch");
  // the same of a key: 63 hex characters and a line end are no 64
  for (const bad of ["ab".repeat(31) + "a\n", "ab".repeat(31) + "\na"]) await usage(["send-zbc", bad, to, "5", ...off], null, "a key that ends in a line end");
  const taken: [string[], string | null][] = [[["send-zbc", seed, to, "5", "7"], null], [["mint-token", seed, "-7", "1", "--fee", "0"], null],
    [["send-zbc", "--json-input"], JSON.stringify({ ...js, fee: "7", escrow: { ...esc, timeout: "1800000000", commission: 0 } })]];
  for (const [args, stdin] of taken) {
    const { rc, out } = await runCli([...args, ...off], stdin);
    assert.equal(rc, 0, out);
  }
});

eachTransport("an answer of a node is read up to 4 MiB", async (client, commandLine, transport) => {
  // api.md: an answer is read up to 4 MiB; a longer one is an error of its own, exit 3, whatever the route and the status.
  assert.equal(ANSWER_LIMIT, 4 * 1024 * 1024);
  const info = utf8(JSON.stringify({ signing_version: 2, genesis_hash: "ab".repeat(32) }));
  const sizes: Record<string, [number, number]> = { "/exact/api/v1/node/info": [200, ANSWER_LIMIT], "/long/api/v1/node/info": [200, ANSWER_LIMIT + 1],
    "/refusal/api/v1/node/info": [500, ANSWER_LIMIT + 1], "/long/api/v1/blockchain/estimate-fee": [200, ANSWER_LIMIT + 1] };
  const node = await standIn((_method, path) => {
    const [status, size] = sizes[path.split("?")[0]] ?? [404, 2];
    if (size <= info.length) return { status, body: "{}" };
    const body = new Uint8Array(size).fill(32);
    body.set(info);
    return { status, body };
  });
  try {
    const exact = await client(node.url + "/exact").signingRule();
    assert.ok(exact.version === 2 && hex(exact.genesisHash) === "ab".repeat(32));
    for (const prefix of ["/long", "/refusal"]) {
      const e = await refused(() => client(node.url + prefix).signingRule(), 3, prefix);
      assert.ok(e.message.includes("longer than 4 MiB"), e.message);
    }
    assert.equal(await client(node.url + "/long").estimateFee({ type: 1, body_length: 8, message_length: 0 }), null);   // no answer: the default fee
    if (commandLine) {
      const { rc, out } = await runCli(["send-zbc", "11".repeat(32), keyPairFromSeed("22".repeat(32)).address, "5", "--fee", "1000", "--api", node.url + "/long"]);
      const j = answer(out);
      assert.deepEqual([rc, j.exit_code, j.error_class], [3, 3, "node_unreachable"], out);
      assert.ok(j.error.includes("longer than 4 MiB"), j.error);
    }
  } finally { await node.close(); }
  // and what stands after the 4 MiB and a byte is not read: a body of 64 MiB is left where it is, and the connection is closed
  const most = 64 * 1024 * 1024, piece = Buffer.alloc(1024 * 1024, 32);
  let written = 0, wroteAll = false;
  const endless = createServer((socket) => {
    socket.on("error", () => undefined);
    socket.once("data", () => {
      socket.write(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${most}\r\nConnection: close\r\n\r\n`);
      const more = (): void => {
        while (written < most && !socket.destroyed) { written += piece.length; if (!socket.write(piece)) { socket.once("drain", more); return; } }
        if (written >= most && !socket.destroyed) { wroteAll = true; socket.end(); }
      };
      more();
    });
  });
  await new Promise<void>((r) => endless.listen(0, "127.0.0.1", () => r()));
  try {
    const got = await transport("GET", `http://127.0.0.1:${(endless.address() as { port: number }).port}/api/v1/node/info`, {}, null, 20000, ANSWER_LIMIT);
    assert.deepEqual([got.status, got.raw.length], [200, ANSWER_LIMIT + 1]);
    await new Promise<void>((r) => setTimeout(r, 300));   // time for a reader that did not stop to go on
    assert.equal(wroteAll, false, `${written} bytes were taken from the node`);
  } finally { await new Promise<void>((r) => endless.close(() => r())); }
  if (!commandLine) return;
  // --timeout bounds each wait on the node, not the whole call: the help says so
  const { out } = await runCli(["send-zbc", "--help"]);
  assert.ok(out.includes("Bound for each wait on the node"));
  assert.ok(!out.includes("Bound for each HTTP call"));
});

eachTransport("an answer cut short is no answer", async (client, commandLine) => {
  // api.md: an answer that ends before the length its header names was not received: exit 3, whatever part of it arrived and whether
  // that part can be read as JSON. For the chain: nothing is signed. For the price: no answer. For a submission: unknown.
  const info = JSON.stringify({ signing_version: 2, genesis_hash: "ab".repeat(32) });
  const price = '{"minimum_fee": 5200000}', taken = '{"status": "staging"}';
  const posted: Vec[] = [];
  const node = await standIn((method, path, body) => {
    const cut = path.split("/")[1], route = path.split("?")[0].split("/").slice(2).join("/");
    if (method === "POST") posted.push(body.length ? JSON.parse(fromUtf8(body)) as Vec : {});
    const routes: Record<string, [number, string, boolean]> = { "api/v1/node/info": [200, info, cut === "cutinfo"], "api/v1/blockchain/estimate-fee": [200, price, cut === "cutprice"],
      "api/v1/transactions": [cut === "cut500" ? 500 : 200, taken, cut === "cutpost" || cut === "cut500"] };
    let [status, data, short] = routes[route] ?? [404, "{}", false];
    if (cut === "empty204") { status = 204; data = ""; short = true; }   // an answer that has no body by its status: a length in its header names nothing that is owed
    return { status, body: data, declared: utf8(data).length + (short ? 40 : 0) };   // 40 bytes never come
  });
  try {
    const url = node.url, ask = { type: 1, body_length: 8, message_length: 0 };
    assert.equal(hex(((await client(url + "/whole").signingRule()) as { genesisHash: Uint8Array }).genesisHash), "ab".repeat(32));
    assert.equal(await client(url + "/whole").estimateFee(ask), 5200000n);
    await refused(() => client(url + "/cutinfo").signingRule(), 3, "node/info cut short");
    assert.equal(await client(url + "/cutprice").estimateFee(ask), null);   // no answer: the default fee
    for (const cut of ["cutpost", "cut500"]) {
      const e = await refused(() => client(url + "/" + cut).submit({}), 3, cut);
      assert.equal(e.extra.outcome ?? "unknown", "unknown", cut);
    }
    assert.deepEqual(await client(url + "/empty204").submit({}), { status: 204, body: "" });
    if (!commandLine) return;
    posted.length = 0;
    const pay = ["send-zbc", "11".repeat(32), keyPairFromSeed("22".repeat(32)).address, "5"];
    let r = await runCli([...pay, "--fee", "1000", "--api", url + "/cutinfo"]);
    assert.deepEqual([r.rc, answer(r.out).error_class, posted.length], [3, "node_unreachable", 0], r.out);
    r = await runCli([...pay, "--api", url + "/cutprice", "--genesis", "ab".repeat(32), "--timestamp", "1700000000"]);
    assert.deepEqual([r.rc, posted.length && posted[posted.length - 1].fee], [6, 5000000], r.out);   // the default; this stand-in names no hash, so exit 6
    assert.ok(!r.err.includes("the node names"));
    for (const cut of ["cutpost", "cut500"]) {
      r = await runCli([...pay, "--fee", "1000", "--api", url + "/" + cut]);
      const j = answer(r.out);
      assert.deepEqual([r.rc, j.error_class, j.outcome], [3, "node_unreachable", "unknown"], r.out);
      assert.ok(/^[0-9a-f]{64}$/.test(j.transaction_hash) && /^[0-9a-f]+$/.test(j.transaction_bytes), r.out);
    }
  } finally { await node.close(); }
});

eachTransport("an answer that is no JSON is no answer of a node", async (client, commandLine) => {
  // api.md: NaN, Infinity and -Infinity are no JSON, and neither are bytes that are no UTF-8 or half of a surrogate pair. A body that holds one is read as a body
  // that is no JSON at all, whatever else stands in it: it names no chain and no price, refuses nothing and accepts nothing.
  const genesis = "ab".repeat(32);
  const info = `{"signing_version": 2, "genesis_hash": "${genesis}"`;
  const odd: Record<string, Uint8Array> = { nan: utf8('"x": NaN'), inf: utf8('"x": Infinity'), ninf: utf8('"x": -Infinity'), utf8: concat(utf8('"x": "'), Uint8Array.of(0xff, 0xfe), utf8('"')),
                                            half: utf8('"x": "\\ud800"'), twice: utf8('"x": "\\ud800", "x": 1'), name: utf8('"\\udc00": 1'),
                                            whole: utf8('"x": 1') };
  const posted: Vec[] = [];
  const node = await standIn((method, path, body) => {
    const parts = path.split("?")[0].split("/"), where = parts[1], how = parts[2], route = parts.slice(3).join("/");
    const routes: Record<string, [number, string]> = { "api/v1/node/info": [200, info], "api/v1/blockchain/estimate-fee": [200, '{"minimum_fee": 5200000'],
      "api/v1/transactions": [400, '{"error": "insufficient balance"'] };
    let [status, text] = routes[route] ?? [404, '{"error": "not found"'];
    if (method === "POST") {
      const payload = JSON.parse(fromUtf8(body)) as Vec;
      posted.push(payload);
      if (where === "post200") { status = 200; text = `{"status": "staging", "transaction_hash": "${hashOf(payload)}"`; }
    }
    const mine = where === ({ "api/v1/node/info": "info", "api/v1/blockchain/estimate-fee": "price" }[route] ?? (method === "POST" ? where : ""));
    return { status, body: concat(utf8(text), utf8(", "), odd[mine ? how : "whole"], utf8("}")) };
  });
  try {
    const url = node.url, ask = { type: 1, body_length: 8, message_length: 0 };
    const pay = ["send-zbc", "11".repeat(32), keyPairFromSeed("22".repeat(32)).address, "5", "--timestamp", "1700000000"], known = ["--genesis", genesis];
    assert.equal(hex(((await client(url + "/info/whole").signingRule()) as { genesisHash: Uint8Array }).genesisHash), genesis);
    assert.equal(await client(url + "/price/whole").estimateFee(ask), 5200000n);
    if (commandLine) {
      assert.equal((await runCli([...pay, "--fee", "1000", "--api", url + "/post200/whole", ...known])).rc, 0);
      assert.equal((await runCli([...pay, "--fee", "1000", "--api", url + "/post400/whole", ...known])).rc, 4);   // a node's refusal: insufficient balance
    }
    let measured = 0;
    for (const how of ["nan", "inf", "ninf", "utf8", "half", "twice", "name"]) {
      await refused(() => client(url + "/info/" + how).signingRule(), 3, how);   // the chain: nothing is signed for it
      assert.equal(await client(url + "/price/" + how).estimateFee(ask), null, how);   // the price: no answer
      // a 400: in no node's words, so no refusal; a 200: it names no transaction, whatever hash stands in it
      const said = await client(url + "/post400/" + how).submit({ library: true });
      assert.equal(typeof said.body, "string", how);
      assert.deepEqual([said.status, judgePost(said.status, said.body, "ab".repeat(32)).outcome], [400, "unknown"], how);
      measured++;
      if (!commandLine) continue;
      posted.length = 0;
      let r = await runCli([...pay, "--fee", "1000", "--api", url + "/info/" + how]);
      assert.deepEqual([r.rc, posted.length], [3, 0], `${how}: ${r.out}`);
      r = await runCli([...pay, "--api", url + "/price/" + how, ...known]);
      assert.deepEqual([posted[posted.length - 1].fee, r.err.includes("the node names")], [5000000, false], `${how}: ${r.out}`);
      r = await runCli([...pay, "--fee", "1000", "--api", url + "/post400/" + how, ...known]);   // a 400: in no node's words, so no refusal
      let j = answer(r.out);
      assert.deepEqual([r.rc, j.error_class, j.outcome], [3, "node_unreachable", "unknown"], `${how}: ${r.out}`);
      r = await runCli([...pay, "--fee", "1000", "--api", url + "/post200/" + how, ...known]);   // a 200 with the hash: names no transaction
      j = answer(r.out);
      assert.deepEqual([r.rc, j.error_class, j.outcome], [6, "rejected", "unknown"], `${how}: ${r.out}`);
    }
    assert.equal(measured, 7);
  } finally { await node.close(); }
  if (!commandLine) return;
  // the reader itself: what a library of the language would take and JSON does not have
  for (const text of ["NaN", "Infinity", "-Infinity", "{\"a\": NaN}", "[1,]", "{\"a\": 1,}", "01", "+1", "1.", ".5", "'a'", "{a: 1}", "\ufeff{}", "{} x", "",
                      '"\\ud800"', '["a\\udfffb"]', '{"\\ud800": 1}', '{"a": "\\udc00\\ud800", "a": 1}', '"\ud800"']) assert.throws(() => readJson(text), SyntaxError, text);
  assert.deepEqual(readJson(' {"a": [1, 2.5, -0, 1e2, "x", true, null], "b": 18446744073709551615} '), Object.assign(Object.create(null), { a: [1n, 2.5, 0n, 100, "x", true, null], b: 18446744073709551615n }));
});

test("the node url is http or https and nothing else", async () => {
  // cli-contract.md 2: the node's URL is read by one rule, the C++ tools' own. Another scheme is refused before anything is asked: the
  // language's own URL library would open a file for file:// and read it as a node's answer.
  for (const [url, asked] of [["http://localhost:8080", "http://localhost:8080"], ["https://Node.Example.org/", "https://node.example.org"], ["HTTP://h:80/prefix/", "http://h:80/prefix"],
                              ["node.example.org:8080", "http://node.example.org:8080"], ["nonsense", "http://nonsense"], ["http://[::1]:8080/a", "http://[::1]:8080/a"],
                              ["http://h:00080", "http://h:80"], ["http://h/a/b//", "http://h/a/b"]])
    assert.deepEqual(nodeUrl(url), { url: asked, refused: "" }, url);
  for (const [url, why] of [["ftp://h", "is neither http:// nor https://"], ["file:///var/lib/node", "is neither http:// nor https://"], ["http://", "names no host"], ["", "names no host"],
                            ["//h", "names no host"], ["http://:80", "names no host"], ["http://h:0", "a port that is not a number"], ["http://h:65536", "a port that is not a number"],
                            ["http://h:", "a port that is not a number"], ["http://h:8o", "a port that is not a number"], ["http://h:\u0668\u0660", "a port that is not a number"],
                            ["http://u:p@h", "its host part holds"], ["http://h/a?b", "its path holds"], ["http://h/a#b", "its path holds"], ["http://h/a b", "its path holds"],
                            ["http://h\\x", "its host part holds"], ["http://h/a\n", "its path holds"], ["http://[::1", "does not close it"], ["http://[::1]x", "that is not a port"],
                            ["http://[::g]", "a malformed IPv6 address"], ["http://a:1:2", "more than one ':'"], ["http://h:80\n", "its host part holds"], ["http://h:+80", "a port that is not a number"]]) {
    const r = nodeUrl(url);
    assert.deepEqual([r.url, r.refused.startsWith(`the node URL ${url} `), r.refused.includes(why)], ["", true, true], `${url}: ${r.refused}`);
    await refused(() => new Client(url).nodeInfo(), 2, url);   // the library makes no request for it
  }
  const info = JSON.stringify({ signing_version: 2, genesis_hash: "ab".repeat(32) });
  const pay = ["send-zbc", "11".repeat(32), keyPairFromSeed("22".repeat(32)).address, "5", "--fee", "1000"];
  const folder = mkdtempSync(join(tmpdir(), "zbc-ts-"));   // a folder that answers like a node, for a library that opens files
  try {
    mkdirSync(join(folder, "api", "v1", "node"), { recursive: true });
    writeFileSync(join(folder, "api", "v1", "node", "info"), info);
    await refused(() => new Client("file://" + folder).signingRule(), 2, "file://");
    const { rc, out } = await runCli([...pay, "--api", "file://" + folder]);
    assert.deepEqual([rc, answer(out).error_class], [2, "usage"], out);
    assert.ok(answer(out).error.includes("is neither http:// nor https://"));
  } finally { rmSync(folder, { recursive: true, force: true }); }
  const asked: string[] = [];
  const node = await standIn((_method, path) => { asked.push(path); return { status: 200, body: path === "/prefix/api/v1/node/info" ? info : "{}" }; });
  try {   // a text without a scheme is a host, asked over http; the path is the API's prefix
    const address = node.url.slice("http://".length);
    for (const url of [`${address}/prefix`, `HTTP://${address}/prefix/`, `http://${address}/prefix`]) {
      const ctx = await new Client(url).signingRule();
      assert.ok(ctx.version === 2 && hex(ctx.genesisHash) === "ab".repeat(32), url);
    }
    assert.deepEqual(asked, ["/prefix/api/v1/node/info", "/prefix/api/v1/node/info", "/prefix/api/v1/node/info"]);
  } finally { await node.close(); }
});

eachTransport("a redirect is an answer, never a place to go", async (ask) => {
  // api.md: no method is sent on. The chain to sign for and the price are learned from the address that was given.
  const info = JSON.stringify({ signing_version: 2, genesis_hash: "ab".repeat(32) });
  const asked: string[] = [];
  let other = "";
  const elsewhere = await standIn((method, path) => { asked.push(`${method} ${path}`); return { status: 200, body: info }; });
  other = elsewhere.url;
  const net = await import("node:net");
  const moved = await new Promise<{ url: string; close: () => Promise<void> }>((resolve) => {
    const server = net.createServer((socket) => {
      socket.on("error", () => undefined);
      // the status is the first part of the path that was asked
      socket.once("data", (asked) => socket.end(`HTTP/1.1 ${asked.toString("latin1").split("/")[1]} Moved\r\nLocation: ${other}/api/v1/node/info\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`));
    });
    server.listen(0, "127.0.0.1", () => resolve({ url: `http://127.0.0.1:${(server.address() as { port: number }).port}`, close: () => new Promise<void>((r) => server.close(() => r())) }));
  });
  try {
    for (const status of [301, 302, 303, 307, 308]) {
      const e = await refused(() => ask(`${moved.url}/${status}`).signingRule(), 3, `node/info that moved (${status})`);
      assert.equal(e.extra.http_code, status);
      const client = ask(`${moved.url}/${status}`);
      const sent = await client.submit({});
      assert.deepEqual([sent.status, client.location], [status, other + "/api/v1/node/info"]);
      assert.equal(await client.estimateFee({ type: 1, body_length: 8, message_length: 0 }), null, String(status));
      assert.equal(await client.feeParams(), null, String(status));
    }
    assert.deepEqual(asked, []);
  } finally { await moved.close(); await elsewhere.close(); }
});

eachTransport("the library's way to send takes only an answer that names the transaction", async (client) => {
  // api.md 2a, through submitOrRaise, the call the READMEs show: a 2xx is an acceptance when it names the transaction's own hash,
  // in any letter case; one that names none or another is no acceptance (exit 6), a redirect took nothing (exit 3) and is not
  // sent on, a node's refusal has its own exit code. And the three questions about what was sent.
  const sender = keyPairFromSeed("11".repeat(32)), to = keyPairFromSeed("22".repeat(32));
  const tx = signTransaction({ type: 1, timestamp: 1700000000n, sender: sender.accountBytes, recipient: to.accountBytes, fee: 1000n, body: sendZbcBody(5n) }, sender, signingContext("ab".repeat(32)));
  const mine = hex(tx.hash), other = "cd".repeat(32);
  const asked: string[] = [];
  const node = await standIn((method, path, body) => {
    const how = path.split("/")[1], route = path.split("/").slice(2).join("/");
    asked.push(`${method} ${path}`);
    if (method === "POST" && route === "api/v1/transactions") {
      const named = hashOf(readJson(fromUtf8(body)) as Vec);
      if (how === "moved") return { status: 302, body: "", location: node.url + "/right/api/v1/transactions" };
      if (how === "refused") return { status: 400, body: '{"error": "insufficient balance"}' };
      if (how === "none") return { status: 200, body: '{"status": "staging"}' };
      return { status: how === "made" ? 201 : 200, body: stringifyJson({ status: "staging", transaction_hash: how === "other" ? other : how === "upper" ? named.toUpperCase() : named }) };
    }
    if (method === "GET" && how === "there" && route === `api/v1/transactions/${mine}/status`) return { status: 200, body: `{"transaction_hash": "${mine}", "status": "confirmed", "height": 7}` };
    if (method === "GET" && how === "there" && route === `api/v1/transactions/${mine}`) return { status: 200, body: `{"transaction_hash": "${mine}", "fee": 1000}` };
    if (method === "GET" && how === "there" && route === `api/v1/accounts/${to.address}`) return { status: 200, body: `{"address": "${to.address}", "balance": 18446744073709551615}` };
    return { status: how === "busy" ? 500 : 404, body: '{"error": "not found"}' };
  });
  try {
    for (const how of ["right", "upper", "made"]) {
      const said = await client(`${node.url}/${how}`).submitOrRaise(tx.payload, mine) as Vec;
      assert.deepEqual([said.status, String(said.transaction_hash).toLowerCase()], ["staging", mine], how);
    }
    for (const [how, code, outcome] of [["none", 6, "unknown"], ["other", 6, "unknown"], ["moved", 3, "not_sent"], ["refused", 4, "refused"]] as [string, number, string][]) {
      const e = await refused(() => client(`${node.url}/${how}`).submitOrRaise(tx.payload, mine), code, how);
      assert.equal(e.extra.outcome, outcome, how);
    }
    const moved = await refused(() => client(node.url + "/moved").submitOrRaise(tx.payload, mine), 3, "moved");
    assert.equal(moved.message, `the API at ${node.url}/moved answered a redirect (HTTP 302 to ${node.url}/right/api/v1/transactions) and took nothing; give the address it names as --api`);
    assert.deepEqual(asked.filter((a) => a.includes("/moved/")).length, 2);
    assert.deepEqual(asked.filter((a) => a.includes("/right/")).length, 1);   // the one that was sent there, none that was sent on
    assert.deepEqual((await client(node.url + "/none").submitOrRaise(tx.payload) as Vec).status, "staging");   // no hash given: nothing to compare (the caller's choice)
    // status, transaction, account
    const there = client(node.url + "/there"), absent = client(node.url + "/absent"), busy = client(node.url + "/busy");
    assert.deepEqual(await there.status(mine), { transaction_hash: mine, status: "confirmed", height: 7n, http_code: 200 });
    assert.deepEqual(await absent.status(mine), { transaction_hash: mine, status: "not_found", error: "not found", http_code: 404 });
    await refused(() => busy.status(mine), 9, "status, HTTP 500");
    assert.equal((await there.transaction(mine) as Vec).fee, 1000n);
    assert.equal((await refused(() => absent.transaction(mine), 7, "transaction, HTTP 404")).message, "Transaction not found");
    assert.equal((await there.account(to.address) as Vec).balance, 18446744073709551615n);
    assert.equal((await refused(() => absent.account(to.address), 7, "account, HTTP 404")).message, "Account not found");
  } finally { await node.close(); }
});

test("a chunked answer without its last chunk is no answer, and in Node the package asks with Node's http", async () => {
  // api.md: a chunked answer that ends without its last chunk was not received. Node's fetch takes one that says Connection: close
  // as whole, so the package's entry in Node (package.json, the "node" condition) names the transport on Node's http as the default.
  const info = JSON.stringify({ signing_version: 2, genesis_hash: "ab".repeat(32) });
  const node = await new Promise<Server>((resolve) => {
    const server = createServer((socket) => {
      socket.on("error", () => undefined);
      socket.once("data", (asked) => {
        const how = asked.toString("latin1").split("/")[1];   // whole, cut or cutclose
        socket.end(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n${how === "cut" ? "" : "Connection: close\r\n"}\r\n` +
                   `${info.length.toString(16)}\r\n${info}\r\n${how === "whole" ? "0\r\n\r\n" : ""}`);
      });
    });
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
  try {
    const url = `http://127.0.0.1:${(node.address() as { port: number }).port}`;
    for (const [via, transport] of TRANSPORTS) {
      assert.equal(hex((await new Client({ api: url + "/whole", transport }).signingRule() as { genesisHash: Uint8Array }).genesisHash), "ab".repeat(32), via);
      for (const how of via === "fetch" ? ["cut"] : ["cut", "cutclose"]) {
        const e = await refused(() => new Client({ api: `${url}/${how}`, transport }).signingRule(), 3, `${how} (${via})`);
        assert.ok(e.message.startsWith("Connection failed: "), e.message);
      }
    }
    // the package as a program in Node gets it, by its name: a process of its own, so that nothing of this suite has named a transport
    const program = 'import { Client, nodeTransport } from "@zoobc/tools"; import { nodeTransport as named } from "@zoobc/tools/node"; const said = [nodeTransport === named]; ' +
      'for (const how of ["whole", "cut", "cutclose"]) said.push(await new Client(process.argv[1] + "/" + how).signingRule().then((c) => c.version, (e) => "exit " + e.code)); console.log(JSON.stringify(said));';
    const got = await new Promise<Run>((resolve, reject) => {
      const p = spawn(process.execPath, ["--input-type=module", "-e", program, url], { env: ENV, cwd: join(root, "ts") });
      let out = "", err = "";
      p.stdout.setEncoding("utf8").on("data", (c) => { out += c; });
      p.stderr.setEncoding("utf8").on("data", (c) => { err += c; });
      p.on("error", reject);
      p.on("close", (rc) => resolve({ rc: rc ?? -1, out, err }));
    });
    assert.deepEqual([got.rc, got.out.trim()], [0, JSON.stringify([true, 2, "exit 3", "exit 3"])], got.err);
  } finally { await new Promise<void>((r) => node.close(() => r())); }
});

test("an option of another command does not apply, and a rule in force is not switched off", async () => {
  // cli-contract.md 1 and 9: a command takes the options its description names and refuses the others by name; --rule <name>=off
  // for a rule of the command asks for a form this tool does not build. No vector has either refusal.
  const g = "ab".repeat(32), one = keyPairFromSeed("11".repeat(32)), two = keyPairFromSeed("22".repeat(32));
  const off = ["--fee", "7", "--timestamp", "1700000000", "--genesis", g, "--offline"];
  const pay = ["send-zbc", "11".repeat(32), two.address, "5", ...off], entry = ["sender-list-entry", one.address, two.address, "--genesis", g];
  for (const [rc, command] of [[await runCli(pay), "send-zbc"], [await runCli(entry), "sender-list-entry"]] as [Run, string][]) assert.equal(rc.rc, 0, `${command}: ${rc.out}`);
  const options = [["--private"], ["--allow", two.address], ["--holder", two.address], ["--request", "5"], ["--qr-file", "q.txt"], ["--create-tx-id", "5"], ["--test", "1"], ["--node", "5"]];
  for (const option of options) {
    for (const args of [pay, entry]) {
      const { rc, out } = await runCli([...args, ...option]);
      const j = answer(out);
      assert.deepEqual([rc, j.error_class, j.error], [2, "usage", `${option[0]} does not apply to ${args[0]}`], `${args[0]} ${option[0]}`);
    }
  }
  // each is taken by a command whose description names it
  const named = new Set<string>();
  for (const d of [...COMMANDS, ...HELPERS.values()]) for (const o of d.options) named.add("--" + o);
  for (const option of options) assert.ok(named.has(option[0]), option[0] + " is an option of no command");
  // a rule: stated as on it changes nothing, stated as off it is refused by the command that has it, and only by that one
  const rule = "multisig_participant_tag";
  assert.ok((def("multisig").rules ?? []).includes(rule) && !(def("send-zbc").rules ?? []).includes(rule));
  const multisig = ["multisig", "11".repeat(32), one.address + "," + two.address, "2", "0", "11".repeat(32), two.address, "1000", "10000000", ...off];
  const plain = answer((await runCli(multisig)).out);
  let r = await runCli([...multisig, "--rule", rule + "=on"]);
  assert.deepEqual([r.rc, answer(r.out).transaction_hash], [0, plain.transaction_hash]);
  assert.ok(/^[0-9a-f]{64}$/.test(plain.transaction_hash));
  r = await runCli([...multisig, "--rule", rule + "=off"]);
  assert.deepEqual([r.rc, answer(r.out).error_class], [2, "usage"], r.out);
  assert.equal(answer(r.out).error, `this tool builds the form of rule ${rule} in force (the chains of 0.7.2): --rule ${rule}=off asks for the form before it, which it does not build; nothing was signed`);
  r = await runCli([...pay, "--rule", rule + "=off"]);
  assert.equal(r.rc, 0, r.out);
  for (const twice of [["--rule", rule + "=on", "--rule", rule + "=on"], ["--rule", rule + "=on", "--rule", rule + "=off"]]) {
    r = await runCli([...multisig, ...twice]);
    assert.deepEqual([r.rc, answer(r.out).error], [2, `--rule ${rule} is given twice`]);
  }
  for (const form of [rule, rule + "=", rule + "=yes", "=on"]) {
    r = await runCli([...multisig, "--rule", form]);
    assert.deepEqual([r.rc, answer(r.out).error], [2, "--rule takes <name>=on or <name>=off"], form);
  }
});

test("the vouchers' key file is removed when the run stops before signing, and kept after it", async () => {
  // commands.md 4.1: the file with the vouchers' keys is written before anything is signed. A run that stops before the signature
  // takes it away again, since no creation can use those keys; once something was signed and sent it stays, whatever the node says.
  const g = "ab".repeat(32);
  const posted: Vec[] = [];
  const node = await standIn((method, path, body) => {
    const how = path.split("/")[1];
    if (method === "POST") {
      const p = readJson(fromUtf8(body)) as Vec;
      posted.push(p);
      return how === "busy" ? { status: 500, body: '{"error": "try later"}' } : { status: 200, body: stringifyJson({ status: "staging", transaction_hash: hashOf(p) }) };
    }
    return path.includes("/estimate-fee?type=63&") && how === "dear" ? { status: 200, body: '{"minimum_fee": 500000001}' } : { status: 404, body: '{"error": "not found"}' };
  });
  const dir = mkdtempSync(join(tmpdir(), "zbc-ts-"));
  try {
    const file = join(dir, "qr.txt");
    const create = (how: string, ...more: string[]): Promise<Run> => runCli(["voucher-create", "11".repeat(32), "2", "10000000", "172800", "0", "--qr-file", file, "--api", `${node.url}/${how}`, "--genesis", g, ...more]);
    // the price is above the ceiling: refused after the file was written and before anything is signed
    let r = await create("dear");
    assert.deepEqual([r.rc, answer(r.out).error_class, posted.length, readdirSync(dir)], [2, "usage", 0, []], r.out);
    assert.ok(answer(r.out).error.includes("above the 5 ZBC"), r.out);
    // an escrow approver that is a node's name: refused, and no file
    r = await create("fine", "--fee", "1000", "--escrow-approver", nodeKeyPair("ed25519:" + "22".repeat(32)).address, "--escrow-timeout", "1800000000");
    assert.deepEqual([r.rc, posted.length, readdirSync(dir)], [2, 0, []], r.out);
    // signed and sent, and the node says nothing that counts: the keys stay, under the name that says so, for their owner only
    r = await create("busy", "--fee", "1000");
    let j = answer(r.out);
    assert.deepEqual([r.rc, j.outcome, posted.length, readdirSync(dir), j.qr_file, j.qr_file_state], [9, "unknown", 1, ["qr.txt.unconfirmed"], file + ".unconfirmed", "unconfirmed"], r.out);
    assert.equal(statSync(file + ".unconfirmed").mode & 0o777, 0o600);
    const lines = readFileSync(file + ".unconfirmed", "utf8").split("\n");   // never shown: each line holds a voucher's key
    assert.deepEqual([lines.length, lines[2], lines.slice(0, 2).every((l) => /^ZBCV1:[^\t]+\t10000000\t[0-9a-f]{64}$/.test(l))], [3, "", true]);
    assert.ok(lines.slice(0, 2).every((l, i) => l.endsWith(j.vouchers[i].claim_key)));
    assert.ok(!(r.out + r.err).includes("ZBCV1:"));
    // accepted: the same file under its own name
    rmSync(file + ".unconfirmed");
    r = await create("fine", "--fee", "1000");
    j = answer(r.out);
    assert.deepEqual([r.rc, readdirSync(dir), j.qr_file, j.qr_file_state, statSync(file).mode & 0o777], [0, ["qr.txt"], file, "accepted", 0o600], r.out);
    // and a file that is there is never written over: refused before anything is signed, the file as it was
    const before = readFileSync(file, "utf8");
    r = await create("fine", "--fee", "1000");
    assert.deepEqual([r.rc, posted.length, readdirSync(dir), readFileSync(file, "utf8") === before], [2, 2, ["qr.txt"], true]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    await node.close();
  }
});

test("an escrow request left without an expiry stays open until its timeout, counted in blocks", async () => {
  // transactions/escrow-request.json: the expiry given when it is above 0; else the blocks until the timeout by this machine's clock,
  // 15 seconds a block, rounded up, at least 1. The vectors give an expiry, so none of them runs the count.
  const one = keyPairFromSeed("22".repeat(32)).address, two = keyPairFromSeed("33".repeat(32)).address;
  const ask = async (timeout: bigint, ...expiry: string[]): Promise<bigint> => {
    const { rc, out } = await runCli(["escrow-request", "11".repeat(32), one, "250000000", two, "1000", String(timeout), "", ...expiry, "--fee", "7", "--timestamp", "1700000000",
                                      "--genesis", "ab".repeat(32), "--offline"]);
    assert.equal(rc, 0, out);
    const j = parseJson(out) as Vec, body: string = j.payload.transaction_body_bytes;
    assert.equal(body.slice(-16), hex(concat(...[0n, 8n, 16n, 24n, 32n, 40n, 48n, 56n].map((shift) => Uint8Array.of(Number((BigInt(j.expiry_blocks) >> shift) & 0xffn))))), "the body's last 8 bytes");
    return BigInt(j.expiry_blocks);
  };
  const now = (): bigint => BigInt(Math.floor(Date.now() / 1000));
  // a second may pass between this clock and the tool's: 3600 seconds are 240 blocks, 3599 are 240 too, and 3585 would be 239
  for (const expiry of [["0"], []]) assert.equal(await ask(now() + 3600n, ...expiry), 240n, `expiry ${expiry[0] ?? "left out"}`);
  assert.equal(await ask(now() + 3610n, "0"), 241n);   // rounded up: 3610 seconds, and 3601, are more than 240 blocks
  assert.equal(await ask(now() + 25n, "0"), 2n);
  assert.equal(await ask(now() + 10n, "0"), 1n);
  for (const past of [now(), now() - 5n, 1n]) assert.equal(await ask(past, "0"), 1n, "a timeout that is not after now");
  // an expiry that is given is signed as given, whatever the timeout
  for (const given of [1n, 77n, 5000000n]) assert.equal(await ask(now() + 3600n, String(given)), given);
});

test("the payload a verbose run prints is the payload that is posted", async () => {
  // --verbose --offline prints the payload on one line for the user to post: its numbers are written as the JSON output writes
  // them, a whole number without a fraction ("version": 1, never 1.0).
  const args = ["send-zbc", "11".repeat(32), keyPairFromSeed("22".repeat(32)).address, "5", "--fee", "7", "--timestamp", "1700000000", "--genesis", "ab".repeat(32), "--offline",
                "--escrow-approver", keyPairFromSeed("33".repeat(32)).address, "--escrow-commission", "3", "--escrow-timeout", "1800000000"];
  const json = await runCli(args), verbose = await runCli([...args, "--verbose"]);
  assert.deepEqual([json.rc, verbose.rc], [0, 0], verbose.err);
  const line = verbose.out.split("\n").find((l) => l.startsWith("Payload:"));
  assert.ok(line, verbose.out);
  const text = line.slice("Payload:".length).trim();
  assert.ok(text.startsWith('{"version": 1, "timestamp": 1700000000, "sender_account_address": "'), text);
  assert.ok(text.includes('", "transaction_type": 1, "fee": 7, "transaction_body_bytes": "0500000000000000", "signature": "'), text);
  assert.ok(text.includes('"commission": 3, "timeout": 1800000000'), text);
  assert.ok(!/[0-9]\.[0-9]/.test(text), text);
  assert.equal(canonical(readJson(text)), canonical((parseJson(json.out) as Vec).payload));
  assert.equal(stringifyJson(readJson(text)), stringifyJson((parseJson(json.out) as Vec).payload));   // member for member, in the order they are posted
});

test("at a terminal a private key that is asked for is not shown", { skip: process.platform === "linux" ? false : "needs script(1) of util-linux for a terminal" }, async () => {
  // --verbose without arguments at a terminal asks for each field. What is typed for a private key is not shown: the sender's key,
  // and a voucher's QR text, which is the voucher's key. script(1) gives the tool a terminal; what it writes back is all the
  // terminal showed, the echo of what was typed included.
  const quoted = (a: string): string => `'${a.replace(/'/g, "'\\''")}'`;
  const atATerminal = (args: string[], typed: string[]): Promise<Run> => new Promise((resolve, reject) => {
    const p = spawn("script", ["-qec", [process.execPath, CLI, ...args].map(quoted).join(" "), "/dev/null"], { env: ENV, cwd: join(root, "ts") });
    let out = "", next = 0;
    p.stdout.setEncoding("utf8").on("data", (c) => {
      out += c;
      if (next < typed.length && out.endsWith(": ")) p.stdin.write(typed[next++] + "\n");   // a field's prompt ends in ": ": its answer is typed when it stands there
    });
    p.stdin.on("error", () => undefined);
    p.on("error", reject);
    p.on("close", (rc) => resolve({ rc: rc ?? -1, out, err: "" }));
  });
  const seed = "11".repeat(32), to = keyPairFromSeed("22".repeat(32)).address, g = "ab".repeat(32);
  const qr = "ZBCV1:ABABABAB:" + "33".repeat(32);
  const tail = ["--verbose", "--genesis", g, "--fee", "1000", "--api", "http://127.0.0.1:1"];   // nobody answers there: exit 3 after the fields were read
  let r = await atATerminal(["send-zbc", ...tail], [seed, to, "5"]);
  assert.deepEqual([r.rc, r.out.includes(seed), r.out.includes(to)], [3, false, true], "send-zbc: the key is hidden, the recipient is shown");
  r = await atATerminal(["voucher-claim", ...tail], [qr, to]);
  assert.deepEqual([r.rc, r.out.toLowerCase().includes("33".repeat(32)), r.out.includes(to)], [3, false, true], "voucher-claim: the QR text is hidden, the receiver is shown");
  // '-' in the place of a secret reads one line of standard input: at a terminal that line is not shown either, for a voucher's QR
  // text and for a private key that is not the sender's
  const dash = tail.filter((a) => a !== "--verbose");
  r = await atATerminal(["voucher-claim", "-", to, ...dash], [qr]);
  assert.deepEqual([r.rc, r.out.toLowerCase().includes("33".repeat(32)), r.out.includes(": ")], [3, false, true], "voucher-claim -: the QR text is hidden");
  const other = "44".repeat(32);
  r = await atATerminal(["link-account", seed, "-", "100", ...dash], [other]);
  assert.deepEqual([r.rc, r.out.includes(other), r.out.includes(": ")], [3, false, true], "link-account -: the member's key is hidden");
});

test("cli messages", async () => {
  const m = load("messages.json");
  for (const v of m.vectors) {
    const hexflag = v.hex_input ? ["--hex"] : [], msg = v.hex_input ? v.message_hex : v.message, genesis = ["--genesis", v.genesis_hash];
    let r = await runCli(["sign-message", v.seed, msg, ...hexflag, ...genesis]);
    assert.equal(r.rc, 0, r.out);
    let j = answer(r.out);
    assert.deepEqual([j.scheme, j.genesis_hash, j.signature], ["ZBC-MSG-v2", v.genesis_hash, v.signature]);
    r = await runCli(["verify-message", v.address, msg, v.signature, ...hexflag, ...genesis]);
    j = answer(r.out);
    assert.deepEqual([r.rc, j.valid, j.scheme, j.digest], [0, true, "ZBC-MSG-v2", v.digest]);
  }
  // sign-message needs the genesis: no node answers at the default --api, 'v1' is not a chain
  let r = await runCli(["sign-message", m.vectors[0].seed, "hello zoobc"]);
  assert.equal(r.rc, 3, r.out);
  r = await runCli(["sign-message", m.vectors[0].seed, "hello zoobc", "--genesis", "v1"]);
  assert.deepEqual([r.rc, answer(r.out).error_class], [2, "usage"], r.out);
  const accepted = Date.now() / 1000 < MESSAGE_SIGNING_V1_SUNSET;   // v1 signatures verify until the sunset, never after it
  for (const v of m.legacy_v1) {
    const hexflag = v.hex_input ? ["--hex"] : [], msg = v.hex_input ? v.message_hex : v.message;
    for (const genesis of [[], ["--genesis", m.vectors[0].genesis_hash]]) {
      r = await runCli(["verify-message", v.address, msg, v.signature, ...hexflag, ...genesis]);
      const j = answer(r.out);
      if (accepted) assert.deepEqual([r.rc, j.valid, j.scheme, j.digest], [0, true, "ZBC-MSG-v1 (accepted until 2026-12-01)", v.digest], v.message);
      else assert.deepEqual([r.rc, j.valid], [10, false], v.message);
    }
  }
  for (const n of m.invalid) {
    r = await runCli(["verify-message", n.address, n.message, n.signature, ...(n.genesis_hash ? ["--genesis", n.genesis_hash] : [])]);
    assert.equal(r.rc, n.exit_code, n.case);
    assert.equal(answer(r.out).error_class, n.error_class, n.case);
  }
});

test("cli json input and env key", async () => {
  const v = load("transactions.json").vectors[0];
  const stdin = JSON.stringify({ sender_privkey: v.key, recipient: v.params.recipient, amount: v.params.amount, fee: v.fee, timestamp: v.timestamp, offline: true });
  let r = await runCli(["send-zbc", "--json-input", "--genesis", v.genesis], stdin);
  assert.equal(r.rc, 0, r.out + r.err);
  assert.equal(answer(r.out).transaction_hash, v.expected.transaction_hash);
  for (const args of [[v.params.recipient, v.params.amount], ["-", v.params.recipient, v.params.amount]]) {
    r = await runCli(["send-zbc", ...args, "--timestamp", String(v.timestamp), "--genesis", v.genesis, "--offline"], null, { ...ENV, ZBC_KEY: v.key });
    assert.equal(r.rc, 0, r.out + r.err);
    assert.equal(answer(r.out).transaction_hash, v.expected.transaction_hash);
  }
});

test("the list names every command", async () => {
  const { rc, out } = await runCli(["list"]);
  assert.equal(rc, 0);
  assert.ok(out.includes("— 99 commands."), out.split("\n")[0]);
  const listed = out.slice(out.indexOf("\n[")).split("\n").filter((l) => /^ {2}[a-z]/.test(l)).map((l) => l.trim().split(/\s+/)[0]);
  const all = [...COMMANDS.map((c) => c.command), ...HELPERS.keys(), "sign-message", "verify-message", "decrypt-message"].sort();
  assert.deepEqual(listed.slice().sort(), all);
});

test("encryption", () => {
  const d = load("encryption.json");
  for (const k of d.keys) {
    assert.equal(hex(ed25519PublicKeyToX25519(hexToBytes(k.public_key))), k.x25519_public_key);
    assert.equal(hex(ed25519SeedToX25519(hexToBytes(k.seed))), k.x25519_secret_key);
    assert.equal(hex(x25519Base(hexToBytes(k.x25519_secret_key))), k.x25519_public_key);
  }
  for (const s of d.sealed) {
    const f = seal(hexToBytes(s.plaintext_hex), hexToBytes(s.recipient_public_key), hexToBytes(s.ephemeral_secret_key));
    assert.equal(hex(f), s.message_field, s.name);
    assert.equal(hex(openSealed(f, hexToBytes(s.recipient_seed))!), s.plaintext_hex, s.name);
  }
  for (const s of d.samples) assert.equal(hex(openSealed(hexToBytes(s.message_field), hexToBytes(s.recipient_seed))!), s.plaintext_hex, s.name);
  for (const i of d.invalid) if (/^[0-9a-f]*$/.test(i.message_field)) assert.equal(openSealed(hexToBytes(i.message_field), hexToBytes(i.recipient_seed)), null, i.case);
  const kp = keyPairFromSeed(d.keys[0].seed);
  const f = seal(utf8("round trip"), kp.publicKey);
  assert.equal(f.length, 10 + SEALED_OVERHEAD);
  assert.equal(fromUtf8(openSealed(f, kp.seed)!), "round trip");
});

test("cli encrypt and decrypt", async () => {
  const d = load("encryption.json"), s = d.samples[0];
  let r = await runCli(["send-zbc", d.keys[0].seed, s.recipient_address, "1", "--message", s.plaintext, "--encrypt", "--genesis", "v1", "--offline"]);
  assert.equal(r.rc, 0, r.out + r.err);
  const j = answer(r.out);
  assert.equal(j.message, s.plaintext);
  const field: string = j.payload.message_hex;
  assert.ok(field.startsWith("5a424531") && field.length === 2 * (utf8(s.plaintext).length + 52));
  r = await runCli(["decrypt-message", s.recipient_seed, field]);
  assert.equal(r.rc, 0, r.out + r.err);
  assert.equal(answer(r.out).message, s.plaintext);
  for (const smp of d.samples) {
    r = await runCli(["decrypt-message", smp.recipient_seed, smp.message_field]);
    assert.deepEqual([r.rc, answer(r.out).message_hex], [0, smp.plaintext_hex], smp.name);
  }
  for (const i of d.invalid) {
    r = await runCli(["decrypt-message", i.recipient_seed, i.message_field]);
    assert.deepEqual([r.rc, answer(r.out).error_class], [i.exit_code, i.error_class], i.case);
  }
  r = await runCli(["send-zbc", d.keys[0].seed, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "1", "--message", "x", "--encrypt", "--genesis", "v1", "--offline"]);
  assert.equal(r.rc, 2);
});

// ---- D19: batch files as a spreadsheet writes them ------------------------------------------------------

test("a batch file saved by a spreadsheet is read as it is, and a key with a blank in it is not repeated", async () => {
  const one = keyPairFromSeed("22".repeat(32)), two = keyPairFromSeed("33".repeat(32));
  const mark = Uint8Array.of(0xef, 0xbb, 0xbf);
  const read = (text: string, command = "send-zbc-batch", first: Uint8Array = new Uint8Array()): ReturnType<typeof readBatch> => readBatch(command, "f", concat(first, utf8(text)));
  // the mark, quotes around every field, CRLF: the lines of the plain file
  const plain = read(`${one.address},250\n${two.address},7\n`);
  const sheet = read(`"${one.address}","250"\r\n"${two.address}","7"\r\n`, "send-zbc-batch", mark);
  assert.deepEqual(sheet, plain);
  assert.deepEqual(sheet.map((a) => [a.line, hex(a.recipient), a.amount]), [[1, hex(one.accountBytes), 250n], [2, hex(two.accountBytes), 7n]]);
  // the mark goes before the '#' test of line 1 and before its leading blanks
  assert.deepEqual(read(`# a comment\n${one.address},5\n`, "send-zbc-batch", mark).map((a) => a.line), [2]);
  assert.deepEqual(read(` \t${one.address},5\n`, "send-zbc-batch", mark).map((a) => a.amount), [5n]);
  assert.deepEqual(read(`"7","${one.address}","9"\n`, "transfer-token-batch", mark).map((a) => [a.token, a.amount]), [[7n, 9n]]);
  // one mark, and only at the very start of the file
  let e = await refused(() => read(`${one.address},5\n`, "send-zbc-batch", concat(mark, mark)), 2, "two marks");
  assert.match(e.message, /^f line 1: /);
  e = await refused(() => read(`${one.address},5\n\ufeff${one.address},5\n`), 2, "a mark on the second line");
  assert.match(e.message, /^f line 2: /);
  // one pair of quotes off a field of two characters or more, and nothing else
  e = await refused(() => read(`${one.address},""\n`), 2, "an empty field in quotes is a field, and no amount");
  assert.match(e.message, /^f line 1: amount must be a whole number/);
  e = await refused(() => read(`${one.address},"\n`), 2, "a quote alone stays");
  assert.match(e.message, /^f line 1: amount must be a whole number/);
  e = await refused(() => read(`${one.address},"1,000"\n`), 2, "a comma in quotes parts two fields");
  assert.equal(e.message, "f line 1: expected recipient,amount (3 fields given)");
  e = await refused(() => read(`"${one.address},5\n`), 2, "a quote that is not closed");
  assert.match(e.message, /^f line 1: /);
  e = await refused(() => read(`${one.address},""5""\n`), 2, "two pairs: one is taken off");
  assert.match(e.message, /^f line 1: amount must be a whole number/);
  // a private key with a blank in it: the line's number and its form, and nothing of the line
  const key = "5f".repeat(13) + "c0ffee" + "9a".repeat(16), words = "; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key";
  const broken = [`${one.address},${key.slice(0, 30)} ${key.slice(30)}`, `${key.slice(0, 20)}\t${key.slice(20, 40)} ${key.slice(40)}`, `${key.slice(0, 40)} ${key.slice(40)},5`,
                  `"${key.slice(0, 32)} ${key.slice(32)}",5`, `${one.address} 5 ${key.slice(0, 31)} ${key.slice(31)}`];
  for (const line of broken) {
    forgetTyped();
    e = await refused(() => read(`${one.address},5\n${line}\n`), 2, "a key with a blank in it");
    assert.equal(e.message, "f line 2: expected recipient,amount" + words);
    forgetTyped();
    e = await refused(() => read(`7,${one.address},5\n7 ${line}\n`, "transfer-token-batch"), 2, "a key with a blank in it, tokens");
    assert.equal(e.message, "f line 2: expected token_id,recipient,amount" + words);
  }
  // a good line is never refused for its run: an Ethereum address, a blank and nine digits are 49 hex characters without the blank
  const eth = "0x52908400098527886E0F7030069857D2E4169EE7";
  assert.ok(longestHexRun(`${eth} 123456789`.replace(/ /g, "")) >= 48 && longestHexRun(`${eth} 123456789`) === 0);
  assert.deepEqual(read(`${eth} 123456789\n`).map((a) => a.amount), [123456789n]);
  // and a line that is refused for another reason, with no such run, says its reason
  e = await refused(() => read(`${one.address} 5 6\n`), 2, "three fields");
  assert.equal(e.message, "f line 1: expected recipient,amount (3 fields given)");
  assert.deepEqual([longestHexRun(""), longestHexRun("ab".repeat(23) + "a"), longestHexRun("zz" + "AB".repeat(24) + "-" + "cd".repeat(30))], [0, 0, 60]);
  forgetTyped();
});

// ---- D20: nothing signed that was not said, nothing passed over --------------------------------------

test("the JSON of --json-input: every member is read or refused, and a whole number keeps every digit", async () => {
  const seed = "11".repeat(32), to = keyPairFromSeed("22".repeat(32)).address, g = "ab".repeat(32);
  const tail = ["--json-input", "--genesis", g, "--timestamp", "1700000000", "--fee", "7"];
  const run = async (text: string, ...more: string[]): Promise<{ rc: number; j: Vec; said: string }> => {
    const { rc, said } = await runMain(["send-zbc", ...tail, ...more], text);
    return { rc, j: parseJson(said) as Vec, said };
  };
  const u64le = (n: bigint): string => hex(new ByteWriter().i64(n).finish());
  // a number above 2^53 is read by its digits: a double would sign 9007199254740992
  for (const amount of [9007199254740993n, 9223372036854775807n, 1n]) {
    const r = await run(`{"sender_privkey": "${seed}", "recipient": "${to}", "amount": ${amount}}`, "--offline");
    assert.deepEqual([r.rc, r.j.payload.transaction_body_bytes, String(r.j.amount)], [0, u64le(amount), String(amount)]);
    const text = await run(`{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "${amount}"}`, "--offline");
    assert.equal(text.j.transaction_hash, r.j.transaction_hash);
  }
  // an id of a whole 64 bits without a sign, and one with a sign, each as its digits
  for (const id of ["18446744073709551615", "-9223372036854775808"]) {
    const { rc, said } = await runMain(["swap-accept", ...tail, "--offline"], `{"sender_privkey": "${seed}", "swap_id": ${id}}`);
    assert.ok(rc === 0 || rc === 2, said);
    assert.ok(!said.includes("must be a whole number or a text"), said);   // the kind is taken; the range is the parameter's own
  }
  const refusals: [string, string][] = [
    ['"amount": true', "amount must be a whole number or a text (in quotes), got: true"],
    ['"amount": 1.5', "amount must be a whole number or a text (in quotes), got: 1.5"],
    ['"amount": 5.0', "amount must be a whole number or a text (in quotes), got: "],
    ['"amount": 1e3', "amount must be a whole number or a text (in quotes), got: "],
    ['"amount": null', "amount must be a whole number or a text (in quotes), got: null"],
    ['"amount": [5]', "amount must be a whole number or a text (in quotes), got: a list"],
    ['"amount": {"a": 5}', "amount must be a whole number or a text (in quotes), got: an object"],
    ['"amount": 18446744073709551616', "amount must be a whole number or a text (in quotes), got: 18446744073709551616"],
    ['"amount": -9223372036854775809', "amount must be a whole number or a text (in quotes), got: -9223372036854775809"],
    ['"amount": "5", "offline": "true"', "offline must be true or false, got: a text"],
    ['"amount": "5", "offline": 1', "offline must be true or false, got: 1"],
    ['"amount": "5", "hex": null', "hex must be true or false, got: null"],
    ['"amount": "5", "verbose": "yes"', "verbose must be true or false, got: a text"],
    ['"amount": "5", "api_url": 5', "api_url must be a text (in quotes), got: 5"],
    ['"amount": "5", "message": 5', "message must be a text (in quotes), got: 5"],
    ['"amount": "5", "message": ["x"]', "message must be a text (in quotes), got: a list"],
    ['"amount": "5", "escrow": "x"', "escrow must be an object with approver, commission, timeout and instruction, got: a text"],
    ['"amount": "5", "escrow": []', "escrow must be an object with approver, commission, timeout and instruction, got: a list"],
    ['"amount": "5", "escrow": null', "escrow must be an object with approver, commission, timeout and instruction, got: null"],
    ['"amount": "5", "escrow": {}', "Escrow requires --escrow-approver"],
    ['"amount": "5", "escrow": {"timeout": 1800000000}', "Escrow requires --escrow-approver"],
    [`"amount": "5", "escrow": {"approver": "${to}", "comission": 1}`, "unknown field in the JSON: escrow.comission"],
    ['"amount": "5", "escrow": {"approver": 5}', "escrow.approver must be a text (in quotes), got: 5"],
    [`"amount": "5", "escrow": {"approver": "${to}", "timeout": 1800000000, "instruction": true}`, "escrow.instruction must be a text (in quotes), got: true"],
    ['"amount": "5", "encrypt": true', "unknown field in the JSON: encrypt (an option such as --encrypt, --chain or --genesis is typed on the command line)"],
    ['"amount": "5", "Message": "x"', "unknown field in the JSON: Message (an option such as"],
    ['"amount": "5", "survival": 5', "unknown field in the JSON: survival (an option such as"],
    ['"amount": "5", "expiry": 5', "unknown field in the JSON: expiry (an option such as"],
    ['"amount": "5", "token_id": 5', "unknown field in the JSON: token_id (an option such as"],
  ];
  for (const [members, words] of refusals) {
    for (const offline of [["--offline"], ["--api", "http://127.0.0.1:1"]]) {   // refused before anything is asked: nobody answers at that address
      const r = await run(`{"sender_privkey": "${seed}", "recipient": "${to}", ${members}}`, ...offline);
      assert.deepEqual([r.rc, r.j.error_class], [2, "usage"], members + ": " + r.said);
      assert.ok(String(r.j.error).startsWith(words), `${members}: ${r.j.error}`);
      assert.ok(!("transaction_hash" in r.j), members);
    }
  }
  // the input itself is an object
  for (const text of ["[]", '"x"', "5", "null", "true"]) assert.deepEqual([(await run(text, "--offline")).j.error], ["Invalid JSON input"], text);
  // a typed --offline is never taken back, and "offline": true is as good as typed
  const pay = `"sender_privkey": "${seed}", "recipient": "${to}", "amount": "5"`;
  let r = await run(`{${pay}, "offline": false}`, "--offline", "--api", "http://127.0.0.1:1");
  assert.deepEqual([r.rc, r.j.offline], [0, true], r.said);
  r = await run(`{${pay}, "offline": true}`, "--api", "http://127.0.0.1:1");
  assert.deepEqual([r.rc, r.j.offline], [0, true], r.said);
  // the members that are taken, each read: the message and the escrow are in what is signed
  r = await run(`{${pay}, "offline": true, "hex": false, "verbose": false, "message": "for the invoice", "escrow": {"approver": "${to}", "commission": 3, "timeout": "1800000000", "instruction": "on delivery"}}`);
  assert.deepEqual([r.rc, r.j.message, String(r.j.payload.escrow.commission), String(r.j.payload.escrow.timeout), r.j.payload.escrow.instruction],
                   [0, "for the invoice", "3", "1800000000", "on delivery"], r.said);
  assert.equal(r.j.payload.message_hex ?? hex(utf8(r.j.payload.message ?? "")), hex(utf8("for the invoice")));
  // survival and expiry are a parameter where the command has one: there they are read
  const order = await runMain(["swap-create", "--json-input", "--genesis", g, "--timestamp", "1700000000", "--fee", "7", "--offline"],
                              stringifyJson({ ...load("transactions-all.json").vectors.find((v: Vec) => v.command === "swap-create").params, sender_privkey: seed, expiry: "1700009999" }));
  assert.equal(order.rc, 0, order.said);
  assert.equal(String((parseJson(order.said) as Vec).expiry), "1700009999");
  // a command's own parameter of an option's name is that parameter: sign-message's message is a text or a number, never an option
  const signed = await runMain(["sign-message", "--json-input", "--genesis", g], `{"sender_privkey": "${seed}", "message": 5}`);
  assert.deepEqual([signed.rc, (parseJson(signed.said) as Vec).message], [0, "5"], signed.said);
});

test("what the JSON says counts as typed, however it is written", async () => {
  // a key in the place of the amount, one of its characters written as an escape: the text that was read holds no run of 48 hex
  // characters, the object that was read does
  const seed = "11".repeat(32), to = keyPairFromSeed("22".repeat(32)).address, key = "5f".repeat(13) + "c0ffee" + "9a".repeat(16);
  const escaped = (text: string, at: number): string => text.slice(0, at) + "\\u" + text.charCodeAt(at).toString(16).padStart(4, "0") + text.slice(at + 1);
  const tail = ["--json-input", "--genesis", "ab".repeat(32), "--timestamp", "1700000000", "--offline"];
  const places: [string, string][] = [
    ["the amount", `{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "${escaped(key, 9)}"}`],
    ["the recipient", `{"sender_privkey": "${seed}", "recipient": "${escaped(key, 40)}", "amount": "5"}`],
    ["a member's name", `{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "5", "${escaped(key, 20)}": 1}`],
    ["a name inside escrow", `{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "5", "escrow": {"approver": "${to}", "${escaped(key, 3)}": 1}}`],
    ["the approver", `{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "5", "escrow": {"approver": "${escaped(key, 63)}", "timeout": 1800000000}}`],
    ["a text in a list", `{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "5", "no_such": ["${escaped(key, 1)}"]}`],
  ];
  for (const [what, text] of places) {
    assert.ok(!text.includes(key), what);
    for (const verbose of [[], ["--verbose"]]) {
      const { rc, said } = await runMain(["send-zbc", ...tail, ...verbose], text);
      assert.equal(rc, 2, `${what}: ${said}`);
      assert.ok(!said.toLowerCase().includes(key) && !said.toLowerCase().includes(key.slice(8, 56)), `${what}: the key is repeated`);
    }
  }
});

test("the bounds of the descriptions are data, checked in one place", async () => {
  const account = keyPairFromSeed("22".repeat(32)).address, eth = "0x52908400098527886E0F7030069857D2E4169EE7";
  const usageOf = (run: () => unknown): string => {
    try { run(); } catch (e) { assert.ok(e instanceof ToolError && e.code === 2, (e as Error).message); return e.message; }
    return "";
  };
  const seen = { min_bytes: 0, max_bytes: 0, not_zero: 0, zbc_only: 0, key: 0 };
  for (const d of COMMANDS) {
    for (const p of d.params) {
      if (p.min_bytes !== undefined) {
        seen.min_bytes++;
        assert.equal(p.min_bytes, 1, `${d.command} ${p.name}`);
        assert.equal(usageOf(() => validateParam(p, "")), `${p.name} must not be empty`, `${d.command} ${p.name}`);
      }
      if (p.max_bytes !== undefined) {
        seen.max_bytes++;
        assert.equal(usageOf(() => validateParam(p, "a".repeat(p.max_bytes!))), "", `${d.command} ${p.name}: ${p.max_bytes} bytes are taken`);
        assert.equal(usageOf(() => validateParam(p, "a".repeat(p.max_bytes! + 1))), `${p.name} must be at most ${p.max_bytes} bytes long, got ${p.max_bytes! + 1}`);
        assert.ok(usageOf(() => validateParam(p, "\u00e9".repeat(p.max_bytes! / 2 + 1))).includes("bytes long"), `${d.command} ${p.name}: bytes are counted, not characters`);
        assert.equal(usageOf(() => validateParam(p, "\u00e9".repeat(p.max_bytes! / 2))), "");
      }
      if (p.not_zero) {
        seen.not_zero++;
        assert.equal(usageOf(() => validateParam(p, "0")), `${p.name} must not be 0`);
        assert.equal(usageOf(() => validateParam(p, "5")), "");
      }
      if (p.zbc_only) {
        seen.zbc_only++;
        assert.equal(usageOf(() => validateParam(p, eth)), `invalid ${p.name}: a ZooBC account (ZBC_...) is needed here`);
        assert.equal(usageOf(() => validateParam(p, account)), "");
      }
      if (p.kind === "key" || p.kind === "key32") {
        seen.key++;
        assert.equal(usageOf(() => validateParam(p, account)), `invalid ${p.name}: a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a ZBC_ address`, d.command);
        assert.equal(usageOf(() => validateParam(p, "ab".repeat(32))), "");
        assert.equal(usageOf(() => validateParam(p, encodeZbcAddress(decodeZbcAddress(account)!.payload, "ZNK"))), "");
      }
    }
  }
  assert.deepEqual(seen, { min_bytes: 11, max_bytes: 4, not_zero: 1, zbc_only: 1, key: 7 });
  // through the command line, before anything is asked: nobody answers at that address, and the refusal is a usage error
  const seed = "11".repeat(32), online = ["--api", "http://127.0.0.1:1"];
  for (const args of [["close-longevity", seed, "0"], ["release-authority-propose", seed, eth], ["attest-event", seed, "", "v"], ["setup-dataset", seed, "p", "", account],
                      ["unregister-gateway", seed, account], ["revoke-release", seed, "a".repeat(257)]]) {
    const { rc, said } = await runMain([...args, ...online]);
    assert.deepEqual([rc, (parseJson(said) as Vec).error_class], [2, "usage"], `${args[0]}: ${said}`);
  }
  // min_bytes also means: an empty text is no way to ask for the default. A multisig's nonce left out is 0; given empty it is refused.
  const m = load("transactions-all.json").vectors.find((v: Vec) => v.command === "multisig");
  assert.ok(m && def("multisig").params.find((p) => p.name === "nonce")?.default === "0");
  const tail = ["--json-input", "--offline", "--genesis", m.genesis, "--timestamp", String(m.timestamp), "--fee", String(m.fee), ...optionArgs(m, def("multisig"))];
  const fields = { ...m.params, sender_privkey: m.key };
  const withNonce = (nonce?: string): Promise<{ rc: number; said: string }> => {
    const given: Vec = { ...fields };
    if (nonce === undefined) delete given.nonce; else given.nonce = nonce;
    return runMain(["multisig", ...tail], stringifyJson(given));
  };
  const [zero, left, empty] = [await withNonce("0"), await withNonce(), await withNonce("")];
  assert.deepEqual([zero.rc, left.rc, empty.rc], [0, 0, 2], empty.said);
  assert.equal((parseJson(left.said) as Vec).transaction_hash, (parseJson(zero.said) as Vec).transaction_hash);
  assert.equal((parseJson(empty.said) as Vec).error, "nonce must not be empty");
});

test("an empty text in the place of a parameter with a default is the default", async () => {
  // typed and in the JSON, for every parameter of every command that has a default and no min_bytes: the transaction is the one
  // with the default written out. "0" is a default like another.
  const vectors: Vec[] = [...load("transactions.json").vectors, ...load("transactions-all.json").vectors];
  let checked = 0, zero = 0;
  for (const d of COMMANDS) {
    const withDefault = d.params.filter((p) => p.default && p.min_bytes === undefined && p.kind !== "privkey");
    const v = vectors.find((x) => x.command === d.command);
    if (withDefault.length === 0 || !v || d.needs_node || d.params.some((p) => p.kind === "file") || d.command === "voucher-create") continue;
    const tail = ["--offline", "--genesis", v.genesis, "--timestamp", String(v.timestamp), "--fee", String(v.fee), ...optionArgs(v, d)];
    const base: Record<string, string> = { ...paramsOf(v), [d.params[0].name]: v.key };
    for (const p of withDefault) {
      const written = { ...base, [p.name]: p.default! }, emptied = { ...base, [p.name]: "" };
      const words = (given: Record<string, string>): string[] => [d.command, ...d.params.map((q) => given[q.name] ?? q.default ?? ""), ...tail];
      const runs = [await runMain([d.command, "--json-input", ...tail], stringifyJson(written)), await runMain([d.command, "--json-input", ...tail], stringifyJson(emptied)),
                    await runMain(words(emptied))];
      const first = parseJson(runs[0].said) as Vec;
      for (const r of runs.slice(1)) {
        const j = parseJson(r.said) as Vec;
        assert.deepEqual([r.rc, j.transaction_hash ?? j.error], [runs[0].rc, first.transaction_hash ?? first.error], `${d.command} ${p.name}: ${r.said.slice(0, 300)}`);
      }
      if (runs[0].rc === 0) checked++;
      if (p.default === "0") zero++;
    }
  }
  assert.ok(checked >= 20 && zero >= 10, `${checked} places signed, ${zero} of them with the default 0`);
});

test("parseJson keeps a text as it is written, whatever number it looks like", () => {
  const text = '{"a": "one: 1234567890123456, two", "b": [9007199254740993, 5, -5, 1.5, "~bigint~7~bigint~"], "c": -9223372036854775808}';
  assert.deepEqual(parseJson(text), { a: "one: 1234567890123456, two", b: [9007199254740993n, 5, -5, 1.5, "~bigint~7~bigint~"], c: -9223372036854775808n });
});

test("a length is never cut: 65536 bytes in every place that writes one", async () => {
  // the writer itself: a number that does not fit its width is an error, never its last bytes
  assert.deepEqual([hex(new ByteWriter().u8(255).finish()), hex(new ByteWriter().u16(65535).finish()), hex(new ByteWriter().u32(4294967295).finish())], ["ff", "ffff", "ffffffff"]);
  for (const write of [() => new ByteWriter().u8(256), () => new ByteWriter().u16(65536), () => new ByteWriter().u32(4294967296), () => new ByteWriter().u8(-1),
                       () => new ByteWriter().u16(1.5), () => new ByteWriter().i64(1n << 64n), () => new ByteWriter().i64(-(1n << 63n) - 1n)]) assert.throws(write, RangeError);
  // every field of every description behind a length of one or two bytes
  const sender = keyPairFromSeed("11".repeat(32)), ctx: BodyContext = { sender };
  const two: string[] = [], one: string[] = [];
  for (const d of COMMANDS) {
    for (const f of d.body) {
      if (f.computed || !["str16", "hex16", "str8"].includes(f.encoding)) continue;
      const most = f.encoding === "str8" ? 255 : 65535, fill = (n: number): string => (f.encoding === "hex16" ? "ab" : "a").repeat(n);
      (most === 255 ? one : two).push(`${d.command} ${f.from}`);
      const kept = encodeField(f, { [f.from]: fill(most) }, ctx);
      assert.deepEqual([kept.length, hex(kept.subarray(0, most === 255 ? 1 : 2))], [most + (most === 255 ? 1 : 2), most === 255 ? "ff" : "ffff"], `${d.command} ${f.from}`);
      for (const more of [most + 1, 65536, 65536 + 5, 131072]) {
        const e = await refused(() => encodeField(f, { [f.from]: fill(more) }, ctx), 2, `${d.command} ${f.from} of ${more} bytes`);
        assert.equal(e.message, `${f.from} is longer than ${most} bytes`);
      }
      if (f.encoding === "str16") {   // bytes, not characters
        const e = await refused(() => encodeField(f, { [f.from]: "\u00e9".repeat(32768) }, ctx), 2, `${d.command} ${f.from} of 32768 characters of two bytes`);
        assert.equal(e.message, `${f.from} is longer than 65535 bytes`);
      }
    }
  }
  for (const place of ["issue-token symbol", "issue-token name", "app-create params_hex", "app-move move_hex"]) assert.ok(two.includes(place), place);
  assert.ok(one.includes("declare-source pointer"), one.join());
  // the bodies written by hand: a reason, a URL, a pointer, an event id, the lines of a batch, of 65536 bytes or entries
  const chain = signingContext("ab".repeat(32)), long = "a".repeat(65536), to = keyPairFromSeed("22".repeat(32));
  const made = (command: string, v: Record<string, string>): Promise<unknown> => build(def(command), v, sender, chain, {});
  let e = await refused(() => made("decline-escrow-request", { target_id: "5", reason: long, target: "request", counterparty: "-" }), 2, "a reason of 65536 bytes");
  assert.equal(e.message, "reason is longer than 512 bytes");
  const source = { url: "https://a.example/x", pointer: "", first_height: "10", interval: "0", rounds: "1", form: "text", decimals: "0" };
  e = await refused(() => made("declare-source", { ...source, url: "https://a.example/" + long }), 2, "a URL of 65536 bytes");
  assert.match(e.message, /the URL is 1 to 256 bytes/);
  e = await refused(() => made("declare-source", { ...source, pointer: "/" + long }), 2, "a pointer of 65536 bytes");
  assert.match(e.message, /the JSON pointer is at most 128 bytes/);
  const fact = { escrow_hash: "cd".repeat(32), until_height: "100", fact: "event", a: "id", b: "", c: "", d: "" };
  for (const part of ["a", "b"]) {
    e = await refused(() => made("escrow-approve-when", { ...fact, [part]: long }), 2, "an event's " + part + " of 65536 bytes");
    assert.match(e.message, /^ApproveEscrowWhen: fact 2: /);
  }
  e = await refused(() => made("block-set", { lines: Array.from({ length: 256 }, () => "block funds everybody").join(",") }), 2, "256 lines");
  assert.match(e.message, /a body carries 1 to 32 lines, not 256/);
  const action = { line: 1, token: 0n, recipient: to.accountBytes, amount: 1n };
  assert.equal(hex(batchBody("send-zbc-batch", Array.from({ length: 65535 }, () => action)).subarray(0, 2)), "ffff");
  assert.throws(() => batchBody("send-zbc-batch", Array.from({ length: 65536 }, () => action)), RangeError);
  assert.throws(() => batchBody("send-zbc-batch", [{ ...action, recipient: new Uint8Array(256) }]), RangeError);
  // through the command line: 65536 bytes do not fit one argument, so they come in the JSON. 65535 bytes are signed, one more is refused.
  const tail = ["--json-input", "--offline", "--genesis", "ab".repeat(32), "--timestamp", "1700000000", "--fee", "7"];
  const places: [string, Record<string, string>, string, (n: number) => string][] = [
    ["issue-token", { symbol: "TKN", name: "Token", decimals: "2", supply: "100", backing: "100000000", flags: "0" }, "name", (n) => "n".repeat(n)],
    ["issue-token", { symbol: "TKN", name: "Token", decimals: "2", supply: "100", backing: "100000000", flags: "0" }, "symbol", (n) => "S".repeat(n)],
    ["app-move", { app_id: "5", move_hex: "00" }, "move_hex", (n) => "ab".repeat(n)],
  ];
  for (const [command, base, name, fill] of places) {
    const d = def(command), filled = Object.fromEntries(d.params.map((p) => [p.name, base[p.name] ?? p.default ?? ""]));
    const run = (n: number): Promise<{ rc: number; said: string }> => runMain([command, ...tail], stringifyJson({ ...filled, sender_privkey: "11".repeat(32), [name]: fill(n) }));
    const most = await run(65535), more = await run(65536);
    const j = parseJson(most.said) as Vec;
    assert.equal(most.rc, 0, `${command} ${name}: ${most.said.slice(0, 300)}`);
    const content = name === "move_hex" ? fill(65535) : hex(utf8(fill(65535)));
    assert.ok(String(j.payload.transaction_body_bytes).includes("ffff" + content), `${command} ${name}: the length and every byte behind it`);
    assert.deepEqual([more.rc, (parseJson(more.said) as Vec).error], [2, `${name} is longer than 65535 bytes`], `${command} ${name}`);
  }
});

test("a node's answer of another kind signs nothing", async () => {
  // commands.md, the preface: a number is a JSON integer of 64 bits, hex is a text of whole pairs; anything else is exit 1, through
  // the library as through the command line, and never a value cut to fit
  const sender = keyPairFromSeed("11".repeat(32)), ctx = signingContext("ab".repeat(32)), giver = hex(keyPairFromSeed("22".repeat(32)).accountBytes);
  const approver = hex(keyPairFromSeed("33".repeat(32)).accountBytes);
  let reply = "{}";
  const asked: string[] = [];
  const node = await standIn((method, path) => { asked.push(`${method} ${path}`); return { status: 200, body: reply }; });
  const client = new Client({ api: node.url });
  const odd = ['"5"', "1.5", "5.0", "1e2", "true", "false", "null", "[5]", '{"a": 5}', "9223372036854775808", "-9223372036854775809"];
  const noText = ["5", "1.5", "true", "null", "[]", "{}"];
  try {
    // ofKinds and namedFee themselves
    assert.ok(ofKinds(readJson('{"a": "x", "n": -9223372036854775808, "m": 9223372036854775807, "b": false}'), { a: "text", n: "whole", m: "whole", b: "bool", absent: "whole" }));
    for (const x of odd) assert.ok(!ofKinds(readJson(`{"n": ${x}}`), { n: "whole" }), "a whole number that is " + x);
    for (const x of noText) assert.ok(!ofKinds(readJson(`{"t": ${x}}`), { t: "text" }), "a text that is " + x);
    for (const x of ["1", "0", '"true"', "null"]) assert.ok(!ofKinds(readJson(`{"b": ${x}}`), { b: "bool" }), "true or false that is " + x);
    for (const x of [null, "x", 5n, [], true]) assert.ok(!ofKinds(x, {}), "an answer that is no object");
    const fee = (text: string): bigint => namedFee(readJson(text) as { [key: string]: never }, ["claim_declare_fee", "claim_allowance"], "voucher");
    assert.deepEqual([fee('{"claim_declare_fee": 0}'), fee('{"claim_declare_fee": 9223372036854775807}'), fee('{"claim_allowance": 7}'), fee('{"claim_declare_fee": 600000000, "claim_allowance": 7}')],
                     [0n, 9223372036854775807n, 7n, 600000000n]);   // no ceiling of 5 ZBC: a block takes a claim's minimum
    for (const x of [...odd, "-1", "18446744073709551615"]) {
      const e = await refused(() => fee(`{"claim_declare_fee": ${x}, "claim_allowance": 7}`), 1, "a fee that is " + x);
      assert.equal(e.message, "the node's answer about the voucher is not the expected JSON");
    }
    await refused(() => fee("{}"), 1, "no fee named");
    // an allowance
    const allowance = (members: string, feeGiven = false): Promise<unknown> => {
      reply = `{"giver": "${giver}", "can_reply": true, "left": 5, "replies_left": 2, "reply_minimum_fee": 1000${members ? ", " + members : ""}}`;
      return build(def("allowance-reply"), { offer_tx_id: "77" }, sender, ctx, { client, feeGiven });
    };
    const taken = await allowance("") as Vec;
    assert.deepEqual([taken.fee, hex(taken.recipient), taken.extra.left], [1000n, giver, 5n]);
    const wrong = ['"giver": 5', '"giver": "zz"', '"giver": "abc"', '"giver": ""', '"can_reply": 1', '"can_reply": "true"', '"why_not": 5', ...odd.flatMap((x) => [`"left": ${x}`, `"replies_left": ${x}`]),
                   ...[...odd, "-1"].map((x) => `"reply_minimum_fee": ${x}`)];
    for (const members of wrong) {
      const e = await refused(() => allowance(members), 1, "an allowance with " + members);
      assert.equal(e.message, "the node's answer about the allowance is not the expected JSON");
    }
    reply = `{"giver": "${giver}", "can_reply": true}`;
    await refused(() => build(def("allowance-reply"), { offer_tx_id: "77" }, sender, ctx, { client }), 1, "an allowance that names no fee");
    // a fee the caller gave stands: the node's is not looked at, whatever it is
    for (const members of ['"reply_minimum_fee": "x"', '"reply_minimum_fee": 1.5']) assert.equal((await allowance(members, true) as Vec).fee, null);
    reply = `{"giver": "${giver}", "can_reply": true}`;
    assert.equal((await build(def("allowance-reply"), { offer_tx_id: "77" }, sender, ctx, { client, feeGiven: true })).fee, null);
    let e = await refused(() => allowance('"can_reply": false, "why_not": "spent"'), 6, "an allowance that cannot pay");
    assert.equal(e.message, "the allowance cannot pay a reply now: spent");
    // the vouchers under a key
    const vouchers = (members: string, without = ""): Promise<unknown> => {
      const row: Record<string, string> = { create_tx_id: '"-5"', status: '"open"', blocks_left: "9", claimable: "true", why_not: '""', amount: "100", claim_yield: "1", claim_declare_fee: "10" };
      if (without) delete row[without];
      reply = `{"vouchers": [{${Object.entries(row).map(([k, x]) => `"${k}": ${x}`).join(", ")}${members ? ", " + members : ""}}]}`;
      return openVouchers(client, sender.publicKey);
    };
    assert.deepEqual(((await vouchers("")) as Vec[]).map((c) => [c.create_tx_id, c.amount]), [["-5", 100n]]);   // an id is signed: -5 is one
    const badVouchers = ['"create_tx_id": 5', '"create_tx_id": "abc"', '"create_tx_id": ""', '"create_tx_id": "9223372036854775808"', '"create_tx_id": "1.0"', '"create_tx_id": " 5"',
                         '"status": 5', '"why_not": 5', '"claimable": "true"', '"claimable": 1', ...odd.flatMap((x) => [`"blocks_left": ${x}`, `"amount": ${x}`, `"claim_yield": ${x}`])];
    for (const members of badVouchers) {
      e = await refused(() => vouchers(members), 1, "a voucher with " + members);
      assert.equal(e.message, "the node's answer about the voucher is not the expected JSON");
    }
    await refused(() => vouchers("", "create_tx_id"), 1, "a voucher without its creation");
    for (const rows of ["[5]", '["x"]', "[null]", "[[]]"]) {
      reply = `{"vouchers": ${rows}}`;
      await refused(() => openVouchers(client, sender.publicKey), 1, "a voucher that is " + rows);
    }
    // an escrow request
    const request = (members: string, without = ""): Promise<unknown> => {
      const row: Record<string, string> = { id_str: '"9"', status_name: '"pending"', requester_address: `"${giver}"`, approver_address: `"${approver}"`, proposed_amount: "9007199254740993", commission: "3",
                                            timeout: "1800000000", instruction: '"on delivery"' };
      if (without) delete row[without];
      reply = `{"escrow_requests": [{${Object.entries(row).map(([k, x]) => `"${k}": ${x}`).join(", ")}${members ? ", " + members : ""}}]}`;
      return build(def("fund-escrow-request"), { request_id: "9" }, sender, ctx, { client });
    };
    const funded = await request("") as Vec;
    assert.deepEqual([hex(funded.body), funded.escrow.commission, funded.escrow.timeout, funded.escrow.instruction], [hex(new ByteWriter().i64(9007199254740993n).finish()), 3n, 1800000000n, "on delivery"]);
    assert.deepEqual([(await request("", "commission") as Vec).escrow.commission, (await request("", "timeout") as Vec).escrow.timeout], [0n, 0n]);   // not there: 0
    assert.equal((await request(`"instruction_hex": "${hex(utf8("sealed"))}"`) as Vec).escrow.instruction, "sealed");
    const badRequests = ['"requester_address": 5', '"requester_address": "zz"', '"approver_address": null', '"approver_address": "abc"', '"proposed_amount": 0', '"proposed_amount": -5', '"commission": -1',
                         '"timeout": -1', '"instruction_hex": "abc"', '"instruction_hex": "zz"', '"instruction_hex": "ff"', '"instruction_hex": 5', '"instruction": 5', '"instruction": null', '"status_name": 5',
                         ...odd.flatMap((x) => [`"proposed_amount": ${x}`, `"commission": ${x}`, `"timeout": ${x}`])];
    for (const members of badRequests) {
      e = await refused(() => request(members), 1, "an escrow request with " + members);
      assert.equal(e.message, "the node's escrow request 9 is incomplete");
    }
    for (const half of ["\\ud800", "a\\udfffb"]) {   // no JSON, so no answer at all
      e = await refused(() => request(`"instruction": "${half}"`), 1, "an escrow request with half of a surrogate pair");
      assert.equal(e.message, "unexpected escrow_requests answer from the node");
    }
    for (const without of ["requester_address", "approver_address", "proposed_amount"]) await refused(() => request("", without), 1, "an escrow request without " + without);
    e = await refused(() => request('"status_name": "funded"'), 6, "a request that is not pending");
    // whose list: the account the node names, as hex, or nothing is signed
    const add = (answerText: string): Promise<unknown> => {
      reply = answerText;
      return build(def("sender-list-add"), { list: "accept", sender: keyPairFromSeed("44".repeat(32)).address }, sender, ctx, { client });
    };
    assert.equal(((await add(`{"list_holder": "${giver}"}`)) as Vec).extra.holder, giver);
    assert.equal(((await add("{}")) as Vec).extra.holder, hex(sender.accountBytes));   // a node without the member: the sender's own
    for (const x of ["5", '""', '"zz"', '"abc"', "null", "true", "[]", `["${giver}"]`]) {
      e = await refused(() => add(`{"list_holder": ${x}}`), 1, "a list_holder that is " + x);
      assert.equal(e.message, "the node's answer about the list is not the expected JSON");
      e = await refused(() => build(def("block-set"), { lines: "block funds " + keyPairFromSeed("44".repeat(32)).address }, sender, ctx, { client }), 1, "block-set, a list_holder that is " + x);
      assert.throws(() => answeredHolder(readJson(`{"holder": ${x}}`) as { [key: string]: never }, "holder"), (err: Error) => err instanceof ToolError && err.code === 1);
    }
    assert.throws(() => answeredHolder({}, "holder"), (err: Error) => err instanceof ToolError && err.code === 1);
    // the height of the latest block, which the proof of ownership signs as four bytes
    const block = (members: string): Promise<{ hash: Uint8Array; height: number }> => { reply = `{"block_hash": "${"cd".repeat(32)}"${members}}`; return client.latestBlock(); };
    for (const n of [0, 100, 4294967295]) assert.equal((await block(`, "height": ${n}`)).height, n);
    for (const x of ["", ...odd, "-1", "4294967296"]) {
      e = await refused(() => block(x && `, "height": ${x}`), 1, "a latest block whose height is " + (x || "not there"));
      assert.equal(e.message, "Failed to fetch latest block from " + node.url);
    }
    // its hash: `hash` counts when block_hash is not there or empty, and a block_hash of another kind is no answer
    const named = (members: string): Promise<{ hash: Uint8Array; height: number }> => { reply = `{${members}, "height": 7}`; return client.latestBlock(); };
    for (const x of ["", '"block_hash": "", ']) assert.equal(hex((await named(`${x}"hash": "${"ef".repeat(32)}"`)).hash), "ef".repeat(32), x);
    for (const x of ["5", "0", "true", "false", "[]", "{}", '"zz"', `"${"cd".repeat(31)}"`]) await refused(() => named(`"block_hash": ${x}, "hash": "${"ef".repeat(32)}"`), 1, "a block_hash that is " + x);
    for (const x of ["[]", "5", "null", `"${"cd".repeat(32)}"`]) { reply = x; await refused(() => client.latestBlock(), 1, "a latest block that is " + x); }
    // and the holder of a list that is shown, for --test
    const show = (holder: string): Promise<unknown> => {
      reply = `{${holder ? `"holder": ${holder}, ` : ""}"entries": []}`;
      return runHelper("sender-list-show", { account: sender.address, "--test": "t" }, { client, context: async () => ctx, timestamp: 1n, readFile: () => utf8(keyPairFromSeed("44".repeat(32)).address + "\n") });
    };
    assert.equal(((await show(`"${giver}"`)) as Vec).out.tested.length, 1);
    for (const x of ["", "5", '""', '"zz"', "null"]) {
      e = await refused(() => show(x), 1, "a shown list whose holder is " + (x || "not there"));
      assert.equal(e.message, "the node's answer about the list is not the expected JSON");
    }
    // through the command line: exit 1, and nothing was posted
    asked.length = 0;
    reply = `{"giver": "${giver}", "can_reply": true, "left": 1.5, "replies_left": 2, "reply_minimum_fee": 1000}`;
    const r = await runCli(["allowance-reply", "11".repeat(32), "77", "--genesis", "ab".repeat(32), "--api", node.url]);
    assert.deepEqual([r.rc, answer(r.out).error_class, asked.some((a) => a.startsWith("POST"))], [1, "internal", false], r.out);
    reply = `{"block_hash": "${"cd".repeat(32)}", "height": "100"}`;
    const register = await runCli(["register-node", "11".repeat(32), "33".repeat(32), "100000000000", "--fee", "5", "--genesis", "ab".repeat(32), "--api", node.url]);
    assert.deepEqual([register.rc, answer(register.out).error, asked.some((a) => a.startsWith("POST"))], [1, "Failed to fetch latest block from " + node.url, false], register.out);
  } finally { await node.close(); }
});

test("a batch's fee times its lines is a fee, and a sum that has no place is left out", async () => {
  const to = keyPairFromSeed("22".repeat(32)).address, dir = mkdtempSync(join(tmpdir(), "zbc-ts-"));
  const most = 9223372036854775807n;
  try {
    const file = join(dir, "p"), tail = ["--genesis", "ab".repeat(32), "--timestamp", "1700000000"];
    const run = async (lines: number, fee: bigint, ...more: string[]): Promise<{ rc: number; j: Vec; said: string }> => {
      writeFileSync(file, (to + ",1\n").repeat(lines));
      const { rc, said } = await runMain(["send-zbc-batch", "11".repeat(32), file, "--fee", String(fee), ...tail, ...more]);
      return { rc, j: more.includes("--verbose") ? {} : parseJson(said) as Vec, said };
    };
    // refused before a node is asked: nobody answers at that address, and the refusal is a usage error
    let r = await run(2, most / 2n + 1n, "--api", "http://127.0.0.1:1");
    assert.deepEqual([r.rc, r.j.error], [2, `--fee ${most / 2n + 1n} for each of the 2 lines of a transaction is more than ${most}, the most a fee can be: nothing was signed`]);
    r = await run(30, most / 25n + 1n, "--offline");   // the fullest transaction has 25 lines
    assert.deepEqual([r.rc, r.j.error], [2, `--fee ${most / 25n + 1n} for each of the 25 lines of a transaction is more than ${most}, the most a fee can be: nothing was signed`]);
    r = await run(30, most / 25n, "--offline");
    assert.deepEqual([r.rc, r.j.transactions.map((t: Vec) => String(t.fee))], [0, [String(most / 25n * 25n), String(most / 25n * 5n)]]);
    r = await run(1, most, "--offline");
    assert.deepEqual([r.rc, String(r.j.transactions[0].fee)], [0, String(most)]);
    // amounts whose sum is more than 64 bits hold: each line pays what it says, only the sum has no place
    writeFileSync(file, `${to},${most}\n${to},1\n`.repeat(13) + `${to},5\n`.repeat(3));
    let b = await runMain(["send-zbc-batch", "11".repeat(32), file, "--fee", "1", ...tail, "--offline"]);
    const j = parseJson(b.said) as Vec;
    assert.deepEqual([b.rc, j.transactions.map((t: Vec) => "total_amount" in t), String(j.transactions[1].total_amount)], [0, [false, true], "16"]);   // line 26 pays 1, then three lines of 5
    b = await runMain(["send-zbc-batch", "11".repeat(32), file, "--fee", "1", ...tail, "--offline", "--verbose"]);
    assert.deepEqual([b.rc, /^ +1 +1-25 +25 +- +25 /m.test(b.said), b.said.includes("undefined")], [0, true, false], b.said);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("the small ones: what an escrow's fact repeats, a cancel's key, a refused voucher's date, a rule stated twice", async () => {
  const seed = "11".repeat(32), g = "ab".repeat(32), one = keyPairFromSeed("22".repeat(32)).address, two = keyPairFromSeed("33".repeat(32)).address;
  const offline = ["--offline", "--genesis", g, "--timestamp", "1700000000", "--fee", "7"];
  // escrow-approve-when: the answer names the fact and the height and repeats none of a to d; of two wrong parts the earlier is named
  let r = await runMain(["escrow-approve-when", seed, "cd".repeat(32), "100", "payment", "0", "5", one, two, ...offline]);
  let j = parseJson(r.said) as Vec;
  assert.deepEqual([r.rc, j.fact, String(j.until_height), typeof j.body_hex, ["a", "b", "c", "d"].filter((k) => k in j)], [0, "payment", "100", "string", []], r.said);
  r = await runMain(["escrow-approve-when", seed, "cd".repeat(32), "100", "payment", "x", "y", one, two, ...offline]);
  assert.match((parseJson(r.said) as Vec).error, /^token_id must be a whole number/);
  r = await runMain(["escrow-approve-when", seed, "cd".repeat(32), "100", "payment", "0", "y", one, two, ...offline]);
  assert.match((parseJson(r.said) as Vec).error, /^b must be a whole number/);
  // cancel-pending: a private key that is none is a usage error, online and before anything is asked
  for (const key of ["11".repeat(31), "zz".repeat(32), "", "ed25519:" + seed]) {
    r = await runMain(["cancel-pending", key, "ef".repeat(32), "--api", "http://127.0.0.1:1", "--genesis", g]);
    assert.deepEqual([r.rc, (parseJson(r.said) as Vec).error_class], [2, "usage"], r.said);
  }
  // --rule: stated twice, whatever it says
  for (const rules of [["X=on", "X=on"], ["X=on", "X=off"], ["X=off", "X=off"]]) {
    r = await runMain(["send-zbc", seed, one, "5", ...offline, ...rules.flatMap((x) => ["--rule", x])]);
    assert.deepEqual([r.rc, (parseJson(r.said) as Vec).error], [2, "--rule X is given twice"]);
  }
  // --chain takes a chain's other names
  const key = hex(keyPairFromSeed("22".repeat(32)).publicKey);
  const named = async (chain: string): Promise<Vec> => parseJson((await runMain(["send-zbc", seed, key, "5", ...offline, "--chain", chain])).said) as Vec;
  const zbc = await named("zbc");
  assert.ok(zbc.transaction_hash);
  for (const [name, same] of [["zoobc", "zbc"], ["evm", "eth"], ["ethereum", "eth"], ["substrate", "dot"], ["polkadot", "dot"], ["dataset", "zbs"], ["DATASET", "zbs"], ["Substrate", "dot"]]) {
    const [a, b] = [await named(name), await named(same)];
    assert.deepEqual([a.success, a.transaction_hash ?? a.error], [b.success, b.transaction_hash ?? b.error], name);
  }
  // voucher-create, refused: the date the keys are kept until is named when a calendar holds it, and left out when none does
  const node = await standIn((method) => (method === "POST" ? { status: 400, body: '{"error": "the timestamp is too far from the node\'s clock"}' } : { status: 404, body: '{"error": "not found"}' }));
  const dir = mkdtempSync(join(tmpdir(), "zbc-ts-"));
  try {
    const create = async (name: string, timestamp: string): Promise<Vec> => {
      const { rc, out } = await runCli(["voucher-create", seed, "1", "10000000", "172800", "0", "--qr-file", join(dir, name), "--api", node.url, "--genesis", g, "--fee", "1000", "--timestamp", timestamp]);
      const a = answer(out);
      assert.deepEqual([rc, a.outcome, a.qr_file], [6, "refused", join(dir, name + ".refused")], out);
      return a;
    };
    assert.equal((await create("a", "1700000000")).qr_file_expires, "2023-11-14 23:13:20 UTC");
    for (const [name, timestamp] of [["b", "9223372036854775000"], ["c", "8640000000001"]]) assert.ok(!("qr_file_expires" in await create(name, timestamp)), timestamp);
    assert.equal((await create("d", "8639999996400")).qr_file_expires, "+275760-09-13 00:00:00 UTC".replace("+", ""));
  } finally {
    rmSync(dir, { recursive: true, force: true });
    await node.close();
  }
});

// ---- D21: the seven small places ----------------------------------------------------------------------

test("the token named twice is one token or nothing", async () => {
  const seed = "11".repeat(32), to = keyPairFromSeed("22".repeat(32)).address;
  const tail = ["--offline", "--genesis", "ab".repeat(32), "--timestamp", "1700000000", "--fee", "7"];
  const typed = async (token: string[], ...more: string[]): Promise<Vec> => parseJson((await runMain(["liquid-payment", seed, to, "5", "60", ...token, ...more, ...tail])).said) as Vec;
  const said = async (token: Vec, ...more: string[]): Promise<Vec> =>
    parseJson((await runMain(["liquid-payment", "--json-input", ...more, ...tail], stringifyJson({ sender_privkey: seed, recipient: to, amount: 5, complete_minutes: 60, ...token }))).said) as Vec;
  const seven = await typed(["7"]), zbc = await typed([]);
  assert.ok(seven.transaction_hash && zbc.transaction_hash && seven.transaction_hash !== zbc.transaction_hash);
  // one token, however it is written and wherever it is said
  for (const j of [await typed([], "--token", "7"), await typed(["7"], "--token", "07"), await typed([""], "--token", "7"), await said({ token_id: 7 }, "--token", "7"), await said({ token_id: "" }, "--token", "7"),
                   await said({}, "--token", "7"), await said({ token_id: "007" })]) assert.equal(j.transaction_hash, seven.transaction_hash, stringifyJson(j));
  for (const j of [await typed([], "--token", "0"), await typed(["0"], "--token", "00"), await said({ token_id: 0 }, "--token", "0")]) assert.equal(j.transaction_hash, zbc.transaction_hash, stringifyJson(j));
  // two of them: 0 is ZBC and not "nothing"
  for (const j of [await typed(["7"], "--token", "9"), await typed(["0"], "--token", "9"), await typed(["7"], "--token", "0"), await said({ token_id: 7 }, "--token", "9"), await said({ token_id: 0 }, "--token", "9"),
                   await said({ token_id: -7 }, "--token", "7")]) assert.deepEqual([j.exit_code, j.error], [2, "token_id and --token disagree; give it once"]);
  // --token is read as the parameter is
  for (const x of ["x", "", " 7", "7.0", "+7", "9223372036854775808", "-9223372036854775809"]) assert.deepEqual([(await typed([], "--token", x)).exit_code], [2], JSON.stringify(x));
  assert.ok((await typed([], "--token", "-9223372036854775808")).transaction_hash);
});

test("half of a surrogate pair is no JSON, in whatever place", async () => {
  const seed = "11".repeat(32), to = keyPairFromSeed("22".repeat(32)).address;
  const tail = ["--json-input", "--offline", "--genesis", "ab".repeat(32), "--timestamp", "1700000000", "--fee", "7"];
  const run = async (members: string): Promise<Vec> => parseJson((await runMain(["setup-dataset", ...tail], `{"sender_privkey": "${seed}", "recipient": "${to}", "property": "p", ${members}}`)).said) as Vec;
  for (const members of ['"value": "\\ud800"', '"value": "a\\udfffb"', '"value": "\\udc00\\ud800"', '"value": "v", "\\ud800": 1', '"value": "v", "message": "\\ud83d"', '"value": ["\\ud800"]',
                         '"value": "v", "escrow": {"\\udc00": 1}', '"value": "v", "escrow": {"approver": "\\ud800"}']) {
    const j = await run(members);
    assert.deepEqual([j.exit_code, j.error, "transaction_hash" in j], [2, "Invalid JSON input", false], members);
  }
  const whole = await run('"value": "\\ud83d\\ude00"');
  assert.ok(whole.transaction_hash);
  assert.equal((await run('"value": "\u{1f600}"')).transaction_hash, whole.transaction_hash);
  // of two members of one name the last counts, and the number -0 is the text 0
  assert.equal((await run('"value": "v", "value": "w"')).transaction_hash, (await run('"value": "w"')).transaction_hash);
  assert.equal((await run('"value": -0')).transaction_hash, (await run('"value": "0"')).transaction_hash);
  // and the library signs no text as another one: a message, an escrow's instruction
  const kp = keyPairFromSeed(seed);
  const sign = (instruction: string): SignedTransaction => signTransaction({ type: 1, timestamp: 1700000000n, sender: kp.accountBytes, recipient: parseAccount(to).bytes, fee: 7n, body: sendZbcBody(5n),
                                                                             escrow: { approver: to, commission: 0n, timeout: 1800000000n, instruction } }, kp, signingContext("ab".repeat(32)));
  for (const half of ["\ud800", "a\udfffb", "\udc00\ud800"]) {
    assert.throws(() => utf8(half), /half of a surrogate pair/);
    assert.throws(() => sign(half), /half of a surrogate pair/);
  }
  assert.equal(hex(utf8("\ud83d\ude00\ufffd")), "f09f9880efbfbd");
  assert.ok(sign("\ud83d\ude00").hash);
});

test("a holder of 255 bytes at most, a key type that is a text, a number its field holds", async () => {
  // the length of a holder is one byte in the entry's hash
  const holder = (n: number): Uint8Array => answeredHolder({ holder: "ab".repeat(n) }, "holder");
  assert.deepEqual([holder(1).length, holder(255).length], [1, 255]);
  for (const n of [0, 256, 65536]) assert.throws(() => holder(n), (e: Error) => e instanceof ToolError && e.code === 1 && e.message === "the node's answer about the list is not the expected JSON");
  // node_key_type counts only as a text that is not empty; without fee-params the answer is "not known"
  for (const x of [true, 5, 5n, ["ed25519"], { a: 1 }, null, "", false]) {
    assert.equal(typedNodeKeys({ node_key_type: x }), null, String(x));
    assert.equal(typedNodeKeys({ node_key_type: x }, { node_key_change_delay_blocks: 720 }), true, String(x));
    assert.equal(typedNodeKeys({ node_key_type: x }, {}), false, String(x));
  }
  assert.equal(typedNodeKeys({ node_key_type: "ed25519" }), true);
  // every field of one or two bytes of every description
  const ctx: BodyContext = { sender: keyPairFromSeed("11".repeat(32)) };
  let fields = 0;
  for (const d of COMMANDS) {
    for (const f of d.body) {
      if (f.computed || (f.encoding !== "u8" && f.encoding !== "u16le")) continue;
      const most = f.encoding === "u8" ? 255 : 65535, two = f.encoding === "u16le";
      fields++;
      assert.equal(hex(encodeField(f, { [f.from]: String(most) }, ctx)), two ? "ffff" : "ff", `${d.command} ${f.name}`);
      for (const n of [most + 1, 65536, 65541]) await refused(() => encodeField(f, { [f.from]: String(n) }, ctx), 2, `${d.command} ${f.name} ${n}`);
    }
  }
  assert.ok(fields >= 4, String(fields));
});

test("allowance-reply: the kinds first, who gave it among them, then whether it can pay, then the fee", async () => {
  const giver = hex(keyPairFromSeed("22".repeat(32)).accountBytes);
  let reply = "{}";
  const node = await standIn(() => ({ status: 200, body: reply }));
  try {
    const ask = (text: string): Promise<unknown> => {
      reply = text;
      return build(def("allowance-reply"), { offer_tx_id: "77" }, keyPairFromSeed("11".repeat(32)), signingContext("ab".repeat(32)), { client: new Client({ api: node.url }) });
    };
    const words = "the node's answer about the allowance is not the expected JSON";
    for (const [text, code, message] of [
      ['{"giver": "zz", "can_reply": false}', 1, words], ['{"giver": 5, "can_reply": false}', 1, words], [`{"giver": "${giver}", "can_reply": false, "left": "5"}`, 1, words],
      ['{"can_reply": false, "why_not": "spent"}', 1, words], ['{"giver": "", "can_reply": false}', 1, words], [`{"giver": "${giver}", "can_reply": false, "why_not": "spent"}`, 6, "the allowance cannot pay a reply now: spent"], [`{"giver": "${giver}"}`, 6, "the allowance cannot pay a reply now: unknown"],
      ['{"giver": "", "can_reply": true, "reply_minimum_fee": 5}', 1, words], ['{"can_reply": true, "reply_minimum_fee": 5}', 1, words], [`{"giver": "${giver}", "can_reply": true}`, 1, words],
    ] as [string, number, string][]) assert.equal((await refused(() => ask(text), code, text)).message, message, text);
  } finally { await node.close(); }
});

test("an argument that is no UTF-8 is refused, and a typed U+FFFD is not", { skip: process.platform === "win32" ? "arguments are no bytes there" : false }, async () => {
  // Node decodes the arguments of a child it starts, so a shell writes the raw byte 0xE9
  const seed = "11".repeat(32), to = keyPairFromSeed("22".repeat(32)).address;
  const pay = ["send-zbc", seed, to, "5", "--offline", "--genesis", "ab".repeat(32), "--timestamp", "1700000100"];
  const raw = (args: string[], printf: string): Promise<Run> => new Promise((resolve, reject) => {
    const p = spawn("/bin/sh", ["-c", `x=$(printf '${printf}'); node=$1; shift; exec "$node" "$@" "$x"`, "sh", process.execPath, CLI, ...args], { env: ENV });
    let out = "", err = "";
    p.stdout.setEncoding("utf8").on("data", (c) => { out += c; });
    p.stderr.setEncoding("utf8").on("data", (c) => { err += c; });
    p.on("error", reject);
    p.on("close", (rc) => resolve({ rc: rc ?? -1, out, err }));
    p.stdin.end();
  });
  const escrow = ["--escrow-approver", to, "--escrow-timeout", "1800000000"];
  for (const args of [[...pay, "--message"], [...pay, ...escrow, "--escrow-instruction"], pay.slice(0, 1)]) {
    const r = await raw(args, "caf\\351"), j = answer(r.out);
    assert.deepEqual([r.rc, j.exit_code, j.error_class, "transaction_hash" in j, /caf|\ufffd/.test(r.out + r.err)], [2, 2, "usage", false, false], r.out);
  }
  const told = await raw([...pay, "--verbose", "--message"], "caf\\351");
  assert.deepEqual([told.rc, told.out, told.err.startsWith("Error: ")], [2, "", true]);
  // UTF-8 is signed as it is: é, and where the system shows the command line's bytes U+FFFD itself
  const good: [string, string][] = [["caf\\303\\251", "caf\u00e9"]];
  if (process.platform === "linux") good.push(["caf\\357\\277\\275", "caf\ufffd"]);
  for (const [printf, message] of good) {
    const r = await raw([...pay, "--message"], printf);
    assert.deepEqual([r.rc, answer(r.out).message], [0, message], r.out);
  }
});

test("standard input that is no UTF-8 is no JSON", async () => {
  const seed = "11".repeat(32), to = keyPairFromSeed("22".repeat(32)).address, key = "3a7c".repeat(16);
  const run = (bytes: Buffer): Promise<Run> => new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [CLI, "send-zbc", "--json-input", "--offline", "--genesis", "ab".repeat(32), "--timestamp", "1700000100"], { env: ENV });
    let out = "", err = "";
    p.stdout.setEncoding("utf8").on("data", (c) => { out += c; });
    p.stderr.setEncoding("utf8").on("data", (c) => { err += c; });
    p.on("error", reject);
    p.on("close", (rc) => resolve({ rc: rc ?? -1, out, err }));
    p.stdin.end(bytes);
  });
  const text = (message: string, more = ""): string => `{"sender_privkey": "${seed}", "recipient": "${to}", "amount": "5", "message": "${message}"${more}}`;
  for (const said of [text("caf\xe9"), text("x", `, "escrow": {"approver": "${to}", "timeout": 1800000000, "instruction": "\xe9"}`), text("\xed\xa0\x80"), text("x", `, "${key}": "\xff"`)]) {
    const r = await run(Buffer.from(said, "latin1")), j = answer(r.out);
    assert.deepEqual([r.rc, j.error, "transaction_hash" in j], [2, "Invalid JSON input", false], r.out);
    assert.ok(!(r.out + r.err).includes(key));
  }
  for (const message of ["caf\u00e9", "caf\ufffd"]) {   // U+FFFD that was written is a character like another
    const r = await run(Buffer.from(text(message), "utf8"));
    assert.deepEqual([r.rc, answer(r.out).message], [0, message], r.out);
  }
});

test("a variable that is no UTF-8 is never taken for one that is not set", { skip: process.platform === "win32" ? "variables are no bytes there" : false }, async () => {
  const seed = "11".repeat(32), to = keyPairFromSeed("22".repeat(32)).address, genesis = "ab".repeat(32), asked: string[] = [];
  const node = await standIn((method, path) => { asked.push(method + " " + path); return { status: 200, body: `{"signing_version": 2, "genesis_hash": "${genesis}"}` }; });
  const run = (name: string, printf: string, args: string[]): Promise<Run> => new Promise((resolve, reject) => {
    const p = spawn("/bin/sh", ["-c", `${name}=$(printf '${printf}'); export ${name}; exec "$@"`, "sh", process.execPath, CLI, ...args], { env: ENV });
    let out = "", err = "";
    p.stdout.setEncoding("utf8").on("data", (c) => { out += c; });
    p.stderr.setEncoding("utf8").on("data", (c) => { err += c; });
    p.on("error", reject);
    p.on("close", (rc) => resolve({ rc: rc ?? -1, out, err }));
    p.stdin.end();
  });
  try {
    const url = ["--api", node.url], fee = ["--fee", "5"], known = ["--genesis", genesis];
    for (const [name, printf, args] of [
      ["ZBC_API", node.url + "/\\377", ["send-zbc", seed, to, "5", ...fee, ...known]], ["ZBC_API", "\\377", ["send-zbc", seed, to, "5", ...fee]],
      ["ZOOBC_GENESIS_HASH", genesis + "\\377", ["send-zbc", seed, to, "5", ...fee, ...url]], ["ZOOBC_GENESIS_HASH", "\\377", ["send-zbc", seed, to, "5", ...fee, ...url]],
      ["ZBC_KEY", seed + "\\377", ["send-zbc", "-", to, "5", ...fee, ...known, ...url]], ["ZBC_KEY", "\\377", ["send-zbc", "-", to, "5", ...fee, ...known, ...url]],
    ] as [string, string, string[]][]) {
      const r = await run(name, printf, args);
      assert.deepEqual([r.rc, asked, r.out.includes(seed)], [2, [], false], name + " " + r.out);
    }
    // --api wins over the variable, and --offline asks no node
    assert.equal((await run("ZBC_API", "\\377", ["send-zbc", seed, to, "5", ...known, "--offline"])).rc, 0);
    await run("ZBC_API", "\\377", ["send-zbc", seed, to, "5", ...fee, ...known, ...url]);
    assert.equal(asked.length, 1);
  } finally { await node.close(); }
});

test("the notice in a wallet's row is JSON or it is no notice", () => {
  const publisher = keyPairFromSeed("11".repeat(32)).address;
  const verdict = (value: string, height: unknown = 5n): Vec => checkWalletNotice({ datasets: [{ property: "wallet.release", setter: publisher, value, height }] }, publisher, 1700000000);
  assert.equal(verdict('{"version": "?"}').fields.reason, "the notice's version is not a version");
  for (const x of ['"\\ud800"', "NaN", "-Infinity"]) assert.equal(verdict(`{"version": "?", "x": ${x}}`).fields.reason, "the notice is not a JSON object", x);
  assert.equal(verdict("{}", 9223372036854775807n).verdict, "refused");
  for (const height of [9223372036854775808n, 18446744073709551621n, -1n, 5.5, "5", true, null]) assert.equal(verdict("{}", height).verdict, "none", String(height));
});

test("a key in the place of the host is known as it would be looked up, and the system's words do not name it", async () => {
  const key = "3a7c".repeat(16), half = key.slice(0, 32), wide = "\uff13" + key.slice(1);   // U+FF13: a fullwidth 3
  let asked = 0;
  const words: Transport = async (_method, url) => { asked++; throw new TransportError("never_connected", "getaddrinfo ENOTFOUND " + new URL(url).hostname); };
  for (const host of [half + "\u00ad" + half, half + "\u200b" + half, wide, "%33" + key.slice(1), "0x" + half + "\u00ad" + half, "1".repeat(32) + "\u00ad" + "1".repeat(32)]) {
    const n = host.startsWith("0x") ? 66 : 64;
    for (const url of [host, `http://${host}:8080/api`, `https://${host}`]) {
      assert.deepEqual(nodeUrl(url), { url: "", refused: noMachine(n) }, url);
      assert.ok(urlMayBeAKey(url), url);
      await refused(() => new Client({ api: url, transport: words }).nodeInfo(), 2, url);
    }
    const r = await runMain(["send-zbc", "11".repeat(32), keyPairFromSeed("22".repeat(32)).address, "5", "--genesis", "ab".repeat(32), "--fee", "5", "--api", "http://" + host]);
    assert.deepEqual([r.rc, r.said.includes(half) || r.said.includes("1".repeat(48))], [2, false], r.said);
  }
  assert.equal(asked, 0);
  // any other letter outside ASCII is a host like another: the reason names it as it was given, not by the 63 good characters of its converted form
  const host = "\u00e9" + key.slice(1);
  const e = await refused(() => new Client({ api: "http://" + host, transport: words }).nodeInfo(), 3, host);
  assert.equal(e.message, `Connection failed: /api/v1/node/info on http://${host}: getaddrinfo ENOTFOUND ${host}`);
  assert.equal(asked, 1);
  const plain = await refused(() => new Client({ api: "http://node.example:80", transport: words }).nodeInfo(), 3, "a plain host");
  assert.ok(plain.message.endsWith(": getaddrinfo ENOTFOUND node.example"), plain.message);
});

test("a list that is no list of rows is not shown as an empty one", async () => {
  // commands.md, the preface and 12.4: "on neither list" is said only of a list that was read
  const sender = keyPairFromSeed("11".repeat(32)), ctx = signingContext("ab".repeat(32)), holder = hex(sender.accountBytes), other = keyPairFromSeed("44".repeat(32)).address;
  let reply = "{}";
  const node = await standIn(() => ({ status: 200, body: reply }));
  const client = new Client({ api: node.url });
  const show = (command: string, members: string, test: boolean): Promise<Vec> => {
    reply = `{"holder": "${holder}"${members}}`;
    return runHelper(command, { account: sender.address, ...(test ? { "--test": "t" } : {}) }, { client, context: async () => ctx, timestamp: 1n, readFile: () => utf8(other + "\n") });
  };
  try {
    for (const [command, member, row, field, none, kinds] of [["sender-list-show", "entries", '{"entry": "00", "list": "accept"}', "on_accept_list", false, ["list", "entry"]],
                                                              ["block-show", "lines", '{"who": "00", "action": "block", "kind": "funds"}', "lines", [], ["action", "kind", "who"]]] as const) {
      for (const test of [false, true]) {
        for (const x of ["5", "0", '"abc"', '""', "true", "false", '{"a": 1}', "{}", "[5]", `[${row}, null]`, `[${row}, "x"]`, "[[]]", ...kinds.flatMap((k) => ["5", "null", "true", "[]"].map((v) => `[${row}, {"${k}": ${v}}]`))]) {
          const e = await refused(() => show(command, `, "${member}": ${x}`, test), 1, `${command} with ${member} ${x}`);
          assert.equal(e.message, "the node's answer about the list is not the expected JSON");
        }
        for (const [x, n] of [["", 0], [`, "${member}": []`, 0], [`, "${member}": null`, 0], [`, "${member}": [{}]`, 1], [`, "${member}": [${row}]`, 1]] as const) {
          const { code, out } = await show(command, x, test);
          assert.deepEqual([code, out[member].length, test ? out.tested[0][field] : none], [0, n, none], command + x);
        }
      }
    }
  } finally { await node.close(); }
});

test("blanks are dropped at both ends in a time that grows with the text", () => {
  const spaces = "\t\n\v\f\r\x1c\x1d\x1e\x1f \x85\xa0\u1680\u2000\u200a\u2028\u2029\u202f\u205f\u3000";
  assert.equal(strip(spaces + "a" + spaces + "b" + spaces), "a" + spaces + "b");
  assert.deepEqual([strip(spaces), strip(""), strip("\ufeffa\u200b"), stripOf(" \t\na \t", " \t"), stripOf(" \t", " \t")], ["", "", "\ufeffa\u200b", "\na", ""]);
  const inside = "a" + " ".repeat(300000) + "b", started = Date.now();
  assert.equal(strip(inside), inside);
  assert.deepEqual(splitList(` ${inside} ,c`), [inside, "c"]);
  assert.ok(Date.now() - started < 5000, "300000 blanks inside a text");   // the pattern took minutes
});
